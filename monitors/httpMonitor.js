import axios from 'axios';
import { publishProbe } from './probe.js';
import { captureResponse, sensitive } from '../monitoring/diagnostics.js';
import { metadataHost } from '../monitoring/catalog.js';

export function matchesStatus(code, values) {
  return (Array.isArray(values) ? values : [values]).some(value => {
    const range = String(value).match(/^(\d{3})-(\d{3})$/);
    return range ? code >= Number(range[1]) && code <= Number(range[2]) : code === Number(value);
  });
}
const compact = text => { try { return JSON.stringify(JSON.parse(text)); } catch { return text; } };
export function assertResponse(response, assertions = [], latencyMs = 0) {
  for (const rule of assertions) {
    let value;
    switch (rule.type) {
      case 'status': value = response.status; break;
      case 'responseTime': value = latencyMs; break;
      case 'body': value = typeof response.data === 'string' ? response.data : JSON.stringify(response.data); break;
      case 'header': value = response.headers?.[String(rule.name).toLowerCase()]; break;
      case 'json': {
        let data = response.data;
        if (typeof data === 'string') { try { data = JSON.parse(data); } catch { throw new Error('Response body is not valid JSON'); } }
        const keys = String(rule.path || '').replace(/^\$\.?/, '').replace(/\[(\d+)\]/g, '.$1').split('.').filter(Boolean);
        value = keys.reduce((node, key) => node && Object.hasOwn(node, key) ? node[key] : undefined, data);
        break;
      }
      default: throw new Error(`Unsupported assertion: ${rule.type}`);
    }
    // asText: compare the text of the value, so 200 equals "200". Imported checks use it.
    if (rule.asText && value !== undefined) value = typeof value === 'string' ? value : JSON.stringify(value);
    const expected = rule.asText ? String(rule.value) : rule.value, operator = rule.operator || (rule.type === 'responseTime' ? 'lessThan' : 'equals');
    const test = value => operator === 'exists' ? value !== undefined && value !== null
      : operator === 'notExists' ? value === undefined || value === null
      : operator === 'contains' ? (rule.caseSensitive===false?String(value ?? '').toLowerCase().includes(String(rule.value).toLowerCase()):String(value ?? '').includes(String(rule.value)))
      : operator === 'notContains' ? !(rule.caseSensitive===false?String(value ?? '').toLowerCase().includes(String(rule.value).toLowerCase()):String(value ?? '').includes(String(rule.value)))
      : operator === 'lessThan' ? Number(value) < Number(rule.value)
      : operator === 'greaterThan' ? Number(value) > Number(rule.value)
      : operator === 'notEquals' ? JSON.stringify(value) !== JSON.stringify(expected)
      : operator === 'equals' ? (rule.type === 'status' ? matchesStatus(value, rule.value) : JSON.stringify(value) === JSON.stringify(expected))
      : false;
    // A body rule sees the text as the server sent it. A rule written for the compact form of a JSON body still works.
    const forms = rule.type === 'body' ? [value, compact(value)] : [value];
    const pass = ['notContains', 'notEquals', 'notExists'].includes(operator) ? forms.every(test) : forms.some(test);
    if (!pass) throw new Error(`${rule.type} assertion failed (${operator})`);
  }
}
// One request with the sign-in, the headers and the limits of a monitor.
export async function requestOnce(site, dependencies = {}) {
  const url = new URL(site.url);
  for (const [key, value] of Object.entries(site.query || {})) url.searchParams.set(key, String(value));
  const headers = { 'User-Agent': 'cState-MonitorBot/7', ...site.headers };
  if (site.auth?.type === 'bearer') headers.Authorization = `Bearer ${process.env[site.auth.tokenEnv] || site.auth.token || ''}`;
  if (site.auth?.type === 'apiKey') headers[site.auth.name || 'X-API-Key'] = process.env[site.auth.tokenEnv] || site.auth.token || '';
  // Credentials belong to the address in the definition. A redirect to another host, or from HTTPS to HTTP, must not receive them.
  const secretHeaders = [...Object.keys(site.headers || {}).filter(name => sensitive.test(name)), ...(site.auth ? ['Authorization', site.auth.name || 'X-API-Key'] : [])].map(name => name.toLowerCase());
  const beforeRedirect = options => {
    const next = new URL(options.href);
    // A definition names its address, and only an owner can name a metadata address. A redirect never leads there.
    if (metadataHost(next.hostname)) throw new Error('A redirect to a link-local or cloud metadata address was not followed');
    if (next.host === url.host && ['https:', url.protocol].includes(next.protocol)) return;
    for (const name of Object.keys(options.headers || {})) if (secretHeaders.includes(name.toLowerCase())) delete options.headers[name];
    delete options.auth;
  };
  // The library's timeout counts silence. The signal limits the whole answer, so an endless response cannot hold the other checks.
  const timeout = Math.ceil(site.timeout || 15000), signal = AbortSignal.timeout(timeout);
  return (dependencies.request || axios.request)({
    method: site.method || 'GET', timeout, signal, url: url.href, headers, beforeRedirect, responseType: 'text', transformResponse: [data => data],
    data: site.body, maxRedirects: site.followRedirect ? (site.maxRedirects ?? 5) : 0,
    maxContentLength: 2 * 1024 * 1024, validateStatus: () => true,
    ...(site.auth?.type === 'basic' ? { auth: { username: site.auth.username,
      password: process.env[site.auth.passwordEnv] || site.auth.password || '' } } : {}),
  }).catch(error => { throw signal.aborted ? new Error(`No complete response within ${timeout} ms`) : error; });
}
export async function httpProbe(site, dependencies = {}, type = 'http-status') {
  return publishProbe(site, type, async () => {
    const start = performance.now(), response = await requestOnce(site, dependencies);
    const diagnostics = captureResponse(site, response);
    try {
      if (!matchesStatus(response.status, site.expectStatus ?? 200)) throw new Error(`Status ${response.status}`);
      assertResponse(response, site.assertions, performance.now() - start);
    } catch (error) { error.diagnostics = diagnostics; throw error; }
    return diagnostics;
  }, dependencies);
}
export default httpProbe;
