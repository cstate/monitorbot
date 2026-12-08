import axios from 'axios';
import { publishProbe } from './probe.js';
import { captureResponse } from '../monitoring/diagnostics.js';

export function matchesStatus(code, values) {
  return (Array.isArray(values) ? values : [values]).some(value => {
    const range = String(value).match(/^(\d{3})-(\d{3})$/);
    return range ? code >= Number(range[1]) && code <= Number(range[2]) : code === Number(value);
  });
}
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
    const operator = rule.operator || (rule.type === 'responseTime' ? 'lessThan' : 'equals');
    const pass = operator === 'exists' ? value !== undefined && value !== null
      : operator === 'notExists' ? value === undefined || value === null
      : operator === 'contains' ? (rule.caseSensitive===false?String(value ?? '').toLowerCase().includes(String(rule.value).toLowerCase()):String(value ?? '').includes(String(rule.value)))
      : operator === 'notContains' ? !(rule.caseSensitive===false?String(value ?? '').toLowerCase().includes(String(rule.value).toLowerCase()):String(value ?? '').includes(String(rule.value)))
      : operator === 'lessThan' ? Number(value) < Number(rule.value)
      : operator === 'greaterThan' ? Number(value) > Number(rule.value)
      : operator === 'notEquals' ? JSON.stringify(value) !== JSON.stringify(rule.value)
      : operator === 'equals' ? (rule.type === 'status' ? matchesStatus(value, rule.value) : JSON.stringify(value) === JSON.stringify(rule.value))
      : false;
    if (!pass) throw new Error(`${rule.type} assertion failed (${operator})`);
  }
}
export async function httpProbe(site, dependencies = {}, type = 'http-status') {
  return publishProbe(site, type, async () => {
    const url = new URL(site.url);
    for (const [key, value] of Object.entries(site.query || {})) url.searchParams.set(key, String(value));
    const headers = { 'User-Agent': 'cState-MonitorBot/7', ...site.headers };
    if (site.auth?.type === 'bearer') headers.Authorization = `Bearer ${process.env[site.auth.tokenEnv] || site.auth.token || ''}`;
    if (site.auth?.type === 'apiKey') headers[site.auth.name || 'X-API-Key'] = process.env[site.auth.tokenEnv] || site.auth.token || '';
    const start = performance.now();
    const response = await (dependencies.request || axios.request)({
      method: site.method || 'GET', timeout: site.timeout || 15000, url: url.href, headers,
      data: site.body, maxRedirects: site.followRedirect ? (site.maxRedirects ?? 5) : 0,
      maxContentLength: 2 * 1024 * 1024, validateStatus: () => true,
      ...(site.auth?.type === 'basic' ? { auth: { username: site.auth.username,
        password: process.env[site.auth.passwordEnv] || site.auth.password || '' } } : {}),
    });
    const diagnostics = captureResponse(site, response);
    try {
      if (!matchesStatus(response.status, site.expectStatus ?? 200)) throw new Error(`Status ${response.status}`);
      assertResponse(response, site.assertions, performance.now() - start);
    } catch (error) { error.diagnostics = diagnostics; throw error; }
    return diagnostics;
  }, dependencies);
}
export default httpProbe;
