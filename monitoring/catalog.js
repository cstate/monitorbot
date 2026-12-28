import { requireValue } from '../api/errors.js';
import { CronTime } from 'cron';
import { BlockList, isIP } from 'node:net';

// Where a cloud answers with the keys of the machine: link-local addresses and the metadata services.
const inside = new BlockList();
inside.addSubnet('169.254.0.0', 16, 'ipv4'); inside.addAddress('100.100.100.200', 'ipv4');
inside.addSubnet('fe80::', 10, 'ipv6'); inside.addAddress('fd00:ec2::254', 'ipv6');
const metadataNames = new Set(['metadata', 'metadata.google.internal', 'metadata.goog', 'metadata.azure.com', 'metadata.azure.internal', 'instance-data', 'instance-data.ec2.internal', 'metadata.tencentyun.com', 'metadata.oraclecloud.com']);
// The host as a connection reads it: 2852039166, 0xa9fea9fe and ::ffff:169.254.169.254 are 169.254.169.254.
export function metadataHost(value) {
  let host = String(value ?? '').trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/%.*$/, '').replace(/\.+$/, '');
  if (!isIP(host) && URL.canParse(`http://${host}`)) host = new URL(`http://${host}`).hostname.replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  const kind = isIP(host);
  return kind ? inside.check(host, kind === 6 ? 'ipv6' : 'ipv4') : metadataNames.has(host);
}
const hostOf = value => typeof value === 'string' && /^https?:/i.test(value) && URL.canParse(value) ? new URL(value).hostname : value;
// True when a check would connect to a link-local or metadata address that its definition names.
export function metadataTarget(site) {
  const hosts = ['http', 'api', 'mcp'].includes(site.type) ? [hostOf(site.url)] : site.type === 'dns' ? (site.dnsConfig?.servers || []).map(server => String(server).replace(/^\[([^\]]+)\](?::\d+)?$/, '$1').replace(/^([\d.]+):\d+$/, '$1'))
    : site.type === 'heartbeat' ? [] : [hostOf(site.host), hostOf(site.url)];
  return hosts.some(host => host && metadataHost(host));
}
// The target of a check: the origin of an HTTP check, the host and the port of the others.
export const targetOf = site => ['http', 'api', 'mcp'].includes(site.type) ? (URL.canParse(site.url) ? new URL(site.url).origin : String(site.url))
  : JSON.stringify([site.host, site.url, site.portConfig?.port, site.udpConfig?.port, site.dnsConfig?.host, site.dnsConfig?.servers]);

export const monitorTypes = ['http', 'api', 'heartbeat', 'ping', 'tcp', 'udp', 'dns', 'ssl', 'mcp'];
export const groups = [['http', 'httpMonitor', 'urls'], ['ssl', 'sslMonitor', 'sites'],
  ['dns', 'dnsMonitor', 'sites'], ['port', 'portMonitor', 'sites'], ['ping', 'pingMonitor', 'sites'],
  ['api', 'apiMonitor', 'sites'], ['udp', 'udpMonitor', 'sites'], ['heartbeat', 'heartbeatMonitor', 'sites'], ['mcp', 'mcpMonitor', 'sites']];
export function validateMonitor(input) {
  const site = structuredClone(input);
  requireValue(site && typeof site === 'object' && !Array.isArray(site), 'Expected a monitor.');
  if (site.type === 'website') site.type = 'http';
  if (site.type === 'cron') site.type = 'heartbeat';
  if (site.type === 'port') site.type = 'tcp';
  requireValue(/^[a-z0-9][a-z0-9-]{0,79}$/.test(site.id || ''), 'Monitor id must be a slug of up to 80 characters.');
  requireValue(typeof site.name === 'string' && site.name.trim() && site.name.length <= 200, 'Monitor needs a name.');
  requireValue(monitorTypes.includes(site.type), 'Unknown monitor type.');
  requireValue(site.enabled === undefined || typeof site.enabled === 'boolean', 'enabled must be boolean.');
  requireValue(site.publish === undefined || ['auto', 'ask', 'never'].includes(site.publish), 'publish is auto, ask or never.');
  if(site.workers!==undefined)requireValue(site.type!=='heartbeat'&&Array.isArray(site.workers)&&site.workers.length<=20&&site.workers.every(id=>typeof id==='string'&&/^[a-z0-9][a-z0-9-]{0,79}$/.test(id)),'Remote workers require up to 20 worker ids and a pull probe.');
  if (site.diagnostics !== undefined) {
    requireValue(site.diagnostics && typeof site.diagnostics === 'object' && !Array.isArray(site.diagnostics), 'Invalid diagnostics policy.');
    requireValue(site.diagnostics.body === undefined || typeof site.diagnostics.body === 'boolean', 'Diagnostic body capture must be boolean.');
    requireValue(!site.diagnostics.headers || Array.isArray(site.diagnostics.headers) && site.diagnostics.headers.length <= 30 && site.diagnostics.headers.every(h => typeof h === 'string' && /^[a-z0-9-]+$/i.test(h)), 'Choose diagnostic header names.');
    requireValue(site.diagnostics.maxBodyLength === undefined || Number.isInteger(site.diagnostics.maxBodyLength) && site.diagnostics.maxBodyLength > 0 && site.diagnostics.maxBodyLength <= 16384, 'Diagnostic bodies are limited to 16384 characters.');
    requireValue(site.diagnostics.retentionDays === undefined || Number.isFinite(site.diagnostics.retentionDays) && site.diagnostics.retentionDays >= 1 && site.diagnostics.retentionDays <= 30, 'Diagnostic retention is 1–30 days.');
    requireValue(site.diagnostics.maxSamples === undefined || Number.isInteger(site.diagnostics.maxSamples) && site.diagnostics.maxSamples >= 1 && site.diagnostics.maxSamples <= 1000, 'Retain 1–1000 detailed diagnostic samples.');
  }
  if (site.interval !== undefined) requireValue(Number.isFinite(site.interval) && site.interval >= 1000, 'Monitor interval is in milliseconds, at least 1000.');
  if (site.timeout !== undefined) requireValue(Number.isFinite(site.timeout) && site.timeout > 0 && site.timeout <= 300000, 'Invalid timeout.');
  if (['http', 'api', 'mcp'].includes(site.type)) {
    let url; try { url = new URL(site.url); } catch { /* report below */ }
    requireValue(url && ['http:', 'https:'].includes(url.protocol) && !url.username && !url.password, 'Use an HTTP(S) URL without embedded credentials.');
    requireValue(['GET','HEAD','POST','PUT','PATCH','DELETE','OPTIONS'].includes((site.method || 'GET').toUpperCase()), 'Unsupported HTTP method.');
    if (site.method) site.method = site.method.toUpperCase();
    if (site.auth) requireValue(['basic','bearer','apiKey'].includes(site.auth.type), 'Choose a supported authentication type.');
    if (site.expectStatus !== undefined) {
      const statuses = Array.isArray(site.expectStatus) ? site.expectStatus : [site.expectStatus];
      requireValue(statuses.length > 0 && statuses.length <= 30 && statuses.every(value => /^(?:[1-5]\d\d)(?:-[1-5]\d\d)?$/.test(String(value)) && (!String(value).includes('-') || Number(String(value).split('-')[0]) <= Number(String(value).split('-')[1]))), 'Expected status must be an HTTP code, range or list.');
    }
    requireValue(!site.assertions || Array.isArray(site.assertions), 'assertions must be an array.');
    for (const a of site.assertions || []) {
      requireValue(['status','responseTime','body','header','json'].includes(a.type), 'Invalid assertion type.');
      requireValue(!a.operator || ['equals','notEquals','contains','notContains','exists','notExists','lessThan','greaterThan'].includes(a.operator), 'Invalid assertion operator.');
    }
  } else if (site.type === 'heartbeat') {
    requireValue(Number.isFinite(site.period) && site.period >= 1, 'Heartbeat period is seconds, at least 1.');
    requireValue(site.grace === undefined || Number.isFinite(site.grace) && site.grace >= 0, 'Heartbeat grace must be nonnegative seconds.');
    requireValue(typeof site.secret === 'string' && site.secret.length >= 32, 'Heartbeat needs a secret of at least 32 characters.');
    if (site.schedule) { try { new CronTime(site.schedule, site.timezone || 'UTC'); } catch { requireValue(false, 'Invalid cron schedule or timezone.'); } }
  } else if (site.type === 'udp' || site.type === 'tcp') {
    const options = site.type === 'udp' ? site.udpConfig : site.portConfig;
    requireValue(options && Number.isInteger(options.port) && options.port > 0 && options.port <= 65535, 'Invalid port.');
    requireValue(typeof (site.host || site.url) === 'string' && (site.host || site.url).length > 0, 'Monitor needs a host.');
  } else if (site.type === 'dns') {
    requireValue(site.dnsConfig?.host && ['A','AAAA','MX','TXT','CNAME','NS','SRV','PTR','SOA','CAA'].includes(site.dnsConfig.recordType), 'Invalid DNS configuration.');
  } else requireValue(typeof (site.host || site.url) === 'string' && (site.host || site.url).length > 0, 'Monitor needs a host.');
  return site;
}
