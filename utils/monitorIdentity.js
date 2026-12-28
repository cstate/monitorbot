import { createHash } from 'node:crypto';

const checkGroups = {
  'http-status': ['httpMonitor', 'urls', 'http'],
  'ssl-certificate': ['sslMonitor', 'sites', 'ssl'],
  'dns-resolution': ['dnsMonitor', 'sites', 'dns'],
  'port-connectivity': ['portMonitor', 'sites', 'port'],
  ping: ['pingMonitor', 'sites', 'ping'],
  'mcp-server': ['mcpMonitor', 'sites', 'mcp'],
};

export function monitorIdentity(type, site, config) {
  const [group, key, shortType] = checkGroups[type] || [];
  const configured = config[group]?.[key] || [];
  const matching = configured.filter(candidate => candidate.name === site.name);
  const index = configured.indexOf(site);
  // Runtime supplies the same fallback id that appears in /v1/monitors. Explicit
  // ids remain stable across display-name and configuration-order changes.
  const id = site.id || (index >= 0 ? `${shortType}-${index + 1}` : matching.length === 1
    ? matching[0].id || `${shortType}-${configured.indexOf(matching[0]) + 1}`
    : 'check-' + createHash('sha256').update(JSON.stringify([type, site.name, site.url,
      site.dnsConfig, site.portConfig])).digest('hex').slice(0, 16));
  return { id, ambiguousLegacy: matching.length > 1 };
}
