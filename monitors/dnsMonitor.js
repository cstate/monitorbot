import { Resolver } from 'node:dns/promises';
import config from '../config/config.js';
import IncidentManager from '../utils/incidentManager.js';

async function dnsMonitor(site, dependencies = {}) {
  const incidentManager = dependencies.incidentManager || new IncidentManager();
  const resolver = dependencies.resolver || new Resolver({ timeout: 5000, tries: 2 });
  let failure;
  try {
    const addresses = await resolver.resolve(site.dnsConfig.host, site.dnsConfig.recordType);
    if (!addresses.includes(site.dnsConfig.expectedValue)) failure = 'Unexpected DNS result';
  } catch (error) { failure = error.message; }
  console.log(`[${site.name}] [DNS] ${failure ? 'Check failed: ' + failure : 'Check successful'}`);
  if (config.testMode) return;
  if (failure) return incidentManager.createOrUpdateIncident('dns-resolution', `${site.name} DNS resolution error!`,
    `DNS Check failed: ${failure}`, 'disrupted', site);
  return incidentManager.resolveIncidentIfExisting('dns-resolution', site);
}
export default dnsMonitor;
