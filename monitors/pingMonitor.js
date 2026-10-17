import ping from 'ping';
import config from '../config/config.js';
import IncidentManager from '../utils/incidentManager.js';

async function pingMonitor(site, dependencies = {}) {
  const incidentManager = dependencies.incidentManager || new IncidentManager();
  let failure;
  try {
    const result = await (dependencies.probe || ping.promise.probe)(site.url.replace(/https?:\/\//, ''), {
      timeout: config.pingMonitor.timeout,
    });
    if (!result.alive) failure = 'Host unreachable';
  } catch (error) { failure = error.message; }
  console.log(`[${site.name}] [PING] ${failure ? 'Check failed: ' + failure : 'Check successful'}`);
  if (config.testMode) return;
  if (failure) return incidentManager.createOrUpdateIncident('ping', `${site.name} is unreachable (ping)!`,
    `Ping Check failed: ${failure}`, 'disrupted', site);
  return incidentManager.resolveIncidentIfExisting('ping', site);
}
export default pingMonitor;
