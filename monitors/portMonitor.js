import net from 'node:net';
import config from '../config/config.js';
import IncidentManager from '../utils/incidentManager.js';

function inspectPort(site) {
  return new Promise((resolve, reject) => {
    const client = new net.Socket();
    const finish = error => { client.destroy(); error ? reject(error) : resolve(); };
    client.once('error', finish);
    client.setTimeout(config.portMonitor.timeout || 15000, () => finish(new Error('Timeout')));
    client.connect(site.portConfig.port, site.url.replace(/https?:\/\//, ''), () => finish());
  });
}
async function portMonitor(site, dependencies = {}) {
  const incidentManager = dependencies.incidentManager || new IncidentManager();
  let failure;
  try { await (dependencies.inspectPort || inspectPort)(site); }
  catch (error) { failure = error.message; }
  console.log(`[${site.name}] [PORT] ${failure ? 'Check failed: ' + failure : 'Check successful'}`);
  if (config.testMode) return;
  if (failure) return incidentManager.createOrUpdateIncident('port-connectivity', `${site.name} port connection error!`,
    `Port Check failed: ${failure}`, 'disrupted', site);
  return incidentManager.resolveIncidentIfExisting('port-connectivity', site);
}
export default portMonitor;
