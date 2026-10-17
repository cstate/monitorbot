import axios from 'axios';
import config from '../config/config.js';
import IncidentManager from '../utils/incidentManager.js';

async function httpMonitor(site, dependencies = {}) {
  const incidentManager = dependencies.incidentManager || new IncidentManager();
  let failure;
  // Only probe errors become an outage. Publication and persistence failures
  // must escape to the runtime rather than being counted as a second probe.
  try {
    const response = await (dependencies.request || axios.request)({
      method: site.method || 'GET', timeout: site.timeout || 15000, url: site.url,
      maxRedirects: site.followRedirect ? 5 : 0, validateStatus: () => true,
    });
    if (response.status !== (site.expectStatus || 200)) failure = `Status ${response.status}`;
  } catch (error) { failure = error.message; }
  console.log(`[${site.name}] [HTTP] ${failure ? 'Check failed: ' + failure : 'Check successful'}`);
  if (config.testMode) return;
  if (failure) return incidentManager.createOrUpdateIncident('http-status', `${site.name} is down!`,
    `HTTP Check failed: ${failure}`, 'disrupted', site);
  return incidentManager.resolveIncidentIfExisting('http-status', site);
}
export default httpMonitor;
