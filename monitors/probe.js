import config from '../config/config.js';
import IncidentManager from '../utils/incidentManager.js';
import { redactText, requestSecrets } from '../monitoring/diagnostics.js';

// Node gives one error for several addresses an empty message. The reasons are then on its parts.
export function failureText(error) {
  const parts = [error?.message, ...(error?.errors || []).map(part => part?.message || part?.code)].filter(Boolean);
  return [...new Set(parts)].join('; ') || error?.code || error?.name || 'The check failed without a reason';
}
// Each publication reads incident_state.json, publishes and saves it. Checks run at the same time, so their publications wait in line.
// When publishing fails, the error carries the result of the check: it still counts, and the people on call still hear of it.
let publishing = Promise.resolve();
export function publishResult(result, publish, dependencies = {}) {
  return withIncidents(async manager => { await publish(manager); return { ...result, publications: manager.takePublications?.() || [] }; }, dependencies)
    .catch(error => { throw Object.assign(error, { checkResult: result }); });
}
// The incidents of the checks of this server, for one piece of work at a time.
export function withIncidents(action, dependencies = {}) {
  const work = publishing.then(() => action(dependencies.incidentManager || new IncidentManager()));
  publishing = work.catch(() => {});
  return work;
}
// Probe failures become incidents; publication errors remain execution errors.
export async function publishProbe(site, type, inspect, dependencies = {}) {
  const start = performance.now();
  let failure, diagnostics;
  try { diagnostics = await inspect(); } catch (error) { failure = redactText(failureText(error), requestSecrets(site)); diagnostics = error?.diagnostics; }
  const { mcpTools } = diagnostics || {};
  const result = { ok: !failure, latencyMs: Math.round(performance.now() - start), ...(failure ? { reason: failure } : {}), ...(mcpTools ? { tools: mcpTools } : diagnostics ? { diagnostics } : {}) };
  console.log(`[${site.name}] [${type}] ${failure ? 'Failed: ' + failure : 'Healthy'}`);
  if (dependencies.dryRun ?? config.testMode) return result;
  return publishResult(result, manager => failure ? manager.createOrUpdateIncident(type, `${site.name} check failed`, `${type}: ${failure}`, 'disrupted', site)
    : manager.resolveIncidentIfExisting(type, site), dependencies);
}
