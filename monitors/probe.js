import config from '../config/config.js';
import IncidentManager from '../utils/incidentManager.js';
import { redactText, requestSecrets } from '../monitoring/diagnostics.js';

// Node gives one error for several addresses an empty message. The reasons are then on its parts.
export function failureText(error) {
  const parts = [error?.message, ...(error?.errors || []).map(part => part?.message || part?.code)].filter(Boolean);
  return [...new Set(parts)].join('; ') || error?.code || error?.name || 'The check failed without a reason';
}
// Probe failures become incidents; publication errors remain execution errors.
export async function publishProbe(site, type, inspect, dependencies = {}) {
  const start = performance.now();
  let failure, diagnostics;
  try { diagnostics = await inspect(); } catch (error) { failure = redactText(failureText(error), requestSecrets(site)); diagnostics = error?.diagnostics; }
  const result = { ok: !failure, latencyMs: Math.round(performance.now() - start), ...(failure ? { reason: failure } : {}), ...(diagnostics ? { diagnostics } : {}) };
  console.log(`[${site.name}] [${type}] ${failure ? 'Failed: ' + failure : 'Healthy'}`);
  if (!(dependencies.dryRun ?? config.testMode)) {
    const manager = dependencies.incidentManager || new IncidentManager();
    if (failure) await manager.createOrUpdateIncident(type, `${site.name} check failed`, `${type}: ${failure}`, 'disrupted', site);
    else await manager.resolveIncidentIfExisting(type, site);
    result.publications = manager.takePublications?.() || [];
  }
  return result;
}
