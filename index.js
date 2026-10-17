import config from './config/config.js';
import apiConfig from './config/api.js';
import httpMonitor from './monitors/httpMonitor.js';
import sslMonitor from './monitors/sslMonitor.js';
import dnsMonitor from './monitors/dnsMonitor.js';
import portMonitor from './monitors/portMonitor.js';
import pingMonitor from './monitors/pingMonitor.js';
import Deployer from './utils/deployer.js';
import { StateStore } from './api/store.js';
import { RecordService } from './api/records.js';
import { EventDispatcher } from './api/events.js';
import { MonitorRuntime } from './api/runtime.js';
import { createApiServer } from './api/server.js';
import { lockState } from './api/lock.js';
import fs from 'node:fs';
import path from 'node:path';

if (!['cron', 'single', 'server'].includes(config.runningMethod)) throw new Error('RUNNING_METHOD must be cron, single, or server.');
if (config.runningMethod === 'server' && !apiConfig.enabled) throw new Error('Server mode requires MONITORBOT_API_ENABLED=true.');
if (config.runningMethod === 'single' && apiConfig.enabled) throw new Error('Use cron or server mode when enabling the API.');
if (config.runningMethod === 'cron' && (!Number.isFinite(config.checkInterval) || config.checkInterval < 1000)) throw new Error('checkInterval must be at least 1000 milliseconds.');
const store = new StateStore(apiConfig.stateDirectory);
const unlock = lockState(store.directory);
process.env.MONITORBOT_STATE_DIR = store.directory;
// Adopt the legacy incident state once, without changing the old file.
const legacyState = path.resolve('incident_state.json');
const incidentState = path.join(store.directory, 'incident_state.json');
if (fs.existsSync(legacyState) && !fs.existsSync(incidentState)) fs.copyFileSync(legacyState, incidentState, fs.constants.COPYFILE_EXCL);
const events = new EventDispatcher({ store, targets: apiConfig.outbound, dryRun: config.testMode });
const records = new RecordService({ store, deployer: new Deployer(), dryRun: config.testMode, events });
const runtime = new MonitorRuntime({ config, store, events, checks: {
  http: httpMonitor, ssl: sslMonitor, dns: dnsMonitor, port: portMonitor, ping: pingMonitor,
} });
let server, scheduler, outbox;
let stopping = false;
async function stop() {
  if (stopping) return; stopping = true;
  clearInterval(scheduler); clearInterval(outbox);
  if (server) await new Promise(resolve => { server.close(resolve); server.closeIdleConnections(); });
  await store.tail;
  while (runtime.running || events.running) await new Promise(resolve => setTimeout(resolve, 50));
  unlock();
}
process.once('SIGTERM', () => { stop().then(() => process.exit(0)); });
process.once('SIGINT', () => { stop().then(() => process.exit(0)); });
try {
  if (apiConfig.enabled) {
    if (!Number.isInteger(apiConfig.port) || apiConfig.port < 1 || apiConfig.port > 65535) throw new Error('Invalid API port.');
    server = createApiServer({ config: apiConfig, records, runtime, store });
    await new Promise((resolve, reject) => { server.once('error', reject); server.listen(apiConfig.port, apiConfig.host, resolve); });
    console.log(`MonitorBot API listening on ${apiConfig.host}:${apiConfig.port} (dry-run: ${config.testMode}).`);
  }
  const report = result => {
    if (result.failed.length) {
      console.error(`Monitor execution/publication failed for: ${result.failed.join(', ')}.`);
      if (config.runningMethod === 'single') process.exitCode = 1;
    }
    return result;
  };
  if (config.runningMethod !== 'server') await runtime.run().then(report);
  if (config.runningMethod === 'cron') scheduler = setInterval(() => {
    runtime.run().then(report).catch(error => console.error(error.status === 409 ? 'Skipping overlapping monitor run.' : 'Monitor run failed.'));
  }, config.checkInterval);
  if (config.runningMethod === 'single') { await events.flush(); await stop(); }
  else outbox = setInterval(() => events.flush().catch(() => console.error('Outbound delivery failed; event remains queued.')), 1000);
} catch (error) { console.error('MonitorBot startup failed:', error.message); await stop(); process.exitCode = 1; }
