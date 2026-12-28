import {WorkerCoordinator} from './workers/coordinator.js';
import config from './config/config.js';
import apiConfig from './config/api.js';
import httpMonitor from './monitors/httpMonitor.js';
import sslMonitor from './monitors/sslMonitor.js';
import mcpMonitor from './monitors/mcpMonitor.js';
import dnsMonitor from './monitors/dnsMonitor.js';
import portMonitor from './monitors/portMonitor.js';
import pingMonitor from './monitors/pingMonitor.js';
import apiMonitor from './monitors/apiMonitor.js';
import udpMonitor from './monitors/udpMonitor.js';
import Deployer from './utils/deployer.js';
import IncidentManager from './utils/incidentManager.js';
import { StateStore } from './api/store.js';
import { RecordService } from './api/records.js';
import { EventDispatcher } from './api/events.js';
import { MonitorRuntime } from './api/runtime.js';
import { createApiServer } from './api/server.js';
import { lockState } from './api/lock.js';
import {TeamAccess} from './api/team.js';
import {Upstreams} from './monitoring/upstreams.js';
import {SlackApp} from './integrations/slack.js';
import {Coordination} from './response/coordination.js';
import {Maintenance} from './response/maintenance.js';
import { Confirm } from './response/confirm.js';
import { Vendors } from './monitoring/vendors.js';
import { OnCall } from './response/oncall.js';
import { createDelivery, createCloudWebhook, cloudEvents, cloudNotifier, teamNotifier } from './response/delivery.js';
import { Asks } from './api/asks.js';
import { Alerts, alertNotifier } from './api/alerts.js';
import { Skills } from './api/skills.js';
import { DeviceAlerts } from './api/devices.js';
import { Connectors } from './api/connectors.js';
import { ComponentService } from './api/components.js';
import { SiteDesignService } from './api/site-design.js';
import { Subscribers } from './response/subscribers.js';
import { createSubscriberDelivery } from './response/subscriber-delivery.js';
import { PublicMetrics } from './monitoring/public-metrics.js';
import { SecurityService } from './security/service.js';
import { PlanLimits } from './api/limits.js';
import { Site } from './setup/site.js';
import { engineNotifier } from './response/this-computer.js';
import fs from 'node:fs';
import path from 'node:path';

if (!['cron', 'single', 'server'].includes(config.runningMethod)) throw new Error('RUNNING_METHOD must be cron, single, or server.');
if (config.runningMethod === 'server' && !apiConfig.enabled) throw new Error('Server mode requires MONITORBOT_API_ENABLED=true.');
if (config.runningMethod === 'single' && apiConfig.enabled) throw new Error('Use cron or server mode when enabling the API.');
if (config.runningMethod === 'cron' && (!Number.isFinite(config.checkInterval) || config.checkInterval < 1000)) throw new Error('checkInterval must be at least 1000 milliseconds.');
// A CI job runs once and often stores only api-state.json between runs, so the check history stays in that file there.
const store = new StateStore(apiConfig.stateDirectory, { inlineSamples: config.runningMethod === 'single' });
const unlock = lockState(store.directory);
process.env.MONITORBOT_STATE_DIR = store.directory;
// Adopt the legacy incident state once, without changing the old file.
const legacyState = path.resolve('incident_state.json');
const incidentState = path.join(store.directory, 'incident_state.json');
if (fs.existsSync(legacyState) && !fs.existsSync(incidentState)) fs.copyFileSync(legacyState, incidentState, fs.constants.COPYFILE_EXCL);
const team=new TeamAccess({store,config:apiConfig.team});
const subscribers = new Subscribers({ store, config: apiConfig.subscriptions, dryRun: config.testMode,
  deliver: createSubscriberDelivery({ targets: apiConfig.subscriptions.targets }) });
const cloudSend = createCloudWebhook({url:apiConfig.cloudWebhookUrl,secret:apiConfig.cloudWebhookSecret,dryRun:config.testMode});
const events = new EventDispatcher({ store, cloud: cloudEvents(cloudSend), targets: apiConfig.outbound, dryRun: config.testMode, subscribers, siteURL: apiConfig.subscriptions.siteURL, dashboardURL: apiConfig.dashboardURL });
const records = new RecordService({ store, deployer: new Deployer(), dryRun: config.testMode, events });
// Optional hosted-backend webhook: asks and pages reach the native apps through it.
const cloudNotify=cloudNotifier({send:cloudSend,members:()=>store.data.oncall?.members || {}});
// Asks and pages also go to the chat channels and webhooks that want them.
const teamNotify=teamNotifier({cloud:cloudNotify,events,store,members:()=>store.data.oncall?.members || {}});
const oncall = new OnCall({store,dryRun:config.testMode,deliver:createDelivery(),notify:teamNotify,checkEnv:apiConfig.checkEnv});
const asks=new Asks({store,notify:teamNotify});
// An alert is worth more tries than an ask: about 8 minutes, so a short outage of cState Cloud loses none.
const alertSend=createCloudWebhook({url:apiConfig.cloudWebhookUrl,secret:apiConfig.cloudWebhookSecret,dryRun:config.testMode,retries:8,backoff:2000});
const alerts=new Alerts({store,push:!!alertSend&&!config.testMode,notify:alertNotifier({send:alertSend,events,store})});
const devices=new DeviceAlerts({store,events});
const connectors=new Connectors({store,events,siteURL:apiConfig.subscriptions.siteURL,dashboardURL:apiConfig.dashboardURL});
const skills=new Skills(apiConfig.skills);
const coordination=new Coordination({store,records,oncall});
const maintenance=new Maintenance({store,records,events});
const slack=new SlackApp({store,records,oncall,coordination,maintenance,config:apiConfig.slack});
const cycleTypes = { http: 'http-status', api: 'api-response', ssl: 'ssl-certificate', dns: 'dns-resolution',
  tcp: 'port-connectivity', port: 'port-connectivity', ping: 'ping', udp: 'udp-response', mcp: 'mcp-server' };
const runtime = new MonitorRuntime({ config, store, events, oncall, alerts, checkEnv: apiConfig.checkEnv,
  hasOpenLocalCycle: monitor => new IncidentManager({ config, stateDirectory: store.directory }).hasOpenCycle(cycleTypes[monitor.type], monitor.site), checks: {
  http: httpMonitor, api: apiMonitor, udp: udpMonitor, tcp: portMonitor,
  ssl: sslMonitor, dns: dnsMonitor, port: portMonitor, ping: pingMonitor, mcp: mcpMonitor,
} });
const workers=new WorkerCoordinator({store,runtime,records,workers:apiConfig.workers});
const confirm=new Confirm({store,asks,records,runtime});
const components=new ComponentService({store,runtime,deployer:new Deployer(),dryRun:config.testMode});
const siteDesign=new SiteDesignService({store,deployer:new Deployer(),dryRun:config.testMode});
const publicMetrics = new PublicMetrics({store,runtime,deployer:new Deployer(),dryRun:config.testMode,sources:apiConfig.metricSources,pollIntervalSeconds:apiConfig.metricPollSeconds,autoPublish:apiConfig.metricAutoPublish});
const upstreams=new Upstreams({store,deployer:new Deployer(),dryRun:config.testMode,sources:apiConfig.upstreamSources,pollSeconds:apiConfig.upstreamPollSeconds,autoPublish:apiConfig.upstreamAutoPublish});
const vendors=new Vendors({store,upstreams,runtime});
// Plan limits from cState Cloud. A MonitorBot that never received any has none.
const plan = new PlanLimits({ directory: store.directory });
// On the Mac of one person the cState app starts this server. The alerts then go through the monitor that has the channels of that person.
const engineNotify = apiConfig.engineFile && !config.testMode ? engineNotifier({ file: apiConfig.engineFile }) : null;
const securityNotify = engineNotify ? (...news) => { cloudNotify(...news); engineNotify(...news); } : cloudNotify;
// A site with posts of its own: the apps show them next to the posts that Monitor wrote.
const site = apiConfig.site.adopt ? new Site({ folder: path.resolve(process.env.LOCAL_CSTATE_PATH || '.'), store, records, components, pull: apiConfig.site.pull, remote: process.env.GIT_REMOTE || 'origin', branch: process.env.GIT_BRANCH || 'main' }) : null;
const security = apiConfig.security.enabled ? new SecurityService({ directory: path.join(store.directory, 'security'), events, oncall, notify: securityNotify, plan, asks, runtime, cloud: { url: apiConfig.cloudWebhookUrl, secret: apiConfig.cloudWebhookSecret } }) : null;
let server, scheduler, outbox;
let stopping = false;
async function stop() {
  if (stopping) return; stopping = true;
  clearInterval(scheduler); clearInterval(outbox); asks.stop(); oncall.stopping=true; subscribers.stopping=true; publicMetrics.stopping=true; slack.stopping=true; upstreams.stopping=true; if(site)site.stopping=true;
  await security?.stop();
  if (server) await new Promise(resolve => { server.close(resolve); server.closeIdleConnections(); });
  await store.tail;
  while (runtime.running || events.running || oncall.running || subscribers.running || publicMetrics.running || records.running || workers.running || maintenance.running || slack.running || upstreams.running || vendors.running || confirm.running || site?.running) await new Promise(resolve => setTimeout(resolve, 50));
  unlock();
}
process.once('SIGTERM', () => { stop().then(() => process.exit(0)); });
process.once('SIGINT', () => { stop().then(() => process.exit(0)); });
try {
  await site?.read().catch(error => console.error('The status site was not read: ' + error.message));
  if (apiConfig.enabled) {
    if (!Number.isInteger(apiConfig.port) || apiConfig.port < 1 || apiConfig.port > 65535) throw new Error('Invalid API port.');
    server = createApiServer({ config: apiConfig, records, runtime, store, oncall,components,siteDesign,subscribers,publicMetrics,coordination,maintenance,slack,upstreams,vendors,team,workers,asks,skills,security,devices,connectors,limits:plan,alerts });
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
    if(runtime.running)return;
    runtime.run(undefined, {}, { scheduled: true }).then(report).catch(error => console.error(error.status === 409 ? 'Skipping overlapping monitor run.' : 'Monitor run failed.'));
  }, 1000);
  if (config.runningMethod === 'single') { await events.flush(); await oncall.tick(); await subscribers.flush(); await stop(); }
  else outbox = setInterval(() => {
    events.flush().catch(() => console.error('Outbound delivery failed; event remains queued.'));
    vendors.tick().catch(error=>console.error('The look at the vendors failed: '+error.message));
    upstreams.tick().catch(()=>console.error('Upstream collection failed; previous snapshot retained.'));
    slack.flush().catch(()=>console.error('Slack processing failed; inspect private state.'));
    confirm.tick().catch(error=>console.error('A question about a post waits for its next try: '+error.message));
    maintenance.tick().catch(()=>console.error('Maintenance processing failed; inspect private state.'));
    oncall.tick().catch(() => console.error('On-call processing failed; inspect the private state and delivery configuration.'));
    records.tick().catch(error => console.error('A record is not published yet; MonitorBot tries again: ' + error.message));
    workers.tick().catch(error => console.error('A worker result is not published yet; MonitorBot tries again: ' + error.message));
    asks.tick().catch(() => console.error('Ask expiry failed; inspect the private state.'));
    subscribers.flush().catch(() => console.error('Subscriber delivery remains queued; inspect private delivery configuration.'));
    publicMetrics.tick().catch(() => console.error('Metric collection failed; existing public data was retained.'));
    site?.tick().catch(error => console.error('The status site was not read: ' + error.message));
    security?.tick().catch(() => console.error('Security watch failed; inspect the security state directory.'));
  }, 1000);
} catch (error) { console.error('MonitorBot startup failed:', error.message); await stop(); process.exitCode = 1; }
