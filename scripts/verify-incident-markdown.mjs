import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import IncidentManager from '../utils/incidentManager.js';
import Deployer from '../utils/deployer.js';
import FTPDeployer from '../deploy/ftpDeployer.js';
import config from '../config/config.js';
import sslMonitor from '../monitors/sslMonitor.js';

process.env.LOCAL_CSTATE_PATH = process.env.LOCAL_CSTATE_PATH || '.';

const fixturePath = process.env.CSTATE_V7_FIXTURE
  || fileURLToPath(new URL('../../../cstate/test/fixtures/v7-index.json', import.meta.url));
const v7Fixture = JSON.parse(fs.readFileSync(fixturePath, 'utf-8'));

assert.deepEqual(
  [...new Set(v7Fixture.records.map((record) => record.recordType))].sort(),
  ['agent-run', 'changelog', 'decision', 'eval-report', 'experiment', 'release-note', 'research-note', 'roadmap']
);

const originalDeploymentMethod = config.deployment.method;
const originalTestMode = config.testMode;
const originalLocalPath = process.env.LOCAL_CSTATE_PATH;
const deploymentRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'cstate-monitorbot-'));
process.env.LOCAL_CSTATE_PATH = deploymentRoot;
config.deployment.method = 'local';
config.testMode = false;

const localDeployer = new Deployer();
await localDeployer.deploy('experiment', 'content/experiments/first/nested.md');
assert.equal(fs.readFileSync(path.join(deploymentRoot, 'content/experiments/first/nested.md'), 'utf8'), 'experiment');
await assert.rejects(
  localDeployer.deploy('escape', '../outside.md'),
  /escapes LOCAL_CSTATE_PATH/
);

const gitCalls = [];
const gitDeployer = new Deployer({
  gitFactory(repoPath) {
    gitCalls.push(['repo', repoPath]);
    return {
      async add(file) { gitCalls.push(['add', file]); },
      async diff() { return 'new content'; },
      async commit(message) { gitCalls.push(['commit', message]); },
      async push(remote, branch) { gitCalls.push(['push', remote, branch]); },
    };
  },
});
await gitDeployer.gitDeploy('roadmap', 'content/roadmap/first.md');
assert.equal(fs.readFileSync(path.join(deploymentRoot, 'content/roadmap/first.md'), 'utf8'), 'roadmap');
assert.deepEqual(gitCalls.map((call) => call[0]), ['repo', 'add', 'commit', 'push']);

const ftpDeployer = new FTPDeployer();
let uploadedFtpContent = '';
ftpDeployer.client = {
  put(stream, _remotePath, callback) {
    stream.on('data', (chunk) => { uploadedFtpContent += chunk.toString(); });
    stream.on('end', () => callback(null));
  },
};
await ftpDeployer.upload('ftp-content', 'content/issues/incident.md');
assert.equal(uploadedFtpContent, 'ftp-content');

delete process.env.LOCAL_CSTATE_PATH;
config.testMode = true;
const dryRunDeployer = new Deployer();
await dryRunDeployer.deploy('dry run', 'content/issues/dry-run.md');
config.testMode = false;
await assert.rejects(
  dryRunDeployer.deploy('write', 'content/issues/write.md'),
  /LOCAL_CSTATE_PATH is required/
);

process.env.LOCAL_CSTATE_PATH = originalLocalPath || '.';
config.deployment.method = originalDeploymentMethod;
config.testMode = originalTestMode;

const manager = new IncidentManager();
const markdown = manager.generateIncidentMarkdown(
  'dns-api',
  'API DNS resolution error',
  '*Automated system alert* - DNS checks are failing. {{< track "2026-05-09T09:00:00.000Z" >}}\n',
  'down',
  '2026-05-09T09:00:00.000Z',
  false,
  null,
  { name: 'API' }
);

assert.match(markdown, /section: issue/);
assert.match(markdown, /automated: true/);
assert.match(markdown, /severity: "down"/);
assert.match(markdown, /affected:\n  - "API"/);
assert.match(markdown, /id: "dns-api"/);
assert.doesNotMatch(markdown, /resolvedWhen:/);
assert.match(markdown, /\{\{< track "2026-05-09T09:00:00.000Z" >\}\}/);

const resolved = manager.generateIncidentMarkdown(
  'dns-api',
  'API is back online!',
  '*Resolved* {{< track "2026-05-09T10:00:00.000Z" >}}\n',
  'down',
  '2026-05-09T09:00:00.000Z',
  true,
  new Date('2026-05-09T10:00:00.000Z'),
  { name: 'API' }
);

assert.match(resolved, /resolved: true/);
assert.match(resolved, /resolvedWhen: 2026-05-09T10:00:00.000Z/);
assert.match(resolved, /automated: true/);

const experiment = manager.generateExperimentRecordMarkdown({
  id: 'experiment-api',
  title: 'API cache rollout',
  description: 'Testing cache behavior.\n',
  date: '2026-05-09T09:00:00.000Z',
  state: 'active',
  severity: 'notice',
  pin: true,
  summary: 'Testing API cache behavior.',
  site: { name: 'API' },
});

assert.match(experiment, /recordType: experiment/);
assert.match(experiment, /recordKind: experiment/);
assert.match(experiment, /state: active/);
assert.match(experiment, /severity: notice/);
assert.match(experiment, /pin: true/);
assert.match(experiment, /summary: "Testing API cache behavior."/);
assert.match(experiment, /affected:\n  - "API"/);
assert.doesNotMatch(experiment, /^kind:/m);
assert.doesNotMatch(experiment, /section: issue/);
assert.doesNotMatch(experiment, /resolved:/);

const fixtureExperiment = v7Fixture.records.find((record) => record.recordType === 'experiment');
assert.ok(fixtureExperiment, 'shared v7 fixture should include an experiment record');
assert.match(experiment, new RegExp(`recordType: ${fixtureExperiment.recordType}`));
assert.match(experiment, new RegExp(`recordKind: ${fixtureExperiment.kind}`));

const announcement = manager.generateInformationalIssueMarkdown({
  id: 'announcement-api',
  title: 'API maintenance window',
  description: 'Maintenance is planned.\n',
  date: '2026-05-09T09:00:00.000Z',
  recordKind: 'announcement',
  severity: 'notice',
  pin: true,
  summary: 'Maintenance is planned.',
  site: { name: 'API' },
});

assert.match(announcement, /section: issue/);
assert.match(announcement, /resolved: true/);
assert.match(announcement, /informational: true/);
assert.match(announcement, /recordKind: announcement/);
assert.match(announcement, /severity: "notice"/);
assert.match(announcement, /pin: true/);
assert.doesNotMatch(announcement, /^kind:/m);

const maintenance = manager.generateInformationalIssueMarkdown({
  id: 'maintenance-api',
  title: 'API maintenance',
  description: 'Maintenance is active.\n',
  date: '2026-05-09T09:00:00.000Z',
  recordKind: 'maintenance',
  severity: 'notice',
  pin: false,
  summary: 'Maintenance is active.',
  site: { name: 'API' },
});

assert.match(maintenance, /recordKind: maintenance/);
assert.match(maintenance, /pin: false/);
assert.match(maintenance, /resolved: true/);

assert.equal(manager.getOutputMode('http-status', { name: 'API' }), 'incident');
assert.equal(manager.getOutputMode('http-status', { name: 'API', outputMode: 'experiment' }), 'experiment');
assert.equal(
  manager.getOutputMode('http-status', {
    name: 'API',
    outputModes: { 'http-status': 'maintenance' },
  }),
  'maintenance'
);

const testModeFalse = execFileSync(
  process.execPath,
  [
    '--input-type=module',
    '-e',
    "process.env.TESTMODE='false'; const { default: config } = await import('./config/config.js?testmode_false=' + Date.now()); console.log(config.testMode);",
  ],
  { encoding: 'utf8' }
).trim();
assert.equal(testModeFalse, 'false');

const testModeTrue = execFileSync(
  process.execPath,
  [
    '--input-type=module',
    '-e',
    "process.env.TESTMODE='true'; const { default: config } = await import('./config/config.js?testmode_true=' + Date.now()); console.log(config.testMode);",
  ],
  { encoding: 'utf8' }
).trim();
assert.equal(testModeTrue, 'true');

let deployed = null;
manager.deployer = {
  async deploy(content, filePath) {
    deployed = { content, filePath };
  },
};
manager.saveState = () => {};
manager.state['API-http-status'] = {
  consecutiveFailures: 5,
  lastFailure: Date.now(),
  severity: 'down',
  incidentCreated: true,
  initialIncidentDate: '2026-05-09T09:00:00.000Z',
  incidentFile: 'content/issues/2026-05-09-http-status-api.md',
  updates: ['*Earlier update* {{< track "2026-05-09T09:00:00.000Z" >}}\n'],
};

await manager.resolveIncidentIfExisting('http-status', { name: 'API' });

assert.equal(deployed.filePath, 'content/issues/2026-05-09-http-status-api.md');
assert.match(deployed.content, /Earlier update/);
assert.match(deployed.content, /The issue with our system "API" has been resolved/);
assert.match(deployed.content, /resolved: true/);
assert.equal(manager.state['API-http-status'], undefined, 'legacy state migrates to its monitor identity');
assert.equal(manager.state[manager.stateKey('http-status', { name: 'API' })].incidentCreated, undefined);

function fakeTlsConnect({ certificate, error, onOptions }) {
  return (options, callback) => {
    onOptions?.(options);
    const socket = new EventEmitter();
    socket.getPeerCertificate = () => certificate;
    socket.end = () => {};
    socket.destroy = () => {};
    queueMicrotask(() => {
      if (error) socket.emit('error', error);
      else callback();
    });
    return socket;
  };
}

config.testMode = false;
let finishCreate;
let createCalls = 0;
let sslSettled = false;
let inspectedOptions;
const awaitingCreate = sslMonitor(
  { name: 'API', url: 'https://api.example.com/health' },
  {
    connect: fakeTlsConnect({
      certificate: { valid_to: new Date(Date.now() - 86400000).toUTCString() },
      onOptions(options) { inspectedOptions = options; },
    }),
    incidentManager: {
      createOrUpdateIncident() {
        createCalls += 1;
        return new Promise((resolve) => { finishCreate = resolve; });
      },
      async resolveIncidentIfExisting() { assert.fail('expired certificate should not resolve an incident'); },
    },
  }
).then(() => { sslSettled = true; });
await new Promise((resolve) => setImmediate(resolve));
assert.equal(sslSettled, false, 'SSL monitor should wait for incident publishing');
assert.equal(createCalls, 1);
assert.equal(inspectedOptions.host, 'api.example.com');
finishCreate();
await awaitingCreate;
assert.equal(sslSettled, true);

let resolveCalls = 0;
let finishResolve;
let resolveSettled = false;
const awaitingResolve = sslMonitor(
  { name: 'API', url: 'https://api.example.com' },
  {
    connect: fakeTlsConnect({ certificate: { valid_to: new Date(Date.now() + 90 * 86400000).toUTCString() } }),
    incidentManager: {
      async createOrUpdateIncident() { assert.fail('valid certificate should not create an incident'); },
      resolveIncidentIfExisting() {
        resolveCalls += 1;
        return new Promise((resolve) => { finishResolve = resolve; });
      },
    },
  }
).then(() => { resolveSettled = true; });
await new Promise((resolve) => setImmediate(resolve));
assert.equal(resolveSettled, false, 'SSL monitor should wait for incident resolution');
assert.equal(resolveCalls, 1);
finishResolve();
await awaitingResolve;

let errorActionCalls = 0;
await assert.rejects(
  sslMonitor(
    { name: 'API', url: 'https://api.example.com' },
    {
      connect: fakeTlsConnect({ error: new Error('socket failed') }),
      incidentManager: {
        async createOrUpdateIncident() {
          errorActionCalls += 1;
          throw new Error('deployment failed');
        },
        async resolveIncidentIfExisting() {},
      },
    }
  ),
  /deployment failed/
);
assert.equal(errorActionCalls, 1, 'a failed SSL incident action must not be launched twice');
config.testMode = originalTestMode;

console.log('monitorbot cState v7 Markdown verification passed.');
