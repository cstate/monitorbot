import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { once } from 'node:events';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import IncidentManager from '../utils/incidentManager.js';
import config from '../config/config.js';
import Deployer from '../utils/deployer.js';
import { MonitorRuntime } from '../api/runtime.js';
import { StateStore } from '../api/store.js';
import { createApiServer } from '../api/server.js';
import { EventDispatcher, sign } from '../api/events.js';
import { RecordService, recordSections } from '../api/records.js';
import httpMonitor from '../monitors/httpMonitor.js';
import dnsMonitor from '../monitors/dnsMonitor.js';
import pingMonitor from '../monitors/pingMonitor.js';
import portMonitor from '../monitors/portMonitor.js';

const directories = [];
function directory() { const value = fs.mkdtempSync(path.join(os.tmpdir(), 'monitorbot-stabilize-')); directories.push(value); return value; }
const site = { id: 'eu-api', name: 'API', url: 'https://example.invalid' };
const configuration = (sites = [site], extra = {}) => ({ ...config, initialDelay: 1, escalationThreshold: 3,
  httpMonitor: { urls: sites }, ...extra });
function fixture(options = {}) {
  const root = directory(), stateDirectory = path.join(root, 'state'), writes = [];
  const publisher = { fail: false, async deploy(content, filePath, flags) {
    const target = path.join(root, filePath); fs.mkdirSync(path.dirname(target), { recursive: true });
    if (flags.create && fs.existsSync(target) && fs.readFileSync(target, 'utf8') !== content) throw Object.assign(new Error('unmanaged content'), { status: 409 });
    fs.writeFileSync(target, content); writes.push({ content, filePath, create: flags.create });
    if (publisher.fail) throw new Error('publisher acknowledgement lost');
  } };
  const settings = { stateDirectory, config: configuration(), deployer: publisher, ...options };
  return { root, stateDirectory, writes, publisher, settings, manager: new IncidentManager(settings) };
}
const fail = (manager, monitored = site) => manager.createOrUpdateIncident('http-status', 'API interrupted', 'A failed probe.', 'disrupted', monitored);
const healthy = (manager, monitored = site) => manager.resolveIncidentIfExisting('http-status', monitored);

test('same-day cycles preserve resolved history, stable retries, and manual files', async () => {
  const f = fixture();
  await fail(f.manager); const first = f.writes[0].filePath;
  await healthy(new IncidentManager(f.settings));
  const resolved = fs.readFileSync(path.join(f.root, first), 'utf8');
  assert.match(resolved, /resolved: true/);
  await fail(new IncidentManager(f.settings)); const second = f.writes.at(-1).filePath;
  assert.notEqual(second, first);
  assert.equal(fs.readFileSync(path.join(f.root, first), 'utf8'), resolved);
  await fail(new IncidentManager(f.settings)); await fail(new IncidentManager(f.settings));
  assert.equal(f.writes.at(-1).filePath, second); assert.match(f.writes.at(-1).content, /severity: "down"/);
  await healthy(new IncidentManager(f.settings));
  assert.equal(fs.readFileSync(path.join(f.root, first), 'utf8'), resolved);

  const collision = fixture({ newId: () => 'fixed-collision' });
  const id = collision.manager.newRecordId('http-status', site), target = `content/issues/${new Date().toISOString().slice(0, 10)}-${id}.md`;
  fs.mkdirSync(path.dirname(path.join(collision.root, target)), { recursive: true });
  fs.writeFileSync(path.join(collision.root, target), 'manual history');
  collision.manager.deployer = { async deploy(...args) {
    const previous = process.env.LOCAL_CSTATE_PATH; process.env.LOCAL_CSTATE_PATH = collision.root;
    try { return await new Deployer().localDeploy(...args); }
    finally { if (previous === undefined) delete process.env.LOCAL_CSTATE_PATH; else process.env.LOCAL_CSTATE_PATH = previous; }
  } };
  await assert.rejects(fail(collision.manager), error => error.status === 409);
  assert.equal(fs.readFileSync(path.join(collision.root, target), 'utf8'), 'manual history');
  assert.equal(Object.values(new IncidentManager(collision.settings).state).some(entry => entry.pending), false);
});

test('publication failures retain frozen creation/escalation/resolution across restarts', async () => {
  const f = fixture();
  f.publisher.fail = true;
  await assert.rejects(fail(f.manager), /acknowledgement/);
  const pending = Object.values(new IncidentManager(f.settings).state)[0].pending;
  assert.equal(pending.create, true);
  assert.equal(fs.readFileSync(path.join(f.root, pending.filePath), 'utf8'), pending.content);
  f.publisher.fail = false;
  const restarted = new IncidentManager(f.settings); await fail(restarted);
  assert.equal(f.writes[1].filePath, pending.filePath); assert.equal(f.writes[1].content, pending.content);
  f.publisher.fail = true;
  await assert.rejects(fail(new IncidentManager(f.settings)), /acknowledgement/);
  const escalation = Object.values(new IncidentManager(f.settings).state)[0].pending;
  assert.match(escalation.content, /severity: "down"/);
  f.publisher.fail = false;
  await fail(new IncidentManager(f.settings));
  assert.equal(f.writes.at(-1).content, escalation.content);
  f.publisher.fail = true;
  await assert.rejects(healthy(new IncidentManager(f.settings)), /acknowledgement/);
  const resolution = Object.values(new IncidentManager(f.settings).state)[0].pending;
  assert.match(resolution.content, /resolved: true/);
  f.publisher.fail = false;
  await healthy(new IncidentManager(f.settings));
  assert.equal(f.writes.at(-1).content, resolution.content);
  const length = f.writes.length; await healthy(new IncidentManager(f.settings));
  assert.equal(f.writes.length, length, 'healthy retry does not publish a second resolution');
  await fail(new IncidentManager(f.settings)); assert.notEqual(f.writes.at(-1).filePath, pending.filePath);
});

test('monitor identities isolate same-name checks; legacy paths migrate or fail closed', async () => {
  const sibling = { ...site, id: 'us-api', url: 'https://other.invalid' };
  const f = fixture({ config: configuration([site, sibling]) });
  await fail(f.manager); await healthy(new IncidentManager(f.settings), sibling);
  assert.equal(f.writes.length, 1, 'a healthy sibling cannot resolve the failed monitor');
  await fail(new IncidentManager(f.settings), sibling);
  assert.notEqual(f.writes[0].filePath, f.writes[1].filePath);
  await healthy(new IncidentManager(f.settings), sibling);
  assert.match(f.writes.at(-1).filePath, /us-api/);
  assert.doesNotMatch(fs.readFileSync(path.join(f.root, f.writes[0].filePath), 'utf8'), /resolved: true/);
  const old = { consecutiveFailures: 4, incidentCreated: true, severity: 'down',
    initialIncidentDate: '2026-05-09T09:00:00.000Z', incidentFile: 'content/issues/2026-05-09-http-status-api.md', updates: ['Old history\n'] };
  const adopted = fixture(); fs.mkdirSync(adopted.stateDirectory, { recursive: true });
  fs.writeFileSync(path.join(adopted.stateDirectory, 'incident_state.json'), JSON.stringify({ 'API-http-status': old }));
  await healthy(new IncidentManager(adopted.settings));
  assert.equal(adopted.writes[0].filePath, old.incidentFile); assert.match(adopted.writes[0].content, /Old history/);
  assert.match(adopted.writes[0].content, /id: "http-status-api"/);
  const ambiguous = fixture({ config: configuration([site, sibling]) }); fs.mkdirSync(ambiguous.stateDirectory, { recursive: true });
  fs.writeFileSync(path.join(ambiguous.stateDirectory, 'incident_state.json'), JSON.stringify({ 'API-http-status': old }));
  await assert.rejects(healthy(new IncidentManager(ambiguous.settings), sibling), /Ambiguous legacy/);
  assert.equal(ambiguous.writes.length, 0);
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(ambiguous.stateDirectory, 'incident_state.json'))), { 'API-http-status': old });
  const conflict = fixture(); fs.mkdirSync(conflict.stateDirectory, { recursive: true });
  const twoHistories = { 'API-http-status': old, 'monitor:http-status:eu-api:incident': { ...old, incidentFile: 'content/issues/other.md' } };
  fs.writeFileSync(path.join(conflict.stateDirectory, 'incident_state.json'), JSON.stringify(twoHistories));
  await assert.rejects(healthy(new IncidentManager(conflict.settings)), /histories both exist/);
  assert.equal(conflict.writes.length, 0);
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(conflict.stateDirectory, 'incident_state.json'))), twoHistories);
});

test('passing checks reset pre-threshold failures, and state corruption/save errors fail closed', async () => {
  const f = fixture({ config: configuration([site], { initialDelay: 2 }) });
  await fail(f.manager); await healthy(new IncidentManager(f.settings)); await fail(new IncidentManager(f.settings));
  assert.equal(f.writes.length, 0);
  await fail(new IncidentManager(f.settings)); assert.equal(f.writes.length, 1);
  fs.writeFileSync(path.join(f.stateDirectory, 'incident_state.json'), '{broken');
  assert.throws(() => new IncidentManager(f.settings), /Cannot load/);
  const blocked = fixture(); fs.mkdirSync(blocked.stateDirectory, { recursive: true });
  fs.writeFileSync(path.join(blocked.stateDirectory, 'incident_state.json.tmp'), '{"half":');
  await fail(blocked.manager); assert.equal(blocked.writes.length, 1);
  assert.equal(fs.existsSync(path.join(blocked.stateDirectory, 'incident_state.json.tmp')), false);
});

test('all automatic record modes isolate cycle history and freeze retry documents', async () => {
  for (const mode of [...Object.keys(recordSections).filter(value => value !== 'incident'), 'announcement', 'maintenance']) {
    const f = fixture(); const monitored = { ...site, outputMode: mode };
    f.publisher.fail = true;
    await assert.rejects(fail(f.manager, monitored), /acknowledgement/);
    const pending = Object.values(new IncidentManager(f.settings).state)[0].pending;
    f.publisher.fail = false;
    await fail(new IncidentManager(f.settings), monitored);
    assert.equal(f.writes[1].content, pending.content, mode + ' retries the frozen document');
    assert.equal(f.writes.at(-1).filePath, pending.filePath);
    await healthy(new IncidentManager(f.settings), monitored);
    const original = fs.readFileSync(path.join(f.root, pending.filePath), 'utf8');
    if (['experiment', 'roadmap'].includes(mode)) assert.match(original, /state"?:\s*"?completed/);
    await fail(new IncidentManager(f.settings), monitored);
    assert.notEqual(f.writes.at(-1).filePath, pending.filePath, mode + ' starts a fresh cycle');
    assert.equal(fs.readFileSync(path.join(f.root, pending.filePath), 'utf8'), original);
  }
});

test('probe catch handlers never recast publication errors as extra failures or outages', async () => {
  const before = config.testMode; config.testMode = false;
  try {
    const cases = [
      [httpMonitor, { request: async () => ({ status: 200 }) }, { request: async () => ({ status: 503 }) }],
      [dnsMonitor, { resolver: { resolve: async () => ['correct'] } }, { resolver: { resolve: async () => ['wrong'] } }],
      [pingMonitor, { probe: async () => ({ alive: true }) }, { probe: async () => ({ alive: false }) }],
      [portMonitor, { inspectPort: async () => {} }, { inspectPort: async () => { throw new Error('unreachable'); } }],
    ];
    for (const [monitor, good, bad] of cases) {
      let creates = 0, resolves = 0;
      const incidentManager = { async createOrUpdateIncident() { creates++; throw new Error('publish failed'); },
        async resolveIncidentIfExisting() { resolves++; throw new Error('resolve publication failed'); } };
      const monitored = { ...site, dnsConfig: { host: 'example.invalid', recordType: 'A', expectedValue: 'correct' } };
      await assert.rejects(monitor(monitored, { ...good, incidentManager }), /resolve publication failed/);
      assert.equal(creates, 0, monitor.name + ' must not create an outage after resolution publication fails');
      assert.equal(resolves, 1);
      await assert.rejects(monitor(monitored, { ...bad, incidentManager }), /publish failed/);
      assert.equal(creates, 1, monitor.name + ' must publish a failed probe once');
    }
  } finally { config.testMode = before; }
});

const token = 'monitorbot-regression-token-'.repeat(2), secret = 'regression-hook-secret-'.repeat(2);
async function hookServer(state, checks) {
  const store = new StateStore(state);
  const runtime = new MonitorRuntime({ config: configuration([site, { ...site, id: 'us-api' }]), store, checks });
  const hooks = [ { id: 'test', kind: 'generic', secret, actions: ['monitor.run'], monitors: ['eu-api'] },
    { id: 'batch', kind: 'gitlab', secret, repository: 'team/status', ref: 'refs/heads/main', monitors: ['eu-api', 'us-api'] } ];
  const server = createApiServer({ config: { tokens: [{ token, scopes: ['read', 'control'] }], hooks }, records: { dryRun: false }, store, runtime });
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  const url = `http://127.0.0.1:${server.address().port}`;
  const request = async (id = 'retry-delivery', batch = false) => {
    const body = JSON.stringify(batch ? { project: { path_with_namespace: 'team/status' }, ref: 'refs/heads/main' } : { action: 'monitor.run', monitor: 'eu-api' });
    const stamp = String(Math.floor(Date.now() / 1000));
    const response = await fetch(url + '/v1/hooks/' + (batch ? 'batch' : 'test'), { method: 'POST', headers: {
      'Content-Type': 'application/json', ...(batch ? { 'X-Gitlab-Token': secret, 'X-Gitlab-Event': 'Push Hook' } : {
        'X-CState-Delivery': id, 'X-CState-Timestamp': stamp, 'X-CState-Signature': sign(secret, stamp, id, body) }) }, body });
    return { status: response.status, body: await response.json() };
  };
  return { runtime, store, request, hooks, async close() { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); } };
}

test('busy signed hooks stay retryable across restart and completed deliveries deduplicate', async () => {
  const root = directory(); let unblock, calls = 0;
  let f = await hookServer(root, { http: async () => { calls++; await new Promise(resolve => { unblock = resolve; }); } });
  const running = f.runtime.run('eu-api');
  while (!unblock) await new Promise(resolve => setImmediate(resolve));
  assert.equal((await f.request()).status, 409);
  assert.equal(f.store.data.deliveries['hook:test:retry-delivery'], undefined);
  unblock(); await running; await f.close();
  f = await hookServer(root, { http: async () => { calls++; } });
  try {
    assert.equal((await f.request()).status, 200); assert.equal(calls, 2);
    assert.equal((await f.request()).body.replayed, true); assert.equal(calls, 2);
  } finally { await f.close(); }
});

test('transient webhook checkpoint failures never acknowledge or skip an unstarted check', async () => {
  for (const phase of ['reservation', 'start', 'result', 'completion']) {
    const root = directory(); let calls = 0;
    const f = await hookServer(root, { http: async () => { calls++; } });
    try {
      const save = f.store.save.bind(f.store); let failed = false;
      const key = `hook:test:checkpoint-${phase}`;
      f.store.save = () => {
        const delivery = f.store.data.deliveries[key];
        const progress = delivery?.progress;
        const matching = progress && (phase === 'reservation' ? progress.started.length === 0
          : phase === 'start' ? progress.started.length === 1 && delivery.result.runs.length === 0
          : phase === 'result' ? delivery.result.runs.length === 1
          : progress.finished);
        if (!failed && matching) { failed = true; throw new Error('transient checkpoint failure'); }
        save();
      };
      assert.equal((await f.request('checkpoint-' + phase)).status, 500, phase);
      assert.equal(failed, true, phase + ' injection was reached');
      assert.deepEqual(f.store.data.deliveries[key], new StateStore(root).data.deliveries[key], phase + ' memory matches its durable checkpoint');
      assert.equal(calls, ['reservation', 'start'].includes(phase) ? 0 : 1);
      const retried = await f.request('checkpoint-' + phase);
      assert.equal(retried.status, 200, JSON.stringify(retried));
      assert.equal(calls, 1, phase + ' executes the check exactly once');
      if (phase === 'result') assert.deepEqual(retried.body.interrupted, ['eu-api']);
      else assert.equal(retried.body.interrupted, undefined, phase + ' cannot invent an interrupted check');
      assert.equal((await f.request('checkpoint-' + phase)).body.replayed, true);
      assert.equal(calls, 1);
      assert.deepEqual(f.store.data.deliveries[key], new StateStore(root).data.deliveries[key]);
    } finally { await f.close(); }
  }
});

test('runtime pause/resume and run outbox changes roll back on failed saves', async () => {
  const root = directory(), store = new StateStore(root); let calls = 0;
  const events = new EventDispatcher({ store, dryRun: false,
    targets: [{ id: 'test', url: 'https://hooks.invalid', secret, events: ['monitor.run.completed'] }] });
  const runtime = new MonitorRuntime({ config: configuration(), store, events, checks: { http: async () => { calls++; } } });
  store.save(); const save = store.save.bind(store); let failNext = true;
  store.save = () => { if (failNext) { failNext = false; throw new Error('transient runtime save'); } save(); };
  await assert.rejects(runtime.pause('eu-api', true), /transient runtime save/);
  assert.equal(runtime.list()[0].paused, false); assert.deepEqual(store.data, new StateStore(root).data);
  await runtime.pause('eu-api', true);
  failNext = true; await assert.rejects(runtime.pause('eu-api', false), /transient runtime save/);
  assert.equal(runtime.list()[0].paused, true); assert.deepEqual(store.data, new StateStore(root).data);
  await runtime.pause('eu-api', false);
  failNext = true; await assert.rejects(runtime.run('eu-api'), /transient runtime save/);
  assert.equal(calls, 1); assert.equal(runtime.running, false);
  assert.equal(store.data.events.length, 0); assert.deepEqual(store.data, new StateStore(root).data);
  await runtime.run('eu-api'); assert.equal(calls, 2); assert.equal(store.data.events.length, 1);
  assert.deepEqual(store.data, new StateStore(root).data);
});

test('record acknowledgement save failures retain pending writes, revisions, replay keys, and one outbox event per publication', async () => {
  for (const phase of ['reservation', 'create', 'update', 'dry-run', 'collision-release']) {
    const root = directory(), store = new StateStore(root), files = new Map(); let publications = 0;
    const events = new EventDispatcher({ store, dryRun: false,
      targets: [{ id: 'test', url: 'https://hooks.invalid', secret, events: ['record.published'] }] });
    const deployer = { async deploy(content, filePath) {
      if (phase === 'collision-release') throw Object.assign(new Error('collision'), { status: 409 });
      if (files.get(filePath) !== content) { files.set(filePath, content); publications++; }
    } };
    const records = new RecordService({ store, deployer, events, dryRun: phase === 'dry-run' });
    const input = { id: 'durable-record', recordType: 'experiment', title: 'Durable record' };
    let options = { requestKey: 'create', fingerprint: 'create' }, body = input;
    if (phase === 'update') {
      await records.write(input, options);
      options = { id: input.id, expectedRevision: 1, requestKey: 'update', fingerprint: 'update' };
      body = { state: 'completed' };
    }
    const before = structuredClone(store.data), save = store.save.bind(store); let failed = false;
    store.save = () => {
      const matching = phase === 'reservation' ? Boolean(store.data.pending)
        : phase === 'collision-release' ? !store.data.pending
        : Boolean(store.data.deliveries[options.requestKey]);
      if (!failed && matching) { failed = true; throw new Error('transient record save failure'); }
      save();
    };
    await assert.rejects(records.write(body, options), /transient record save/);
    assert.equal(failed, true);
    assert.deepEqual(store.data, new StateStore(root).data, phase + ' memory matches durable state');
    assert.equal(store.data.deliveries[options.requestKey], undefined, phase + ' did not acknowledge a non-durable result');
    if (phase === 'collision-release') {
      assert.ok(store.data.pending, 'failed cleanup retains its recoverable reservation');
      await assert.rejects(records.write(body, options), error => error.status === 409);
      assert.equal(store.data.pending, null); assert.deepEqual(store.data, new StateStore(root).data);
      assert.equal(publications, 0); continue;
    }
    if (phase === 'update') assert.equal(records.get(input.id).revision, 1, 'failed acknowledgement cannot advance the visible revision');
    else assert.deepEqual(store.data.records, before.records);
    const retried = await records.write(body, options);
    assert.equal(retried.replayed, undefined, phase + ' retry must finish saving rather than return a phantom replay');
    assert.deepEqual(store.data, new StateStore(root).data);
    assert.equal((await records.write(body, options)).replayed, true);
    assert.equal(publications, phase === 'dry-run' ? 0 : phase === 'update' ? 2 : 1, 'frozen retries cannot duplicate actual publication');
    assert.equal(store.data.events.length, phase === 'dry-run' ? 0 : phase === 'update' ? 2 : 1, 'each outbox acknowledgement is queued exactly once');
    if (phase !== 'dry-run') assert.equal(records.get(input.id).revision, phase === 'update' ? 2 : 1);
  }
});

test('multi-monitor hook holds the runtime, resumes unstarted checks, and exposes execution errors', async () => {
  const root = directory(), calls = [];
  let f = await hookServer(root, { http: async monitored => {
    calls.push(monitored.id);
    await assert.rejects(f.runtime.run('eu-api'), error => error.status === 409);
    if (monitored.id === 'us-api') throw new Error('provider unavailable');
  } });
  const save = f.store.save.bind(f.store); let crash = true;
  f.store.save = () => {
    const delivery = Object.values(f.store.data.deliveries).find(value => value.progress);
    if (crash && delivery?.result.runs.length === 1) { crash = false; throw new Error('simulated stop before checkpoint'); }
    save();
  };
  assert.equal((await f.request('batch', true)).status, 500);
  assert.deepEqual(calls, ['eu-api']); await f.close();
  f = await hookServer(root, { http: async monitored => { calls.push(monitored.id); throw new Error('provider unavailable'); } });
  try {
    f.hooks[1].monitors = ['eu-api'];
    assert.equal((await f.request('batch', true)).status, 409, 'configuration changes cannot change a reserved batch');
    assert.deepEqual(calls, ['eu-api']);
    f.hooks[1].monitors = ['eu-api', 'us-api'];
    const resumed = await f.request('batch', true);
    assert.equal(resumed.status, 200); assert.deepEqual(calls, ['eu-api', 'us-api']);
    assert.deepEqual(resumed.body.interrupted, ['eu-api']);
    assert.deepEqual(resumed.body.runs[0].failed, ['us-api']);
    assert.deepEqual(f.runtime.lastRun.failed, ['us-api']);
    assert.equal((await f.request('batch', true)).body.replayed, true); assert.equal(calls.length, 2);
  } finally { await f.close(); }
});

test('single mode exits nonzero for publication failures but published outages remain successful', { timeout: 10000 }, async t => {
  const root = directory(), copy = path.join(root, 'bot'), source = fileURLToPath(new URL('..', import.meta.url));
  fs.cpSync(source, copy, { recursive: true, filter: value => !['node_modules', '.git', 'engine', 'tmp'].includes(path.basename(value)) });
  fs.symlinkSync(path.join(source, 'node_modules'), path.join(copy, 'node_modules'));
  let healthyProbe = false;
  const server = http.createServer((_req, res) => { res.writeHead(healthyProbe ? 200 : 503); res.end(); });
  server.listen(0, '127.0.0.1'); await once(server, 'listening'); t.after(() => new Promise(resolve => server.close(resolve)));
  const monitored = { ...site, url: `http://127.0.0.1:${server.address().port}` };
  fs.writeFileSync(path.join(copy, 'config/config.js'), `export default ${JSON.stringify({ ...configuration([monitored]),
    deployment: { method: 'local' }, runningMethod: 'single', testMode: false, dnsMonitor: { sites: [] } })};`);
  const siteRoot = path.join(root, 'site');
  const run = (target, state = path.join(root, 'state')) => new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['index.js'], { cwd: copy, env: { ...process.env, LOCAL_CSTATE_PATH: target,
      MONITORBOT_STATE_DIR: state, MONITORBOT_API_ENABLED: 'false', MONITORBOT_OUTBOUND_HOOKS: '[]' }, stdio: ['ignore', 'pipe', 'pipe'] });
    let output = ''; child.stdout.on('data', value => { output += value; }); child.stderr.on('data', value => { output += value; });
    child.on('error', reject); child.on('exit', code => resolve({ code, output }));
  });
  const failure = await run(''); assert.equal(failure.code, 1); assert.match(failure.output, /execution\/publication failed/);
  const success = await run(siteRoot); assert.equal(success.code, 0, success.output);
  const published = fs.readdirSync(path.join(siteRoot, 'content/issues')); assert.equal(published.length, 1);
  healthyProbe = true;
  const resolutionFailed = await run(''); assert.equal(resolutionFailed.code, 1);
  const resolved = await run(siteRoot); assert.equal(resolved.code, 0, resolved.output);
  assert.match(fs.readFileSync(path.join(siteRoot, 'content/issues', published[0]), 'utf8'), /resolved: true/);
  healthyProbe = false;
  const cronConfiguration = { ...configuration([monitored]), deployment: { method: 'local' }, runningMethod: 'cron',
    checkInterval: 1000, testMode: false, dnsMonitor: { sites: [] } };
  fs.writeFileSync(path.join(copy, 'config/config.js'), `export default ${JSON.stringify(cronConfiguration)};`);
  const cron = spawn(process.execPath, ['index.js'], { cwd: copy, env: { ...process.env, LOCAL_CSTATE_PATH: '',
    MONITORBOT_STATE_DIR: path.join(root, 'cron-state'), MONITORBOT_API_ENABLED: 'false', MONITORBOT_OUTBOUND_HOOKS: '[]' },
    stdio: ['ignore', 'pipe', 'pipe'] });
  let cronOutput = ''; cron.stderr.on('data', value => { cronOutput += value; }); cron.stdout.resume();
  try {
    const deadline = Date.now() + 5000;
    while ((cronOutput.match(/Monitor execution\/publication failed for:/g) || []).length < 2 && Date.now() < deadline) {
      await new Promise(resolve => setTimeout(resolve, 25));
    }
    assert.equal(cron.exitCode, null, cronOutput);
    assert.ok((cronOutput.match(/Monitor execution\/publication failed for:/g) || []).length >= 2, cronOutput);
  } finally { const done = once(cron, 'exit'); cron.kill('SIGTERM'); await done; }
});

test.after(() => { for (const root of directories) fs.rmSync(root, { recursive: true, force: true }); });
