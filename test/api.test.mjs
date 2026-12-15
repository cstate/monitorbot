import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { once } from 'node:events';
import { createHmac } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { StateStore } from '../api/store.js';
import { RecordService, recordSections, normalizeRecord, recordMarkdown } from '../api/records.js';
import { createApiServer } from '../api/server.js';
import { MonitorRuntime } from '../api/runtime.js';
import { EventDispatcher, sign } from '../api/events.js';
import { RepositoryPublisher } from '../integrations/repository.js';
import Deployer from '../utils/deployer.js';

const token = 'test-api-token-'.repeat(4), secret = 'test-hook-secret-'.repeat(4);
const directories = [];
const directory = () => { const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'monitorbot-api-')); directories.push(dir); return dir; };
async function fixture({ dryRun = false, fail = false, rateLimit = 120 } = {}) {
  const root = directory(), store = new StateStore(path.join(root, 'state'));
  const writes = [], calls = [];
  const deployer = { async deploy(content, filePath) {
    if (deployer.fail) throw new Error('private-provider-secret');
    writes.push({ content, filePath }); fs.mkdirSync(path.dirname(path.join(root, filePath)), { recursive: true }); fs.writeFileSync(path.join(root, filePath), content);
  }, fail };
  const events = new EventDispatcher({ store, dryRun, targets: [] });
  const records = new RecordService({ store, deployer, dryRun, events });
  const runtime = new MonitorRuntime({ config: { httpMonitor: { urls: [{ id: 'api', name: 'API', url: 'https://example.invalid' }] } },
    store, events, checks: { http: async site => { calls.push(site); } } });
  const config = { tokens: [{ token, scopes: ['read', 'write', 'control'] }, { token: 'read-only-'.repeat(5), scopes: ['read'] }], rateLimit,
    hooks: [{ id: 'generic', kind: 'generic', secret, actions: ['record.create', 'monitor.run'], recordTypes: ['experiment'], monitors: ['api'], affected: ['API'] },
      { id: 'github', kind: 'github', secret, repository: 'team/status', ref: 'refs/heads/main', monitors: ['api'] },
      { id: 'gitlab', kind: 'gitlab', secret, repository: 'team/status', ref: 'refs/heads/main', monitors: ['api'] }] };
  const server = createApiServer({ config, records, runtime, store }); server.listen(0, '127.0.0.1'); await once(server, 'listening');
  const base = `http://127.0.0.1:${server.address().port}`;
  let serial = 0;
  const request = async (route, options = {}) => {
    const response = await fetch(base + route, { ...options, headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json',
      'Idempotency-Key': `test-${++serial}`, ...options.headers }, ...(options.body && typeof options.body !== 'string' ? { body: JSON.stringify(options.body) } : {}) });
    return { status: response.status, headers: response.headers, data: await response.json() };
  };
  return { root, store, writes, calls, deployer, records, runtime, config, request, base, server,
    close: () => new Promise(resolve => { server.close(resolve); server.closeAllConnections(); }) };
}
test('authenticated write API, all v7 records, edits, recovery and durable replay', async () => {
  const f = await fixture();
  try {
    assert.equal((await f.request('/v1/status', { headers: { Authorization: '' } })).status, 401);
    assert.equal((await f.request('/v1/records', { method: 'POST', body: '{broken', headers: { Authorization: '' } })).status, 401);
    assert.equal((await f.request('/v1/status?token=' + token, { headers: { Authorization: '' } })).status, 401);
    assert.equal((await f.request('/v1/status', { headers: { Origin: 'https://evil.invalid' } })).status, 403);
    assert.equal((await f.request('/v1/records', { method: 'POST', body: { title: 'No' }, headers: { Authorization: 'Bearer ' + 'read-only-'.repeat(5) } })).status, 403);
    assert.equal((await f.request('/v1/status')).data.dryRun, false);
    const preview = await f.request('/v1/records/preview', { method: 'POST', body: { record: { id: 'preview-only', title: 'Preview without publication', recordType: 'agent-run', body: 'Local draft.' } } });
    assert.equal(preview.status, 200); assert.equal(preview.data.preview, true); assert.match(preview.data.markdown, /Local draft/); assert.equal(f.writes.length, 0); assert.equal(f.records.list().length, 0);
    for (const recordType of Object.keys(recordSections)) {
      const result = await f.request('/v1/records', { method: 'POST', body: { id: recordType, recordType, title: 'A "quoted" title\n---', affected: ['API'], body: 'A public update.', pin: true } });
      assert.equal(result.status, 201, JSON.stringify(result));
      assert.equal(result.data.filePath, `content/${recordSections[recordType]}/monitorbot-${recordType}.md`);
      assert.equal(result.data.record.revision, 1);
      assert.equal(result.data.record.state, ['incident', 'experiment', 'roadmap'].includes(recordType) ? 'active' : 'completed');
    }
    assert.equal(f.records.list().length, 9);
    assert.equal((await f.request('/v1/incidents')).data.records.length, 1);
    assert.equal((await f.request('/v1/incidents/experiment')).status, 404);
    const original = f.records.get('experiment');
    assert.equal((await f.request('/v1/records/experiment', { method: 'PATCH', body: { state: 'completed' } })).status, 412);
    let updated = await f.request('/v1/records/experiment', { method: 'PATCH', headers: { 'If-Match': '"1"', 'Idempotency-Key': 'complete-exp' }, body: { state: 'completed' } });
    assert.equal(updated.status, 200); assert.equal(updated.data.record.date, original.date); assert.equal(updated.data.record.revision, 2);
    assert.equal((await f.request('/v1/records/experiment', { method: 'PATCH', headers: { 'If-Match': '"1"', 'Idempotency-Key': 'complete-exp' }, body: { state: 'completed' } })).data.replayed, true);
    assert.equal((await f.request('/v1/records/experiment', { method: 'PATCH', headers: { 'If-Match': '"1"' }, body: { state: 'archived' } })).status, 412);
    const resolve = await f.request('/v1/incidents/incident/resolve', { method: 'POST', headers: { 'If-Match': '"1"' }, body: {} });
    assert.equal(resolve.status, 200); assert.ok(resolve.data.record.resolvedAt);
    assert.match(f.writes.at(-1).content, /"resolved": true/);
    for (const body of [{ id: '../outside', title: 'Escape' }, { title: 'X', recordType: 'unknown' }, { title: 'X', pin: 'false' }, { title: 'X', affected: 'API' }, { title: 'X', filePath: '../../x' }, { title: 'X', date: 'today' }]) {
      assert.equal((await f.request('/v1/records', { method: 'POST', body })).status, 400);
    }
    assert.equal((await f.request('/v1/records', { method: 'POST', body: 'x'.repeat(131073) })).status, 413);
    const create = { title: 'Once', id: 'once', recordType: 'release-note' };
    const concurrent = await Promise.all([1, 2].map(() => f.request('/v1/records', { method: 'POST', headers: { 'Idempotency-Key': 'once' }, body: create })));
    assert.ok(concurrent.some(result => result.data.replayed));
    assert.equal(f.writes.filter(write => write.filePath.endsWith('monitorbot-once.md')).length, 1);
    assert.equal((await f.request('/v1/records', { method: 'POST', headers: { 'Idempotency-Key': 'once' }, body: { ...create, title: 'Different' } })).status, 409);
    // A failed publisher reserves the exact record (including generated id/date) across restarts.
    f.deployer.fail = true;
    const failed = await f.request('/v1/records', { method: 'POST', headers: { 'Idempotency-Key': 'retry' }, body: { title: 'Retry me' } });
    assert.equal(failed.status, 500); assert.doesNotMatch(JSON.stringify(failed), /private-provider-secret/);
    const pending = f.store.data.pending.result;
    assert.ok(new StateStore(f.store.directory).data.pending);
    f.deployer.fail = false;
    const retry = await f.request('/v1/records', { method: 'POST', headers: { 'Idempotency-Key': 'retry' }, body: { title: 'Retry me' } });
    assert.equal(retry.status, 201); assert.equal(retry.data.record.id, pending.record.id);
    assert.equal(f.writes.at(-1).filePath, pending.filePath);
    const restarted = new StateStore(f.store.directory);
    assert.equal(Object.keys(restarted.data.records).length, 11); assert.equal(restarted.data.pending, null);
    assert.ok(Object.keys(restarted.data.deliveries).length);
    const dates = Object.values(restarted.data.records).map(record => recordMarkdown(record));
    assert.ok(dates.every(markdown => markdown.startsWith('---\n{')));
  } finally { await f.close(); }
});
test('dry-run and scopes never publish; disabled API has no listener', async () => {
  const f = await fixture({ dryRun: true });
  try {
    const result = await f.request('/v1/records', { method: 'POST', body: { title: 'Preview', recordType: 'decision' } });
    assert.equal(result.data.dryRun, true); assert.equal(f.writes.length, 0); assert.equal(f.records.list().length, 0);
    assert.throws(() => createApiServer({ config: { tokens: [] } }), /tokens/);
    assert.throws(() => createApiServer({ config: { tokens: [{ token: 'short', scopes: ['write'] }] } }), /tokens/);
  } finally { await f.close(); }
});
test('signed incoming hooks, repository allowlists, durable replay, configured monitor controls', async () => {
  const f = await fixture();
  try {
    const payload = { action: 'record.create', record: { id: 'hook-exp', title: 'Canary rollout', recordType: 'experiment', affected: ['API'] } };
    const raw = JSON.stringify(payload), stamp = String(Math.floor(Date.now() / 1000)), id = 'delivery-1';
    const headers = { 'X-CState-Timestamp': stamp, 'X-CState-Delivery': id, 'X-CState-Signature': sign(secret, stamp, id, raw) };
    assert.equal((await f.request('/v1/hooks/generic', { method: 'POST', headers: { ...headers, 'X-CState-Signature': 'sha256=bad' }, body: raw })).status, 401);
    assert.equal((await f.request('/v1/hooks/generic', { method: 'POST', headers: { ...headers, 'X-CState-Timestamp': '1000000000' }, body: raw })).status, 401);
    assert.equal((await f.request('/v1/hooks/generic', { method: 'POST', headers, body: raw })).status, 200);
    assert.equal((await f.request('/v1/hooks/generic', { method: 'POST', headers, body: raw })).data.replayed, true);
    assert.equal(f.writes.length, 1);
    const push = JSON.stringify({ repository: { full_name: 'team/status' }, ref: 'refs/heads/main' });
    const githubHeaders = { 'X-GitHub-Event': 'push', 'X-Hub-Signature-256': 'sha256=' + createHmac('sha256', secret).update(push).digest('hex') };
    assert.equal((await f.request('/v1/hooks/github', { method: 'POST', headers: githubHeaders, body: push })).status, 200);
    assert.equal((await f.request('/v1/hooks/github', { method: 'POST', headers: githubHeaders, body: push })).data.replayed, true);
    assert.equal(f.calls.length, 1);
    const other = JSON.stringify({ repository: { full_name: 'attacker/other' }, ref: 'refs/heads/main' });
    assert.equal((await f.request('/v1/hooks/github', { method: 'POST', headers: { ...githubHeaders, 'X-Hub-Signature-256': 'sha256=' + createHmac('sha256', secret).update(other).digest('hex') }, body: other })).status, 403);
    const gitlab = { project: { path_with_namespace: 'team/status' }, ref: 'refs/heads/main' };
    assert.equal((await f.request('/v1/hooks/gitlab', { method: 'POST', headers: { 'X-Gitlab-Token': secret, 'X-Gitlab-Event': 'Push Hook' }, body: gitlab })).status, 200);
    assert.equal((await f.request('/v1/monitors/api/pause', { method: 'POST' })).status, 200);
    assert.equal((await f.request('/v1/monitors/api/run', { method: 'POST' })).data.skipped[0], 'api');
    assert.equal((await f.request('/v1/monitors/api/resume', { method: 'POST' })).status, 200);
    assert.equal((await f.request('/v1/monitors/api/run', { method: 'POST' })).status, 200);
    assert.equal((await f.request('/v1/monitors/arbitrary/run', { method: 'POST' })).status, 404);
    let finish; f.runtime.checks.http = () => new Promise(resolve => { finish = resolve; });
    const running = f.runtime.run('api');
    await assert.rejects(f.runtime.run('api'), /already in progress/); finish(); await running;
    assert.ok(new StateStore(f.store.directory).data.deliveries['hook:generic:delivery-1']);
  } finally { await f.close(); }
});
test('request rate limit is enforced', async () => {
  const f = await fixture({ rateLimit: 2 });
  try { await f.request('/v1/status'); await f.request('/v1/status'); assert.equal((await f.request('/v1/status')).status, 429); }
  finally { await f.close(); }
});
test('GitHub/GitLab adapters commit only configured content with optimistic versions', async () => {
  for (const provider of ['github', 'gitlab']) {
    const calls = [];
    const mockFetch = async (url, options) => { calls.push({ url: String(url), ...options }); return Response.json(options.method === 'GET' ? { sha: 'abc', last_commit_id: 'commit-1', encoding: 'base64', content: Buffer.from('old').toString('base64') } : { commit: { id: 'new' } }); };
    const publisher = new RepositoryPublisher({ provider, repository: 'team/status', branch: 'status/live', token: 'fake', fetchImpl: mockFetch });
    await publisher.publish('new', 'content/experiments/monitorbot-rollout.md');
    const body = JSON.parse(calls[1].body); assert.equal(body.branch, 'status/live');
    assert.equal(Buffer.from(body.content, 'base64').toString(), 'new'); assert.equal(calls[1].redirect, 'error');
    assert.equal(provider === 'github' ? body.sha : body.last_commit_id, provider === 'github' ? 'abc' : 'commit-1');
    await assert.rejects(publisher.publish('x', '.github/workflows/evil.yml'), /Only Markdown/);
    await assert.rejects(publisher.publish('x', 'content/issues/../../evil.md'), /Only Markdown/);
    const fail = new RepositoryPublisher({ provider, repository: 'team/status', branch: 'main', token: 'fake', fetchImpl: async () => new Response('secret', { status: 403 }) });
    await assert.rejects(fail.publish('x', 'content/issues/test.md'), error => error.status === 502 && !error.message.includes('secret'));
  }
});
test('local publishers reject symlinks and signed outbound events retry durably', async () => {
  const root = directory(); fs.mkdirSync(path.join(root, 'content')); fs.symlinkSync(directory(), path.join(root, 'content/issues'));
  const deployer = new Deployer(); assert.throws(() => deployer.resolveTargetPath(root, 'content/issues/test.md'), /symlink/);
  fs.symlinkSync(path.join(root, 'does-not-exist'), path.join(root, 'content/experiments'));
  assert.throws(() => deployer.resolveTargetPath(root, 'content/experiments/test.md'), /symlink/);
  const store = new StateStore(path.join(root, 'state'));
  let failures = 1; const calls = [];
  const events = new EventDispatcher({ store, dryRun: false, targets: [{ id: 'automation', url: 'https://hooks.example/events', secret }],
    fetchImpl: async (_url, options) => { calls.push(options); return new Response('', { status: failures-- > 0 ? 503 : 200 }); } });
  await events.enqueue('record.published', { id: 'one' }); store.save(); await events.flush();
  assert.equal(store.data.events.length, 1); assert.equal(store.data.events[0].attempts, 1);
  store.data.events[0].nextAttempt = 0; await events.flush(); assert.equal(store.data.events.length, 0);
  const sent = calls[1]; assert.equal(sent.headers['X-CState-Signature'], sign(secret, sent.headers['X-CState-Timestamp'], sent.headers['X-CState-Delivery'], sent.body));
  assert.equal(sent.redirect, 'error');
});
test.after(() => { for (const root of directories) fs.rmSync(root, { recursive: true, force: true }); });

test('automatic MonitorBot outputs cover all v7 record sections', async () => {
  const { default: IncidentManager } = await import('../utils/incidentManager.js');
  const manager = new IncidentManager(); manager.state = {}; manager.saveState = () => {};
  const writes = []; manager.deployer = { async deploy(content, filePath) { writes.push({ content, filePath }); } };
  for (const [recordType, section] of Object.entries(recordSections).filter(([type]) => !['incident', 'experiment'].includes(type))) {
    const site = { id: 'api', name: 'API', outputMode: recordType, record: { pin: true } };
    assert.equal(manager.getOutputMode('http-status', site), recordType);
    await manager.createOrUpdateIncident('http-status', 'An update', 'Details', 'disrupted', site);
    assert.match(writes.at(-1).content, new RegExp(`"recordType": "${recordType}"`));
    assert.match(writes.at(-1).filePath, new RegExp(`^content/${section}/`));
    const initial = JSON.parse(writes.at(-1).content.split('---')[1]).date;
    await manager.resolveIncidentIfExisting('http-status', site);
    if (recordType === 'roadmap') {
      const frontmatter = JSON.parse(writes.at(-1).content.split('---')[1]);
      assert.equal(frontmatter.state, 'completed'); assert.equal(frontmatter.date, initial);
    }
  }
});

test('new API records cannot overwrite existing local or remote content', async () => {
  const root = directory(); fs.mkdirSync(path.join(root, 'content/issues'), { recursive: true });
  const file = path.join(root, 'content/issues/monitorbot-user-post.md'); fs.writeFileSync(file, 'manual content');
  const before = process.env.LOCAL_CSTATE_PATH; process.env.LOCAL_CSTATE_PATH = root;
  try {
    await assert.rejects(new Deployer().localDeploy('replacement', 'content/issues/monitorbot-user-post.md', { create: true }), /unmanaged/);
    assert.equal(fs.readFileSync(file, 'utf8'), 'manual content');
    await new Deployer().localDeploy('manual content', 'content/issues/monitorbot-user-post.md', { create: true });
  } finally { if (before) process.env.LOCAL_CSTATE_PATH = before; else delete process.env.LOCAL_CSTATE_PATH; }
  const publisher = new RepositoryPublisher({ provider: 'github', repository: 'team/status', branch: 'main', token: 'fake',
    fetchImpl: async () => Response.json({ sha: 'old', encoding: 'base64', content: Buffer.from('manual content').toString('base64') }) });
  await assert.rejects(publisher.publish('replacement', 'content/issues/monitorbot-user-post.md', { create: true }), /unmanaged/);
  const store = new StateStore(path.join(root, 'private-state'));
  const service = new RecordService({ store, dryRun: false, deployer: { deploy: async () => { throw Object.assign(new Error('collision'), { status: 409 }); } } });
  await assert.rejects(service.write({ title: 'Collision' }, { requestKey: 'collision', fingerprint: 'fixture' }), /collision/);
  assert.equal(new StateStore(store.directory).data.pending, null);
});

test('idempotent replays remain available and new writes drop the oldest entry when the delivery journal is full', async () => {
  const store = new StateStore(directory());
  const result = { record: { id: 'replayed', revision: 1 }, dryRun: true };
  store.data.deliveries = Object.fromEntries(Array.from({ length: 10000 }, (_, i) => ['request-' + i, { fingerprint: 'same', result, expires: Date.now() + 60000 }]));
  const service = new RecordService({ store, dryRun: true });
  assert.equal((await service.write({}, { requestKey: 'request-1', fingerprint: 'same' })).replayed, true);
  const written = await service.write({ title: 'New' }, { requestKey: 'new', fingerprint: 'new' });
  assert.equal(written.dryRun, true); assert.equal(Object.keys(store.data.deliveries).length, 10000);
  assert.equal(store.data.deliveries['request-0'], undefined); assert.ok(store.data.deliveries.new);
});

test('Git publisher retries committed writes without including unrelated staged changes', async () => {
  const root = directory(), repository = path.join(root, 'work'), remote = path.join(root, 'remote.git');
  fs.mkdirSync(repository);
  const git = (...args) => execFileSync('git', ['-C', repository, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  execFileSync('git', ['init', '--bare', remote], { stdio: 'ignore' });
  git('init', '--initial-branch=main'); git('config', 'user.email', 'fixture@example.invalid'); git('config', 'user.name', 'Fixture');
  fs.writeFileSync(path.join(repository, 'README.md'), 'Initial'); git('add', '.'); git('commit', '-m', 'Initial');
  git('remote', 'add', 'origin', remote);
  fs.writeFileSync(path.join(repository, 'unrelated.txt'), 'Preserve staged work'); git('add', 'unrelated.txt');
  const before = { LOCAL_CSTATE_PATH: process.env.LOCAL_CSTATE_PATH, GIT_REMOTE: process.env.GIT_REMOTE, GIT_BRANCH: process.env.GIT_BRANCH };
  Object.assign(process.env, { LOCAL_CSTATE_PATH: repository, GIT_REMOTE: 'missing-remote', GIT_BRANCH: 'main' });
  try {
    const deployer = new Deployer();
    await assert.rejects(deployer.gitDeploy('Record', 'content/experiments/retry.md', { create: true }));
    process.env.GIT_REMOTE = 'origin';
    await deployer.gitDeploy('Record', 'content/experiments/retry.md', { create: true });
    assert.equal(git('diff', '--cached', '--name-only'), 'unrelated.txt');
    assert.equal(git('show', 'HEAD:content/experiments/retry.md'), 'Record');
    assert.throws(() => git('show', 'HEAD:unrelated.txt'));
    assert.equal(git('rev-parse', 'HEAD'), execFileSync('git', ['--git-dir', remote, 'rev-parse', 'refs/heads/main'], { encoding: 'utf8' }).trim());
  } finally { for (const [key, value] of Object.entries(before)) { if (value === undefined) delete process.env[key]; else process.env[key] = value; } }
});
