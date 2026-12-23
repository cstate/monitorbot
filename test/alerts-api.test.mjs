import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { once } from 'node:events';
import { createHmac } from 'node:crypto';
import { StateStore } from '../api/store.js';
import { Alerts, alertNotifier } from '../api/alerts.js';
import { EventDispatcher } from '../api/events.js';
import { RecordService } from '../api/records.js';
import { MonitorRuntime } from '../api/runtime.js';
import { createApiServer } from '../api/server.js';
import { describeEvent } from '../integrations/chat-events.js';
import { createCloudWebhook } from '../response/delivery.js';

const token = role => `${role}-fixture-token-`.repeat(3), secret = 'cloud-fixture-secret-'.repeat(2);
async function fixture(t, { now } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cstate-alerts-')); t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  // The receiver stands for cState Cloud: it checks the signature of the exact body.
  const cloud = [], sink = http.createServer((req, res) => { const chunks = []; req.on('data', c => chunks.push(c)); req.on('end', () => {
    const raw = Buffer.concat(chunks); assert.equal(req.headers['x-cstate-signature'], 'sha256=' + createHmac('sha256', secret).update(raw).digest('hex')); cloud.push(JSON.parse(raw)); res.writeHead(202); res.end(); }); });
  sink.listen(0, '127.0.0.1'); await once(sink, 'listening'); t.after(() => new Promise(r => { sink.closeAllConnections(); sink.close(r); }));
  const store = new StateStore(root), events = new EventDispatcher({ store, dryRun: false, targets: [
    { id: 'all', url: 'https://hooks.example.test/a', secret: 'x'.repeat(32) }, { id: 'named', url: 'https://hooks.example.test/b', secret: 'x'.repeat(32), events: ['alerts'] }] });
  const send = createCloudWebhook({ url: `http://127.0.0.1:${sink.address().port}/hook`, secret, backoff: 5 });
  const alerts = new Alerts({ store, push: true, notify: alertNotifier({ send, events, store }), ...(now ? { now } : {}) });
  const records = new RecordService({ store, deployer: { async deploy() {} } }), runtime = new MonitorRuntime({ store, config: {}, checks: {} });
  const server = createApiServer({ config: { rateLimit: 1000, tokens: [['agent'], ['other', 'agent'], ['viewer'], ['responder'], ['owner']].map(([id, role = id]) => ({ id, token: token(id), role })) }, records, runtime, store, alerts });
  server.listen(0, '127.0.0.1'); await once(server, 'listening'); t.after(async () => { server.closeAllConnections(); await new Promise(r => server.close(r)); });
  const req = async (as, method, route, body) => { const r = await fetch(`http://127.0.0.1:${server.address().port}/v1/${route}`, { method, headers: { Authorization: 'Bearer ' + token(as), ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}) }, ...(body !== undefined ? { body: JSON.stringify(body) } : {}) }); return { status: r.status, data: await r.json() }; };
  const settle = async count => { for (let i = 0; i < 200 && cloud.length < count; i++) await new Promise(r => setTimeout(r, 5)); await store.tail; assert.equal(cloud.length, count); };
  return { store, alerts, req, cloud, settle };
}

test('an alert goes to cState Cloud and to the channels that want alerts, and stops when a person acknowledges it', async t => {
  const f = await fixture(t);
  const sent = await f.req('agent', 'POST', 'alerts', { title: ' Backup failed ', message: 'Disk is full', level: 'alarm', url: 'https://example.test/logs', key: 'backup', retry: 60, expire: 600 });
  assert.equal(sent.status, 201); assert.equal(sent.data.push, true);
  const alert = sent.data.alert;
  assert.deepEqual({ ...alert, id: 0, createdAt: 0, updatedAt: 0, expiresAt: 0 }, { id: 0, title: 'Backup failed', message: 'Disk is full', level: 'alarm', url: 'https://example.test/logs', key: 'backup', source: 'agent', to: [], retry: 60,
    state: 'open', count: 1, createdAt: 0, updatedAt: 0, expiresAt: 0, acknowledgedAt: null, acknowledgedBy: null, resolvedAt: null });
  assert.equal(Date.parse(alert.expiresAt) - Date.parse(alert.createdAt), 600000);
  await f.settle(1);
  assert.deepEqual(f.cloud[0], { event: 'alert.created', id: alert.id + ':1', alertId: alert.id, title: 'Backup failed', detail: 'Disk is full', level: 'alarm', source: 'agent', url: 'https://example.test/logs', key: 'backup', retry: 60, expiresAt: alert.expiresAt, notify: true, target: 'all', user_emails: [] });
  // A webhook without a list of events never gets alert text.
  assert.deepEqual(f.store.data.events.map(e => [e.target, e.type]), [['named', 'alert.created']]);
  // The same key updates the alert without a new notification, and a louder level notifies again.
  const again = await f.req('agent', 'POST', 'alerts', { title: 'Backup failed twice', level: 'alarm', key: 'backup' });
  assert.deepEqual([again.status, again.data.alert.id, again.data.alert.count, again.data.alert.title, again.data.alert.expiresAt], [200, alert.id, 2, 'Backup failed twice', alert.expiresAt]);
  await f.settle(2); assert.equal(f.cloud[1].notify, false); assert.equal(f.store.data.events.length, 1);
  // Only a person who may respond acknowledges. Cloud (an admin token) names the person.
  assert.equal((await f.req('agent', 'POST', `alerts/${alert.id}/acknowledge`)).status, 403);
  assert.equal((await f.req('responder', 'POST', `alerts/${alert.id}/acknowledge`, { by: 'Somebody else' })).data.alert.acknowledgedBy, 'responder');
  assert.equal((await f.req('owner', 'POST', `alerts/${alert.id}/acknowledge`, { by: 'Ada' })).data.alert.acknowledgedBy, 'responder');
  await f.settle(3); assert.deepEqual([f.cloud[2].event, f.cloud[2].by], ['alert.acknowledged', 'responder']);
  assert.deepEqual((await f.req('responder', 'GET', 'alerts')).data.alerts.map(a => a.state), ['acknowledged']);
  assert.equal((await f.req('agent', 'POST', 'alerts/resolve', { key: 'backup' })).data.alert.state, 'resolved');
  assert.equal((await f.req('agent', 'POST', 'alerts/resolve', { key: 'backup' })).data.alert, null);
  await f.settle(4); assert.equal(f.cloud[3].event, 'alert.resolved');
  assert.deepEqual((await f.req('responder', 'GET', 'alerts')).data.alerts, []);
  assert.notEqual((await f.req('agent', 'POST', 'alerts', { title: 'New', key: 'backup' })).data.alert.id, alert.id);
  assert.deepEqual(f.store.data.audit.filter(a => a.subject === alert.id).map(a => a.action), ['alert.created', 'alert.acknowledged', 'alert.resolved']);
  assert.doesNotMatch(JSON.stringify(f.store.data.audit), /Backup|Disk/);
});

test('a louder repeat opens an acknowledged alert again; a key is free after 24 quiet hours', async t => {
  let now = Date.parse('2026-12-01T00:00:00Z'); const f = await fixture(t, { now: () => now });
  const first = (await f.req('agent', 'POST', 'alerts', { title: 'Slow', key: 'k' })).data.alert;
  await f.req('owner', 'POST', `alerts/${first.id}/acknowledge`, { by: 'Ada' });
  assert.equal((await f.req('agent', 'GET', 'alerts/' + first.id)).data.alert.acknowledgedBy, 'Ada');
  assert.equal((await f.req('agent', 'POST', 'alerts', { title: 'Slow', key: 'k' })).data.alert.state, 'acknowledged');
  const louder = (await f.req('agent', 'POST', 'alerts', { title: 'Down', key: 'k', level: 'critical', retry: 30 })).data.alert;
  assert.deepEqual([louder.id, louder.state, louder.acknowledgedBy, louder.expiresAt], [first.id, 'open', null, '2026-12-01T01:00:00.000Z']);
  await f.settle(4); assert.deepEqual(f.cloud.map(e => e.notify), [true, undefined, false, true]);
  now += 24 * 3600000;
  assert.notEqual((await f.req('agent', 'POST', 'alerts', { title: 'Down', key: 'k' })).data.alert.id, first.id);
});

test('an agent sees and closes only its own alerts, keys do not mix between senders, and bad input is refused', async t => {
  const f = await fixture(t);
  const mine = (await f.req('agent', 'POST', 'alerts', { title: 'Mine', key: 'same', to: ['Ada@Example.test', 'ada@example.test'], source: 'cron' })).data.alert;
  const theirs = (await f.req('other', 'POST', 'alerts', { title: 'Theirs', key: 'same', level: 'quiet' })).data.alert;
  assert.notEqual(mine.id, theirs.id); assert.deepEqual([mine.to, mine.source], [['ada@example.test'], 'cron']);
  assert.deepEqual((await f.req('agent', 'GET', 'alerts?state=all')).data.alerts.map(a => a.id), [mine.id]);
  for (const [method, route] of [['GET', 'alerts/' + theirs.id], ['POST', `alerts/${theirs.id}/resolve`]]) assert.equal((await f.req('agent', method, route)).status, 404);
  assert.equal((await f.req('responder', 'POST', `alerts/${theirs.id}/resolve`)).data.alert.state, 'resolved');
  assert.equal((await f.req('viewer', 'GET', 'alerts')).status, 403); assert.equal((await f.req('viewer', 'POST', 'alerts', { title: 'x' })).status, 403);
  // Neither an alert for named people nor a quiet one reaches a channel.
  await f.settle(3); assert.equal(f.store.data.events.length, 0); assert.deepEqual(f.cloud[0].user_emails, ['ada@example.test']);
  for (const body of [{}, { title: ' ' }, { title: 'x'.repeat(201) }, { title: 'x', message: 'x'.repeat(2001) }, { title: 'x', message: 5 }, { title: 'x', level: 'loud' }, { title: 'x', url: 'javascript:alert(1)' }, { title: 'x', url: 'nope' },
    { title: 'x', retry: 60 }, { title: 'x', level: 'critical', retry: 29 }, { title: 'x', level: 'critical', retry: 30, expire: 10801 }, { title: 'x', level: 'critical', expire: 60 }, { title: 'x', to: ['nobody'] }, { title: 'x', key: 'k'.repeat(201) }, [], null])
    assert.equal((await f.req('agent', 'POST', 'alerts', body)).status, 400, JSON.stringify(body)?.slice(0, 60));
  assert.equal((await f.req('agent', 'GET', 'alerts?state=closed')).status, 400); assert.equal((await f.req('agent', 'POST', 'alerts/resolve', {})).status, 400);
  assert.equal((await f.req('agent', 'GET', 'status')).data.capabilities.alerts, true);
});

test('the store keeps the newest alerts, and chat shows the message with its link', async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cstate-alerts-')); t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const alerts = new Alerts({ store: new StateStore(root), limit: 2 }), sent = [];
  for (const title of ['A', 'B']) sent.push((await alerts.send({ title })).alert);
  await alerts.resolve(sent[1].id); await alerts.send({ title: 'C' });
  assert.deepEqual(new StateStore(root).data.alerts.map(a => a.title), ['A', 'C']);
  const chat = describeEvent('alert.created', { title: 'Backup failed', level: 'critical', source: 'cron', message: 'Disk is full', url: 'https://example.test' });
  assert.deepEqual([chat.headline, chat.urgent, chat.summary, chat.link.url, chat.fields], ['Backup failed', true, 'Disk is full', 'https://example.test', [['From', 'cron']]]);
});
