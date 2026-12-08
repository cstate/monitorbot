import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { once } from 'node:events';
import { createECDH, randomBytes } from 'node:crypto';
import webpush from 'web-push';
import { StateStore } from '../api/store.js';
import { EventDispatcher } from '../api/events.js';
import { RecordService } from '../api/records.js';
import { MonitorRuntime } from '../api/runtime.js';
import { createApiServer } from '../api/server.js';
import { Subscribers, parseSubscriberCSV } from '../response/subscribers.js';
import { createSubscriberDelivery } from '../response/subscriber-delivery.js';
import { smtpCapture } from '../setup/smtp-capture.js';

const admin = 'subscription-control-test-token-'.repeat(2), viewer = 'subscription-viewer-test-token-'.repeat(2);
async function fixture(options = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cstate-subscribers-')), store = new StateStore(path.join(root, 'private'));
  const smtp = await smtpCapture(); let stamp = Date.now();
  const config = { enabled: true, email: true, siteURL: 'https://status.example.test/status/', publicOrigins: ['https://status.example.test'], ...options.config };
  const env = { MONITORBOT_SMTP_URL: smtp.url, MONITORBOT_EMAIL_FROM: 'status@example.test' };
  const delivered = [];
  const subscribers = new Subscribers({ store, config, dryRun: false, now: () => stamp, deliver: options.deliver || createSubscriberDelivery({ env }) });
  const events = new EventDispatcher({ store, subscribers, dryRun: false });
  const records = new RecordService({ store, events, dryRun: false, deployer: { async deploy(content, file) {
    const target = path.join(root, 'site', file); fs.mkdirSync(path.dirname(target), { recursive: true }); fs.writeFileSync(target, content); delivered.push(file);
  } } });
  const runtime = new MonitorRuntime({ config: { monitors: [] }, checks: {}, store, events });
  const server = createApiServer({ config: { tokens: [{ token: admin, scopes: ['read', 'write', 'control'] }, { token: viewer, scopes: ['read'] }], subscriptions: config, rateLimit: 1000 }, records, runtime, store, subscribers });
  server.listen(0, '127.0.0.1'); await once(server, 'listening'); const base = `http://127.0.0.1:${server.address().port}`;
  let serial = 0;
  const request = async (route, method = 'GET', data, authenticated = false, headers = {}) => {
    const response = await fetch(base + route, { method, headers: { ...(authenticated ? { Authorization: `Bearer ${admin}` } : {}), ...(data ? { 'Content-Type': 'application/json' } : {}), 'Idempotency-Key': `subscriber-test-${++serial}`, ...headers }, body: data ? JSON.stringify(data) : undefined });
    return { status: response.status, headers: response.headers, data: response.status === 204 ? null : await response.json() };
  };
  return { root, store, subscribers, records, runtime, delivered, smtp, request, config, advance: ms => stamp += ms,
    token: () => new URL(store.data.subscriberMessages.at(-1).manageURL).hash.split('=')[1],
    close: async () => { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); await smtp.close(); fs.rmSync(root, { recursive: true, force: true }); } };
}
test('public signup, actual SMTP confirmation, scoped delivery, preference changes and unsubscribe survive restart', async () => {
  const f = await fixture();
  try {
    const headers = { Origin: 'https://status.example.test' };
    assert.equal((await f.request('/v1/subscriptions', 'OPTIONS', undefined, false, headers)).status, 204);
    assert.equal((await f.request('/v1/subscriptions', 'POST', { email: 'reader@example.test', preferences: { components: ['API'] } }, false, { Origin: 'https://untrusted.test' })).status, 403);
    const signup = await f.request('/v1/subscriptions', 'POST', { email: 'reader@example.test', preferences: { components: ['API'] } }, false, headers);
    assert.equal(signup.status, 200); assert.equal(signup.headers.get('access-control-allow-origin'), headers.Origin);
    assert.equal(signup.data.accepted, true); assert.doesNotMatch(JSON.stringify(signup.data), /reader@|token/);
    const confirmation = f.token(); await f.subscribers.flush();
    assert.equal(f.smtp.messages.length, 1); assert.match(f.smtp.messages[0], /Subject: Confirm your status updates/);
    assert.match(f.smtp.messages[0].replace(/=\r\n/g, ''), new RegExp(confirmation));
    assert.doesNotMatch(JSON.stringify(f.store.data.subscriberTokens), new RegExp(confirmation));
    assert.equal((await f.request('/v1/subscriptions/manage', 'POST', { action: 'get', token: confirmation })).data.confirmationRequired, true);
    const confirmed = await f.request('/v1/subscriptions/manage', 'POST', { action: 'confirm', token: confirmation });
    assert.equal(confirmed.data.subscriber.status, 'active'); const management = confirmed.data.token;
    assert.equal((await f.request('/v1/subscriptions/manage', 'POST', { action: 'confirm', token: confirmation })).status, 401);
    const publish = (id, affected, recordType = 'incident') => f.request('/v1/records', 'POST', { id, title: `Update ${id}`, affected, recordType }, true);
    assert.equal((await publish('database-only', ['Database'])).status, 201); assert.equal(f.store.data.subscriberMessages.length, 0);
    assert.equal((await publish('api-outage', ['API'])).status, 201); assert.equal(f.store.data.subscriberMessages.length, 1);
    await f.subscribers.flush(); assert.equal(f.smtp.messages.length, 2); assert.match(f.smtp.messages[1], /Update api-outage/);
    assert.ok(fs.existsSync(path.join(f.root, 'site/content/issues/monitorbot-api-outage.md')));
    assert.equal((await publish('release-not-selected', ['API'], 'release-note')).status, 201); assert.equal(f.store.data.subscriberMessages.length, 0);
    const changed = await f.request('/v1/subscriptions/manage', 'POST', { action: 'update', token: management, preferences: { components: ['API'], recordTypes: ['release-note'] } });
    assert.equal(changed.status, 200); assert.equal((await publish('release-selected', ['API'], 'release-note')).status, 201);
    assert.equal(f.store.data.subscriberMessages.length, 1);
    const restarted = new Subscribers({ store: new StateStore(f.store.directory), config: f.config, dryRun: false, deliver: async () => assert.fail('Unsubscribed queued mail must not be sent') });
    const removed = await restarted.manage({ action: 'unsubscribe', token: changed.data.token }); assert.equal(removed.subscriber.status, 'unsubscribed');
    await restarted.flush(); assert.equal(restarted.store.data.subscriberMessages.length, 0);
    await assert.rejects(restarted.manage({ action: 'get', token: management }), /invalid or expired/);
    assert.equal((await f.request('/v1/subscribers')).status, 401);
    assert.equal((await f.request('/v1/subscribers', 'GET', undefined, false, { Authorization: `Bearer ${viewer}` })).status, 403);
    assert.equal((await f.request('/v1/subscribers', 'GET', undefined, true)).data.subscribers.length, 1);
    assert.doesNotMatch(JSON.stringify(f.records.list()), /reader@example|subscription|keys|token/);
  } finally { await f.close(); }
});
test('imports preserve suppression, send nothing and round-trip CSV without activating addresses', async () => {
  const f = await fixture();
  try {
    const csv = 'email,status,components\r\n"one@example.test",active,"[""API, EU""]"\r\n"two@example.test",unsubscribed,[]\r\n';
    assert.equal(parseSubscriberCSV(csv)[0].components, '["API, EU"]');
    const imported = await f.request('/v1/subscribers/import', 'POST', { csv }, true);
    assert.deepEqual(imported.data, { added: 2, skipped: 0, sent: 0 });
    assert.deepEqual(f.subscribers.list().map(s => s.status), ['pending', 'unsubscribed']);
    assert.equal(f.store.data.subscriberMessages.length, 0); await f.subscribers.flush(); assert.equal(f.smtp.messages.length, 0);
    const exported = (await f.request('/v1/subscribers/export', 'GET', undefined, true)).data.csv;
    assert.equal(parseSubscriberCSV(exported).length, 2); assert.equal(parseSubscriberCSV(exported)[1].status, 'unsubscribed');
    assert.deepEqual(await f.subscribers.import({ csv: exported }), { added: 0, skipped: 2, sent: 0 });
    const id = f.subscribers.list()[0].id;
    assert.equal((await f.request(`/v1/subscribers/${id}`, 'PATCH', { status: 'active' }, true)).status, 400);
    assert.equal((await f.request(`/v1/subscribers/${id}`, 'PATCH', { status: 'active', consent: true }, true)).status, 200);
    assert.equal(f.subscribers.list({ q: 'one@' }).length, 1);
    await assert.rejects(f.subscribers.import({ subscribers: [{ email: 'valid@example.test' }, { email: 'invalid' }] }), /valid email/);
    assert.equal(f.subscribers.list().length, 2);
  } finally { await f.close(); }
});
test('confirmation expiry, repeat signup, suppression and write failures preserve private state', async () => {
  const f = await fixture();
  try {
    await f.subscribers.signup({ email: 'one@example.test' }); const token = f.token();
    await f.subscribers.signup({ email: 'one@example.test' }); assert.equal(f.store.data.subscriberMessages.length, 1);
    const entry = f.subscribers.list()[0]; f.advance(86400001);
    await assert.rejects(f.subscribers.manage({ action: 'confirm', token }), /expired/);
    await f.subscribers.update(entry.id, { status: 'suppressed' });
    await f.subscribers.signup({ email: 'one@example.test' }); assert.equal(f.store.data.subscriberMessages.length, 0);
    const save = f.store.save; f.store.save = () => { throw new Error('disk unavailable'); };
    await assert.rejects(f.subscribers.signup({ email: 'two@example.test' }), /disk unavailable/);
    assert.equal(f.subscribers.list().length, 1); assert.equal(f.store.data.subscriberMessages.length, 0); f.store.save = save;
    await f.subscribers.signup({ email: 'two@example.test' });
    await f.subscribers.signup({ email: 'three@example.test' });
    await f.subscribers.update(f.subscribers.list({ q: 'two@' })[0].id, { status: 'suppressed' });
    assert.equal(f.store.data.subscriberMessages.length, 1); assert.equal(f.store.data.subscriberMessages[0].subscriberId, f.subscribers.list({ q: 'three@' })[0].id);
  } finally { await f.close(); }
});
test('subscriber retries persist and managed targets require deliberate consent', async () => {
  let attempts = 0;
  const f = await fixture({ deliver: async () => { if (++attempts === 1) throw new Error('provider-private-error'); } });
  try {
    await assert.rejects(f.subscribers.managed({ channel: 'sms', phone: '+15555550123' }), /consent/);
    await assert.rejects(f.subscribers.managed({ channel: 'webhook', targetId: 'arbitrary', consent: true }), /configured/);
    await f.subscribers.signup({ email: 'retry@example.test' }); await f.subscribers.flush();
    assert.equal(f.store.data.subscriberMessages[0].attempts, 1); assert.doesNotMatch(JSON.stringify(f.store.data), /provider-private-error/);
    f.advance(3000); await f.subscribers.flush(); assert.equal(attempts, 2); assert.equal(f.store.data.subscriberMessages.length, 0);
    f.subscribers.dryRun = true; await f.subscribers.signup({ email: 'dryrun@example.test' }); await f.subscribers.flush(); assert.equal(attempts, 2);
  } finally { await f.close(); }
});
test('browser push uses VAPID contracts, suppresses expired subscriptions and rejects private endpoints', async () => {
  const calls = [], keys = webpush.generateVAPIDKeys(), ecdh = createECDH('prime256v1'); ecdh.generateKeys();
  const subscription = { endpoint: 'https://fcm.googleapis.com/fcm/send/test', keys: { p256dh: ecdh.getPublicKey().toString('base64url'), auth: randomBytes(16).toString('base64url') } };
  const f = await fixture({ config: { vapidPublicKey: keys.publicKey }, deliver: createSubscriberDelivery({ env: { MONITORBOT_VAPID_PUBLIC_KEY: keys.publicKey, MONITORBOT_VAPID_PRIVATE_KEY: keys.privateKey, MONITORBOT_VAPID_SUBJECT: 'mailto:status@example.test', MONITORBOT_PUBLIC_SITE_URL: 'https://status.example.test/' }, pushImpl: { async sendNotification(...args) { calls.push(args); throw { statusCode: 410 }; } } }) });
  try {
    await assert.rejects(f.subscribers.push({ subscription: { ...subscription, endpoint: 'https://127.0.0.1/private' } }), /Unsupported/);
    await assert.rejects(f.subscribers.push({ subscription: { ...subscription, endpoint: 'https://fcm.googleapis.com.evil.test/' } }), /Unsupported/);
    const added = await f.subscribers.push({ subscription });
    f.subscribers.enqueueEvent('record.published', { recordType: 'incident', title: 'API outage', affected: ['API'], state: 'active' }); f.store.save();
    await f.subscribers.flush(); assert.equal(calls.length, 1); assert.equal(calls[0][2].vapidDetails.publicKey, keys.publicKey);
    assert.equal(f.store.data.subscribers[added.subscriber.id].status, 'suppressed'); assert.equal(f.store.data.subscriberMessages.length, 0);
  } finally { await f.close(); }
});
test('SMS and webhook customer transports use documented signed request bodies without provider calls', async () => {
  const calls = [], fetchImpl = async (url, options) => { calls.push({ url: String(url), ...options }); return { ok: true }; };
  const deliver = createSubscriberDelivery({ env: { TWILIO_ACCOUNT_SID: 'AC_test', TWILIO_AUTH_TOKEN: 'fixture-only', TWILIO_FROM: '+15555550000' }, fetchImpl,
    targets: [{ id: 'team', kind: 'webhook', url: 'https://hooks.example.test/status', secret: 'fixture-webhook-secret'.repeat(2) }] });
  await deliver({ id: 'one', title: 'API down', body: 'Investigating', type: 'record.published' }, { channel: 'sms', phone: '+15555550123' });
  assert.match(calls[0].url, /\/Messages.json$/); assert.equal(calls[0].body.get('Body'), 'Investigating');
  await deliver({ id: 'two', title: 'API down', type: 'record.published', event: { id: 'outage' } }, { channel: 'webhook', targetId: 'team' });
  assert.match(calls[1].headers['X-CState-Signature'], /^sha256=/); assert.equal(JSON.parse(calls[1].body).data.id, 'outage');
});
