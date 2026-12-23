import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { requireValue } from '../api/errors.js';
import { chatKinds } from '../integrations/chat-alerts.js';

const hash = value => createHash('sha256').update(String(value)).digest('hex');
const DAY = 86400000;
const maxMessages = 10000, maxAttempts = 5, keepFailed = 7 * DAY, warnEvery = 60000;
// An address that is not confirmed is forgotten after two days; its link works for one day.
const parallelSends = 5, copies = map => Object.fromEntries(Object.entries(map).map(([key, entry]) => [key, { ...entry }]));
const maxSubscribers = 10000, keepPending = 2 * DAY, maxLinksPerDay = 3;
const unconfirmed = entry => entry.channel === 'email' && entry.status === 'pending' && !entry.importedAt;
const isFailed = message => message.attempts >= maxAttempts;
// Messages stored before `failedAt` existed failed at their last retry time.
const failedAt = message => message.failedAt ?? message.nextAttempt ?? 0;
const accepted = Object.freeze({ accepted: true, message: 'Check your inbox to continue.' });
const emailPattern = /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/;
const groups = ['incident', 'maintenance'];
export const subscriptionRecordTypes = ['experiment', 'release-note', 'changelog', 'roadmap', 'eval-report', 'agent-run', 'decision', 'research-note'];
export function preferences(input = {}) {
  requireValue(input && typeof input === 'object' && !Array.isArray(input), 'Invalid subscription preferences.');
  const list = (value, allowed, name, max = 100) => {
    requireValue(Array.isArray(value) && value.length <= max && value.every(v => typeof v === 'string' && v.length > 0 && v.length <= 200 && (!allowed || allowed.includes(v))), `Invalid ${name}.`);
    return [...new Set(value)];
  };
  return { components: list(input.components ?? [], null, 'components'),
    events: list(input.events ?? groups, groups, 'events', 2),
    recordTypes: list(input.recordTypes ?? [], subscriptionRecordTypes, 'record types', 8) };
}
export function parseCSV(csv,requiredHeaders=[]) {
  requireValue(typeof csv === 'string' && csv.length <= 5 * 1024 * 1024, 'Supply a CSV file up to 5 MiB.');
  const rows = []; let row = [], field = '', quoted = false;
  for (let i = 0; i < csv.length; i++) {
    const c = csv[i];
    if (c === '"') { if (quoted && csv[i + 1] === '"') { field += '"'; i++; } else quoted = !quoted; }
    else if (c === ',' && !quoted) { row.push(field); field = ''; }
    else if (c === '\n' && !quoted) { row.push(field.replace(/\r$/, '')); rows.push(row); row = []; field = ''; }
    else field += c;
  }
  requireValue(!quoted, 'Unterminated CSV quote.');
  if (field || row.length) { row.push(field.replace(/\r$/, '')); rows.push(row); }
  const headers = rows.shift()?.map(s => s.replace(/^\uFEFF/, '').trim());
  requireValue(headers?.length&&requiredHeaders.every(h=>headers.includes(h)), 'CSV must include '+requiredHeaders.join(', ')+' columns.');
  return rows.filter(r => r.some(Boolean)).map(r => Object.fromEntries(headers.map((h, i) => [h, r[i] ?? ''])));
}
export function parseSubscriberCSV(csv){return parseCSV(csv,['email']);}
export class Subscribers {
  constructor({ store, config = {}, deliver, now = Date.now, dryRun = true, logger = console }) {
    Object.assign(this, { store, config, deliver, now, dryRun, logger }); this.running = false;
    this.dropped = { failed: 0, queued: 0 }; this.lastWarning = -Infinity;
    store.data.subscribers ||= {}; store.data.subscriberTokens ||= {}; store.data.subscriberMessages ||= [];
    this.targets = config.targets || [];
    this.batch = Math.min(100, Math.max(1, Math.floor(config.batch) || 10));
    if (config.enabled) {
      const url = new URL(config.siteURL);
      requireValue(['http:', 'https:'].includes(url.protocol) && !url.username && !url.password, 'Subscriptions need a public siteURL.');
    }
  }
  capabilities() { return { enabled: !!this.config.enabled, email: !!this.config.email,
    push: !!this.config.vapidPublicKey, vapidPublicKey: this.config.vapidPublicKey || null,
    recordTypes: subscriptionRecordTypes, dryRun: this.dryRun }; }
  assertEnabled() { requireValue(this.config.enabled, 'Subscriptions are not enabled.', 404); }
  async change(action) {
    return this.store.exclusive(async () => {
      const before = this.store.data;
      // An action changes the fields of an entry or replaces it, so a copy of each entry is enough to go back.
      this.store.data = { ...before, subscribers: copies(before.subscribers), subscriberTokens: { ...before.subscriberTokens }, subscriberMessages: before.subscriberMessages.map(message => ({ ...message })) };
      try { const result = await action(); this.store.save(); return result; }
      catch (error) { this.store.data = before; throw error; }
    });
  }
  // One new link for each entry, next to its four newest ones. The stored links are read once for all entries,
  // because a notice for 10,000 people would otherwise read them 10,000 times. Replaces the list, never changes it in place.
  tokens(entries, purpose) {
    const now = this.now(), own = new Map(entries.map(entry => [entry.id, []])), out = new Map();
    const live = Object.entries(this.store.data.subscriberTokens).filter(([, value]) => value.expires > now), drop = new Set();
    for (const row of live) own.get(row[1].subscriberId)?.push(row);
    for (const rows of own.values()) if (rows.length > 4) for (const [key] of rows.sort((a, b) => b[1].expires - a[1].expires).slice(4)) drop.add(key);
    const kept = Object.fromEntries(drop.size ? live.filter(([key]) => !drop.has(key)) : live);
    for (const entry of entries) {
      const token = randomBytes(32).toString('base64url');
      kept[hash(token)] = { subscriberId: entry.id, purpose, expires: now + (purpose === 'confirm' ? DAY : 30 * DAY) };
      out.set(entry.id, token);
    }
    this.store.data.subscriberTokens = kept;
    return out;
  }
  token(entry, purpose) { return this.tokens([entry], purpose).get(entry.id); }
  link(token) { const url = new URL(this.config.siteURL); url.hash = `cstate-subscription=${token}`; return url.href; }
  // Failed messages (all retries used) are kept for 7 days, then removed.
  expireFailed() {
    const messages = this.store.data.subscriberMessages, kept = messages.filter(m => !(isFailed(m) && this.now() - failedAt(m) > keepFailed));
    if (kept.length !== messages.length) this.store.data.subscriberMessages = kept;
  }
  // Makes room for `count` more messages. Failed messages go first, oldest first. Then queued ones, oldest
  // first, unless `evictQueued` is false. Returns false, and changes nothing, when that is not enough.
  makeRoom(count, { evictQueued = true } = {}) {
    const messages = this.store.data.subscriberMessages, over = messages.length + count - maxMessages;
    if (over <= 0) return true;
    const failed = messages.filter(isFailed).sort((a, b) => failedAt(a) - failedAt(b)), queued = evictQueued ? messages.filter(m => !isFailed(m)) : [];
    if (failed.length + queued.length < over) return false;
    const drop = new Set([...failed, ...queued].slice(0, over));
    this.store.data.subscriberMessages = messages.filter(m => !drop.has(m));
    this.dropped.failed += Math.min(over, failed.length); this.dropped.queued += over - Math.min(over, failed.length);
    if (this.now() - this.lastWarning >= warnEvery) {
      this.lastWarning = this.now();
      this.logger.warn(`The subscriber delivery queue is full (${maxMessages} messages). Dropped ${this.dropped.failed} failed and ${this.dropped.queued} queued messages to make room. Check email and push delivery.`);
      this.dropped = { failed: 0, queued: 0 };
    }
    return true;
  }
  message(entry, { type, title, body, event, token }) {
    return { id: randomUUID(), subscriberId: entry.id,
      type, title, body, event, ...(token ? { manageURL: this.link(token) } : {}), createdAt: this.now(), attempts: 0, nextAttempt: 0, status: 'queued' };
  }
  queue(messages) { this.store.data.subscriberMessages = [...this.store.data.subscriberMessages, ...messages]; }
  forget(entries) {
    if (!entries.length) return;
    const ids = new Set(entries.map(entry => entry.id)), data = this.store.data;
    for (const id of ids) delete data.subscribers[id];
    data.subscriberTokens = Object.fromEntries(Object.entries(data.subscriberTokens).filter(([, token]) => !ids.has(token.subscriberId)));
    data.subscriberMessages = data.subscriberMessages.filter(message => !ids.has(message.subscriberId));
  }
  expirePending() { this.forget(this.expiredPending()); }
  expiredPending() { return Object.values(this.store.data.subscribers).filter(entry => unconfirmed(entry) && this.now() - (entry.lastRequested ?? entry.createdAt ?? 0) > keepPending); }
  // Addresses that nobody confirmed must not keep others out. The oldest ones make room.
  assertRoom(count = 1) {
    this.expirePending();
    const all = Object.values(this.store.data.subscribers), over = all.length + count - maxSubscribers;
    if (over <= 0) return;
    const oldest = all.filter(unconfirmed).sort((a, b) => (a.lastRequested ?? a.createdAt) - (b.lastRequested ?? b.createdAt)).slice(0, over);
    requireValue(oldest.length === over, 'Subscriber capacity reached.', 503);
    this.forget(oldest);
  }
  async signup(input) {
    this.assertEnabled();
    requireValue(this.config.email, 'Email subscriptions are not configured.', 503);
    requireValue(typeof input.email === 'string' && input.email.length <= 254 && emailPattern.test(input.email), 'Enter a valid email address.');
    const email = input.email.trim().toLowerCase(), selected = preferences(input.preferences);
    return this.change(() => {
      let entry = Object.values(this.store.data.subscribers).find(s => s.channel === 'email' && s.email === email);
      if (entry && this.now() - (entry.lastRequested ?? -Infinity) < 60000) return accepted;
      // Anybody can type any address, so one address gets a few messages a day at most. The answer stays the same.
      const links = (entry?.links || []).filter(at => this.now() - at < DAY);
      if (links.length >= maxLinksPerDay) return accepted;
      if (!entry) {
        this.assertRoom();
        entry = { id: randomUUID(), channel: 'email', email, status: 'pending', preferences: selected, createdAt: this.now() };
        this.store.data.subscribers[entry.id] = entry;
      }
      entry.lastRequested = this.now(); entry.links = [...links, this.now()];
      // A public request cannot replace a confirmed person's preferences or undo suppression.
      if (entry.status === 'suppressed') return accepted;
      const purpose = entry.status === 'active' ? 'manage' : 'confirm', token = this.token(entry, purpose);
      // A signup may drop failed messages but never queued notices; with only queued ones left it is refused.
      this.expireFailed();
      requireValue(this.makeRoom(1, { evictQueued: false }), 'Subscriber delivery queue is full.', 503);
      this.queue([this.message(entry, { type: `subscription.${purpose}`, title: purpose === 'confirm' ? 'Confirm your status updates' : 'Manage your status updates',
        body: purpose === 'confirm' ? 'Confirm your subscription using the link below.' : 'Review your preferences or unsubscribe using the link below.', token })]);
      return accepted;
    });
  }
  authorize(token) {
    requireValue(typeof token === 'string' && /^[\w-]{43}$/.test(token), 'This subscription link is invalid or expired.', 401);
    const auth = this.store.data.subscriberTokens[hash(token)], entry = auth && this.store.data.subscribers[auth.subscriberId];
    requireValue(auth && auth.expires > this.now() && entry, 'This subscription link is invalid or expired.', 401);
    return { auth, entry };
  }
  async manage(input) {
    this.assertEnabled();
    requireValue(['get', 'confirm', 'update', 'unsubscribe'].includes(input.action), 'Choose a subscription action.');
    return this.change(() => {
      const { auth, entry } = this.authorize(input.token);
      if (input.action === 'get') return { subscriber: this.publicEntry(entry), confirmationRequired: auth.purpose === 'confirm' };
      if (input.action === 'confirm') {
        requireValue(auth.purpose === 'confirm' && entry.status !== 'suppressed', 'This link cannot confirm a subscription.', 409);
        entry.status = 'active'; entry.confirmedAt = this.now();
      } else if (input.action === 'update') {
        requireValue(auth.purpose === 'manage' && entry.status === 'active', 'Confirm the subscription first.', 409);
        entry.preferences = preferences(input.preferences);
      } else {
        entry.status = 'unsubscribed'; entry.unsubscribedAt = this.now();
        this.store.data.subscriberMessages = this.store.data.subscriberMessages.filter(m => m.subscriberId !== entry.id);
      }
      if (input.action === 'unsubscribe') this.store.data.subscriberTokens = Object.fromEntries(Object.entries(this.store.data.subscriberTokens).filter(([, token]) => token.subscriberId !== entry.id));
      else delete this.store.data.subscriberTokens[hash(input.token)];
      return { subscriber: this.publicEntry(entry), ...(entry.status === 'active' ? { token: this.token(entry, 'manage') } : {}) };
    });
  }
  publicEntry(entry) { return { id: entry.id, channel: entry.channel, status: entry.status, preferences: entry.preferences }; }
  async push(input) {
    this.assertEnabled(); requireValue(this.config.vapidPublicKey, 'Browser push is not configured.', 503);
    const sub = input.subscription; let url;
    try { url = new URL(sub?.endpoint); } catch { /* Validation below. */ }
    const hosts = this.config.pushHosts || ['fcm.googleapis.com', 'updates.push.services.mozilla.com', 'push.apple.com', 'notify.windows.com'];
    requireValue(url && url.protocol === 'https:' && !url.username && !url.password && hosts.some(h => url.hostname === h || url.hostname.endsWith('.' + h)), 'Unsupported browser push endpoint.');
    requireValue(sub.keys && /^[\w-]{80,100}$/.test(sub.keys.p256dh) && /^[\w-]{20,30}$/.test(sub.keys.auth), 'Invalid browser push keys.');
    const selected = preferences(input.preferences);
    return this.change(() => {
      let entry = Object.values(this.store.data.subscribers).find(s => s.channel === 'web-push' && s.subscription.endpoint === url.href);
      if (!entry) { this.assertRoom(); entry = { id: randomUUID(), channel: 'web-push', createdAt: this.now() }; }
      Object.assign(entry, { subscription: { endpoint: url.href, keys: { p256dh: sub.keys.p256dh, auth: sub.keys.auth } }, status: 'active', preferences: selected, confirmedAt: this.now() });
      this.store.data.subscribers[entry.id] = entry;
      return { subscriber: this.publicEntry(entry), token: this.token(entry, 'manage') };
    });
  }
  matches(entry, type, data) {
    if (entry.status !== 'active' || type !== 'record.published') return false;
    const group = data.kind === 'maintenance' ? 'maintenance' : data.recordType === 'incident' ? 'incident' : 'record';
    if (!(group === 'record' ? entry.preferences.recordTypes.includes(data.recordType) : entry.preferences.events.includes(group))) return false;
    return !entry.preferences.components.length || !data.affected?.length || data.affected.some(c => entry.preferences.components.includes(c));
  }
  // Never throws for a full queue: a publication must go out even when notices cannot all be queued.
  enqueueEvent(type, data) {
    if (!this.config.enabled || this.dryRun) return;
    const entries = Object.values(this.store.data.subscribers).filter(s => this.matches(s, type, data)).slice(0, maxMessages);
    this.expireFailed(); this.makeRoom(entries.length);
    if (!entries.length) return;
    const tokens = this.tokens(entries.filter(entry => entry.channel === 'email'), 'manage');
    const body = `${data.title}\n${data.state === 'completed' ? (data.recordType==='incident'&&data.kind!=='maintenance'?'Resolved':'Completed') : data.state}\n${data.summary || ''}`.trim();
    this.queue(entries.map(entry => this.message(entry, { type, title: data.title, body, event: data, token: tokens.get(entry.id) })));
  }
  list({ q = '', status } = {}) { return Object.values(this.store.data.subscribers).filter(s => (!status || s.status === status) && `${s.email || s.phone || s.targetId || s.id}`.toLowerCase().includes(q.toLowerCase())); }
  exportCSV() {
    const cell = value => '"' + String(value ?? '').replaceAll('"', '""') + '"';
    return ['email,status,components,events,recordTypes', ...this.list().filter(s => s.channel === 'email').map(s =>
      [s.email, s.status, JSON.stringify(s.preferences.components), JSON.stringify(s.preferences.events), JSON.stringify(s.preferences.recordTypes)].map(cell).join(','))].join('\r\n') + '\r\n';
  }
  async import(input) {
    this.assertEnabled(); const rows = input.csv !== undefined ? parseSubscriberCSV(input.csv) : input.subscribers;
    requireValue(Array.isArray(rows) && rows.length <= 10000, 'Supply up to 10000 subscribers.');
    const normalized = rows.map(row => {
      requireValue(typeof row.email === 'string' && row.email.length <= 254 && emailPattern.test(row.email), 'Each imported subscriber needs a valid email.');
      const parse = key => { if (!row[key]) return undefined; if (Array.isArray(row[key])) return row[key]; try { return JSON.parse(row[key]); } catch { throw Object.assign(new Error('Invalid imported preferences.'), { status: 400 }); } };
      const status = ['unsubscribed', 'suppressed'].includes(row.status) ? row.status : 'pending';
      return { email: row.email.trim().toLowerCase(), preferences: preferences(row.preferences || { components: parse('components'), events: parse('events'), recordTypes: parse('recordTypes') }), status };
    });
    return this.change(() => {
      const known = new Set(Object.values(this.store.data.subscribers).map(entry => entry.email));
      const rows = normalized.filter(row => !known.has(row.email) && known.add(row.email));
      if (rows.length) this.assertRoom(rows.length);
      for (const row of rows) { const id = randomUUID(); this.store.data.subscribers[id] = { id, channel: 'email', ...row, createdAt: this.now(), importedAt: this.now() }; }
      return { added: rows.length, skipped: normalized.length - rows.length, sent: 0 };
    });
  }
  async managed(input) {
    this.assertEnabled();
    requireValue(['email', 'sms', ...chatKinds, 'webhook'].includes(input.channel), 'Unsupported managed subscription channel.');
    requireValue(input.consent === true, 'Confirm consent before activating a managed subscription.');
    if (input.channel === 'email') requireValue(emailPattern.test(input.email) && input.email.length <= 254, 'Invalid email.');
    else if (input.channel === 'sms') requireValue(/^\+[1-9]\d{6,14}$/.test(input.phone), 'Use an international phone number.');
    else requireValue(this.targets.some(t => t.id === input.targetId && t.kind === input.channel), 'Choose a configured delivery target.');
    return this.change(() => {
      const destination=input.channel==='email'?input.email.toLowerCase():input.channel==='sms'?input.phone:input.targetId;
      requireValue(!this.list().some(s=>s.channel===input.channel&&(s.email || s.phone || s.targetId)===destination),'Subscriber already exists; update its consent/preferences explicitly.',409);
      this.assertRoom();
      const entry = { id: randomUUID(), channel: input.channel, preferences: preferences(input.preferences), status: 'active', createdAt: this.now(), confirmedAt: this.now(),
        ...(input.channel === 'email' ? { email: input.email.toLowerCase() } : input.channel === 'sms' ? { phone: input.phone } : { targetId: input.targetId }) };
      this.store.data.subscribers[entry.id] = entry; return this.publicEntry(entry);
    });
  }
  async update(id, input) {
    return this.change(() => {
      const entry = this.store.data.subscribers[id]; requireValue(entry, 'Subscriber not found.', 404);
      if (input.status !== undefined) {
        requireValue(['pending', 'active', 'unsubscribed', 'suppressed'].includes(input.status), 'Invalid subscriber status.');
        requireValue(input.status !== 'active' || input.consent === true, 'Confirm consent before activating an imported subscriber.'); entry.status = input.status;
      }
      if (input.preferences) entry.preferences = preferences(input.preferences);
      if (entry.status !== 'active') this.store.data.subscriberMessages = this.store.data.subscriberMessages.filter(m => m.subscriberId !== id);
      return this.publicEntry(entry);
    });
  }
  async flush() {
    if (this.running || this.stopping || !this.config.enabled) return; this.running = true;
    try {
      if (this.store.data.subscriberMessages.some(m => isFailed(m) && this.now() - failedAt(m) > keepFailed)) await this.change(() => this.expireFailed());
      if (this.expiredPending().length) await this.change(() => this.expirePending());
      // One message for each person in a batch, so nobody gets the end of an incident before its start.
      const due = [], people = new Set();
      for (const message of this.store.data.subscriberMessages) {
        if (due.length >= this.batch) break;
        if (message.nextAttempt > this.now() || message.attempts >= maxAttempts || people.has(message.subscriberId)) continue;
        people.add(message.subscriberId); due.push(message);
      }
      // A few go out at the same time and share one save. A hard stop can repeat only those few.
      for (let at = 0; at < due.length && !this.stopping; at += parallelSends) {
        const results = await Promise.all(due.slice(at, at + parallelSends).map(message => this.send(message)));
        await this.change(() => { for (const result of results) this.settle(result); });
      }
    } finally { this.running = false; }
  }
  async send({ id }) {
    // A person can unsubscribe while the messages before this one go out.
    const message = this.store.data.subscriberMessages.find(m => m.id === id), entry = message && this.store.data.subscribers[message.subscriberId];
    if (!entry || (!message.type.startsWith('subscription.') && entry.status !== 'active') || entry.status === 'suppressed') return { id };
    try { if (!this.dryRun) await this.deliver(message, entry); return { id }; } catch (error) { return { id, entry, error }; }
  }
  // Without an error the message is sent, or nobody wants it any more.
  settle({ id, entry, error }) {
    const data = this.store.data, current = data.subscriberMessages.find(m => m.id === id); if (!current) return;
    if (!error) data.subscriberMessages = data.subscriberMessages.filter(m => m.id !== id);
    else if ([404, 410].includes(error.statusCode) && entry.channel === 'web-push') {
      if (data.subscribers[entry.id]) data.subscribers[entry.id].status = 'suppressed';
      data.subscriberMessages = data.subscriberMessages.filter(m => m.subscriberId !== entry.id);
    } else { current.attempts++; current.nextAttempt = this.now() + Math.min(3600000, 1000 * 2 ** current.attempts); if (isFailed(current)) { current.status = 'failed'; current.failedAt = this.now(); } else current.status = 'queued'; }
  }
}
