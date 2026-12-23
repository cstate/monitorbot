import { randomUUID } from 'node:crypto';
import { requireValue } from './errors.js';
import { allowed, serviceAccess } from './access.js';

// From quiet to loud. cState Cloud and the apps use the same names.
export const alertLevels = Object.freeze(['quiet', 'normal', 'time-sensitive', 'critical', 'alarm']);
const loud = level => alertLevels.indexOf(level) >= alertLevels.indexOf('time-sensitive');
const keyLife = 24 * 3600000;
const iso = value => value ? new Date(value).toISOString() : null;
const missing = value => value === undefined || value === null || value === '';
const text = (value, max) => typeof value === 'string' && value.trim().length > 0 && value.length <= max;
const link = value => { try { return ['http:', 'https:'].includes(new URL(value).protocol); } catch { return false; } };
const publicAlert = a => ({ id: a.id, title: a.title, message: a.message, level: a.level, url: a.url, key: a.key, source: a.source, to: a.to, retry: a.retry,
  state: a.state, count: a.count, createdAt: iso(a.createdAt), updatedAt: iso(a.updatedAt), expiresAt: iso(a.expiresAt),
  acknowledgedAt: iso(a.acknowledgedAt), acknowledgedBy: a.acknowledgedBy, resolvedAt: iso(a.resolvedAt) });

// Reads the body of POST /v1/alerts. cState Cloud accepts the same fields with the same limits.
export function parseAlert(input) {
  requireValue(text(input.title, 200), 'title is required (up to 200 characters).');
  requireValue(missing(input.message) || typeof input.message === 'string' && input.message.length <= 2000, 'message is up to 2000 characters.');
  const level = input.level ?? 'normal';
  requireValue(alertLevels.includes(level), `level is one of ${alertLevels.join(', ')}.`);
  requireValue(missing(input.url) || text(input.url, 1000) && link(input.url), 'url is an http or https address (up to 1000 characters).');
  requireValue(missing(input.key) || text(input.key, 200), 'key is up to 200 characters.');
  requireValue(missing(input.source) || text(input.source, 100), 'source is up to 100 characters.');
  const to = missing(input.to) ? [] : [input.to].flat();
  requireValue(to.length <= 50 && to.every(email => text(email, 254) && /^[^\s@]+@[^\s@]+$/.test(email)), 'to is a list of up to 50 email addresses.');
  const retry = missing(input.retry) ? null : input.retry, expire = missing(input.expire) ? null : input.expire;
  requireValue(retry === null || loud(level), 'retry needs the level time-sensitive, critical or alarm.');
  requireValue(retry === null || Number.isInteger(retry) && retry >= 30 && retry <= 3600, 'retry is 30 to 3600 seconds.');
  requireValue(expire === null || retry !== null, 'expire needs retry.');
  requireValue(expire === null || Number.isInteger(expire) && expire >= 60 && expire <= 10800, 'expire is 60 to 10800 seconds.');
  return { title: input.title.trim(), message: missing(input.message) ? null : input.message.trim() || null, level, url: missing(input.url) ? null : input.url,
    key: missing(input.key) ? null : input.key, source: missing(input.source) ? null : input.source.trim(), to: [...new Set(to.map(email => email.trim().toLowerCase()))],
    retry, expire: retry === null ? null : expire ?? 3600 };
}

// A script, a server or an agent sends an alert; the people get it in their cState inbox. Nobody has to answer it.
export class Alerts {
  constructor({ store, now = Date.now, notify, push = false, limit = 500 }) {
    Object.assign(this, { store, now, notify, push, limit }); store.data.alerts ||= []; store.data.audit ||= [];
  }
  get data() { return this.store.data.alerts; }
  async change(action) {
    return this.store.exclusive(() => {
      const previous = structuredClone(this.data), audit = this.store.data.audit;
      try { const result = action(); this.store.save(); return result; }
      catch (error) { this.store.data.alerts = previous; this.store.data.audit = audit; throw error; }
    });
  }
  audit(principal, action, subject) {
    this.store.data.audit = [...this.store.data.audit, { at: iso(this.now()), principal: principal?.id || 'local-service', action, subject }].slice(-2000);
  }
  // Delivery never fails the change that caused it.
  emit(event, alert, extra) { try { this.notify?.(event, structuredClone(alert), extra); } catch (error) { console.error('Alert delivery failed: ' + error.message); } }
  // Responders and above see every alert. An agent sees only the alerts it sent.
  visible(principal) {
    if (!principal || typeof principal !== 'object' || allowed(principal, 'respond')) return () => true;
    serviceAccess(principal, 'agent'); return alert => alert.createdBy === principal.id;
  }
  find(id, principal) { const alert = this.data.find(a => a.id === id); requireValue(alert && this.visible(principal)(alert), 'Alert not found.', 404); return alert; }
  // The unresolved alert that a key stands for. Each sender has its own keys. A key without a post for 24 hours is free again.
  current(key, principal) {
    const by = principal?.id || 'local-service';
    return this.data.findLast(a => a.key === key && a.createdBy === by && a.state !== 'resolved' && this.now() - a.updatedAt < keyLife);
  }
  async send(input, principal) {
    serviceAccess(principal, 'agent');
    const { expire, ...fields } = parseAlert(input);
    const { alert, created, notify } = await this.change(() => {
      const now = this.now(), known = fields.key ? this.current(fields.key, principal) : null;
      if (known) {
        // The same key is the same problem: the text changes, and people are told again only when it got louder.
        const louder = alertLevels.indexOf(fields.level) > alertLevels.indexOf(known.level);
        const { retry, ...changes } = fields;
        Object.assign(known, changes, { source: fields.source || known.source, updatedAt: now, count: known.count + 1 });
        if (louder) Object.assign(known, { state: 'open', acknowledgedAt: null, acknowledgedBy: null, retry, expiresAt: expire === null ? null : now + expire * 1000 });
        return { alert: known, created: false, notify: louder };
      }
      const alert = { id: randomUUID(), ...fields, source: fields.source || principal?.name || principal?.id || 'cState Monitor', state: 'open', count: 1, createdAt: now, updatedAt: now,
        expiresAt: expire === null ? null : now + expire * 1000, acknowledgedAt: null, acknowledgedBy: null, resolvedAt: null, createdBy: principal?.id || 'local-service' };
      this.data.push(alert);
      // Keep the newest alerts. Resolved alerts leave first.
      while (this.data.length > this.limit) { const closed = this.data.findIndex(a => a.state === 'resolved'); this.data.splice(closed < 0 ? 0 : closed, 1); }
      this.audit(principal, 'alert.created', alert.id); return { alert, created: true, notify: true };
    });
    this.emit('alert.created', alert, { notify });
    return { alert: publicAlert(alert), created, push: this.push };
  }
  list({ state = 'open' } = {}, principal) {
    requireValue(['open', 'all'].includes(state), 'state is open or all.');
    // An acknowledged alert is still a problem, so it stays in the open list until it is resolved.
    const visible = this.visible(principal);
    return this.data.filter(a => visible(a) && (state === 'all' || a.state !== 'resolved')).map(publicAlert).reverse();
  }
  get(id, principal) { return publicAlert(this.find(id, principal)); }
  // Stops the repeats. Only cState Cloud (an admin token) can name the person who did it in the app.
  async acknowledge(id, input = {}, principal) {
    serviceAccess(principal, 'respond');
    const by = text(input?.by, 200) && allowed(principal, 'admin') ? input.by.trim() : principal?.name || principal?.id || 'local-service';
    if (this.find(id, principal).state !== 'open') return this.get(id, principal);
    const alert = await this.change(() => {
      const alert = this.find(id, principal);
      Object.assign(alert, { state: 'acknowledged', acknowledgedAt: this.now(), acknowledgedBy: by });
      this.audit(principal, 'alert.acknowledged', id); return alert;
    });
    this.emit('alert.acknowledged', alert); return publicAlert(alert);
  }
  // The problem is over. The sender can say so, and so can every person who may respond.
  async resolve(id, principal) {
    if (this.find(id, principal).state === 'resolved') return this.get(id, principal);
    const alert = await this.change(() => {
      const alert = this.find(id, principal);
      Object.assign(alert, { state: 'resolved', resolvedAt: this.now() });
      this.audit(principal, 'alert.resolved', id); return alert;
    });
    this.emit('alert.resolved', alert); return publicAlert(alert);
  }
  async resolveKey(key, principal) {
    serviceAccess(principal, 'agent');
    requireValue(text(key, 200), 'key is required (up to 200 characters).');
    const known = this.current(key, principal);
    return known ? this.resolve(known.id, principal) : null;
  }
}

// Alerts reach the apps through cState Cloud, and chat channels and signed webhooks through the outbox.
// An alert for named people goes only to them, and a quiet alert only to the inbox.
export function alertNotifier({ send, events, store, logger = console }) {
  // One alert's changes go out in order, so a slow "created" never lands after its "resolved".
  const chains = new Map();
  return (event, alert, { notify = true } = {}) => {
    if (send) {
      const payload = { event, id: `${alert.id}:${alert.count}`, alertId: alert.id, title: alert.title, detail: alert.message || '', level: alert.level, source: alert.source,
        ...(alert.url ? { url: alert.url } : {}), ...(alert.key ? { key: alert.key } : {}), ...(alert.retry && alert.expiresAt ? { retry: alert.retry, expiresAt: iso(alert.expiresAt) } : {}),
        ...(event === 'alert.created' ? { notify } : {}), ...(event === 'alert.acknowledged' ? { by: alert.acknowledgedBy } : {}), target: 'all', user_emails: alert.to };
      const chain = (chains.get(alert.id) || Promise.resolve()).then(() => send(payload)).catch(() => {}).finally(() => { if (chains.get(alert.id) === chain) chains.delete(alert.id); });
      chains.set(alert.id, chain);
    }
    if (!events || events.dryRun || !notify || alert.to.length || alert.level === 'quiet') return;
    const data = { id: alert.id, title: alert.title, level: alert.level, source: alert.source, state: alert.state, ...(alert.message ? { message: alert.message } : {}), ...(alert.url ? { url: alert.url } : {}),
      ...(alert.key ? { key: alert.key } : {}), ...(event === 'alert.acknowledged' ? { by: alert.acknowledgedBy } : {}) };
    store.exclusive(async () => { await events.enqueue(event, data); store.save(); }).catch(error => logger.error(`The ${event} alert was not queued: ${error.message}`));
  };
}
