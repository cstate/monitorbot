import { createHmac, randomUUID } from 'node:crypto';
import { sendX } from '../response/delivery.js';
import { ChatDeliveryError, chatMaxAttempts, chatMessage, isChat, providerFix, providerName, sendChatMessage, targetProblem } from '../integrations/chat-alerts.js';
import { chatWants, defaultGroups, defaultSeverity, describeEvent, expandEvents, severities } from '../integrations/chat-events.js';

export function sign(secret, timestamp, id, body) {
  return 'sha256=' + createHmac('sha256', secret).update(`${timestamp}.${id}.`).update(body).digest('hex');
}
// One signed POST, as every generic webhook gets it.
export function signedRequest(fetchImpl, target, { id, type, data }, timeout = 5000) {
  const body = JSON.stringify({ id, type, data }), timestamp = String(Math.floor(Date.now() / 1000));
  return fetchImpl(target.url, { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(timeout), headers: { 'Content-Type': 'application/json',
    'X-CState-Delivery': id, 'X-CState-Timestamp': timestamp, 'X-CState-Signature': sign(target.secret, timestamp, id, body) }, body });
}
// Events that a signed webhook gets only when its settings name them. A receiver without a list keeps the others.
const named = /^(security|ask|page|device|alert)\./;
const logId = value => String(value ?? '').replace(/[^\w-]/g, '').slice(0, 80);
const maxQueued = 1000;
export class EventDispatcher {
  constructor({ store, targets = [], fetchImpl = fetch, dryRun = true, subscribers, env=process.env, siteURL, dashboardURL, cloud, logger = console }) {
    Object.assign(this, { store, fetchImpl, dryRun, subscribers, env, siteURL, dashboardURL, cloud, logger });
    this.managed = [];
    this.running = false;
    this.overflowed = new Set();
    if (!Array.isArray(targets) || new Set(targets.map(target => target.id)).size !== targets.length) throw new Error('Outbound hooks need unique ids.');
    // A broken chat setting turns that target off with a log line; it never stops MonitorBot or its checks.
    this.targets = targets.filter(target => {
      if (!isChat(target)) return true;
      const problem = targetProblem(target, env);
      if (problem) this.logger.error(`${providerName(target)} alerts for "${logId(target.id)}" are off: ${problem}.`);
      return !problem;
    });
    this.selected = new Map();
    for (const target of this.targets) {
      if (isChat(target)) {
        this.select(target, target.events || defaultGroups);
        if (target.severity && !severities.includes(target.severity)) this.logger.error(`Alerts for "${logId(target.id)}" have an unknown severity: ${logId(target.severity)}. They use ${defaultSeverity}.`);
        continue;
      }
      if(!/^[a-z0-9-]{1,80}$/.test(target.id))throw new Error('Outbound hooks need a valid id.');
      const url = new URL(target.kind==='x'?'https://api.x.com/2/tweets':target.url);
      if(target.kind==='x'){if(!/^[A-Z_][A-Z0-9_]*$/.test(target.tokenEnv || '')||!target.events?.length||target.events.some(e=>e!=='record.published'))throw new Error('X targets need a tokenEnv and explicit record.published event selection.');this.select(target,target.events);continue;}
      if (url.protocol !== 'https:' || url.username || url.password || url.hash || (target.kind && target.kind!=='webhook') || typeof target.secret !== 'string' || target.secret.length < 32) {
        throw new Error('Outbound hooks require an HTTPS URL without credentials and a secret of at least 32 characters.');
      }
      if (target.events) this.select(target, target.events);
    }
  }
  // Channels that people add in the apps (api/connectors.js). They change while MonitorBot runs.
  setManaged(targets) {
    for (const target of this.managed) this.selected.delete(target.id);
    this.managed = targets.filter(target => !this.targets.some(other => other.id === target.id));
    for (const target of this.managed) this.select(target, target.events);
  }
  get all() { return [...this.targets, ...this.managed]; }
  select(target, list) {
    const { events, unknown } = expandEvents(list);
    if (unknown.length) this.logger.error(`Alerts for "${logId(target.id)}" name unknown events: ${unknown.map(logId).join(', ')}. The other events still work.`);
    this.selected.set(target.id, events);
  }
  wants(target, type, data) {
    const events = this.selected.get(target.id);
    if (isChat(target)) return chatWants(events, type, data, severities.includes(target.severity) ? target.severity : defaultSeverity) && !!describeEvent(type, data);
    return events ? events.has(type) : !named.test(type);
  }
  async enqueue(type, data) {
    if (this.dryRun) return;
    this.subscribers?.enqueueEvent(type, data);
    this.cloud?.(type, data);
    for (const target of this.all.filter(target => this.wants(target, type, data))) {
      this.store.data.events.push({ id: randomUUID(), type, data, target: target.id, attempts: 0, nextAttempt: 0, at: Date.now() });
    }
    this.trim();
  }
  // A full outbox makes room by dropping the oldest event of the target with the longest backlog,
  // which is the receiver that is failing. Other targets keep their events.
  trim() {
    const events = this.store.data.events;
    while (events.length > maxQueued) {
      const backlog = new Map();
      for (const event of events) backlog.set(event.target, (backlog.get(event.target) || 0) + 1);
      const [target] = [...backlog].reduce((longest, entry) => entry[1] > longest[1] ? entry : longest);
      events.splice(events.findIndex(event => event.target === target), 1);
      if (this.overflowed.has(target)) continue;
      this.overflowed.add(target);
      this.logger.error(`The outbound queue is full (${maxQueued} events). The oldest events for "${logId(target)}" are being dropped. Check that receiver.`);
    }
  }
  async flush() {
    if (this.running || this.dryRun) return;
    this.running = true;
    try {
      // Bound each batch so shutdown cannot wait behind the entire outbox.
      // Chat alerts keep their order: one message a second for each channel (the limit of Slack and Google Chat),
      // and a waiting retry holds the later alerts for the same channel.
      const now = Date.now(), held = new Set(), batch = new Map(), targets = this.all;
      let size = 0;
      for (const event of this.store.data.events) {
        if (size >= 8) break;
        const target = targets.find(target => target.id === event.target);
        if (!target) continue;
        if (isChat(target)) {
          if (held.has(target.id)) continue;
          held.add(target.id);
          if (event.nextAttempt > now) continue;
        } else if (event.nextAttempt > now || event.attempts >= 5) continue;
        batch.set(target, [...(batch.get(target) || []), event]); size++;
      }
      // Targets do not wait for each other: a receiver that hangs delays only itself.
      await Promise.all([...batch].map(async ([target, items]) => { for (const item of items) await this.deliver(target, item); }));
    } finally { this.running = false; }
  }
  async deliver(target, item) {
    const chat = isChat(target), fetchImpl = target.fetchImpl || this.fetchImpl;
    let delivered = false, failure, dropped = false;
    try {
      if (chat) {
        const message = chatMessage(target, item.type, item.data, { at: item.at, siteURL: this.siteURL, dashboardURL: this.dashboardURL });
        if (message) await sendChatMessage(target, message, { fetchImpl, env: target.env || this.env });
        delivered = true;
      } else if (target.kind === 'x') {
        await sendX(target, { id: item.id, type: item.type, data: item.data, title: item.data.title }, this.fetchImpl, this.env); delivered = true;
      } else {
        const response = await signedRequest(fetchImpl, target, item);
        delivered = response.ok; if (!delivered) failure = new ChatDeliveryError(`HTTP ${response.status}`);
        await response.body?.cancel();
      }
    } catch (error) { failure = error; /* Keep the durable event; destination details/credentials never enter logs. */ }
    await this.store.exclusive(() => {
      const remove = () => { this.store.data.events = this.store.data.events.filter(event => event.id !== item.id); };
      if (delivered) { remove(); this.overflowed.delete(target.id); }
      else {
        item.attempts++;
        // Drop a dead chat alert: it must not hold the later alerts or fill the queue.
        // A webhook that a person added in an app has no operator who reads the queue, so its last failure drops the event too.
        if (chat && (failure?.permanent || item.attempts >= chatMaxAttempts) || target.managed && !chat && item.attempts >= 5) { dropped = true; remove(); }
        else item.nextAttempt = Date.now() + Math.max(Math.min(3600000, 1000 * 2 ** item.attempts), chat ? failure?.retryAfter || 0 : 0);
      }
      target.settled?.({ ok: delivered, detail: failure instanceof ChatDeliveryError ? failure.message : 'network error' });
      this.store.save();
    });
    if (!chat || delivered) return;
    const detail = failure instanceof ChatDeliveryError ? failure.message : 'internal error', name = `${providerName(target)} alert to "${target.id}"`;
    // A log can have more readers than the channel, so the text of an ask or a finding stays out of it.
    const what = /^(ask|security|page|alert)\./.test(item.type) ? item.type : (describeEvent(item.type, item.data)?.headline || item.type).slice(0, 120).replace(/[\r\n]+/g, ' ');
    if (!dropped) this.logger.error(`${name} failed (${detail}); retry ${item.attempts + 1} of ${chatMaxAttempts} in ${Math.round((item.nextAttempt - Date.now()) / 1000)} s: ${what}`);
    else if (failure?.permanent) this.logger.error(`${name} was dropped (${detail}). Check ${providerFix(target)}: ${what}`);
    else this.logger.error(`${name} was dropped after ${chatMaxAttempts} attempts (${detail}): ${what}`);
  }
}
