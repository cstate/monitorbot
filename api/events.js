import { createHmac, randomUUID } from 'node:crypto';
import { sendChat,sendX } from '../response/delivery.js';
import { slackEvents, slackMaxAttempts, slackMessage, slackTargetProblem, sendSlack, describeSlackEvent, SlackDeliveryError } from '../integrations/slack-alerts.js';

export function sign(secret, timestamp, id, body) {
  return 'sha256=' + createHmac('sha256', secret).update(`${timestamp}.${id}.`).update(body).digest('hex');
}
// Slack targets without an explicit list post only check and record changes.
const wants = (target, type) => (target.events || (target.kind === 'slack' ? slackEvents : null))?.includes(type) ?? true;
const logId = value => String(value ?? '').replace(/[^\w-]/g, '').slice(0, 80);
const maxQueued = 1000;
export class EventDispatcher {
  constructor({ store, targets = [], fetchImpl = fetch, dryRun = true, subscribers, env=process.env, siteURL, logger = console }) {
    Object.assign(this, { store, fetchImpl, dryRun, subscribers, env, siteURL, logger });
    this.running = false;
    this.overflowed = new Set();
    if (!Array.isArray(targets) || new Set(targets.map(target => target.id)).size !== targets.length) throw new Error('Outbound hooks need unique ids.');
    // A broken Slack setting turns that Slack target off with a log line; it never stops MonitorBot or its checks.
    this.targets = targets.filter(target => {
      if (target?.kind !== 'slack') return true;
      const problem = slackTargetProblem(target);
      if (problem) this.logger.error(`Slack alerts for "${logId(target.id)}" are off: ${problem}.`);
      return !problem;
    });
    for (const target of this.targets) {
      if (target.kind === 'slack') continue;
      if(!/^[a-z0-9-]{1,80}$/.test(target.id))throw new Error('Outbound hooks need a valid id.');
      const url = new URL(target.kind==='x'?'https://api.x.com/2/tweets':target.url);
      if(target.kind==='x'){if(!/^[A-Z_][A-Z0-9_]*$/.test(target.tokenEnv || '')||!target.events?.length||target.events.some(e=>e!=='record.published'))throw new Error('X targets need a tokenEnv and explicit record.published event selection.');continue;}
      const chat=['discord','teams','google-chat'].includes(target.kind);
      if (!/^[a-z0-9-]{1,80}$/.test(target.id) || url.protocol !== 'https:' || url.username || url.password || url.hash ||
        (target.kind && !chat && target.kind!=='webhook') || !chat && (typeof target.secret !== 'string' || target.secret.length < 32)) {
        throw new Error('Outbound hooks require an HTTPS URL without credentials and a secret of at least 32 characters.');
      }
    }
  }
  assertCapacity(type, data = {}) {
    // Outbound hooks are absent on purpose: a dead receiver must never fail a check or block publishing.
    this.subscribers?.assertCapacity(type, data);
  }
  async enqueue(type, data) {
    if (this.dryRun) return;
    this.assertCapacity(type, data);
    this.subscribers?.enqueueEvent(type, data);
    for (const target of this.targets.filter(target => wants(target, type))) {
      if (target.kind === 'slack' && !slackMessage(type, data)) continue;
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
      // Slack alerts keep their order: a waiting retry holds later alerts for the same target.
      const now = Date.now(), held = new Set(), failed = new Set(), batch = [];
      for (const event of this.store.data.events) {
        if (batch.length >= 5) break;
        const target = this.targets.find(target => target.id === event.target);
        if (!target) continue;
        if (target.kind === 'slack') {
          if (held.has(target.id)) continue;
          if (event.nextAttempt > now) { held.add(target.id); continue; }
          batch.push(event);
        } else if (event.nextAttempt <= now && event.attempts < 5) batch.push(event);
      }
      for (const item of batch) {
        const target = this.targets.find(target => target.id === item.target);
        if (target.kind === 'slack' && failed.has(target.id)) continue;
        const body = JSON.stringify({ id: item.id, type: item.type, data: item.data });
        const timestamp = String(Math.floor(Date.now() / 1000));
        let delivered = false, failure;
        try {
          if(target.kind==='slack'){
            const message=slackMessage(item.type,item.data,{at:item.at,siteURL:this.siteURL});
            if(message)await sendSlack(target,message,this.fetchImpl);
            delivered=true;
          }
          else if(target.kind==='x'){await sendX(target,{id:item.id,type:item.type,data:item.data,title:item.data.title},this.fetchImpl,this.env);delivered=true;}
          else if(['discord','teams','google-chat'].includes(target.kind)){
            await sendChat(target,{id:item.id,type:item.type,data:item.data,title:item.data.title},this.fetchImpl);delivered=true;
          }else{
          const response = await this.fetchImpl(target.url, { method: 'POST', redirect: 'error',
            signal: AbortSignal.timeout(5000), headers: { 'Content-Type': 'application/json',
              'X-CState-Delivery': item.id, 'X-CState-Timestamp': timestamp,
              'X-CState-Signature': sign(target.secret, timestamp, item.id, body) }, body });
          delivered = response.ok;
          await response.body?.cancel();
          }
        } catch (error) { failure = error; /* Keep the durable event; destination details/credentials never enter logs. */ }
        let dropped = false;
        await this.store.exclusive(() => {
          if (delivered) { this.store.data.events = this.store.data.events.filter(event => event.id !== item.id); this.overflowed.delete(target.id); }
          else {
            item.attempts++;
            if (target.kind === 'slack' && (failure?.permanent || item.attempts >= slackMaxAttempts)) {
              // Drop it: a dead Slack alert must not fill the queue and block checks.
              dropped = true;
              this.store.data.events = this.store.data.events.filter(event => event.id !== item.id);
            } else item.nextAttempt = Date.now() + Math.max(Math.min(3600000, 1000 * 2 ** item.attempts), target.kind === 'slack' ? failure?.retryAfter || 0 : 0);
          }
          this.store.save();
        });
        if (target.kind === 'slack' && !delivered) {
          failed.add(target.id);
          const detail = failure instanceof SlackDeliveryError ? failure.message : 'internal error';
          const what = (describeSlackEvent(item.type, item.data)?.headline || item.type).slice(0, 120).replace(/[\r\n]+/g, ' ');
          if (!dropped) this.logger.error(`Slack alert to "${target.id}" failed (${detail}); retry ${item.attempts + 1} of ${slackMaxAttempts} in ${Math.round((item.nextAttempt - Date.now()) / 1000)} s: ${what}`);
          else if (failure?.permanent) this.logger.error(`Slack alert to "${target.id}" was dropped (${detail}). Check the Slack webhook URL: ${what}`);
          else this.logger.error(`Slack alert to "${target.id}" was dropped after ${slackMaxAttempts} attempts (${detail}): ${what}`);
        }
      }
    } finally { this.running = false; }
  }
}
