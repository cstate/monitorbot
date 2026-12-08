import { createHmac, randomUUID } from 'node:crypto';
import { sendChat,sendX } from '../response/delivery.js';

export function sign(secret, timestamp, id, body) {
  return 'sha256=' + createHmac('sha256', secret).update(`${timestamp}.${id}.`).update(body).digest('hex');
}
export class EventDispatcher {
  constructor({ store, targets = [], fetchImpl = fetch, dryRun = true, subscribers, env=process.env }) {
    Object.assign(this, { store, targets, fetchImpl, dryRun, subscribers, env });
    this.running = false;
    if (!Array.isArray(targets) || new Set(targets.map(target => target.id)).size !== targets.length) throw new Error('Outbound hooks need unique ids.');
    for (const target of targets) {
      if(!/^[a-z0-9-]{1,80}$/.test(target.id))throw new Error('Outbound hooks need a valid id.');
      const url = new URL(target.kind==='x'?'https://api.x.com/2/tweets':target.url);
      if(target.kind==='x'){if(!/^[A-Z_][A-Z0-9_]*$/.test(target.tokenEnv || '')||!target.events?.length||target.events.some(e=>e!=='record.published'))throw new Error('X targets need a tokenEnv and explicit record.published event selection.');continue;}
      const chat=['slack','discord','teams','google-chat'].includes(target.kind);
      if (!/^[a-z0-9-]{1,80}$/.test(target.id) || url.protocol !== 'https:' || url.username || url.password || url.hash ||
        (target.kind && !chat && target.kind!=='webhook') || !chat && (typeof target.secret !== 'string' || target.secret.length < 32)) {
        throw new Error('Outbound hooks require an HTTPS URL without credentials and a secret of at least 32 characters.');
      }
    }
  }
  assertCapacity(type, data = {}) {
    this.subscribers?.assertCapacity(type, data);
    if (!this.dryRun && this.store.data.events.length + this.targets.filter(target => !target.events || target.events.includes(type)).length > 1000) throw Object.assign(new Error('Outbound event queue is full.'), { status: 503 });
  }
  async enqueue(type, data) {
    if (this.dryRun) return;
    this.assertCapacity(type, data);
    this.subscribers?.enqueueEvent(type, data);
    for (const target of this.targets.filter(target => !target.events || target.events.includes(type))) {
      this.store.data.events.push({ id: randomUUID(), type, data, target: target.id, attempts: 0, nextAttempt: 0 });
    }
  }
  async flush() {
    if (this.running || this.dryRun) return;
    this.running = true;
    try {
      // Bound each batch so shutdown cannot wait behind the entire outbox.
      for (const item of this.store.data.events.filter(event => event.nextAttempt <= Date.now() && event.attempts < 5).slice(0, 5)) {
        const target = this.targets.find(target => target.id === item.target);
        if (!target) continue;
        const body = JSON.stringify({ id: item.id, type: item.type, data: item.data });
        const timestamp = String(Math.floor(Date.now() / 1000));
        let delivered = false;
        try {
          if(target.kind==='x'){await sendX(target,{id:item.id,type:item.type,data:item.data,title:item.data.title},this.fetchImpl,this.env);delivered=true;}
          else if(['slack','discord','teams','google-chat'].includes(target.kind)){
            await sendChat(target,{id:item.id,type:item.type,data:item.data,title:item.data.title},this.fetchImpl);delivered=true;
          }else{
          const response = await this.fetchImpl(target.url, { method: 'POST', redirect: 'error',
            signal: AbortSignal.timeout(5000), headers: { 'Content-Type': 'application/json',
              'X-CState-Delivery': item.id, 'X-CState-Timestamp': timestamp,
              'X-CState-Signature': sign(target.secret, timestamp, item.id, body) }, body });
          delivered = response.ok;
          await response.body?.cancel();
          }
        } catch { /* Keep the durable event; destination details/credentials never enter logs. */ }
        await this.store.exclusive(() => {
          if (delivered) this.store.data.events = this.store.data.events.filter(event => event.id !== item.id);
          else { item.attempts++; item.nextAttempt = Date.now() + Math.min(3600000, 1000 * 2 ** item.attempts); }
          this.store.save();
        });
      }
    } finally { this.running = false; }
  }
}
