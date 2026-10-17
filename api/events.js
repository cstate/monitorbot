import { createHmac, randomUUID } from 'node:crypto';

export function sign(secret, timestamp, id, body) {
  return 'sha256=' + createHmac('sha256', secret).update(`${timestamp}.${id}.`).update(body).digest('hex');
}
export class EventDispatcher {
  constructor({ store, targets = [], fetchImpl = fetch, dryRun = true }) {
    Object.assign(this, { store, targets, fetchImpl, dryRun });
    this.running = false;
    if (!Array.isArray(targets) || new Set(targets.map(target => target.id)).size !== targets.length) throw new Error('Outbound hooks need unique ids.');
    for (const target of targets) {
      const url = new URL(target.url);
      if (!/^[a-z0-9-]{1,80}$/.test(target.id) || url.protocol !== 'https:' || url.username || url.password || url.hash || typeof target.secret !== 'string' || target.secret.length < 32) {
        throw new Error('Outbound hooks require an HTTPS URL without credentials and a secret of at least 32 characters.');
      }
    }
  }
  assertCapacity(type) {
    if (!this.dryRun && this.store.data.events.length + this.targets.filter(target => !target.events || target.events.includes(type)).length > 1000) throw Object.assign(new Error('Outbound event queue is full.'), { status: 503 });
  }
  async enqueue(type, data) {
    if (this.dryRun) return;
    this.assertCapacity(type);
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
          const response = await this.fetchImpl(target.url, { method: 'POST', redirect: 'error',
            signal: AbortSignal.timeout(5000), headers: { 'Content-Type': 'application/json',
              'X-CState-Delivery': item.id, 'X-CState-Timestamp': timestamp,
              'X-CState-Signature': sign(target.secret, timestamp, item.id, body) }, body });
          delivered = response.ok;
          await response.body?.cancel();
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
