import { requireValue } from '../api/errors.js';
import { timingSafeEqual, createHash } from 'node:crypto';
import { publishProbe } from '../monitors/probe.js';
import { CronTime } from 'cron';

const digest = value => createHash('sha256').update(String(value)).digest();
export class Heartbeats {
  constructor({ store, now = Date.now }) { this.store = store; this.now = now; store.data.heartbeats ||= {}; }
  async signal(site, secret, action = 'success') {
    requireValue(timingSafeEqual(digest(secret), digest(site.secret)), 'Invalid heartbeat secret.', 401);
    requireValue(['start','success','fail'].includes(action), 'Unknown heartbeat action.');
    return this.store.exclusive(() => {
      const saved=this.store.data.heartbeats[site.id];
      const previous = saved || {};
      const stamp = this.now();
      const entry = { ...previous, lastSignal: stamp, action };
      // A new start after a failure proves nothing yet. The job is healthy again when it reports success.
      entry.failed = action === 'fail' || action === 'start' && (previous.failed ?? previous.action === 'fail');
      if (action === 'start') entry.startedAt = stamp;
      else {
        if (previous.startedAt != null) entry.durationMs = stamp - previous.startedAt;
        entry.startedAt = null;
        if (action === 'success') entry.lastSuccess = stamp;
      }
      this.store.data.heartbeats[site.id] = entry;
      try{this.store.save();}catch(error){if(saved)this.store.data.heartbeats[site.id]=saved;else delete this.store.data.heartbeats[site.id];throw error;}
      return { id: site.id, action, receivedAt: new Date(stamp).toISOString() };
    });
  }
  async inspect(site, dependencies = {}) {
    if (!this.store.data.heartbeats[site.id]) {
      this.store.data.heartbeats[site.id] = { createdAt: this.now() }; this.store.save();
    }
    const entry = this.store.data.heartbeats[site.id];
    const last = entry.lastSuccess ?? entry.createdAt ?? entry.lastSignal, grace = (site.grace || 0) * 1000, zone = site.timezone || 'UTC';
    const next = site.schedule ? new CronTime(site.schedule, zone).getNextDateFrom(new Date(last), zone).toMillis() : last + site.period * 1000;
    const running = entry.startedAt != null, runtime = (site.maxRuntime || site.period) * 1000;
    // A new start does not move the second deadline, so a job that starts again and again but never finishes goes down.
    const due = running ? Math.min(entry.startedAt + runtime + grace, next + runtime + grace) : next + grace;
    return publishProbe(site, 'heartbeat', async () => {
      if (entry.failed ?? entry.action === 'fail') throw new Error('Job reported a failure');
      if (this.now() > due) throw new Error(entry.startedAt != null ? 'Job exceeded its completion window' : 'Expected heartbeat was not received');
    }, dependencies);
  }
}
