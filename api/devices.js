import { requireValue } from './errors.js';
import { serviceAccess } from './access.js';
import { deviceKinds } from '../integrations/chat-events.js';

const text = (value, max) => typeof value === 'string' && value.trim().length > 0 && value.length <= max;
const repeatAfter = 6 * 3600000, maxKept = 500;
// A Mac, a phone or a script reports a device problem, and MonitorBot tells the chat channels and webhooks.
// Two Macs can watch the same phone, so the same report counts once until the state changes or 6 hours pass.
export class DeviceAlerts {
  constructor({ store, events, now = Date.now }) { Object.assign(this, { store, events, now }); }
  async report(input, principal) {
    serviceAccess(principal, 'agent');
    requireValue(text(input.device, 120), 'device is the name of the device (up to 120 characters).');
    requireValue(input.deviceId === undefined || text(input.deviceId, 120), 'deviceId is up to 120 characters.');
    requireValue(Object.hasOwn(deviceKinds, input.kind ?? ''), `kind is one of ${Object.keys(deviceKinds).join(', ')}.`);
    const state = input.state ?? 'problem';
    requireValue(['problem', 'ok'].includes(state), 'state is problem or ok.');
    requireValue(text(input.title, 200), 'title is required (up to 200 characters).');
    requireValue(input.detail === undefined || input.detail === null || typeof input.detail === 'string' && input.detail.length <= 1000, 'detail is up to 1000 characters.');
    const key = JSON.stringify([(input.deviceId || input.device).trim(), input.kind]);
    return this.store.exclusive(async () => {
      const known = this.store.data.deviceAlerts || {}, last = known[key], at = this.now(), queued = this.store.data.events;
      // "ok" says something only after a problem.
      if (state === 'ok' ? last?.state !== 'problem' : last?.state === 'problem' && at - last.at < repeatAfter) return { accepted: true, duplicate: true };
      const kept = Object.entries(known).filter(([name]) => name !== key).sort((a, b) => b[1].at - a[1].at).slice(0, maxKept - 1);
      this.store.data.deviceAlerts = Object.fromEntries([[key, { state, at }], ...kept]); this.store.data.events = [...queued];
      try {
        await this.events?.enqueue('device.alert', { device: input.device.trim(), kind: input.kind, state, title: input.title.trim(), ...(input.detail?.trim() ? { detail: input.detail.trim() } : {}) });
        this.store.save();
      } catch (error) { this.store.data.deviceAlerts = known; this.store.data.events = queued; throw error; }
      return { accepted: true, duplicate: false };
    });
  }
}
