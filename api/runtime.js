import { ApiError, requireValue } from './errors.js';

export class MonitorRuntime {
  constructor({ config, checks, store, events }) {
    Object.assign(this, { config, checks, store, events });
    this.running = false;
    this.lastRun = null;
    this.monitors = [];
    for (const [type, group, key] of [['http', 'httpMonitor', 'urls'], ['ssl', 'sslMonitor', 'sites'],
      ['dns', 'dnsMonitor', 'sites'], ['port', 'portMonitor', 'sites'], ['ping', 'pingMonitor', 'sites']]) {
      (config[group]?.[key] || []).forEach((site, index) => {
        const id = site.id || `${type}-${index + 1}`;
        requireValue(typeof id === 'string' && /^[a-z0-9][a-z0-9-]{0,79}$/.test(id) && !this.monitors.some(m => m.id === id), 'Monitor ids must be unique slugs.');
        this.monitors.push({ id, type, site: { ...site, id } });
      });
    }
  }
  list() { return this.monitors.map(({ id, type, site }) => ({ id, type, name: site.name, paused: this.store.data.paused.includes(id) })); }
  async pause(id, paused) {
    requireValue(this.monitors.some(m => m.id === id), 'Monitor not found.', 404);
    return this.store.exclusive(() => {
      const previous = this.store.data.paused;
      this.store.data.paused = previous.filter(value => value !== id);
      if (paused) this.store.data.paused.push(id);
      try { this.store.save(); }
      catch (error) { this.store.data.paused = previous; throw error; }
      return { id, paused };
    });
  }
  async run(id, lifecycle = {}) {
    if (this.running) throw new ApiError(409, 'A monitor run is already in progress.');
    const ids = Array.isArray(id) ? id : id ? [id] : this.monitors.map(m => m.id);
    requireValue(ids.every(value => this.monitors.some(m => m.id === value)), 'Monitor not found.', 404);
    // Hold one reservation for the entire webhook batch, including its journal
    // checkpoints. A busy rejection happens before beforeStart can reserve it.
    this.running = true;
    const result = { startedAt: new Date().toISOString(), checked: [], failed: [], skipped: [] };
    try {
      await lifecycle.beforeStart?.();
      for (const id of [...new Set(ids)]) {
        const monitor = this.monitors.find(m => m.id === id);
        await lifecycle.beforeEach?.(id);
        const entry = { id, checked: [], failed: [], skipped: [] };
        if (this.store.data.paused.includes(id)) { result.skipped.push(id); entry.skipped.push(id); }
        else {
          try { await this.checks[monitor.type](monitor.site); result.checked.push(id); entry.checked.push(id); }
          catch (error) {
            result.failed.push(id); entry.failed.push(id);
            console.error(`[${id}] Monitor execution/publication failed: ${error.message}`);
          }
        }
        await lifecycle.afterEach?.(entry);
      }
      result.finishedAt = new Date().toISOString();
      this.lastRun = result;
      await this.store.exclusive(async () => {
        const previous = this.store.data.events;
        this.store.data.events = [...previous];
        try { await this.events?.enqueue('monitor.run.completed', result); this.store.save(); }
        catch (error) { this.store.data.events = previous; throw error; }
      });
      return result;
    } finally { this.running = false; }
  }
}
