import fs from 'node:fs';
import path from 'node:path';

const maxDeliveries = 10000, warnEvery = 60000;
// A single process owns this directory. Atomic replacement preserves the last valid state.
export class StateStore {
  constructor(directory, { logger = console } = {}) {
    this.logger = logger; this.droppedDeliveries = 0; this.lastDeliveryWarning = -Infinity;
    this.directory = path.resolve(directory);
    fs.mkdirSync(this.directory, { recursive: true, mode: 0o700 });
    if (fs.lstatSync(this.directory).isSymbolicLink()) throw new Error('State directory must not be a symlink.');
    this.file = path.join(this.directory, 'api-state.json');
    if (fs.existsSync(this.file) && fs.lstatSync(this.file).isSymbolicLink()) throw new Error('State file must not be a symlink.');
    this.data = fs.existsSync(this.file) ? JSON.parse(fs.readFileSync(this.file, 'utf8')) :
      { records: {}, deliveries: {}, paused: [], events: [], pending: null };
    this.tail = Promise.resolve();
    this.queued = 0;
  }
  save() {
    const temp = this.file + '.tmp';
    if (fs.existsSync(temp)) throw new Error('Unfinished state write; inspect api-state.json.tmp before restarting.');
    fs.writeFileSync(temp, JSON.stringify(this.data, null, 2), { mode: 0o600, flag: 'wx' });
    fs.renameSync(temp, this.file);
  }
  async exclusive(action) {
    if (this.queued >= 100) throw Object.assign(new Error('Write queue is full.'), { status: 503 });
    this.queued++;
    const task = this.tail.then(action);
    this.tail = task.catch(() => {});
    try { return await task; } finally { this.queued--; }
  }
  pruneDeliveries(now = Date.now()) {
    for (const [key, entry] of Object.entries(this.data.deliveries)) {
      if (entry.expires < now) delete this.data.deliveries[key];
    }
  }
  // A full journal never refuses work. Expired entries go first (pruneDeliveries), then the oldest ones.
  // A webhook run that is still unfinished is dropped last, because dropping it could repeat a started check.
  makeDeliveryRoom(now = Date.now()) {
    const entries = Object.entries(this.data.deliveries), over = entries.length + 1 - maxDeliveries;
    if (over <= 0) return;
    const unfinished = entry => entry.progress && !entry.progress.finished ? 1 : 0;
    const oldest = entries.map(([key, entry], index) => ({ key, entry, index })).sort((a, b) =>
      unfinished(a.entry) - unfinished(b.entry) || a.entry.expires - b.entry.expires || a.index - b.index).slice(0, over);
    for (const { key } of oldest) delete this.data.deliveries[key];
    this.droppedDeliveries += over;
    if (now - this.lastDeliveryWarning >= warnEvery) {
      this.lastDeliveryWarning = now;
      this.logger.warn(`The idempotency journal is full (${maxDeliveries} entries). Dropped ${this.droppedDeliveries} of the oldest to make room. A retry that reuses a dropped key counts as a new request.`);
      this.droppedDeliveries = 0;
    }
  }
}
