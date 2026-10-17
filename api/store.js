import fs from 'node:fs';
import path from 'node:path';

// A single process owns this directory. Atomic replacement preserves the last valid state.
export class StateStore {
  constructor(directory) {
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
  assertDeliveryCapacity() {
    if (Object.keys(this.data.deliveries).length >= 10000) {
      throw Object.assign(new Error('Idempotency capacity reached; retry after older entries expire.'), { status: 503 });
    }
  }
}
