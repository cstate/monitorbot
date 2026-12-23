import fs from 'node:fs';
import path from 'node:path';
import { SampleFiles } from './samples.js';

const maxDeliveries = 10000, warnEvery = 60000;
// A single process owns this directory. Atomic replacement preserves the last valid state.
export class StateStore {
  // inlineSamples keeps the check history inside api-state.json. A CI job that stores only this file between runs needs that.
  constructor(directory, { logger = console, inlineSamples = false } = {}) {
    this.logger = logger; this.droppedDeliveries = 0; this.lastDeliveryWarning = -Infinity;
    this.directory = path.resolve(directory);
    fs.mkdirSync(this.directory, { recursive: true, mode: 0o700 });
    if (fs.lstatSync(this.directory).isSymbolicLink()) throw new Error('State directory must not be a symlink.');
    this.file = path.join(this.directory, 'api-state.json');
    if (fs.existsSync(this.file) && fs.lstatSync(this.file).isSymbolicLink()) throw new Error('State file must not be a symlink.');
    this.data = this.read();
    const samples = path.join(this.directory, 'samples');
    if (!inlineSamples || fs.existsSync(samples)) {
      this.sampleFiles = new SampleFiles(samples);
      // Older versions kept the samples in api-state.json. The next save moves them.
      const stored = this.sampleFiles.load();
      this.moving = !!this.data.samples;
      this.data.samples = { ...this.data.samples, ...stored };
    }
    this.tail = Promise.resolve();
    this.queued = 0;
  }
  // A hard stop during a write leaves api-state.json.tmp. api-state.json is then still the last complete state,
  // because only a finished file replaces it. The next save removes the unfinished file. Reading changes nothing on disk.
  read() {
    const temp = this.file + '.tmp', left = fs.lstatSync(temp, { throwIfNoEntry: false });
    if (left) this.logger.warn('The last state write did not finish. MonitorBot continues with the last complete state.');
    if (fs.existsSync(this.file)) return JSON.parse(fs.readFileSync(this.file, 'utf8'));
    // The very first write was cut off just before it got its name. Use it when it is complete.
    if (left?.isFile()) try { return JSON.parse(fs.readFileSync(temp, 'utf8')); } catch { /* not complete */ }
    return { records: {}, deliveries: {}, paused: [], events: [], pending: null };
  }
  save() {
    const temp = this.file + '.tmp', { samples, ...rest } = this.data;
    const text = JSON.stringify(this.sampleFiles ? rest : this.data);
    // The first save after an update moves the history out of api-state.json. It must be safe before the old copy goes.
    if (this.moving) { this.sampleFiles.save(samples); this.moving = false; }
    // Nothing new is the common case: a healthy check changes only its own sample file.
    if (text !== this.written) {
      fs.rmSync(temp, { force: true });
      try {
        const handle = fs.openSync(temp, 'wx', 0o600);
        try { fs.writeFileSync(handle, text); fs.fsyncSync(handle); } finally { fs.closeSync(handle); }
        fs.renameSync(temp, this.file);
      } catch (error) { fs.rmSync(temp, { force: true }); throw error; }
      this.written = text;
    }
    this.sampleFiles?.save(samples);
  }
  // For a check that added only a sample. It does not write the rest of the state, which did not change.
  saveSamples() {
    if (!this.sampleFiles || this.moving) return this.save();
    this.sampleFiles.save(this.data.samples);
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
