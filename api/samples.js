import fs from 'node:fs';
import path from 'node:path';

// Monitor samples are the bulk of the state. Each monitor has its own file with one JSON line per sample.
// A new sample is one short append, so a check never rewrites the history of every monitor.
const fileOf = id => /^[a-z0-9][a-z0-9-]{0,79}$/.test(id) ? id : 'x_' + Buffer.from(id).toString('base64url');
const idOf = name => name.startsWith('x_') ? Buffer.from(name.slice(2), 'base64url').toString() : name;
const spareLines = 1000, cleanEvery = 3600000;

export class SampleFiles {
  constructor(directory, { now = Date.now } = {}) { this.directory = directory; this.now = now; this.known = new Map(); }
  file(id) { return path.join(this.directory, fileOf(id) + '.jsonl'); }

  load() {
    const out = {};
    if (!fs.existsSync(this.directory)) return out;
    if (fs.lstatSync(this.directory).isSymbolicLink()) throw new Error('The samples directory must not be a symlink.');
    for (const entry of fs.readdirSync(this.directory, { withFileTypes: true })) {
      if (!entry.isFile() || !entry.name.endsWith('.jsonl')) continue;
      const id = idOf(entry.name.slice(0, -6)), text = fs.readFileSync(path.join(this.directory, entry.name), 'utf8'), samples = [];
      let broken = text.length > 0 && !text.endsWith('\n');
      // A stop in the middle of an append can leave half a line. That one sample is lost and the rest stays.
      for (const line of text.split('\n')) if (line) { try { samples.push(JSON.parse(line)); } catch { broken = true; } }
      out[id] = samples;
      this.known.set(id, { samples: broken ? null : samples, lines: samples.length, cleanedAt: 0, stale: samples.some(sample => sample.diagnostics) });
    }
    return out;
  }

  // Write what changed since the last save. An unchanged monitor costs one comparison.
  save(all = {}) {
    const now = this.now();
    for (const [id, samples] of Object.entries(all)) {
      const known = this.known.get(id);
      if (known?.samples === samples) continue;
      const added = known?.samples ? this.added(known.samples, samples) : null;
      // Dropped samples and dropped diagnostics leave the file here, so it stays small and keeps the diagnostics limit.
      if (!added || known.lines + added.length > samples.length * 1.5 + spareLines || known.stale && now - known.cleanedAt > cleanEvery) { this.rewrite(id, samples); continue; }
      try { if (added.length) fs.appendFileSync(this.file(id), added.map(sample => JSON.stringify(sample) + '\n').join(''), { mode: 0o600 }); }
      catch (error) { known.samples = null; throw error; }
      Object.assign(known, { samples, lines: known.lines + added.length, stale: known.stale || added.some(sample => sample.diagnostics) });
    }
    for (const id of [...this.known.keys()]) if (!Object.hasOwn(all, id)) { fs.rmSync(this.file(id), { force: true }); this.known.delete(id); }
  }
  // The samples at the end that the file does not have yet. Null when the change is more than an append, such as an import.
  added(before, after) {
    if (!before.length) return after;
    // A check can replace the last sample with a copy that has no diagnostics. The one before it shows the place then.
    let at = after.lastIndexOf(before.at(-1));
    if (at < 0 && before.length > 1) { at = after.lastIndexOf(before.at(-2)); if (at >= 0) at++; }
    return at < 0 || at >= before.length ? null : after.slice(at + 1);
  }
  rewrite(id, samples) {
    fs.mkdirSync(this.directory, { recursive: true, mode: 0o700 });
    const temp = this.file(id) + '.tmp';
    fs.rmSync(temp, { force: true });
    fs.writeFileSync(temp, samples.map(sample => JSON.stringify(sample) + '\n').join(''), { mode: 0o600, flag: 'wx' });
    fs.renameSync(temp, this.file(id));
    this.known.set(id, { samples, lines: samples.length, cleanedAt: this.now(), stale: samples.some(sample => sample.diagnostics) });
  }
}
