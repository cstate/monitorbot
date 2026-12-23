import fs from 'node:fs';
import path from 'node:path';

const emptyMain = () => ({
  repos: {}, providers: {}, usage: [], advisories: {}, versions: {}, kev: { at: 0, ids: [] }, watch: { last_at: null, remote_at: {}, digest_at: null },
  // The repositories the GitHub App can see (from cState Cloud and from relayed events), and the recent event deliveries.
  github: { installations: {}, synced_at: null, deliveries: {} },
  settings: {
    budgets: { scan_cents: 200, repo_month_cents: 2000, workspace_month_cents: 10000 },
    alerts: { critical_push: true, secret_push: true, page_oncall: false, scan_failed_inbox: true, digest: 'weekly' },
    watch_minutes: 5, full_scan: 'weekly', prices: {},
    // learning: every step asks first. Seven days after the first runner or connection it changes to auto.
    autonomy: { mode: 'learning', acts_from: null },
  },
  // Rules are null until the first start writes the built-in ones. handled remembers which signal had a response, and when.
  rules: null, handled: {}, jobs: {}, runners: {}, connections: {}, domains: {}, suppliers: {}, hidden_suppliers: [], news: [], feeds: {}, asset_findings: {}, log: [],
  // The Threats tab (security/guide.js): answers, ticks, accepted risks, devices, decoys and breaks. gone holds hosts that left DNS. self is the address of this MonitorBot as others see it.
  threats: { answers: {}, steps: {}, accepted: {}, hidden: {}, gone: {}, devices: [], decoys: [], breaks: [], backup: null, self: null },
});
const emptyRepo = () => ({ findings: {}, components: [], scans: [], inventory: { hashes: {}, structure: null }, events: [] });

function writeAtomic(file, value) {
  const temp = file + '.tmp';
  fs.writeFileSync(temp, JSON.stringify(value), { mode: 0o600 });
  fs.renameSync(temp, file);
}
function readJson(file, fallback) {
  if (!fs.existsSync(file)) return fallback;
  if (fs.lstatSync(file).isSymbolicLink()) throw new Error('Security state files must not be symlinks.');
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

// One JSON file for each record of a kind, for records that change often or are large. All of them are in memory.
export class Collection {
  constructor(directory) {
    this.directory = directory; this.items = new Map(); this.dirty = new Set();
    fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
    for (const name of fs.readdirSync(directory)) if (name.endsWith('.json')) this.items.set(name.slice(0, -5), readJson(path.join(directory, name), {}));
  }
  get(id) { return this.items.get(id) || null; }
  all() { return [...this.items.values()]; }
  get size() { return this.items.size; }
  put(id, value) {
    if (!/^[a-z0-9_][a-z0-9_.-]{0,253}$/.test(id) || id.includes('..')) throw new Error('Unsafe record id.');
    this.items.set(id, value); this.dirty.add(id); return value;
  }
  touch(id) { this.dirty.add(id); }
  delete(id) { this.items.delete(id); this.dirty.delete(id); if (/^[a-z0-9_][a-z0-9_.-]{0,253}$/.test(id)) fs.rmSync(path.join(this.directory, id + '.json'), { force: true }); }
  save() { for (const id of this.dirty) if (this.items.has(id)) writeAtomic(path.join(this.directory, id + '.json'), this.items.get(id)); this.dirty.clear(); }
}

// A lookup cache in one file. Losing it costs time, not data.
class Cache extends Map {
  constructor(file) { super(); this.file = file; this.dirty = false; try { for (const [key, value] of Object.entries(readJson(file, {}))) super.set(key, value); } catch { /* start empty */ } }
  set(key, value) { this.dirty = true; return super.set(key, value); }
  save() {
    if (!this.dirty) return;
    if (this.size > 30000) for (const key of [...this.keys()].slice(0, this.size - 25000)) this.delete(key);
    writeAtomic(this.file, Object.fromEntries(this)); this.dirty = false;
  }
}

// Plain JSON files with atomic replacement. One MonitorBot process owns the directory.
// security.json holds repositories, providers, settings and caches. Each repository has its own file for
// findings, components and scans, so a large repository does not slow the others.
export class SecurityStore {
  constructor(directory) {
    this.directory = path.resolve(directory);
    fs.mkdirSync(path.join(this.directory, 'repos'), { recursive: true, mode: 0o700 });
    fs.mkdirSync(path.join(this.directory, 'checkouts'), { recursive: true, mode: 0o700 });
    this.file = path.join(this.directory, 'security.json');
    const saved = readJson(this.file, null);
    const base = emptyMain();
    this.main = saved ? { ...base, ...saved, settings: { ...base.settings, ...saved.settings, budgets: { ...base.settings.budgets, ...saved.settings?.budgets }, alerts: { ...base.settings.alerts, ...saved.settings?.alerts }, autonomy: { ...base.settings.autonomy, ...saved.settings?.autonomy } },
      watch: { ...base.watch, ...saved.watch }, github: { ...base.github, ...saved.github }, threats: { ...base.threats, ...saved.threats } } : base;
    for (const kind of ['responses', 'servers', 'hosts', 'tests']) this[kind] = new Collection(path.join(this.directory, kind));
    this.os = new Cache(path.join(this.directory, 'os-advisories.json'));
    this.repoCache = new Map();
    this.dirty = new Set();
    this.tail = Promise.resolve();
  }
  repoFile(id) { return path.join(this.directory, 'repos', id + '.json'); }
  checkout(id) { return path.join(this.directory, 'checkouts', id); }
  // Pull request checks keep their own folders. Repository ids hold no dots, so these names never clash with a checkout.
  prObjects(id) { return path.join(this.directory, 'checkouts', id + '.pr'); }
  prFiles(id, side) { return path.join(this.directory, 'checkouts', `${id}.pr-${side}`); }
  repo(id) {
    if (!this.repoCache.has(id)) this.repoCache.set(id, { ...emptyRepo(), ...readJson(this.repoFile(id), {}) });
    return this.repoCache.get(id);
  }
  touch(id) { this.dirty.add(id); }
  save() {
    writeAtomic(this.file, this.main);
    for (const id of this.dirty) if (this.repoCache.has(id) && this.main.repos[id]) writeAtomic(this.repoFile(id), this.repoCache.get(id));
    this.dirty.clear();
    for (const kind of ['responses', 'servers', 'hosts', 'tests']) this[kind].save();
    this.os?.save();
  }
  dropRepo(id) {
    this.repoCache.delete(id); this.dirty.delete(id);
    fs.rmSync(this.repoFile(id), { force: true });
    fs.rmSync(this.checkout(id), { recursive: true, force: true });
    for (const folder of [this.prObjects(id), this.prFiles(id, 'head'), this.prFiles(id, 'base')]) fs.rmSync(folder, { recursive: true, force: true });
  }
  // Serialize writes that must read, change and save together.
  exclusive(action) {
    const task = this.tail.then(action);
    this.tail = task.catch(() => {});
    return task;
  }
}
