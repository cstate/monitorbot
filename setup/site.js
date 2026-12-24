// A status site that exists already, in a folder with git. Monitor reads its systems and its posts, so the apps show them
// and can change them. A post that somebody wrote by hand keeps its file, its date and the settings that Monitor does not know.
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import YAML from 'yaml';
import { simpleGit } from 'simple-git';
import { normalizeRecord } from '../api/records.js';

const known = new Set(['title', 'id', 'affected', 'severity', 'pin', 'summary', 'recordKind', 'automated', 'lastmod', 'section', 'resolved', 'resolvedWhen', 'informational', 'scheduledStart', 'scheduledEnd']);
const configs = ['config.yml', 'config.yaml', 'config.json', 'hugo.yml', 'hugo.yaml', 'hugo.json', 'config.toml', 'hugo.toml', 'config/_default/config.yml', 'config/_default/hugo.yml'];
const maxPosts = 1000, maxBytes = 512 * 1024;
const text = value => typeof value === 'string' ? value : value === null || value === undefined ? '' : String(value);

/** A cState date has often no timezone. Hugo reads that as UTC. */
export function siteDate(value) {
  const raw = text(value).trim().replace(/^(\d{4}-\d\d-\d\d) (\d\d:\d\d)/, '$1T$2').replace(/ ([+-]\d\d:?\d\d|Z)$/, '$1');
  if (!raw) return null;
  const time = Date.parse(/^\d{4}-\d\d-\d\dT[\d:.]+$/.test(raw) ? raw + 'Z' : raw);
  return Number.isFinite(time) ? new Date(time).toISOString() : null;
}
// The table of a Hugo config in TOML that cState needs: title, baseURL and [[params.systems]].
function readToml(source) {
  const out = { params: { systems: [] } }; let place = out;
  for (const line of source.split('\n')) {
    const row = line.trim();
    if (/^\[\[params\.systems\]\]/.test(row)) { place = {}; out.params.systems.push(place); continue; }
    if (/^\[/.test(row)) { place = /^\[params\]/.test(row) ? out.params : {}; continue; }
    const pair = row.match(/^([\w-]+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|'([^']*)')/);
    if (pair) place[pair[1]] = pair[2] ?? pair[3];
  }
  return out;
}
/** What the site says about itself: { file, title, url, systems }. Null when the folder has no cState site. */
export function readSite(folder) {
  for (const name of configs) {
    const file = path.join(folder, name);
    if (!fs.existsSync(file)) continue;
    const source = fs.readFileSync(file, 'utf8');
    let value; try { value = name.endsWith('.toml') ? readToml(source) : YAML.parse(source); } catch { throw new Error(`${name} of this site cannot be read. Check it with Hugo.`); }
    if (!value || typeof value !== 'object') continue;
    const params = value.params || {}, address = text(value.baseURL ?? value.baseurl), systems = [], names = new Set();
    for (const item of Array.isArray(params.systems) ? params.systems : []) {
      const title = text(item?.name).trim().slice(0, 200); if (!title || names.has(title)) continue; names.add(title);
      systems.push({ name: title, category: text(item.category).slice(0, 200) || 'Systems', ...(/^https?:\/\//.test(text(item.link)) ? { link: text(item.link) } : {}) });
    }
    return { file: name, title: text(value.title) || path.basename(folder), url: /^https?:\/\//.test(address) ? address : null, systems };
  }
  return null;
}
/** One post of content/issues as a record, or null when it is no post. */
export function readPost(source, name) {
  const parts = source.replace(/^\uFEFF/, '').match(/^---\r?\n([\s\S]*?)\r?\n---[ \t]*(?:\r?\n|$)([\s\S]*)$/); if (!parts) return null;
  let front; try { front = YAML.parse(parts[1]); } catch { return null; }
  if (!front || typeof front !== 'object' || !text(front.title).trim() || front.draft === true) return null;
  const date = siteDate(front.date); if (!date) return null;
  const base = path.basename(name, '.md').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
  const id = (base.length > 70 ? base.slice(0, 61) + '-' + createHash('sha1').update(name).digest('hex').slice(0, 8) : base) || createHash('sha1').update(name).digest('hex').slice(0, 12);
  const resolvedAt = siteDate(front.resolvedWhen), quiet = front.informational === true, resolved = front.resolved === true || quiet;
  const window = quiet && siteDate(front.scheduledStart) && siteDate(front.scheduledEnd) > siteDate(front.scheduledStart) ? { scheduledStart: siteDate(front.scheduledStart), scheduledEnd: siteDate(front.scheduledEnd) } : {};
  const record = normalizeRecord({ id, recordType: 'incident', kind: Object.keys(window).length ? 'maintenance' : text(front.recordKind).slice(0, 80) || (quiet ? 'announcement' : 'incident'), title: text(front.title).trim().slice(0, 300), date,
    state: resolved ? 'completed' : 'active', severity: ['notice', 'disrupted', 'down'].includes(front.severity) ? front.severity : 'notice', pin: front.pin === true,
    affected: (Array.isArray(front.affected) ? front.affected : front.affected ? [front.affected] : []).map(item => text(item).slice(0, 200)).filter(Boolean).slice(0, 100),
    summary: text(front.summary).slice(0, 2000), body: parts[2].replace(/^\r?\n/, '').trimEnd().slice(0, 100000), ...window,
    ...(resolved && resolvedAt && resolvedAt >= date ? { resolvedAt } : {}) });
  // Without a time of its own the end of an old incident is not known. "Now" would be wrong.
  if (record.resolvedAt && !resolvedAt) record.resolvedAt = null;
  record.updatedAt = siteDate(front.lastmod) || resolvedAt || date;
  record.file = name; record.front = Object.fromEntries(Object.entries(front).filter(([key]) => !known.has(key)));
  return record;
}

const same = record => JSON.stringify(['title', 'date', 'state', 'severity', 'kind', 'pin', 'affected', 'summary', 'scheduledStart', 'scheduledEnd', 'front'].map(key => record[key] ?? null).concat(record.body.trim()));

export class Site {
  constructor({ folder, store, records, components, pull = false, remote = 'origin', branch = 'main', logger = console, now = Date.now, git = directory => simpleGit(directory, { timeout: { block: 60000 } }) }) {
    Object.assign(this, { folder, store, records, components, pull, remote, branch, logger, now, git }); this.seen = ''; this.next = 0; this.nextPull = 0;
  }
  files() {
    const root = path.join(this.folder, 'content', 'issues');
    let names; try { names = fs.readdirSync(root, { withFileTypes: true }); } catch { return []; }
    return names.filter(entry => entry.isFile() && entry.name.endsWith('.md') && !entry.name.startsWith('_') && !entry.name.startsWith('monitorbot-')).map(entry => {
      const file = path.join(root, entry.name), stat = fs.statSync(file); return { name: 'content/issues/' + entry.name, file, stamp: `${stat.mtimeMs}:${stat.size}`, size: stat.size };
    }).filter(entry => entry.size <= maxBytes).sort((a, b) => a.name < b.name ? 1 : -1).slice(0, maxPosts);
  }
  /** Takes in what changed in the folder since the last look. */
  async read() {
    const files = this.files(), config = configs.map(name => { try { const stat = fs.statSync(path.join(this.folder, name)); return `${name}:${stat.mtimeMs}`; } catch { return ''; } }).join('|');
    const seen = config + '\n' + files.map(entry => entry.name + entry.stamp).join('\n'); if (seen === this.seen) return false;
    await this.store.exclusive(async () => {
      const data = this.store.data, old = data.siteFiles || {}, next = {}, records = { ...data.records };
      for (const entry of files) {
        const before = old[entry.name];
        if (before?.stamp === entry.stamp && records[before.id]) { next[entry.name] = before; continue; }
        const record = readPost(fs.readFileSync(entry.file, 'utf8'), entry.name); if (!record) continue;
        const mine = records[record.id]; if (mine && mine.file !== entry.name) continue;
        // The apps ask with the number of the version they know. Only a change by hand gets a new one, not the write of Monitor itself.
        if (mine) { if (same(mine) === same(record)) { next[entry.name] = { id: record.id, stamp: entry.stamp }; continue; } record.revision = mine.revision + 1; }
        records[record.id] = record; next[entry.name] = { id: record.id, stamp: entry.stamp };
      }
      for (const [name, entry] of Object.entries(old)) if (!next[name] && records[entry.id]?.file === name && !fs.existsSync(path.join(this.folder, name))) delete records[entry.id];
      const site = readSite(this.folder), previous = this.store.data;
      this.store.data = { ...data, records, siteFiles: next, ...(site?.systems.length ? { components: site.systems } : {}) };
      try { this.store.save(); } catch (error) { this.store.data = previous; throw error; }
    });
    this.seen = seen; return true;
  }
  async take() {
    const git = this.git(this.folder);
    await git.raw(['fetch', '--quiet', '--no-tags', this.remote, this.branch]);
    await git.raw(['merge', '--ff-only', '--quiet', 'FETCH_HEAD']).catch(() => { /* posts wait for their push, which takes the other changes in */ });
  }
  /** The main loop calls this every second. */
  async tick() {
    if (this.running || this.stopping || this.now() < this.next) return;
    this.running = true;
    try {
      if (this.pull && this.now() >= this.nextPull && !this.store.data.pending) { this.nextPull = this.now() + 120000; await this.store.exclusive(() => this.take()).catch(error => this.logger.error('The status repository did not answer: ' + String(error.message).replace(/(\w:\/\/)[^/@\s'"]+@/g, '$1***@').slice(0, 200))); }
      await this.read();
    } finally { this.next = this.now() + 10000; this.running = false; }
  }
}
