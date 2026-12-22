import { compareVersions, isPrerelease, mapLimit, need, nowISO, severityRank, sha } from './util.js';

const DAY = 86400000, HOUR = 3600000;
export const autopilotDefaults = { enabled: false, level: 'minor', wait_days: 7, deliver: 'push', monitors: [] };
const parts = version => String(version).replace(/^v/, '').split(/[.+-]/).map(Number);
// In 0.x every minor release may break, so it counts as a major one.
export function step(from, to) { const a = parts(from), b = parts(to); if (a[0] !== b[0]) return 'major'; if (a[1] !== b[1]) return a[0] === 0 ? 'major' : 'minor'; return 'patch'; }
const rank = { patch: 0, minor: 1, major: 2 };

// Keeps packages current without a person. A fix for a known bug goes now; an ordinary release waits, because bad releases are found in days.
export class Autopilot {
  constructor(service) { this.s = service; this.busy = new Set(); this.lastTick = 0; }
  settings(repo) { return { ...autopilotDefaults, ...repo.autopilot }; }
  parse(value, current) {
    const next = { ...autopilotDefaults, ...current }; if (value === undefined) return next;
    need(value && typeof value === 'object' && !Array.isArray(value), 'autopilot must be an object.');
    for (const key of Object.keys(value)) need(Object.hasOwn(autopilotDefaults, key), `autopilot has no field ${key}.`);
    if ('enabled' in value) { need(typeof value.enabled === 'boolean', 'autopilot.enabled must be true or false.'); next.enabled = value.enabled; }
    if ('level' in value) { need(Object.hasOwn(rank, value.level), 'autopilot.level must be patch, minor or major.'); next.level = value.level; }
    if ('wait_days' in value) { need(Number.isInteger(value.wait_days) && value.wait_days >= 1 && value.wait_days <= 60, 'autopilot.wait_days is 1 to 60.'); next.wait_days = value.wait_days; }
    if ('deliver' in value) { need(['push', 'pr', 'patch'].includes(value.deliver), 'autopilot.deliver must be push, pr or patch.'); next.deliver = value.deliver; }
    if ('monitors' in value) { const ids = new Set((this.s.runtime?.monitors || []).map(monitor => monitor.id)); need(Array.isArray(value.monitors) && value.monitors.length <= 50 && value.monitors.every(id => typeof id === 'string' && (!this.s.runtime || ids.has(id))), 'autopilot.monitors lists monitor ids.'); next.monitors = value.monitors; }
    return next;
  }

  // What npm says about one version. Three things often change when an attacker publishes: an install script, the publisher, the provenance.
  async record(name, version) {
    const cache = this.s.store.os, key = `npm:${name}@${version}`; if (cache.get(key)) return cache.get(key);
    const response = await this.s.fetchImpl(`https://registry.npmjs.org/${name.replace('/', '%2f')}/${encodeURIComponent(version)}`, { signal: AbortSignal.timeout(15000), headers: { Accept: 'application/json' } }); if (!response.ok) throw new Error(`npm answered ${response.status}`);
    const data = await response.json(), scripts = data.scripts || {}, value = { at: this.s.now(), script: !!(data.hasInstallScript || scripts.preinstall || scripts.install || scripts.postinstall), publisher: data._npmUser?.name || null, maintainers: (data.maintainers || []).map(entry => entry.name).slice(0, 30), provenance: !!data.dist?.attestations }; cache.set(key, value); return value;
  }
  async signs(ecosystem, name, from, to) {
    if (ecosystem !== 'npm') return [];
    try {
      const [before, after] = await Promise.all([this.record(name, from), this.record(name, to)]), out = [];
      if (after.script && !before.script) out.push('New install script'); if (before.provenance && !after.provenance) out.push('Lost its provenance record');
      if (!after.provenance && before.publisher && after.publisher && before.publisher !== after.publisher && !before.maintainers?.includes(after.publisher)) out.push(`New publisher: ${after.publisher}`);
      return out;
    } catch { return ['npm did not answer, so the release could not be checked']; }
  }

  async refresh(repoId) {
    const repo = this.s.store.main.repos[repoId]; if (!repo || this.busy.has(repoId)) return; this.busy.add(repoId);
    try {
      const data = this.s.store.repo(repoId), { level, wait_days } = this.settings(repo), now = this.s.now(), rows = new Map(), key = (ecosystem, name, file) => `${ecosystem} ${name} ${file}`;
      for (const finding of Object.values(data.findings)) {
        if (finding.kind !== 'advisory' || finding.state !== 'open' || !finding.component) continue;
        const { ecosystem, name, version, fixed_version, direct } = finding.component, advisory = this.s.store.main.advisories[finding.advisory_id] || {}, id = key(ecosystem, name, finding.file), row = rows.get(id) || { package: name, ecosystem, file: finding.file, direct: !!direct, from: version, to: null, reason: 'advisory', removes: [], severity: 'info', ready_at: null };
        row.removes.push(finding.advisory_id); if (severityRank[finding.severity] < severityRank[row.severity]) row.severity = finding.severity;
        if (advisory.malicious) row.reason = 'malicious'; else if (advisory.kev && row.reason !== 'malicious') row.reason = 'exploited';
        if (fixed_version && (!row.to || compareVersions(fixed_version, row.to) > 0)) row.to = fixed_version; rows.set(id, row);
      }
      for (const update of data.updates?.rows || []) {
        const component = data.components.find(entry => entry.direct && entry.name === update.package && entry.ecosystem === update.ecosystem && entry.version === update.current), id = key(update.ecosystem, update.package, component?.manifest_path); if (!component || rows.has(id)) continue;
        const releases = (this.s.store.main.versions[update.ecosystem + '\u0000' + update.package]?.releases || []).filter(entry => !isPrerelease(entry.version) && compareVersions(entry.version, update.current) > 0 && rank[step(update.current, entry.version)] <= rank[level]).sort((a, b) => compareVersions(a.version, b.version)); if (!releases.length) continue;
        const old = releases.filter(entry => entry.published_at && now - Date.parse(entry.published_at) >= wait_days * DAY).at(-1), next = releases.filter(entry => entry.published_at).at(-1), pick = old || next; if (!pick) continue;
        rows.set(id, { package: update.package, ecosystem: update.ecosystem, file: component.manifest_path, direct: true, from: update.current, to: pick.version, reason: 'normal', removes: [], severity: 'info', ready_at: old ? null : new Date(Date.parse(pick.published_at) + wait_days * DAY).toISOString(), published_at: pick.published_at });
      }
      const list = [...rows.values()];
      await mapLimit(list, 6, async row => { row.signs = row.to && !row.ready_at ? await this.signs(row.ecosystem, row.package, row.from, row.to) : []; });
      data.autopilot = { at: now, rows: list }; this.s.store.touch(repoId); this.act(repo); this.s.store.save();
    } finally { this.busy.delete(repoId); }
  }
  shape(repo, row) {
    const { signs = [], severity, published_at, ...rest } = row, working = this.s.responses.open().some(entry => entry.signal.repo_id === repo.id && entry.signal.packages?.some(item => item.name === row.package && item.to === row.to)), approved = this.s.store.repo(repo.id).cleared?.includes(`${row.package}@${row.to}`);
    const state = working ? 'running' : !row.to ? 'held' : row.ready_at && Date.parse(row.ready_at) > this.s.now() ? 'waiting' : signs.length && !approved ? 'held' : 'ready', days = published_at ? Math.floor((this.s.now() - Date.parse(published_at)) / DAY) : null;
    const note = working ? 'A response is working on it' : !row.to ? 'No fixed version yet' : state === 'waiting' ? `Waits ${this.settings(repo).wait_days} days: released ${days === 0 ? 'today' : days === 1 ? 'yesterday' : days + ' days ago'}` : state === 'held' ? 'Look at it first' : { exploited: 'Attackers use this bug', malicious: 'The installed version is malicious', advisory: `Fixes ${row.removes.length} known bug${row.removes.length > 1 ? 's' : ''}`, normal: 'Ready' }[row.reason];
    return { repo_id: repo.id, repo_name: repo.name, ...rest, kind: row.to ? step(row.from, row.to) : null, state, note, signs };
  }
  list(repoId) {
    const repos = repoId ? [this.s.repo(repoId)] : Object.values(this.s.store.main.repos), reasons = ['malicious', 'exploited', 'advisory', 'normal'], states = ['held', 'ready', 'running', 'waiting'];
    return { updates: repos.flatMap(repo => (this.s.store.repo(repo.id).autopilot?.rows || []).map(row => this.shape(repo, row))).sort((a, b) => reasons.indexOf(a.reason) - reasons.indexOf(b.reason) || states.indexOf(a.state) - states.indexOf(b.state) || a.package.localeCompare(b.package)) };
  }
  counts() { const out = { ready: 0, waiting: 0, held: 0 }; for (const row of this.list().updates) if (row.state in out) out[row.state]++; return out; }
  packages(rows) { return rows.map(row => ({ ecosystem: row.ecosystem, name: row.package, from: row.from, to: row.to, file: row.file, direct: row.direct })); }

  // One signal for everything that is ready, so a repository gets one commit and one round of checks.
  act(repo) {
    const settings = this.settings(repo); if (!settings.enabled) return;
    const ready = (this.s.store.repo(repo.id).autopilot?.rows || []).map(row => this.shape(repo, row)).filter(row => row.state === 'ready' && (row.reason !== 'normal' || rank[row.kind] <= rank[settings.level])).slice(0, 40); if (!ready.length) return;
    // An ordinary update can wait for the open one; two at once would touch the same lockfile.
    if (this.s.responses.open().some(entry => entry.signal.repo_id === repo.id && entry.signal.packages)) return;
    const packages = this.packages(ready), names = packages.slice(0, 3).map(item => item.name).join(', '), urgent = ready.some(row => ['exploited', 'malicious'].includes(row.reason));
    this.s.responses.signal({ kind: 'update', key: `update:${repo.id}:${sha(...packages.map(item => `${item.name}@${item.to}`).sort()).slice(0, 16)}`, severity: urgent ? 'critical' : 'info', exploited: urgent, repo_id: repo.id, deliver: settings.deliver, packages,
      title: `${packages.length} update${packages.length > 1 ? 's' : ''} ready in ${repo.name}`, action: `Update ${names}${packages.length > 3 ? ` and ${packages.length - 3} more` : ''} in ${repo.name}` });
  }
  // A person picks updates. That also clears a held one.
  run(repoId, input, principal) {
    this.s.assertWritable(); const repo = this.s.repo(repoId), all = this.list(repoId).updates; let rows;
    if (input.packages === undefined) rows = all.filter(row => row.state === 'ready');
    else { need(Array.isArray(input.packages) && input.packages.length && input.packages.length <= 100 && input.packages.every(name => typeof name === 'string'), 'packages lists package names.'); rows = all.filter(row => input.packages.includes(row.package) && row.to && row.state !== 'running'); }
    need(rows.length, 'There is nothing to update.', 409);
    const data = this.s.store.repo(repoId); data.cleared = [...new Set([...(data.cleared || []), ...rows.filter(row => row.signs.length).map(row => `${row.package}@${row.to}`)])].slice(-500); this.s.store.touch(repoId);
    const packages = this.packages(rows), response = this.s.responses.begin({ key: `update:${repoId}:${sha(...packages.map(item => `${item.name}@${item.to}`)).slice(0, 16)}`, title: `Update ${packages.slice(0, 3).map(item => item.name).join(', ')}${packages.length > 3 ? ` and ${packages.length - 3} more` : ''} in ${repo.name}`, rule: null, by: this.s.who(principal), principal,
      signal: { kind: 'update', severity: 'info', exploited: false, title: `${packages.length} update${packages.length > 1 ? 's' : ''} in ${repo.name}`, detail: null, repo_id: repoId, server_id: null, host: null, supplier: null, finding_ids: [], packages }, steps: [this.s.responses.parseStep({ action: 'update', deliver: this.settings(repo).deliver })] });
    return this.s.responses.summary(response);
  }
  tick(now) { if (now - this.lastTick < HOUR) return; this.lastTick = now; for (const id of Object.keys(this.s.store.main.repos)) this.refresh(id).catch(error => this.s.logger.error('Update check failed: ' + error.message)); }
}
export { nowISO };
