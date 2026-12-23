import { newId, nowISO, sha } from './util.js';

// Findings that are not in a repository: a server, a host on the internet or a supplier. They have the shape of every other finding.
export class Assets {
  constructor(service) { this.s = service; }
  get data() { return this.s.store.main.asset_findings; }
  all(ref) { return Object.values(this.data).filter(finding => !ref || finding.repo_id === ref); }
  static ref(type, id) { return `${type}:${id}`; }

  // Bring the findings of one asset up to date. entries: [{ rule, key, severity, title, detail, fix, exploited, package, advisories }].
  // rules lists what this check covered: an open finding with one of these rules that is missing now is fixed.
  reconcile({ type, id, name, kind }, rules, entries) {
    const at = nowISO(this.s.now), ref = Assets.ref(type, id), opened = [], fixed = [], seen = new Set();
    for (const entry of entries) {
      const fingerprint = sha(ref, entry.rule, entry.key); seen.add(fingerprint);
      const shown = { key: String(entry.key).slice(0, 200), severity: entry.severity, title: entry.title.slice(0, 200), detail: entry.detail || null, fix: entry.fix || null, exploited: !!entry.exploited, package: entry.package || null, advisories: (entry.advisories || []).slice(0, 50), last_seen: at };
      const known = this.data[fingerprint];
      if (!known) {
        const finding = { id: 'fnd-' + fingerprint.slice(0, 12), repo_id: ref, asset: { type, id, name }, fingerprint, kind, rule: entry.rule, verdict: entry.verdict || 'confirmed', state: 'open', state_reason: null, state_by: null, snoozed_until: null, file: null, first_seen: at, first_scan_id: null, events: [{ at, kind: 'opened', by: 'scan', note: null }], ...shown };
        this.data[fingerprint] = finding; opened.push(finding); continue;
      }
      const worse = shown.exploited && !known.exploited;
      Object.assign(known, shown);
      if (known.state === 'fixed') { known.state = 'open'; known.events.push({ at, kind: 'reopened', by: 'scan', note: null }); opened.push(known); }
      else if (worse && known.state === 'open') opened.push(known);
    }
    for (const finding of this.all(ref)) if (!seen.has(finding.fingerprint) && rules.includes(finding.rule) && ['open', 'snoozed'].includes(finding.state)) { finding.state = 'fixed'; finding.events.push({ at, kind: 'fixed', by: 'scan', note: null }); fixed.push(finding); }
    this.prune();
    return { opened, fixed, now: [...seen].map(fingerprint => this.data[fingerprint]).filter(Boolean) };
  }
  find(id) { return Object.values(this.data).find(finding => finding.id === id) || null; }
  counts(ref) { return this.s.openCounts(this.all(ref)).open; }
  drop(ref) { for (const finding of this.all(ref)) delete this.data[finding.fingerprint]; }
  prune() { const old = this.s.now() - 90 * 86400000; for (const finding of Object.values(this.data)) if (finding.state === 'fixed' && Date.parse(finding.last_seen) < old) delete this.data[finding.fingerprint]; }
}
export { newId };
