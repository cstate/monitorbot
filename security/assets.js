import { newId, nowISO, sha } from './util.js';

// A finding is quiet in three ways. Dismissed: for good. Snoozed with an end: until that moment, also when the problem goes away and comes back.
// Snoozed without an end: until the problem is fixed, so the next time is news again.
const reopen = (finding, now, quiet, note) => {
  Object.assign(finding, quiet ? { state: 'snoozed' } : { state: 'open', snoozed_until: null, state_reason: null, state_by: null });
  finding.events.push({ at: nowISO(now), kind: 'reopened', by: 'scan', note });
  return !quiet;
};
// A fixed finding is found again. Returns whether that is news.
export function foundAgain(finding, now) { const quiet = Date.parse(finding.snoozed_until) > now(); return reopen(finding, now, quiet, quiet ? 'Still snoozed' : null); }
// Opens a finding when its snooze is over. Returns whether it did.
export function wake(finding, now) { return finding.state === 'snoozed' && !!finding.snoozed_until && Date.parse(finding.snoozed_until) <= now() && reopen(finding, now, false, 'Snooze ended'); }

// Findings that are not in a repository: a server, a host on the internet or a supplier. They have the shape of every other finding.
export class Assets {
  constructor(service) { this.s = service; }
  get data() { return this.s.store.main.asset_findings; }
  // The findings of each asset and each finding by its id, so a list of servers or hosts does not read all findings for each row.
  // Only this class adds and removes findings, so add() and forget() keep the index right.
  get index() {
    if (this.indexed?.data !== this.data) {
      this.indexed = { data: this.data, refs: new Map(), ids: new Map() };
      for (const finding of Object.values(this.data)) this.enter(finding);
    }
    return this.indexed;
  }
  enter(finding) {
    const { refs, ids } = this.indexed;
    if (!refs.has(finding.repo_id)) refs.set(finding.repo_id, new Set());
    refs.get(finding.repo_id).add(finding); if (!ids.has(finding.id)) ids.set(finding.id, finding);
  }
  add(finding) { void this.index; this.data[finding.fingerprint] = finding; this.enter(finding); }
  forget(finding) {
    const { refs, ids } = this.index, own = refs.get(finding.repo_id);
    delete this.data[finding.fingerprint]; own?.delete(finding); if (own && !own.size) refs.delete(finding.repo_id);
    if (ids.get(finding.id) === finding) ids.delete(finding.id);
  }
  all(ref) { return ref ? [...this.index.refs.get(ref) || []] : Object.values(this.data); }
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
        this.add(finding); opened.push(finding); continue;
      }
      // An open finding that becomes urgent is news again, such as a backdoor in a package that already had a small bug.
      const worse = (shown.exploited && !known.exploited) || (shown.severity === 'critical' && known.severity !== 'critical');
      Object.assign(known, shown);
      if (known.state === 'fixed') { if (foundAgain(known, this.s.now)) opened.push(known); }
      else if (worse && known.state === 'open') opened.push(known);
    }
    for (const finding of this.all(ref)) if (!seen.has(finding.fingerprint) && rules.includes(finding.rule) && ['open', 'snoozed'].includes(finding.state)) { finding.state = 'fixed'; finding.events.push({ at, kind: 'fixed', by: 'scan', note: null }); fixed.push(finding); }
    this.prune();
    return { opened, fixed, now: [...seen].map(fingerprint => this.data[fingerprint]).filter(Boolean) };
  }
  find(id) { return this.index.ids.get(id) || null; }
  counts(ref) { return this.s.openCounts(this.all(ref)).open; }
  drop(ref) { for (const finding of this.all(ref)) this.forget(finding); }
  prune() { const old = this.s.now() - 90 * 86400000; for (const finding of Object.values(this.data)) if (finding.state === 'fixed' && Date.parse(finding.last_seen) < old) this.forget(finding); }
}
export { newId };
