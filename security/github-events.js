import { fullNamePattern } from './github.js';
import { need, nowISO } from './util.js';

// Events that cState Cloud relays from the GitHub App, and the list of repositories the App can see.
// Cloud checks GitHub's own signature. MonitorBot checks Cloud's signature and an admin token (api/server.js) before it gets here.

const DELIVERY = /^[\w.:-]{1,100}$/;
const SHA = /^[0-9a-f]{40}$/;
const EVENTS = new Set(['push', 'pull_request', 'installation', 'installation_repositories']);
const PR_ACTIONS = new Set(['opened', 'reopened', 'synchronize', 'ready_for_review']);
const MAX_DELIVERIES = 1000, DELIVERY_TTL = 7 * 86400000;
const clean = (text, max) => String(text ?? '').replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max);
const same = (a, b) => String(a).toLowerCase() === String(b).toLowerCase();
const listed = items => (Array.isArray(items) ? items : []).filter(item => fullNamePattern.test(item?.full_name || '')).slice(0, 5000)
  .map(item => ({ full_name: item.full_name, default_branch: item.default_branch ? clean(item.default_branch, 100) : null, private: item.private == null ? null : !!item.private }));

export class GitHubEvents {
  constructor(service) { this.s = service; }
  get state() { return this.s.store.main.github; }

  linkedRepo(installationId, fullName) {
    return Object.values(this.s.store.main.repos).find(repo => repo.github && repo.github.installation_id === Number(installationId) && same(repo.github.full_name, fullName)) || null;
  }
  knownBranch(installationId, fullName) {
    return this.state.installations[installationId]?.repositories.find(repo => same(repo.full_name, fullName))?.default_branch || null;
  }

  // One relayed event. Answers { status: 'queued' | 'ignored' | 'duplicate' }. A delivery id is handled once.
  async receive(payload, headerDelivery) {
    need(payload && typeof payload === 'object' && !Array.isArray(payload), 'Expected a JSON object.');
    const delivery = payload.delivery ?? headerDelivery;
    need(typeof delivery === 'string' && DELIVERY.test(delivery), 'delivery must be 1 to 100 letters, digits, dots, colons, dashes or underscores.');
    need(headerDelivery === undefined || headerDelivery === delivery, 'The delivery id does not match X-GitHub-Delivery.');
    need(EVENTS.has(payload.event), `event must be ${[...EVENTS].join(', ')}.`);
    need(Number.isInteger(payload.installation_id) && payload.installation_id > 0, 'installation_id must be a whole number.');
    return this.s.store.exclusive(async () => {
      const state = this.state;
      if (state.deliveries[delivery]) return { status: 'duplicate' };
      const result = await this.dispatch(payload);
      state.deliveries[delivery] = { at: nowISO(this.s.now), event: payload.event, action: payload.action ?? null, status: result.status, reason: result.reason ?? null };
      this.prune();
      this.s.store.save();
      return { status: result.status };
    });
  }
  prune() {
    const deliveries = this.state.deliveries, cutoff = this.s.now() - DELIVERY_TTL;
    for (const [id, entry] of Object.entries(deliveries)) if (Date.parse(entry.at) < cutoff) delete deliveries[id];
    const over = Object.keys(deliveries).length - MAX_DELIVERIES;
    if (over > 0) for (const [id] of Object.entries(deliveries).sort((a, b) => a[1].at.localeCompare(b[1].at)).slice(0, over)) delete deliveries[id];
  }

  async dispatch(payload) {
    const ignored = reason => ({ status: 'ignored', reason }), queued = () => ({ status: 'queued' });
    const { event, action, installation_id: installation } = payload;

    if (event === 'installation' || event === 'installation_repositories') {
      const installations = this.state.installations, at = nowISO(this.s.now);
      if (event === 'installation') {
        if (action === 'deleted') { delete installations[installation]; return queued(); }
        if (action !== 'created') return ignored('installation action');
        installations[installation] = { id: installation, account: installations[installation]?.account ?? null, repositories: listed(payload.repositories_added), updated_at: at };
        return queued();
      }
      if (!['added', 'removed'].includes(action)) return ignored('installation_repositories action');
      const entry = installations[installation] ||= { id: installation, account: null, repositories: [], updated_at: at };
      const gone = new Set(listed(payload.repositories_removed).map(repo => repo.full_name.toLowerCase()));
      entry.repositories = entry.repositories.filter(repo => !gone.has(repo.full_name.toLowerCase()));
      for (const repo of listed(payload.repositories_added)) if (!entry.repositories.some(known => same(known.full_name, repo.full_name))) entry.repositories.push(repo);
      entry.updated_at = at;
      return queued();
    }

    // push and pull_request belong to one linked repository
    const fullName = payload.repository?.full_name;
    if (!fullNamePattern.test(fullName || '')) return ignored('no repository');
    if (this.s.planState() !== 'active') return ignored('plan');
    const repo = this.linkedRepo(installation, fullName);
    if (!repo) return ignored('repository not linked');

    if (event === 'push') {
      if (payload.ref !== `refs/heads/${repo.default_branch}`) return ignored('not the tracked branch');
      if (!SHA.test(payload.after || '') || /^0+$/.test(payload.after)) return ignored('no commit');
      if (payload.after === repo.last_commit) return ignored('already scanned');
      await this.s.start(repo.id, repo.last_commit ? 'incremental' : 'full');
      return queued();
    }

    // pull_request
    if (!PR_ACTIONS.has(action)) return ignored('pull request action');
    const pr = payload.pull_request;
    if (!pr || typeof pr !== 'object') return ignored('no pull request');
    if (pr.draft) return ignored('draft');
    if (!repo.pr_check?.enabled) return ignored('pull request checks are off');
    // A fork can carry code written to leak secrets, so only branches of the repository itself are checked.
    if (!pr.head?.repo_full_name || !same(pr.head.repo_full_name, fullName)) return ignored('fork');
    if (!Number.isInteger(pr.number) || pr.number < 1 || !SHA.test(pr.head?.sha || '') || typeof pr.base?.ref !== 'string' || (pr.base.sha != null && !SHA.test(pr.base.sha))) return ignored('incomplete pull request');
    this.s.startPr(repo, { number: pr.number, title: clean(pr.title, 200), head_sha: pr.head.sha, head_ref: clean(pr.head.ref, 200), base_ref: clean(pr.base.ref, 200), base_sha: pr.base.sha || null });
    return queued();
  }

  // The list for the console and the apps. cState Cloud knows best, so a reply from Cloud replaces the stored list.
  async repositories({ refresh = true } = {}) {
    const state = this.state; let source = 'stored', warning = null;
    if (this.s.github.configured && refresh) {
      try {
        const list = await this.s.github.repositories(), at = nowISO(this.s.now);
        state.installations = Object.fromEntries(list.map(item => [item.id, { ...item, updated_at: at }]));
        state.synced_at = at; this.s.store.save(); source = 'cloud';
      } catch (error) { warning = error.message; }
    }
    const linked = new Map(Object.values(this.s.store.main.repos).filter(repo => repo.github).map(repo => [`${repo.github.installation_id}|${repo.github.full_name.toLowerCase()}`, repo.id]));
    return { configured: this.s.github.configured, source, synced_at: state.synced_at, ...(warning ? { warning } : {}),
      installations: Object.values(state.installations).map(item => ({ id: item.id, account: item.account ?? null,
        repositories: item.repositories.map(repo => ({ ...repo, linked: linked.get(`${item.id}|${repo.full_name.toLowerCase()}`) ?? null })) })) };
  }
}
