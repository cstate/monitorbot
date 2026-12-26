import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { need, newId, nowISO } from './util.js';

export const LEASE = 90000;
const hash = value => createHash('sha256').update(String(value)).digest('hex');
const same = (a, b) => a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));
const text = (value, max) => typeof value === 'string' ? value.replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, max) : '';
const list = (value, max) => (Array.isArray(value) ? value : []).slice(0, max).filter(item => item && typeof item === 'object');
const word = /^[a-z0-9][a-z0-9_.-]{0,60}$/i;

// github.com/acme/api for every way to write that address.
export function address(url) {
  const value = String(url || '').trim();
  const ssh = value.match(/^(?:ssh:\/\/)?(?:[\w.-]+@)?([\w.-]+\.[a-z]{2,})(?::\d+)?[:/](.+)$/i), web = value.match(/^https?:\/\/(?:[^@/]*@)?([\w.-]+)(?::\d+)?\/(.+)$/i);
  const match = web || (!value.startsWith('/') && ssh);
  return (match ? `${match[1]}/${match[2]}` : value).replace(/\/+$/, '').replace(/\.git$/, '').toLowerCase();
}

// A runner is a program on a Mac or a server of the owner. It asks for work; MonitorBot never connects to it.
// What a runner may do is in its own file. The lists here only say what it offered.
export class Runners {
  constructor(service) { this.s = service; this.waiting = new Map(); }
  get data() { return this.s.store.main.runners; }
  get jobs() { return this.s.store.main.jobs; }
  count() { return Object.keys(this.data).length; }
  online(runner) { return !!runner.last_seen_at && this.s.now() - Date.parse(runner.last_seen_at) < LEASE; }

  summary(runner) {
    const { token, ...rest } = runner, job = Object.values(this.jobs).find(entry => entry.runner_id === runner.id && entry.state === 'running');
    return { ...rest, online: this.online(runner), job: job ? { id: job.id, title: job.title } : null };
  }
  list() { return { runners: Object.values(this.data).map(runner => this.summary(runner)) }; }
  find(id) { const runner = this.data[id]; need(runner, 'Runner not found.', 404); return runner; }

  create(input, principal) {
    this.s.assertWritable();
    const name = text(input.name, 60); need(name, 'Name the runner, for example "Studio Mac".');
    need(this.count() < 50, 'There are 50 runners already.');
    const token = 'csr_' + randomBytes(32).toString('hex');
    const runner = { id: newId('run'), name, token: hash(token), last_seen_at: null, paused: false, platform: null, host: null, version: null, agents: [], repos: [], commands: [], servers: [], live_tests: [], sandbox: null, created_at: nowISO(this.s.now) };
    this.data[runner.id] = runner;
    this.s.beginLearning(); this.s.log('runner added', runner.name, principal); this.s.store.save();
    return { runner: this.summary(runner), token };
  }
  update(id, input, principal) {
    const runner = this.find(id);
    if ('name' in input) { const name = text(input.name, 60); need(name, 'Name the runner.'); runner.name = name; }
    if ('paused' in input) { need(typeof input.paused === 'boolean', 'paused must be true or false.'); runner.paused = input.paused; }
    this.s.log(runner.paused ? 'runner paused' : 'runner changed', runner.name, principal); this.s.store.save();
    if (!runner.paused) this.s.responses.unblock();
    return this.summary(runner);
  }
  remove(id, principal) {
    const runner = this.find(id);
    delete this.data[id];
    for (const job of Object.values(this.jobs)) if (job.runner_id === id && job.state === 'running') this.s.responses.finish(job, 'failed', { summary: 'The runner was removed.' });
    this.s.log('runner removed', runner.name, principal); this.s.store.save();
    return { deleted: true };
  }
  authenticate(authorization) {
    const token = /^Bearer (csr_[0-9a-f]{64})$/.exec(authorization || '')?.[1];
    if (!token) return null;
    const digest = hash(token);
    return Object.values(this.data).find(runner => same(runner.token, digest)) || null;
  }

  // ---------- what the runner says ----------
  hello(runner, input) {
    const first = !this.online(runner);
    runner.platform = text(input.platform, 20) || null; runner.host = text(input.host, 120) || null; runner.version = text(input.version, 30) || null; runner.sandbox = text(input.sandbox, 30) || null;
    runner.agents = list(input.agents, 20).filter(item => word.test(item.id)).map(item => ({ id: item.id, name: text(item.name, 60) || item.id, version: text(item.version, 40) || null, model: text(item.model, 120) || null, local: item.local === true }));
    runner.repos = list(input.repos, 200).map(item => ({ name: text(item.name, 100), address: address(text(item.address, 400)), deliver: (Array.isArray(item.deliver) ? item.deliver : []).filter(value => ['patch', 'pr', 'push'].includes(value)), checks: (Array.isArray(item.checks) ? item.checks : []).slice(0, 20).map(value => text(value, 60)) })).filter(item => item.name);
    runner.commands = list(input.commands, 100).filter(item => word.test(item.name)).map(item => ({ name: item.name, title: text(item.title, 120) || item.name, phase: ['contain', 'fix', 'ship', 'undo'].includes(item.phase) ? item.phase : 'fix',
      params: (Array.isArray(item.params) ? item.params : []).filter(value => word.test(value)).slice(0, 10), undo: item.undo === true, server: text(item.server, 60) || null }));
    runner.servers = (Array.isArray(input.servers) ? input.servers : []).slice(0, 200).map(value => text(value, 60)).filter(value => word.test(value));
    runner.live_tests = (Array.isArray(input.live_tests) ? input.live_tests : []).slice(0, 100).map(value => text(value, 253).toLowerCase()).filter(Boolean);
    this.seen(runner);
    if (first) this.s.log('runner connected', runner.name, { id: runner.name });
    this.s.responses.unblock(); this.s.store.save();
    return { runner: { id: runner.id, name: runner.name }, paused: runner.paused };
  }
  seen(runner) { runner.last_seen_at = nowISO(this.s.now); }

  // Can this runner do the job? Returns '' or the reason in plain words.
  why(runner, job) {
    if (runner.paused) return `${runner.name} is paused.`;
    if (job.want_runner && job.want_runner !== 'any' && job.want_runner !== runner.id) return 'The step names another runner.';
    const agentOk = !job.agent || (job.agent === 'any' ? runner.agents.length > 0 : runner.agents.some(agent => agent.id === job.agent));
    if (job.kind === 'command' || (job.kind === 'undo' && job.command)) {
      const command = runner.commands.find(item => item.name === job.command && (!job.server || !item.server || item.server === job.server));
      return command ? '' : `No runner offers the command "${job.command}"${job.server ? ` for ${job.server}` : ''}. Add it to a runner file.`;
    }
    if (job.kind === 'open') return runner.platform !== 'darwin' ? 'Opening an agent needs a runner on a Mac.' : agentOk ? '' : `${job.agent} is not installed on ${runner.name}.`;
    if (job.kind === 'pentest' && job.test.level === 'live') return !job.test.targets.every(target => runner.live_tests.includes(new URL(target).hostname)) ? `The runner file has no permission for live tests of ${job.test.targets.map(target => new URL(target).hostname).join(', ')}.` : agentOk ? '' : 'The runner has no agent.';
    const repo = runner.repos.find(item => item.address === job.repo?.address);
    if (!repo) return `No runner has ${job.repo?.name || 'this repository'}. Add it to a runner file.`;
    if (job.deliver && !repo.deliver.includes(job.deliver)) return `The runner file does not allow "${job.deliver}" for ${job.repo.name}.`;
    if (!agentOk && job.kind !== 'update' && job.kind !== 'undo') return job.agent === 'any' ? 'The runner has no agent. Install opencode, Claude Code or Codex.' : `${job.agent} is not installed on ${runner.name}.`;
    return '';
  }
  // The reason that nobody can take a job, or ''. Offline runners count: the job waits for them.
  blocked(job) {
    const runners = Object.values(this.data);
    if (!runners.length) return 'There is no runner yet. Add one under Setup.';
    const reasons = runners.map(runner => this.why(runner, job));
    return reasons.includes('') ? '' : reasons.find(reason => !/another runner/.test(reason)) || reasons[0];
  }

  // ---------- jobs ----------
  add(job) {
    const full = { id: newId('job'), state: 'queued', attempts: 0, created_at: nowISO(this.s.now), minutes: 30, want_runner: 'any', ...job };
    this.jobs[full.id] = full; this.wake();
    return full;
  }
  wake() { for (const waiter of [...this.waiting.values()]) waiter.look(); }
  // Shutdown answers every held request.
  stop() { for (const waiter of [...this.waiting.values()]) waiter.done(); }
  take(runner) {
    this.expire();
    // It can be removed while it waits.
    if (runner.paused || !this.s.store.main.runners[runner.id]) return null;
    // A stopped plan starts nothing new. It may still take back what is in place.
    const only = this.s.planState() === 'stopped' ? job => job.undoing : () => true;
    // One long job and one short job run side by side, so an agent at work never holds up a containment command or an undo.
    const short = job => ['command', 'undo', 'open'].includes(job.kind), busy = Object.values(this.jobs).filter(job => job.runner_id === runner.id && job.state === 'running'), full = kind => busy.some(job => short(job) === kind);
    if (full(true) && full(false)) return null;
    const rank = { command: 0, undo: 0, agent: 1, update: 1, apply: 1, open: 1, pentest: 2 };
    const job = Object.values(this.jobs).filter(entry => entry.state === 'queued' && only(entry) && !full(short(entry)) && !this.why(runner, entry)).sort((a, b) => rank[a.kind] - rank[b.kind] || a.created_at.localeCompare(b.created_at))[0];
    if (!job) return null;
    Object.assign(job, { state: 'running', runner_id: runner.id, attempts: job.attempts + 1, started_at: nowISO(this.s.now), lease_until: this.s.now() + LEASE });
    this.s.responses.started(job, runner); this.s.store.save();
    const { id, kind, title, minutes, repo = null, agent = null, deliver = null, task = null, message = null, packages = null, command = null, params = null, undo_minutes = null, revert = null, of = null, test = null, server = null, recent = null } = job;
    return { id, kind, title, minutes, repo, agent, deliver, task, message, packages, command, params, undo_minutes, revert, of, test, server, recent };
  }
  async next(runner, { wait = 0, signal } = {}) {
    this.seen(runner);
    let job = this.take(runner);
    if (job || !(wait > 0)) return { job, paused: runner.paused };
    await new Promise(resolve => {
      const key = Symbol(runner.id), done = () => { clearTimeout(timer); signal?.removeEventListener('abort', done); this.waiting.delete(key); resolve(); };
      const timer = setTimeout(done, Math.min(55, wait) * 1000);
      this.waiting.set(key, { done, look: () => { if (job || !(job = signal?.aborted ? null : this.take(runner))) return; done(); } });
      signal?.addEventListener('abort', done, { once: true });
      if (this.s.stopping || signal?.aborted) done();
    });
    this.seen(runner);
    return { job, paused: runner.paused };
  }
  report(runner, id, input) {
    const job = this.jobs[id];
    this.seen(runner);
    // A job that was taken away, stopped or deleted: tell the runner to stop.
    if (!job || job.runner_id !== runner.id || job.state !== 'running') return { cancel: true };
    need(['running', 'done', 'failed'].includes(input.state), 'state must be running, done or failed.');
    if (input.state === 'running') { job.lease_until = this.s.now() + LEASE; this.s.responses.progress(job, input); }
    else this.s.responses.finish(job, input.state, input);
    this.s.store.save();
    return { cancel: false };
  }
  // The runner ended a timed command by itself, at its time, also when MonitorBot was away.
  undone(runner, input) {
    this.seen(runner); const job = this.jobs[input.of];
    if (job?.runner_id === runner.id && job.kind === 'command') { this.s.responses.timedOut(job, runner, input); this.s.store.save(); }
    return { ok: true };
  }
  // A silent runner loses its job. Work in a fresh copy can start again; a command never runs twice.
  expire() {
    const now = this.s.now();
    for (const job of Object.values(this.jobs)) {
      if (job.state === 'running' && job.lease_until < now) {
        if (['agent', 'update', 'pentest'].includes(job.kind) && job.attempts < 2) { Object.assign(job, { state: 'queued', runner_id: null }); this.s.responses.requeued(job); }
        else this.s.responses.finish(job, 'failed', { summary: 'The runner went silent. It is not known if this finished.' });
      } else if (['done', 'failed', 'stopped'].includes(job.state) && now - Date.parse(job.ended_at) > 7 * 86400000) delete this.jobs[job.id];
    }
  }
}
