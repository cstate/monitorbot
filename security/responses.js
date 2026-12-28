import { address } from './runners.js';
import { shields } from './connections.js';
import { AlertFix } from './alert-fix.js';
import { checkTask, fixTask, lookTask, repairTask } from './tasks.js';
import { need, newId, nowISO, SecurityError, severityRank } from './util.js';
import { maskSecrets } from './secrets.js';

const MINUTE = 60000, DAY = 86400000;
export const signals = ['package', 'server', 'surface', 'finding', 'secret', 'supplier', 'update'];
const phases = ['contain', 'fix', 'ship', 'tell', 'undo'], actions = ['agent', 'update', 'command', 'open', 'cloud_agent', 'shield', 'webhook', 'page'];
const ended = new Set(['done', 'failed', 'stopped', 'undone']), settled = new Set(['done', 'skipped', 'failed', 'blocked', 'undone']);
const word = /^[a-z0-9][a-z0-9_.-]{0,60}$/i;
const clip = (value, max) => String(value ?? '').slice(0, max);
const clean = (value, max) => maskSecrets(clip(value, max).replace(/\u001b\[[0-9;?]*[A-Za-z]/g, '').replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, ''));

const rule = (builtin, name, when, steps) => ({ builtin, name, enabled: true, when: { signal: null, exploited: null, min_severity: null, repo: null, server: null, supplier: null, ...when }, steps });
const agentPr = { phase: 'fix', action: 'agent', approval: 'auto', agent: 'any', runner: 'any', deliver: 'pr' };
const update = { phase: 'fix', action: 'update', approval: 'auto', agent: 'any', runner: 'any', deliver: 'push' };
// The rules MonitorBot starts with. The first rule that fits a signal wins.
export const templates = [
  rule('exploited-package', 'Exploited package', { signal: 'package', exploited: true }, [update]),
  rule('critical-package', 'Critical package', { signal: 'package', min_severity: 'critical' }, [update]),
  rule('ready-updates', 'Ordinary updates', { signal: 'update' }, [update]),
  rule('intrusion', 'Signs of a break-in on a server', { signal: 'server', min_severity: 'critical', topic: 'intrusion' }, [{ phase: 'tell', action: 'page' }, { phase: 'contain', action: 'open', approval: 'ask', agent: 'any', runner: 'any' }]),
  rule('exploited-server', 'Exploited server software', { signal: 'server', exploited: true, topic: 'software' }, [{ phase: 'fix', action: 'command', approval: 'auto', command: 'update-packages', runner: 'any', params: {} }]),
  rule('critical-server', 'Critical server software', { signal: 'server', min_severity: 'critical', topic: 'software' }, [{ phase: 'fix', action: 'command', approval: 'auto', command: 'update-packages', runner: 'any', params: {} }]),
  rule('exposed-host', 'Exposed host', { signal: 'surface', min_severity: 'high' }, [{ phase: 'contain', action: 'open', approval: 'ask', agent: 'any', runner: 'any' }]),
  rule('supplier-breach', 'Supplier breach', { signal: 'supplier' }, [{ phase: 'tell', action: 'page' }]),
  rule('leaked-secret', 'Leaked secret', { signal: 'secret' }, [{ phase: 'tell', action: 'page' }]),
  rule('confirmed-finding', 'Confirmed finding', { signal: 'finding', min_severity: 'high' }, [agentPr]),
];

export class Responses {
  constructor(service) {
    this.s = service; this.lastTick = 0; this.polled = 0; this.busy = new Set(); this.lowering = new Set(); this.fix = new AlertFix(this, clean);
    const main = service.store.main;
    if (!main.rules) main.rules = templates.map(entry => ({ id: newId('rule'), ...structuredClone(entry), steps: entry.steps.map(step => this.parseStep(step, { trusted: true })), fired: 0, last_fired_at: null }));
  }
  get rules() { return this.s.store.main.rules; }
  get all() { return this.s.store.responses; }
  now() { return nowISO(this.s.now); }
  open() { return this.all.all().filter(entry => !ended.has(entry.state)); }
  find(id) { const response = this.all.get(String(id)); need(response, 'Response not found.', 404); return response; }
  event(response, text, by = 'cState') { response.events.push({ at: this.now(), by, text: clip(text, 300) }); if (response.events.length > 200) response.events.splice(0, 50); this.all.touch(response.id); }

  // ---------- shapes ----------
  summary(response, { detail = false } = {}) {
    const runners = this.s.store.main.runners, connections = this.s.store.main.connections;
    const step = entry => {
      const { log, result, runner_id, connection, job_id, undo, approved: _, ...rest } = entry, { diff, ...shown } = result || {};
      return { ...rest, runner: runner_id ? { id: runner_id, name: runners[runner_id]?.name || 'Removed runner' } : null, connection: connection ? { id: connection, name: connections[connection]?.name || 'Removed connection' } : null,
        result: result ? { ...shown, has_diff: !!diff, ...(detail ? { diff: diff || null } : {}) } : null, ...(detail ? { log: log || '' } : {}) };
    };
    const { handled, baseline, approved, steps, undo_ask, ...rest } = response;
    return { ...rest, needs_you: ['asking', 'blocked', 'failed'].includes(response.state) && !response.seen, can_undo: this.canUndo(response), steps: steps.map(step), events: detail ? response.events : response.events.slice(-5) };
  }
  list({ state, needs_you, repo, limit = 50 } = {}) {
    const states = state ? String(state).split(',') : null;
    return { responses: this.all.all().map(entry => this.summary(entry)).filter(entry => (!states || states.includes(entry.state)) && (needs_you !== 'true' || entry.needs_you) && (!repo || entry.signal.repo_id === repo))
      .sort((a, b) => b.created_at.localeCompare(a.created_at)).slice(0, Math.min(200, Math.max(1, Number(limit) || 50))) };
  }
  get(id) { return this.summary(this.find(id), { detail: true }); }
  counts() {
    const out = { asking: 0, running: 0, watching: 0, blocked: 0, failed: 0, done_30d: 0, median_reaction_ms: null }, reactions = [], since = this.s.now() - 30 * DAY;
    for (const entry of this.all.all()) {
      const recent = Date.parse(entry.created_at) > since;
      if (entry.state === 'done') { if (recent) out.done_30d++; } else if (['failed', 'blocked'].includes(entry.state)) { if (!entry.seen) out[entry.state]++; } else if (entry.state in out) out[entry.state]++;
      if (recent && entry.reaction_ms !== null) reactions.push(entry.reaction_ms);
    }
    reactions.sort((a, b) => a - b); if (reactions.length) out.median_reaction_ms = reactions[Math.floor(reactions.length / 2)];
    return out;
  }

  // ---------- rules ----------
  // endless: a person may start a gate without an end. A rule may not.
  parseStep(input, { trusted = false, endless = false } = {}) {
    need(input && typeof input === 'object' && !Array.isArray(input), 'A step must be an object.');
    need(actions.includes(input.action), `action must be ${actions.join(', ')}.`);
    const step = { phase: input.phase || (input.action === 'shield' ? 'contain' : ['page', 'webhook'].includes(input.action) ? 'tell' : 'fix'), action: input.action, approval: input.approval || 'auto' };
    need(phases.includes(step.phase), `phase must be ${phases.join(', ')}.`); need(['auto', 'ask'].includes(step.approval), 'approval must be auto or ask.');
    if (['agent', 'update', 'open'].includes(step.action)) { step.agent = input.agent || 'any'; need(word.test(step.agent), 'agent is a short name, for example opencode.'); }
    if (['agent', 'update', 'open', 'command'].includes(step.action)) { step.runner = input.runner || 'any'; need(trusted || step.runner === 'any' || this.s.store.main.runners[step.runner], 'That runner does not exist.'); }
    if (['agent', 'update'].includes(step.action)) { step.deliver = input.deliver || 'pr'; need(['patch', 'pr', 'push'].includes(step.deliver), 'deliver must be patch, pr or push.'); }
    if (step.action === 'command') {
      need(word.test(input.command || ''), 'Name the command as it is in the runner file.'); step.command = input.command; step.params = {};
      for (const [key, value] of Object.entries(input.params || {})) { need(word.test(key) && typeof value === 'string' && /^[\w.@:/+=, -]{0,200}$/.test(value) && !value.startsWith('-'), 'A command parameter has letters, digits and . _ : / @ + = , - only.'); step.params[key] = value; }
    }
    if (['command', 'shield'].includes(step.action) && (input.minutes !== undefined && input.minutes !== null || step.action === 'shield')) { step.minutes = endless && input.minutes === null && input.shield === 'ip_gate' ? null : input.minutes ?? 60; need(step.minutes === null || Number.isInteger(step.minutes) && step.minutes >= 5 && step.minutes <= 1440, 'minutes is 5 to 1440.'); }
    if (['cloud_agent', 'shield', 'webhook'].includes(step.action)) {
      const connection = this.s.store.main.connections[input.connection]; need(connection, 'Choose a connection for this step.'); step.connection = connection.id;
      need({ cloud_agent: ['copilot', 'cursor', 'github_workflow'], shield: ['cloudflare'], webhook: ['webhook'] }[step.action].includes(connection.kind), 'That connection cannot do this step.');
    }
    if (step.action === 'shield') {
      need(Object.hasOwn(shields, input.shield), `shield must be ${Object.keys(shields).join(', ')}.`); step.shield = input.shield;
      if (step.shield === 'block_path') { need(/^\/[\w./-]{0,200}$/.test(input.path || ''), 'path starts with / and has letters, digits, dots, dashes and slashes.'); step.path = input.path; }
    }
    if (input.instructions) { need(typeof input.instructions === 'string' && input.instructions.length <= 2000, 'instructions are up to 2000 characters.'); step.instructions = input.instructions; }
    return step;
  }
  parseWhen(input = {}) {
    need(signals.includes(input.signal), `signal must be ${signals.join(', ')}.`);
    need([undefined, null, true, false].includes(input.exploited), 'exploited must be true, false or null.');
    need(input.min_severity == null || Object.hasOwn(severityRank, input.min_severity), 'min_severity must be critical, high, medium, low or info.');
    const id = value => { need(value == null || /^[\w.-]{1,100}$/.test(value), 'Use an id from the lists.'); return value || null; };
    return { signal: input.signal, exploited: input.exploited || null, min_severity: input.min_severity || null, repo: id(input.repo), server: id(input.server), supplier: id(input.supplier), ...(input.topic ? { topic: id(input.topic) } : {}) };
  }
  listRules() { return { rules: this.rules, templates }; }
  createRule(input, principal) {
    this.s.assertWritable(); need(this.rules.length < 100, 'There are 100 rules already.');
    need(typeof input.name === 'string' && input.name.trim() && input.name.length <= 80, 'Name the rule in up to 80 characters.');
    need(Array.isArray(input.steps) && input.steps.length && input.steps.length <= 8, 'A rule has 1 to 8 steps.');
    const entry = { id: newId('rule'), builtin: null, name: input.name.trim(), enabled: input.enabled !== false, when: this.parseWhen(input.when), steps: input.steps.map(step => this.parseStep(step)), fired: 0, last_fired_at: null };
    this.rules.unshift(entry); this.s.log('rule added', entry.name, principal); this.s.store.save();
    return entry;
  }
  updateRule(id, input, principal) {
    const entry = this.rules.find(item => item.id === id); need(entry, 'Rule not found.', 404);
    if ('name' in input) { need(typeof input.name === 'string' && input.name.trim() && input.name.length <= 80, 'Name the rule in up to 80 characters.'); entry.name = input.name.trim(); }
    if ('enabled' in input) { need(typeof input.enabled === 'boolean', 'enabled must be true or false.'); entry.enabled = input.enabled; }
    if ('when' in input) entry.when = this.parseWhen({ ...entry.when, ...input.when });
    if ('steps' in input) { need(Array.isArray(input.steps) && input.steps.length && input.steps.length <= 8, 'A rule has 1 to 8 steps.'); entry.steps = input.steps.map(step => this.parseStep(step)); }
    this.s.log('rule changed', entry.name, principal); this.s.store.save();
    return entry;
  }
  deleteRule(id, principal) {
    const index = this.rules.findIndex(item => item.id === id); need(index >= 0, 'Rule not found.', 404);
    const [entry] = this.rules.splice(index, 1); this.s.log('rule removed', entry.name, principal); this.s.store.save();
    return { deleted: true };
  }
  orderRules(ids, principal) {
    need(Array.isArray(ids) && ids.length === this.rules.length && ids.every(id => this.rules.some(item => item.id === id)) && new Set(ids).size === ids.length, 'ids must list every rule once.');
    this.s.store.main.rules = ids.map(id => this.rules.find(item => item.id === id)); this.s.log('rules reordered', '', principal); this.s.store.save();
    return this.listRules();
  }
  match(signal) {
    return this.rules.find(({ enabled, when }) => enabled && when.signal === signal.kind && (when.exploited !== true || signal.exploited) && (!when.min_severity || severityRank[signal.severity] <= severityRank[when.min_severity] || signal.exploited)
      && (!when.repo || when.repo === signal.repo_id) && (!when.server || when.server === signal.server_id) && (!when.supplier || when.supplier === signal.supplier) && (!when.topic || when.topic === signal.topic)) || null;
  }

  // ---------- from a signal to a response ----------
  // Returns the response, or null when nothing acts on this signal.
  signal(input) {
    const signal = { kind: input.kind, severity: input.severity || 'info', exploited: !!input.exploited, title: clip(input.title, 200), detail: input.detail ? clean(input.detail, 4000) : null, repo_id: input.repo_id || null, server_id: input.server_id || null,
      host: input.host || null, supplier: input.supplier || null, finding_ids: input.finding_ids || [], ...(input.packages ? { packages: input.packages } : {}), ...(input.topic ? { topic: input.topic } : {}) };
    // A repository says how its updates arrive. That wins over the rule.
    const way = input.deliver;
    if (this.s.planState() !== 'active' || this.mode() === 'off') return null;
    // With no runner and no connection nobody can act, so the ordinary alert does its work alone.
    if (!this.s.runners.count() && !this.s.connections.count()) return null;
    const current = this.open().find(entry => entry.key === input.key);
    if (current) { current.signal.finding_ids = [...new Set([...current.signal.finding_ids, ...signal.finding_ids])]; this.all.touch(current.id); return current; }
    const before = this.s.store.main.handled[input.key];
    if (before && this.s.now() - before.at < DAY && !(signal.exploited && !before.exploited)) return null;
    const found = this.match(signal);
    if (!found) return null;
    found.fired++; found.last_fired_at = this.now();
    this.s.store.main.handled[input.key] = { at: this.s.now(), exploited: signal.exploited };
    return this.begin({ key: input.key, title: input.action || signal.title, signal, steps: way ? found.steps.map(step => step.action === 'update' ? { ...step, deliver: way } : step) : found.steps, rule: { id: found.id, name: found.name }, by: 'rule' });
  }
  // A person starts a response. That is the approval.
  start(input, principal) {
    this.s.assertWritable();
    let signal, title = input.title ? clean(input.title, 200) : null;
    if (input.finding_id) {
      const { finding, repo } = this.s.findFinding(input.finding_id);
      signal = this.s.signalOf(finding, repo); title ||= signal.action || `Fix: ${finding.title}`;
    } else {
      need(title, 'Give the response a title, or name a finding.');
      if (input.repo_id) this.s.repo(input.repo_id);
      if (input.server_id) need(this.s.store.servers.get(input.server_id), 'Server not found.', 404);
      signal = { kind: input.server_id ? 'server' : input.host ? 'surface' : 'finding', severity: 'info', exploited: false, title, detail: input.detail ? clean(input.detail, 4000) : null, repo_id: input.repo_id || null, server_id: input.server_id || null, host: input.host ? clip(input.host, 253) : null, supplier: null, finding_ids: [] };
    }
    need(Array.isArray(input.steps) && input.steps.length && input.steps.length <= 8, 'A response has 1 to 8 steps.');
    const { key, action, ...kept } = signal;
    return this.summary(this.begin({ key: key || `manual:${newId('m')}`, title, signal: kept, steps: input.steps.map(step => this.parseStep(step, { endless: true })), rule: null, by: this.s.who(principal), principal }));
  }
  begin({ key, title, signal, steps, rule: source, by, principal }) {
    const response = { id: newId('rsp'), key, title: clip(title, 200).replace(/\s+/g, ' '), signal, rule: source, by, state: 'running', approved: by !== 'rule', created_at: this.now(), started_at: null, ended_at: null, reaction_ms: null, watch: null, events: [],
      steps: steps.map((step, index) => ({ id: 's' + (index + 1), ...structuredClone(step), title: this.stepTitle(step, signal), state: 'waiting', note: null, runner_id: null, ask_id: null, started_at: null, ended_at: null, undo_at: null, result: null })) };
    this.all.put(response.id, response);
    this.event(response, source ? `Started by the rule "${source.name}"` : 'Started by hand', by === 'rule' ? 'cState' : by);
    this.s.log('response started', response.title, principal || { id: 'cState' });
    this.trim(); this.advance(response); this.s.store.save();
    return response;
  }
  // A response whose shield is still up stays, because only it can end the shield.
  trim() { const old = this.all.all().filter(entry => ended.has(entry.state) && !entry.steps.some(step => step.undo && !step.lowered)).sort((a, b) => a.created_at.localeCompare(b.created_at)); for (const entry of old.slice(0, Math.max(0, old.length - 500))) this.all.delete(entry.id);
    const handled = this.s.store.main.handled; for (const [key, value] of Object.entries(handled)) if (this.s.now() - value.at > 2 * DAY) delete handled[key]; }
  stepTitle(step, signal) {
    const where = signal.server_id || signal.host || signal.repo_id || '', way = { push: 'push it', pr: 'open a pull request', patch: 'show the diff' }[step.deliver], who = step.agent && step.agent !== 'any' ? step.agent : 'an agent';
    switch (step.action) {
      case 'agent': if (signal.monitor_id) return `Let ${who} find the cause and write a fix`; return `Let ${who} fix it, run the checks and ${way}`;
      case 'apply': return `Apply the fix, run the checks and ${way}`;
      case 'update': return `Update ${signal.packages?.length === 1 ? signal.packages[0].name : signal.packages ? signal.packages.length + ' packages' : 'the package'}, run the checks and ${way}`;
      case 'command': return `Run "${step.command}"${where ? ` for ${where}` : ''}`;
      case 'open': return `Open ${who === 'an agent' ? 'an agent' : who} on your Mac`;
      case 'cloud_agent': return `Start ${this.s.store.main.connections[step.connection]?.name || 'a cloud agent'}`;
      case 'shield': return `${shields[step.shield]?.title || step.shield}${step.minutes === null ? '' : ` for ${step.minutes} minutes`}`;
      case 'webhook': return `Call ${this.s.store.main.connections[step.connection]?.name || 'a webhook'}`;
      default: return 'Page the person on call';
    }
  }

  // ---------- the engine ----------
  mode() { return this.s.store.main.settings.autonomy.mode; }
  // A gate always asks: this person has not seen what comes out of the steps before it. So does an agent that opens on the owner's computer.
  needsAsk(response, step) { if (step.gate) return !step.approved; return !response.approved && !step.approved && step.action !== 'page' && (this.mode() !== 'auto' || step.approval === 'ask' || step.action === 'open'); }
  advance(response) {
    if (ended.has(response.state) || response.state === 'watching') return;
    const steps = response.steps.filter(step => step.phase !== 'undo'), early = step => ['tell', 'contain'].includes(step.phase);
    for (const step of steps) if (early(step) && step.state === 'waiting' && !this.needsAsk(response, step)) this.dispatch(response, step);
    const gate = steps.findIndex(step => step.gate), ready = steps.slice(0, Math.max(0, gate)).every(step => ['done', 'skipped'].includes(step.state));
    const asking = steps.filter(step => step.state === 'waiting' && this.needsAsk(response, step) && (ready || !step.gate));
    // One ask covers every step that needs a person.
    if (asking.length) { this.ask(response, asking); }
    if (steps.filter(step => step.phase === 'contain').every(step => settled.has(step.state))) {
      for (const step of steps.filter(entry => !early(entry))) {
        if (step.state === 'waiting') { if (!this.needsAsk(response, step)) this.dispatch(response, step); }
        if (!['done', 'skipped'].includes(step.state)) break;
      }
    }
    this.settle(response);
  }
  settle(response) {
    if (ended.has(response.state) || response.state === 'undoing') return;
    const steps = response.steps.filter(step => step.phase !== 'undo'), has = state => steps.some(step => step.state === state), was = response.state;
    this.all.touch(response.id);
    if (has('asking')) response.state = 'asking';
    else if (has('running') || has('queued')) response.state = 'running';
    else if (has('blocked')) response.state = 'blocked';
    else if (has('failed')) return this.end(response, 'failed', steps.find(step => step.state === 'failed').note || 'A step failed.');
    else if (has('waiting')) response.state = 'running';
    else if (steps.every(step => step.state === 'skipped')) return this.end(response, 'stopped', 'Nobody approved it.');
    else return this.watch(response);
    if (response.state === 'blocked' && was !== 'blocked') this.tell(response, `Blocked: ${response.title}`);
  }
  async ask(response, steps) {
    for (const step of steps) step.state = 'asking';
    response.state = 'asking'; this.all.touch(response.id);
    if (!this.s.asks) return;
    const one = steps.length === 1, gate = steps.some(step => step.gate) ? this.fix.question(response, steps) : null, title = clip(gate ? gate.title : one ? `${response.title}?` : `${response.title}: ${steps.length} steps?`, 200);
    try {
      const ask = await this.s.asks.create({ title, detail: gate ? gate.detail : one && steps[0].action !== 'command' ? null : steps.map((step, index) => `${index + 1}. ${step.title}`).join('\n'), agent: 'cState Security', kind: 'approval', expiresIn: 86400 }, { id: 'cstate-security', scopes: ['agent'] });
      for (const step of steps) step.ask_id = ask.id;
      // The response was stopped while the ask was on its way.
      if (!steps.some(step => step.state === 'asking')) return void await this.s.asks.withdraw([ask.id]);
      this.event(response, 'Asked for approval'); this.s.store.save();
    } catch (error) { this.s.logger.error('Ask for a response failed: ' + error.message); }
  }
  // The ask was answered on a phone, in the console, in Slack or in the CLI.
  answered(ask) {
    for (const response of this.open()) {
      if (response.undo_ask === ask.id) { response.undo_ask = null; if (ask.state === 'approved') this.undo(response.id, { id: ask.answeredBy }); this.s.store.save(); return; }
      if (response.steps.some(step => step.ask_id === ask.id && step.state === 'asking')) { this.decide(response, ask.state === 'approved', ask.answeredBy || 'nobody', ask.note, ask.state); this.s.store.save(); return; }
    }
  }
  decide(response, yes, by, note, how) {
    const text = yes ? 'Approved' : how === 'expired' ? 'Nobody answered in 24 hours' : 'Denied';
    this.event(response, note ? `${text}: ${note}` : text, by); this.s.log(text.toLowerCase(), response.title, { id: by }, note);
    // The answer counts for the steps that were in the question, and for no other.
    for (const step of response.steps) if (step.state === 'asking') { step.state = yes ? 'waiting' : 'skipped'; if (yes) step.approved = true; }
    response.state = 'running'; this.advance(response);
  }
  // Who may approve an ask of cState Security (settings.approvals):
  // "smart": an admin for a step that nobody can take back or review first, a responder for the rest. "admin" or "responder": always that.
  // An agent that opens on the owner's computer always needs an admin: it works in their own folder, and its task holds text from scanners.
  approver(ask) {
    const mode = this.s.store.main.settings.approvals || 'smart', fixed = mode === 'smart' ? null : mode === 'admin' ? 'admin' : 'respond';
    for (const response of this.open()) {
      if (response.undo_ask === ask.id) return fixed || 'respond';
      const steps = response.steps.filter(step => step.ask_id === ask.id && step.state === 'asking');
      if (steps.length) return steps.some(step => step.action === 'open') ? 'admin' : fixed || (steps.some(step => this.final(step, response.signal)) ? 'admin' : 'respond');
    }
    return fixed || (this.s.guide.data.breaks.some(entry => entry.ask_id === ask.id) ? 'respond' : 'admin');
  }
  // A push lands without a review, a shield without an end stays up, and a command without an undo cannot be taken back.
  final(step, signal) {
    if (step.action === 'shield') return step.minutes === null;
    if (step.action !== 'command') return step.deliver === 'push';
    const offers = Object.values(this.s.store.main.runners).flatMap(runner => runner.commands).filter(item => item.name === step.command && (!signal.server_id || !item.server || item.server === signal.server_id));
    return !offers.length || offers.some(item => !item.undo);
  }
  async answer(id, yes, { note } = {}, principal) {
    const response = this.find(id), pending = response.steps.find(step => step.state === 'asking');
    need(pending, 'This response is not waiting for an answer.', 409);
    if (yes) this.s.assertWritable();
    // Close the ask as well, so it leaves the phone.
    if (pending.ask_id && this.s.asks) {
      try { await this.s.asks.answer(pending.ask_id, { decision: yes ? 'approve' : 'deny', ...(note ? { note: clip(note, 1000) } : {}) }, principal); } catch (error) { if (![404, 409].includes(error.status)) throw error; }
    }
    if (response.steps.some(step => step.state === 'asking')) this.decide(response, yes, this.s.who(principal), note ? clean(note, 300) : null);
    this.s.store.save();
    return this.get(id);
  }

  jobFor(response, step) {
    const { signal } = response, repo = signal.repo_id ? this.s.store.main.repos[signal.repo_id] : null, findings = this.s.findingsOf(signal.finding_ids), base = { response_id: response.id, step_id: step.id, title: response.title, want_runner: step.runner || 'any' };
    const target = repo ? { id: repo.id, name: repo.name, address: address(repo.url), branch: repo.default_branch } : null;
    if (step.action === 'command') return { ...base, kind: 'command', command: step.command, params: { ...(signal.server_id ? { server: signal.server_id } : {}), ...(signal.host ? { host: signal.host } : {}), ...step.params }, server: signal.server_id, undo_minutes: step.minutes || null, minutes: 30 };
    if (step.action === 'open') return { ...base, kind: 'open', agent: step.agent, repo: target, task: lookTask({ signal, findings, instructions: step.instructions }), minutes: 5 };
    need(target, 'This step needs a repository.');
    if (signal.monitor_id) return step.action === 'agent' ? { ...base, kind: 'agent', agent: step.agent, repo: target, deliver: 'patch', message: `Fix: ${signal.check.name} is down`, task: checkTask({ check: signal.check, notes: repo.notes, instructions: step.instructions }), recent: true, minutes: 45 } : this.fix.applyJob(response, step, base, target);
    const packages = signal.packages || this.s.packagesOf(findings), message = clip(packages?.length ? `Update ${packages.slice(0, 3).map(item => `${item.name} to ${item.to}`).join(', ')}${packages.length > 3 ? ` and ${packages.length - 3} more` : ''}` : `Fix: ${signal.title}`, 100);
    if (step.action === 'update') {
      need(packages?.length, 'No fixed version is known for this package yet.');
      return { ...base, kind: 'update', agent: step.agent, repo: target, deliver: step.deliver, packages, message, task: repairTask({ packages, instructions: step.instructions }), minutes: 45 };
    }
    return { ...base, kind: 'agent', agent: step.agent, repo: target, deliver: step.deliver, message, task: fixTask({ signal, findings, notes: repo.notes, instructions: step.instructions }), minutes: 45 };
  }
  dispatch(response, step) {
    step.state = 'queued'; step.note = null; this.all.touch(response.id);
    if (['agent', 'update', 'apply', 'command', 'open'].includes(step.action)) {
      let job;
      try { job = this.jobFor(response, step); } catch (error) { step.state = 'blocked'; step.note = error.message; return; }
      let reason = this.s.runners.blocked(job);
      // A runner that may not push may still open a pull request or show the diff.
      for (const way of { push: step.action === 'apply' ? ['pr'] : ['pr', 'patch'], pr: ['patch'] }[job.deliver] || []) if (reason && !this.s.runners.blocked({ ...job, deliver: way })) { job.deliver = step.deliver = way; step.title = this.stepTitle(step, response.signal); reason = ''; }
      // An agent step that no runner can take goes to a cloud agent, when there is one.
      const cloud = reason && step.action === 'agent' && step.runner === 'any' && step.agent === 'any' ? this.s.connections.cloudAgentFor(job.repo) : null;
      if (cloud) { step.connection = cloud.id; return this.remote(response, step, () => this.s.connections.startAgent(cloud, job)); }
      if (reason) { step.state = 'blocked'; step.note = reason; return; }
      step.job_id = this.s.runners.add(job).id;
      if (step.state === 'queued' && !Object.values(this.s.store.main.runners).some(runner => this.s.runners.online(runner))) step.note = 'Waits for a runner to come online';
      return;
    }
    if (step.action === 'page') {
      return this.remote(response, step, async () => {
        this.tell(response, response.title);
        if (!this.s.oncall) return { state: 'done', note: 'Sent as a push. On-call is not set up.' };
        try { await this.s.oncall.pageOnCall({ title: clip(response.title, 200), detail: response.signal.detail || undefined, agent: 'cState Security' }); return { state: 'done', note: 'Paged' }; }
        catch (error) { return { state: 'done', note: 'Sent as a push. ' + clip(error.message, 160) }; }
      });
    }
    const connection = this.s.store.main.connections[step.connection];
    if (!connection) { step.state = 'blocked'; step.note = 'The connection was removed. Choose another one in the rule.'; return; }
    if (step.action === 'shield') return this.remote(response, step, () => this.s.connections.raise(connection, step, response.signal, (undo, undo_at) => { Object.assign(step, { undo, undo_at, lowered: false }); this.all.touch(response.id); this.s.store.save(); }).then(answer => { this.retest(response, step); return answer; }));
    if (step.action === 'webhook') return this.remote(response, step, () => this.s.connections.call(connection, this.summary(response)));
    return this.remote(response, step, () => this.s.connections.startAgent(connection, this.jobFor(response, { ...step, action: 'agent', deliver: 'pr' })));
  }
  // Work that MonitorBot does itself through an API. The result is { state, note, result?, undo?, handle? }.
  remote(response, step, work) {
    step.state = 'running'; this.stamp(response, step);
    Promise.resolve().then(work).then(answer => { Object.assign(step, answer); if (settled.has(step.state)) step.ended_at = this.now(); }, error => {
      step.state = 'failed'; step.note = clean(error.message, 300); step.ended_at = this.now();
      // Nobody knows if the shield went up. The next tick takes it down.
      if (step.undo && !step.lowered) step.undo_at = this.now();
    })
      .then(() => { this.event(response, `${step.title}: ${step.note || step.state}`); this.advance(response); this.s.store.save(); }).catch(error => this.s.logger.error('Response step failed: ' + error.message));
  }
  stamp(response, step) {
    step.started_at ||= this.now(); response.started_at ||= this.now();
    if (response.reaction_ms === null && step.action !== 'page') response.reaction_ms = this.s.now() - Date.parse(response.created_at);
  }

  // ---------- what the runner reports ----------
  of(job) { const response = this.all.get(job.response_id); return { response, step: response?.steps.find(entry => entry.id === job.step_id) }; }
  started(job, runner) {
    if (job.test_id) return this.s.tests.started(job, runner);
    const { response, step } = this.of(job); if (!step) return;
    step.runner_id = runner.id; step.note = 'Started'; if (!job.undoing) step.state = 'running';
    this.stamp(response, step); this.event(response, `${runner.name} started: ${job.undoing ? 'undo' : step.title}`); this.settle(response);
  }
  requeued(job) { if (job.test_id) return; const { response, step } = this.of(job); if (!step) return; step.state = 'queued'; step.note = 'The runner went silent. It starts again.'; this.all.touch(response.id); }
  progress(job, input) {
    if (job.test_id) return this.s.tests.progress(job, input);
    const { response, step } = this.of(job); if (!step) return;
    if (input.note) step.note = clean(input.note, 200);
    if (input.log) step.log = clean(input.log, 60000).slice(-20000);
    this.all.touch(response.id);
  }
  finish(job, state, input) {
    Object.assign(job, { state, ended_at: this.now() }); delete job.task;
    if (job.test_id) return this.s.tests.finish(job, state, input);
    const { response, step } = this.of(job); if (!step) return;
    const raw = input.result || {}, checks = (Array.isArray(raw.checks) ? raw.checks : []).filter(Boolean).slice(0, 20).map(check => ({ name: clean(check.name, 60), ok: check.ok === true, ms: Number(check.ms) || 0, tail: clean(check.tail, 2000) }));
    if (input.log) step.log = clean(input.log, 60000).slice(-20000);
    if (job.undoing) {
      this.event(response, state === 'done' ? `Undone: ${step.title}` : `Undo failed: ${clean(input.summary, 200)}`); if (state === 'done') step.state = 'undone'; else step.note = 'Undo failed: ' + clean(input.summary, 200);
      this.s.log(state === 'done' ? 'step undone' : 'undo failed', step.title, { id: this.s.store.main.runners[job.runner_id]?.name || 'runner' });
      if (response.state === 'undoing' && !Object.values(this.s.store.main.jobs).some(other => other.undoing && other.response_id === response.id && ['queued', 'running'].includes(other.state))) this.endUndo(response);
      this.all.touch(response.id); return;
    }
    const commit = /^[0-9a-f]{40}$/.test(raw.commit || '') ? raw.commit : null, pr = /^https:\/\/[\w.-]+\/[^\s"'<>]{1,300}$/.test(raw.pr_url || '') ? raw.pr_url : null;
    step.result = { agent: clean(raw.agent, 40) || null, model: clean(raw.model, 100) || null, summary: clean(input.summary || raw.summary, 2000) || null, commit, branch: clean(raw.branch, 120) || null, pr_url: pr, files: (Array.isArray(raw.files) ? raw.files : []).slice(0, 200).map(file => clean(file, 300)), checks,
      cost_cents: Number.isFinite(raw.cost_cents) ? raw.cost_cents : null, diff: raw.diff ? clean(raw.diff, 200000) : null };
    if (state === 'done' && step.action === 'agent' && response.signal.monitor_id) this.fix.found(response, raw.said);
    if (raw.undo_at && Number.isFinite(Date.parse(raw.undo_at))) step.undo_at = new Date(raw.undo_at).toISOString();
    // The runner may choose a more careful way than it was asked for, never a bolder one.
    if (['patch', 'pr'].includes(raw.deliver) && step.deliver && step.deliver !== 'patch') step.deliver = raw.deliver;
    step.can_undo = raw.can_undo === true; step.state = state; step.ended_at = this.now(); step.note = clean(input.summary, 300) || (state === 'done' ? 'Done' : 'Failed');
    this.event(response, `${step.title}: ${step.note}`); this.s.log('step ' + state, step.title, { id: this.s.store.main.runners[job.runner_id]?.name || 'runner' }, step.note);
    this.advance(response);
  }

  timedOut(job, runner, input) {
    const { response, step } = this.of(job); if (!step || step.state === 'undone') return;
    const ok = input.ok === true; if (ok) step.state = 'undone'; step.note = ok ? 'Ended at its time' : 'Could not end: ' + clean(input.note, 200);
    this.event(response, `${step.note}: ${step.title}`, runner.name); this.s.log(ok ? 'step undone' : 'undo failed', step.title, { id: runner.name }, step.note);
    if (!ok) this.tell(response, `Could not end: ${step.title}`, 'high');
  }

  // ---------- proof, watch and undo ----------
  watch(response) {
    if (response.signal.monitor_id) return this.fix.watch(response);
    const { signal } = response, steps = response.steps, pushed = steps.find(step => step.result?.commit && step.deliver === 'push'), pr = steps.find(step => step.result?.pr_url), commanded = steps.some(step => ['command'].includes(step.action) && step.state === 'done');
    const proof = signal.finding_ids.length || signal.packages;
    if (!(pushed || pr || (commanded && signal.finding_ids.length)) || !proof && !pushed) return this.end(response, 'done', steps.map(step => step.note).filter(Boolean).at(-1) || 'Done');
    response.state = 'watching'; response.baseline = this.s.monitorsDown().map(monitor => monitor.id);
    response.watch = pr && !pushed ? { until: new Date(this.s.now() + 7 * DAY).toISOString(), for: 'merge', note: 'Waiting for the pull request to be merged' } : { until: new Date(this.s.now() + 60 * MINUTE).toISOString(), for: 'proof', note: signal.server_id ? 'Waiting for the next report from the server' : 'Waiting for the next scan' };
    this.event(response, response.watch.note);
    if (pushed && signal.repo_id) this.s.start(signal.repo_id, 'incremental', undefined, { ai: false }).catch(error => this.s.logger.error('Scan after a fix failed: ' + error.message));
  }
  check(response) {
    if (response.signal.monitor_id) return this.fix.prove(response);
    const { signal, watch } = response, findings = this.s.findingsOf(signal.finding_ids), repo = signal.repo_id ? this.s.store.main.repos[signal.repo_id] : null;
    if (watch.for === 'proof' && !response.undo_ask) {
      const named = repo?.autopilot?.monitors || [], down = this.s.monitorsDown().filter(monitor => !response.baseline.includes(monitor.id) && (!named.length || named.includes(monitor.id)));
      if (down.length && this.canUndo(response)) {
        this.event(response, `${down[0].name} went down after this change`);
        if (named.length && this.mode() === 'auto') return void this.undo(response.id, { id: 'cState' });
        response.undo_ask = 'none'; this.all.touch(response.id);
        this.s.asks?.create({ title: clip(`${down[0].name} went down after "${response.title}". Undo it?`, 200), agent: 'cState Security', expiresIn: 3600 }, { id: 'cstate-security', scopes: ['agent'] }).then(ask => { response.undo_ask = ask.id; this.all.touch(response.id); this.s.store.save(); }).catch(() => {});
        return;
      }
    }
    const pushed = response.steps.find(step => step.result?.commit && step.deliver === 'push');
    const scanned = !repo || !pushed || this.s.store.repo(repo.id).scans.some(scan => scan.kind !== 'pr' && scan.ended_at && scan.ended_at > pushed.ended_at && scan.state !== 'failed');
    const fixed = findings.length ? findings.every(finding => finding.state === 'fixed') : scanned && this.s.packagesGone(signal);
    // Monitors get at least ten minutes to notice a problem.
    const calm = watch.for === 'merge' || !pushed || this.s.now() - Date.parse(pushed.ended_at) > 10 * MINUTE;
    if (fixed && scanned && calm) return this.end(response, 'done', findings.length ? 'The next scan does not find it any more' : 'The new versions are in place');
    if (this.s.now() > Date.parse(watch.until)) {
      if (watch.for === 'merge') return this.end(response, 'stopped', 'The pull request was not merged in 7 days');
      if (scanned && !fixed) return this.end(response, 'failed', 'The change is in, but the next check still finds the problem');
      return this.end(response, 'done', 'Shipped. No later check confirmed it.');
    }
  }
  canUndo(response) { return !['asking', 'undoing', 'undone'].includes(response.state) && response.steps.some(step => step.state === 'done' && this.undoable(step, response)); }
  // A pushed commit is taken back in its repository, so that must still be here.
  undoable(step, response) { return !!(step.undo && !step.lowered) || (step.deliver === 'push' && !!step.result?.commit && !!this.s.store.main.repos[response.signal.repo_id]) || (step.action === 'command' && step.can_undo && (!step.undo_at || Date.parse(step.undo_at) > this.s.now())); }
  undo(id, principal) {
    const response = this.find(id); need(this.canUndo(response), 'There is nothing to undo.', 409);
    this.event(response, 'Undo started', this.s.who(principal)); this.s.log('undo started', response.title, principal);
    response.state = 'undoing'; response.ended_at = null; response.watch = null;
    // A step that still waits must not run after the undo.
    this.endWork(response);
    const repo = response.signal.repo_id ? this.s.store.main.repos[response.signal.repo_id] : null;
    let jobs = 0;
    for (const step of response.steps.filter(entry => entry.state === 'done' && this.undoable(entry, response)).reverse()) {
      if (step.undo) { this.lower(response, step); continue; }
      const base = { response_id: response.id, step_id: step.id, undoing: true, kind: 'undo', title: `Undo: ${response.title}`, want_runner: step.runner_id || 'any', of: step.job_id, minutes: 15 };
      this.s.runners.add(step.action === 'command' ? { ...base, command: step.command, params: this.s.store.main.jobs[step.job_id]?.params || step.params, server: response.signal.server_id }
        : { ...base, want_runner: 'any', repo: { id: repo.id, name: repo.name, address: address(repo.url), branch: repo.default_branch }, deliver: 'push', revert: step.result.commit, message: `Revert "${response.title}"` }); jobs++;
    }
    if (!jobs) this.endUndo(response);
    this.all.touch(response.id); this.s.store.save();
    return this.get(id);
  }
  // Take a shield down: at its end, or when a person presses Undo.
  lower(response, step) {
    const connection = this.s.store.main.connections[step.connection], key = `${response.id}:${step.id}`; if (this.lowering.has(key)) return;
    // Saved as lowered only when the provider said so. A restart in between tries again.
    this.lowering.add(key);
    Promise.resolve().then(() => { need(connection, 'The connection was removed. Take the shield down at the provider.'); return this.s.connections.lower(connection, step.undo); })
      .then(() => { step.lowered = true; this.retest(response, step); if (step.state !== 'failed') { step.state = 'undone'; step.note = 'Ended'; } this.event(response, `${step.state === 'failed' ? 'Not up any more' : 'Ended'}: ${step.title}`); }, error => { step.tries = (step.tries || 0) + 1; step.undo_at = new Date(this.s.now() + 2 * MINUTE).toISOString(); step.note = 'Could not end: ' + clean(error.message, 200); if (step.tries === 3) this.tell(response, `Could not end: ${step.title}`, 'high'); })
      .then(() => { this.lowering.delete(key); this.all.touch(response.id); this.s.store.save(); }).catch(() => {});
  }
  // A gate counts only after cState tried the page from outside. Cloudflare needs a few seconds for a new rule.
  retest(response, step) { if (step.shield === 'ip_gate' && response.signal.host) setTimeout(() => this.s.surface.visit(response.signal.host).catch(() => {}), 8000).unref(); }
  stop(id, principal) {
    const response = this.find(id); need(!ended.has(response.state), 'This response has ended.', 409);
    this.cancel(response, 'Stopped by a person', principal); this.s.store.save();
    return this.get(id);
  }
  cancel(response, text, principal) {
    this.endWork(response);
    this.end(response, 'stopped', text, principal);
  }
  // Nothing of this response starts any more: no job, no question, no waiting step.
  endWork(response) {
    for (const job of Object.values(this.s.store.main.jobs)) if (job.response_id === response.id && ['queued', 'running'].includes(job.state)) this.stopJob(job);
    this.withdraw(response);
    for (const step of response.steps) if (!settled.has(step.state)) { step.state = 'skipped'; step.ended_at = this.now(); }
  }
  // The runner hears it at its next report, and stops.
  stopJob(job) { job.state = 'stopped'; job.ended_at = this.now(); delete job.task; }
  // Take open questions off the phones. steps: only the asks of these steps.
  withdraw(response, steps = response.steps) {
    const ids = steps.filter(step => step.state === 'asking' && step.ask_id).map(step => step.ask_id);
    if (steps === response.steps && response.undo_ask) { ids.push(response.undo_ask); response.undo_ask = null; }
    if (ids.length) this.s.asks?.withdraw?.(ids).catch(error => this.s.logger.error('An ask was not closed: ' + error.message));
  }
  // Autonomy went off. Work that cState started by itself ends, except a command that runs on a server now and a call that is on its way.
  // What a person started or approved goes on.
  halt() {
    for (const response of this.open()) {
      if (response.approved || ['watching', 'undoing'].includes(response.state)) continue;
      const open = response.steps.filter(step => !step.approved && !settled.has(step.state) && step.action !== 'page').filter(step => {
        const job = this.s.store.main.jobs[step.job_id], active = job && ['queued', 'running'].includes(job.state);
        return active ? job.state === 'queued' || job.kind !== 'command' : step.state !== 'running';
      });
      if (!open.length) continue;
      this.withdraw(response, open);
      for (const step of open) { const job = this.s.store.main.jobs[step.job_id]; if (job && ['queued', 'running'].includes(job.state)) this.stopJob(job); Object.assign(step, { state: 'skipped', note: 'Autonomy was turned off', ended_at: this.now() }); }
      if (response.steps.every(step => settled.has(step.state)) && !response.steps.some(step => step.state === 'done' && step.action !== 'page')) this.end(response, 'stopped', 'Autonomy was turned off'); else this.settle(response);
    }
  }
  // cState has to ask first again. Work that no runner has taken yet goes back and asks.
  hold() {
    for (const response of this.open()) {
      if (response.approved) continue;
      const back = response.steps.filter(step => !step.approved && step.state === 'queued' && this.s.store.main.jobs[step.job_id]?.state === 'queued');
      for (const step of back) { this.stopJob(this.s.store.main.jobs[step.job_id]); Object.assign(step, { state: 'waiting', note: null, job_id: null }); }
      if (back.length) this.advance(response);
    }
  }
  // The repository was removed, so nothing may work on it any more.
  dropRepo(id, principal) {
    for (const response of this.open()) if (response.signal.repo_id === id) this.cancel(response, 'The repository was removed', principal);
    for (const job of Object.values(this.s.store.main.jobs)) if (job.repo?.id === id && ['queued', 'running'].includes(job.state)) this.stopJob(job);
  }
  // After a restart. Calls that MonitorBot made itself were cut off, and their steps would stay open for good.
  resume() {
    for (const response of this.all.all()) {
      let cut = false;
      if (response.undo_ask === 'none') { response.undo_ask = null; this.all.touch(response.id); }
      for (const step of response.steps) {
        // An older version marked a shield as lowered before the provider agreed.
        if (step.undo && step.lowered && step.state === 'done') { step.lowered = false; step.undo_at = this.now(); this.all.touch(response.id); }
        if (step.state === 'asking' && this.s.asks?.data && !this.s.asks.data.some(ask => ask.id === step.ask_id)) { step.state = 'waiting'; step.ask_id = null; cut = true; continue; }
        if (step.state !== 'running' || step.handle || this.s.store.main.jobs[step.job_id]?.state === 'running') continue;
        cut = true;
        // A second page is better than none.
        if (step.action === 'page') { step.state = 'waiting'; continue; }
        Object.assign(step, { state: 'failed', ended_at: this.now(), note: step.action === 'shield' ? 'MonitorBot restarted before the shield was confirmed. cState takes it down.' : 'MonitorBot restarted. It is not known if this finished.' });
        if (step.undo) step.undo_at = this.now();
        this.event(response, `${step.title}: ${step.note}`);
      }
      if (cut && !ended.has(response.state)) { this.all.touch(response.id); this.advance(response); }
    }
  }
  retry(id, principal) {
    this.s.assertWritable();
    const response = this.find(id); need(['failed', 'blocked', 'stopped'].includes(response.state), 'Only a failed, blocked or stopped response can start again.', 409);
    const again = response.steps.filter(step => ['failed', 'blocked', 'skipped'].includes(step.state));
    need(!again.some(step => step.undo && !step.lowered), 'cState is still taking a shield down. Try again in a minute.', 409);
    for (const step of again) Object.assign(step, { state: 'waiting', note: null, ended_at: null, started_at: null, result: null, undo: undefined, undo_at: null, lowered: undefined, tries: undefined,
      // A new try can bring another change, so a person has to read it again.
      ...(step.gate ? { approved: false } : {}) });
    Object.assign(response, { state: 'running', approved: true, ended_at: null, watch: null, seen: false }); this.event(response, 'Started again', this.s.who(principal)); this.s.log('response retried', response.title, principal);
    this.advance(response); this.s.store.save();
    return this.get(id);
  }
  seen(id) { const response = this.find(id); response.seen = true; this.all.touch(id); this.s.store.save(); return this.get(id); }
  unblock() {
    for (const response of this.open()) for (const step of response.steps) if (step.state === 'blocked') { step.state = 'waiting'; step.note = null; response.state = 'running'; this.advance(response); }
  }
  // A step that could not be taken back is still in place, so the response is not undone.
  endUndo(response) { const left = response.steps.some(step => step.state === 'done' && step.note?.startsWith('Undo failed: ')); this.end(response, left ? 'failed' : 'undone', left ? 'The undo failed' : 'Undone'); }
  end(response, state, text, principal) {
    response.state = state; response.ended_at = this.now(); response.watch = null; this.event(response, text, principal ? this.s.who(principal) : 'cState'); this.s.log('response ' + state, response.title, principal || { id: 'cState' }, text);
    this.s.store.main.handled[response.key] = { at: this.s.now(), exploited: response.signal.exploited };
    if (state === 'done' && response.by === 'rule') this.tell(response, `Done: ${response.title}`);
    if (state === 'failed') this.tell(response, `Needs you: ${response.title}`, response.signal.severity);
  }
  tell(response, title, severity) {
    const event = { responseId: response.id, state: response.state, title: clip(title, 200), severity: severity || 'info', repo: response.signal.repo_id || undefined };
    this.s.events?.enqueue('security.response', event).catch?.(() => {});
    try { this.s.notify?.('security.response', { id: `${response.id}:${response.state}:${response.events.length}`, ...event }); } catch { /* push is best effort */ }
  }

  // Runs every five seconds.
  async tick(now) {
    if (now - this.lastTick < 5000) return;
    this.lastTick = now;
    this.s.runners.expire();
    const autonomy = this.s.store.main.settings.autonomy;
    if (autonomy.mode === 'learning' && autonomy.acts_from && Date.parse(autonomy.acts_from) <= now) {
      autonomy.mode = 'auto'; this.s.log('autonomy changed', 'auto', { id: 'cState' }, 'The learning week is over');
      this.s.events?.enqueue('security.response', { title: 'cState now acts on its own. Change this under Setup.', severity: 'info' }).catch?.(() => {});
      try { this.s.notify?.('security.response', { id: 'autonomy:' + autonomy.acts_from, title: 'cState now acts on its own. Change this under Setup.', severity: 'info' }); } catch { /* best effort */ }
      this.s.store.save();
    }
    const poll = now - this.polled >= 30000; if (poll) this.polled = now;
    for (const response of this.all.all()) {
      for (const step of response.steps) {
        if (step.undo && !step.lowered && step.undo_at && Date.parse(step.undo_at) <= now) this.lower(response, step);
        if (poll && step.state === 'running' && step.handle && !this.busy.has(step)) {
          this.busy.add(step); const connection = this.s.store.main.connections[step.connection];
          Promise.resolve().then(() => connection ? this.s.connections.pollAgent(connection, step.handle) : { state: 'failed', note: 'The connection was removed.' })
            .then(answer => { if (!answer) return; Object.assign(step, answer); if (settled.has(step.state)) { step.ended_at = this.now(); this.event(response, `${step.title}: ${step.note}`); this.advance(response); } this.all.touch(response.id); this.s.store.save(); }, error => this.s.logger.error('Cloud agent check failed: ' + error.message)).finally(() => this.busy.delete(step));
        }
      }
      if (response.state === 'watching') this.check(response);
    }
  }
}
export { SecurityError };
