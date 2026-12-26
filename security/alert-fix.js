// From alert to fix. A check fails, an agent finds the cause and writes a change, a person approves it, a runner sends it, and the
// same check runs again. Only a passed check ends the work.
// The monitors are in this program, or in the engine on the same Mac (MONITORBOT_ENGINE_FILE).
import fs from 'node:fs';
import { need } from './util.js';

const MINUTE = 60000;
// How long the same check may take to pass again after the fix is in. A deploy needs its time.
const PROOF = 30 * MINUTE;
const engineFile = () => process.env.MONITORBOT_ENGINE_FILE || null;

// Asks the engine on this computer.
async function engine(file, method, path, body, revision) {
  const { token, port } = JSON.parse(fs.readFileSync(file, 'utf8'));
  const answer = await fetch(`http://127.0.0.1:${port}/v1/${path}`, { method, headers: { Authorization: `Bearer ${token}`, 'If-Match': String(revision ?? ''), ...(method === 'GET' ? {} : { 'Content-Type': 'application/json' }) }, ...(method === 'GET' ? {} : { body: JSON.stringify(body) }), signal: AbortSignal.timeout(60000) });
  const made = await answer.json().catch(() => null);
  need(answer.ok, String(made?.error?.message || made?.error || `The monitor on this computer answered with status ${answer.status}.`), 502);
  return made;
}
// What one monitor says now. `ok` is null when nobody knows.
async function look(service, id, clean) {
  need(typeof id === 'string' && /^[\w.:-]{1,200}$/.test(id), 'Monitor not found.', 404);
  const file = engineFile(); let state, target;
  if (file) { state = (await engine(file, 'GET', 'monitors/' + id)).state || {}; target = state.target; }
  else { const site = service.runtime.definition(id); state = service.runtime.list().find(monitor => monitor.id === id) || {}; target = site.url || site.host; }
  const last = state.last, known = last && !state.unknown && !state.paused;
  return { id, name: clean(state.name || id, 100), type: state.type, target: clean(target, 300), ok: known ? last.ok : null, reason: clean(last?.reason || last?.message || last?.error, 500), at: last?.at || null };
}
// Runs the check once. Null when it could not run, for example without internet.
async function runAgain(service, id, clean) {
  const file = engineFile();
  if (file) return (await engine(file, 'POST', `monitors/${id}/run`, {})).sample || null;
  // A scheduled run can be busy. This check waits for it, up to a minute.
  for (let tries = 0; service.runtime.running && tries < 600; tries++) await new Promise(resolve => setTimeout(resolve, 100));
  const run = await service.runtime.run(id);
  return run.skipped.length ? null : look(service, id, clean);
}
// Writes the cause and the fix into the incident. A server with a public page keeps them here only: a person publishes the words.
async function keep(signal, words) {
  const file = engineFile(); if (!file) return;
  const { records } = await engine(file, 'GET', 'records');
  const record = records.filter(entry => entry.monitorId === signal.monitor_id && entry.automated === true).sort((a, b) => String(a.date).localeCompare(String(b.date))).at(-1);
  if (record) await engine(file, 'PATCH', 'records/' + record.id, words, record.revision);
}
// The three lines that the agent ends with. `said` is its last message.
export function parseWords(said, clean) {
  const lines = String(said ?? '').split(/\r?\n/).reverse().map(line => line.trim().replace(/^[*# -]+/, ''));
  const line = (name, max) => { const found = lines.find(text => text.startsWith(name)); return found && clean(found.slice(name.length).replace(/^[*: ]+/, '').replace(/\*+$/, '').trim(), max) || null; };
  return { cause: line('CAUSE', 500), fix: line('FIX', 500), page: line('PAGE', 600) };
}

export class AlertFix {
  constructor(responses, clean) { Object.assign(this, { responses, clean }); }
  get s() { return this.responses.s; }
  // A person lets an agent look at a failed check. The repository and the command that ships it are remembered for each monitor.
  async start(input, principal) {
    const { responses, s } = this, { monitor_id: id } = input, main = s.store.main; s.assertWritable();
    // One fault has one owner, so two agents never undo each other.
    const mine = () => responses.open().find(response => response.signal.monitor_id === id); let open = mine();
    if (open) return responses.summary(open);
    const check = await look(s, id, this.clean);
    need(check.ok === false, check.ok === true ? 'This check passes now. There is nothing to fix.' : 'This check has no answer now, so nobody knows if something is broken.', 409);
    main.monitor_repos ||= {};
    const known = Object.hasOwn(main.monitor_repos, id) ? main.monitor_repos[id] : {}, repo_id = input.repo_id || known.repo_id;
    need(repo_id, 'Choose the repository of this monitor.', 422); s.repo(repo_id);
    const command = 'command' in input ? input.command : known.command;
    // A gate asks when everything before it is done, also in work that a person started.
    const steps = [responses.parseStep({ action: 'agent', deliver: 'patch', agent: input.agent, runner: input.runner, instructions: input.instructions }), { phase: 'fix', action: 'apply', approval: 'ask', deliver: 'push', gate: true }];
    if (command) steps.push({ ...responses.parseStep({ action: 'command', command, phase: 'ship', approval: 'ask' }), gate: true });
    // Another person can press the button while the check answers.
    open = mine(); if (open) return responses.summary(open);
    main.monitor_repos[id] = { repo_id, command: command || null };
    const title = `${check.name} is down`;
    const signal = { kind: 'monitor', severity: 'high', exploited: false, title, detail: check.reason || null, repo_id, server_id: null, host: null, supplier: null, finding_ids: [], monitor_id: id, check };
    return responses.summary(responses.begin({ key: 'monitor:' + id, title, signal, steps, rule: null, by: s.who(principal), principal }));
  }
  // The job that sends the change. The computer that made it has it: what a person approved never travels through this server and back.
  applyJob(response, step, base, repo) {
    const made = response.steps.find(other => other.action === 'agent' && other.state === 'done');
    need(made?.job_id, 'There is no change to apply.');
    need(Buffer.byteLength(made.result?.diff || '') < 195000, 'The change is too long to read here, so nobody can approve it here.');
    return { ...base, kind: 'apply', repo, deliver: step.deliver, of: made.job_id, want_runner: made.runner_id, message: String(response.fix || `Fix: ${response.signal.check.name} is down`).slice(0, 100), minutes: 30 };
  }
  // The question that a person reads before a change goes out.
  question(response, steps) {
    const result = response.steps.find(step => step.action === 'agent')?.result || {}, part = (label, value) => value ? `${label}: ${value}` : '';
    return { title: `Apply the fix for ${response.signal.check.name}?`, detail: [part('Cause', response.cause), part('Fix', response.fix), part('Files', (result.files || []).slice(0, 5).join(', ')), part('Failed checks', (result.checks || []).filter(check => !check.ok).map(check => check.name).join(', ')),
      // One yes is for all of these steps, so each one is named.
      steps.length > 1 ? 'A yes does this:\n' + steps.map((step, index) => `${index + 1}. ${step.title}`).join('\n') : ''].filter(Boolean).join('\n') };
  }
  // The agent is done: what broke, what it changed, and the words for the page.
  found(response, said) {
    const { cause, fix, page } = parseWords(said, this.clean), { name } = response.signal.check;
    Object.assign(response, { cause, fix, draft: { title: `${name} is down`, body: page || `${name} does not work now. We found the cause and are fixing it.`, affected: [name], severity: 'down', started_at: response.created_at, resolved_at: null } });
    keep(response.signal, { cause, fix }).catch(error => this.s.logger.error('The cause was not saved in the incident: ' + error.message));
  }
  // All steps are through. Now the check that failed has the last word.
  watch(response) {
    const { responses, s } = this, apply = response.steps.find(step => step.action === 'apply');
    if (apply?.state !== 'done') return responses.end(response, 'stopped', 'Nobody approved the fix. Nothing was changed.');
    const merge = !!apply.result?.pr_url && apply.deliver !== 'push', note = merge ? 'Waiting for the pull request to be merged and the check to pass' : 'Waiting for the same check to pass';
    response.state = 'watching'; response.watch = { until: new Date(s.now() + (merge ? 7 * 1440 * MINUTE : PROOF)).toISOString(), for: merge ? 'merge' : 'check', note };
    responses.event(response, note);
  }
  // Runs the check that failed again: at most every 20 seconds, and once a minute while a pull request waits.
  prove(response) {
    const { responses, s } = this, { watch } = response, key = 'prove:' + response.id;
    if (s.now() - (watch.tried || 0) < (watch.for === 'merge' ? MINUTE : 20000) || responses.busy.has(key)) return;
    watch.tried = s.now(); responses.busy.add(key);
    return runAgain(s, response.signal.monitor_id, this.clean).then(sample => ({ sample }), error => ({ error })).then(({ sample, error }) => {
      responses.busy.delete(key);
      // Somebody stopped it or took it back while the check ran.
      if (response.state !== 'watching') return;
      if (sample?.ok === true) {
        response.proof = { at: responses.now(), ok: true };
        if (response.draft) Object.assign(response.draft, { body: response.draft.body + '\n\nIt works again.', resolved_at: responses.now() });
        responses.end(response, 'done', `${response.signal.check.name} passes the same check again`);
      } else if (s.now() > Date.parse(watch.until)) responses.end(response, 'failed', `The fix is in, but the same check still fails. ${this.clean(error ? error.message : sample?.reason, 300)}`.trim());
      else return void (error && s.logger.error('The check after a fix did not run: ' + error.message));
      responses.all.touch(response.id); s.store.save();
    }).catch(error => s.logger.error('The result of a fix was not saved: ' + error.message));
  }
}
