import { createHmac } from 'node:crypto';
import { isIP } from 'node:net';
import { hint } from './crypto.js';
import { need, newId, nowISO, SecurityError } from './util.js';

const CF = 'https://api.cloudflare.com/client/v4', GH = 'https://api.github.com', CURSOR = 'https://api.cursor.com';
const field = (name, label, options = {}) => ({ name, label, secret: false, required: true, ...options });
const token = label => field('secret', label, { secret: true });
export const kinds = {
  cloudflare: { name: 'Cloudflare', does: 'Puts a shield in front of a site: Under Attack mode, a gate for your addresses only, or a blocked path.',
    fields: [token('API token (Zone WAF edit, Zone Settings edit)'), field('zone_id', 'Zone id'), field('allow_ips', 'Your addresses, for the gate', { required: false, list: true })] },
  copilot: { name: 'GitHub Copilot', does: 'Starts a Copilot cloud agent that opens a pull request. Needs Copilot Business or Enterprise.', fields: [token('Fine-grained token (Agent tasks write)')] },
  cursor: { name: 'Cursor', does: 'Starts a Cursor cloud agent that opens a pull request.', fields: [token('API key')] },
  github_workflow: { name: 'GitHub workflow', does: 'Starts a workflow you wrote, for example one that runs Claude Code. It gets the inputs task and response_id.',
    fields: [token('Fine-grained token (Actions write)'), field('workflow', 'Workflow file, for example security.yml'), field('ref', 'Branch', { required: false })] },
  webhook: { name: 'Webhook', does: 'Sends a signed POST to your own address.', fields: [field('url', 'HTTPS address'), token('Signing secret (32 or more characters)')] },
};
export const shields = { under_attack: { title: 'Under Attack mode' }, ip_gate: { title: 'Let only your addresses in' }, block_path: { title: 'Block a path' } };
const agentKinds = ['copilot', 'cursor', 'github_workflow'];
const cidr = value => { const [ip, bits, extra] = String(value).split('/'), kind = isIP(ip); return kind > 0 && extra === undefined && (bits === undefined || (/^\d{1,3}$/.test(bits) && Number(bits) >= (kind === 4 ? 8 : 24) && Number(bits) <= (kind === 4 ? 32 : 128))); };

// Services that act for the owner through their API. Tokens are encrypted at rest and never leave in an answer.
export class Connections {
  constructor(service) { this.s = service; }
  get data() { return this.s.store.main.connections; }
  count() { return Object.keys(this.data).length; }
  summary({ secret, ...rest }) { return rest; }
  list() { return { connections: Object.values(this.data).map(entry => this.summary(entry)), kinds: Object.entries(kinds).map(([kind, entry]) => ({ kind, ...entry })) }; }
  find(id) { const entry = this.data[id]; need(entry, 'Connection not found.', 404); return entry; }

  parse(kind, input, current = {}) {
    const config = { ...current };
    for (const item of kinds[kind].fields) {
      if (item.secret) continue;
      if (item.name in input) {
        if (item.list) { const values = Array.isArray(input[item.name]) ? input[item.name] : String(input[item.name] || '').split(/[\s,]+/).filter(Boolean); need(values.length <= 50 && values.every(cidr), 'allow_ips takes addresses or ranges, for example 203.0.113.4 or 203.0.113.0/24.'); config[item.name] = values; }
        else { need(typeof input[item.name] === 'string' && input[item.name].length <= 500, `${item.label} is not valid.`); config[item.name] = input[item.name].trim(); }
      }
      need(!item.required || config[item.name]?.length, `${item.label} is needed.`);
    }
    if (kind === 'cloudflare') need(/^[0-9a-f]{32}$/.test(config.zone_id), 'The zone id has 32 characters. Find it on the overview page of the site in Cloudflare.');
    if (kind === 'github_workflow') { need(/^[\w.-]+\.ya?ml$/.test(config.workflow), 'workflow is a file name such as security.yml.'); config.ref ||= 'main'; need(/^[\w][\w./-]{0,100}$/.test(config.ref), 'ref is a branch name.'); }
    if (kind === 'webhook') { let url; try { url = new URL(config.url); } catch { /* below */ } need(url?.protocol === 'https:' && !url.username, 'The webhook address must start with https://.'); }
    return config;
  }
  secretOf(kind, value) { need(typeof value === 'string' && value.trim().length >= (kind === 'webhook' ? 32 : 16) && value.length <= 1000, kind === 'webhook' ? 'The signing secret has 32 or more characters.' : 'Paste the token.'); return value.trim(); }
  create(input, principal) {
    this.s.assertWritable(); need(Object.hasOwn(kinds, input.kind), `kind must be ${Object.keys(kinds).join(', ')}.`); need(this.count() < 50, 'There are 50 connections already.');
    const secret = this.secretOf(input.kind, input.secret), entry = { id: newId('con'), kind: input.kind, name: String(input.name || kinds[input.kind].name).slice(0, 60), config: this.parse(input.kind, input), secret: this.s.seal(secret), secret_hint: hint(secret), created_at: nowISO(this.s.now), last_used_at: null };
    this.data[entry.id] = entry; this.s.beginLearning(); this.s.log('connection added', entry.name, principal); this.s.store.save(); this.s.responses.unblock();
    return this.summary(entry);
  }
  update(id, input, principal) {
    const entry = this.find(id);
    if ('name' in input) { need(typeof input.name === 'string' && input.name.trim() && input.name.length <= 60, 'Name the connection.'); entry.name = input.name.trim(); }
    entry.config = this.parse(entry.kind, input, entry.config);
    if (input.secret) { const secret = this.secretOf(entry.kind, input.secret); entry.secret = this.s.seal(secret); entry.secret_hint = hint(secret); }
    this.s.log('connection changed', entry.name, principal); this.s.store.save();
    return this.summary(entry);
  }
  remove(id, principal) {
    const entry = this.find(id);
    need(!this.s.store.responses.all().some(response => response.steps.some(step => step.connection === id && step.undo && !step.lowered)), 'A shield from this connection is still up. End it first.', 409);
    delete this.data[id]; this.s.log('connection removed', entry.name, principal); this.s.store.save();
    return { deleted: true };
  }

  async http(url, { method = 'GET', headers = {}, body, name }) {
    let response;
    try { response = await this.s.fetchImpl(url, { method, redirect: 'error', signal: AbortSignal.timeout(20000), headers: { Accept: 'application/json', 'User-Agent': 'cState-MonitorBot', ...(body === undefined ? {} : { 'Content-Type': 'application/json' }), ...headers }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) }); }
    catch { throw new SecurityError(502, `${name} could not be reached.`); }
    let json = null; try { json = await response.json(); } catch { /* some answers have no body */ }
    if (!response.ok) { const text = json?.errors?.[0]?.message || json?.error?.message || json?.message || ''; throw new SecurityError(response.status === 404 ? 404 : 502, `${name} answered ${response.status}${text ? ': ' + String(text).slice(0, 160) : ''}`); }
    return json;
  }
  use(entry) { entry.last_used_at = nowISO(this.s.now); return this.s.open(entry.secret); }
  cloudflare(entry, method, path, body) { return this.http(`${CF}/zones/${entry.config.zone_id}${path}`, { method, body, name: 'Cloudflare', headers: { Authorization: 'Bearer ' + this.use(entry) } }).then(answer => answer?.result); }
  github(entry, method, path, body) { return this.http(GH + path, { method, body, name: 'GitHub', headers: { Authorization: 'Bearer ' + this.use(entry), Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2026-03-10' } }); }
  cursor(entry, method, path, body) { return this.http(CURSOR + path, { method, body, name: 'Cursor', headers: { Authorization: 'Basic ' + Buffer.from(this.use(entry) + ':').toString('base64') } }); }

  async test(id) {
    const entry = this.find(id);
    try {
      let note;
      if (entry.kind === 'cloudflare') note = `Security level is "${(await this.cloudflare(entry, 'GET', '/settings/security_level')).value}".`;
      else if (entry.kind === 'cursor') { await this.cursor(entry, 'GET', '/v1/agents?limit=1'); note = 'The key works.'; }
      else if (entry.kind === 'webhook') { await this.call(entry, { test: true }); note = 'Your address accepted the test.'; }
      else { const user = await this.github(entry, 'GET', '/user'); note = `Signed in as ${user.login}. The permission shows at the first run.`; }
      return { ok: true, note };
    } catch (error) { return { ok: false, note: error.message }; } finally { this.s.store.save(); }
  }

  // ---------- shields ----------
  // keep(undo, undo_at) saves how to take the shield down. It runs before the shield goes up, so a lost answer or a restart never leaves one behind.
  async raise(entry, step, signal, keep = () => {}) {
    // Only a gate for one host can stay without an end. A person ends it.
    const endless = step.minutes === null; need(!endless || (step.shield === 'ip_gate' && signal.host), 'A shield without an end needs one site.', 409);
    const until = endless ? null : new Date(this.s.now() + step.minutes * 60000).toISOString(), note = endless ? 'Up until you end it' : `Up until ${until.slice(11, 16)} UTC`;
    if (step.shield === 'under_attack') {
      const before = (await this.cloudflare(entry, 'GET', '/settings/security_level')).value;
      if (before === 'under_attack') return { state: 'done', note: 'Under Attack mode was on already' };
      keep({ level: before }, until);
      await this.cloudflare(entry, 'PATCH', '/settings/security_level', { value: 'under_attack' });
      return { state: 'done', note, undo: { level: before }, undo_at: until };
    }
    const parts = [];
    if (signal.host) { need(/^[a-z0-9.-]+$/.test(signal.host), 'The host name is not valid.'); parts.push(`http.host eq "${signal.host}"`); }
    if (step.shield === 'ip_gate') { need(entry.config.allow_ips?.length, 'Add your addresses to the Cloudflare connection first. Without them the gate would lock you out.', 409);
      need(!signal.host || !this.s.guide.consoles.has(signal.host), 'You open cState at this address. If the gate locked you out, nobody could end it.', 409);
      need(!signal.host || !entry.zone || signal.host === entry.zone || signal.host.endsWith('.' + entry.zone), `${signal.host} does not belong to ${entry.zone}, the zone of this connection.`, 409); parts.push(`not ip.src in {${entry.config.allow_ips.join(' ')}}`); }
    else parts.push(`starts_with(http.request.uri.path, "${step.path}")`);
    const ref = newId('cstate'), rule = { action: 'block', expression: parts.map(part => `(${part})`).join(' and '), description: endless ? 'cState Security: ends when you end it in cState' : `cState Security: ends ${until}`, ref, enabled: true }, phase = '/rulesets/phases/http_request_firewall_custom/entrypoint';
    let set = null;
    try { set = await this.cloudflare(entry, 'GET', phase); } catch (error) { if (error.status !== 404) throw error; }
    keep({ ref }, until);
    const after = set ? await this.cloudflare(entry, 'POST', `/rulesets/${set.id}/rules`, rule) : await this.cloudflare(entry, 'PUT', phase, { rules: [rule] });
    const made = after?.rules?.find(item => item.ref === ref); need(made, 'Cloudflare did not confirm the new rule. Look at the custom rules of the site.', 502);
    return { state: 'done', note, undo: { ruleset: after.id, rule: made.id, ref }, undo_at: until };
  }
  async lower(entry, undo) {
    if (undo.level) {
      // Somebody may have changed the level by hand in the meantime. Leave that as it is.
      if ((await this.cloudflare(entry, 'GET', '/settings/security_level')).value !== 'under_attack') return;
      return this.cloudflare(entry, 'PATCH', '/settings/security_level', { value: undo.level });
    }
    try {
      let { ruleset, rule } = undo;
      if (!rule) {
        // The answer to the new rule got lost. Its name says if it is there.
        const set = await this.cloudflare(entry, 'GET', '/rulesets/phases/http_request_firewall_custom/entrypoint');
        ruleset = set.id; rule = set.rules?.find(item => item.ref === undo.ref)?.id; if (!rule) return;
      }
      return await this.cloudflare(entry, 'DELETE', `/rulesets/${ruleset}/rules/${rule}`);
    } catch (error) { if (error.status !== 404) throw error; }
  }

  // ---------- webhook ----------
  async call(entry, payload) {
    const body = JSON.stringify(payload), secret = this.use(entry), at = String(Math.floor(this.s.now() / 1000));
    let response;
    try { response = await this.s.fetchImpl(entry.config.url, { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(15000), headers: { 'Content-Type': 'application/json', 'X-CState-Timestamp': at, 'X-CState-Signature': 'sha256=' + createHmac('sha256', secret).update(`${at}.${body}`).digest('hex') }, body }); }
    catch { throw new SecurityError(502, 'Your webhook address could not be reached.'); }
    need(response.ok, `Your webhook answered ${response.status}.`, 502);
    return { state: 'done', note: 'Delivered' };
  }

  // ---------- cloud agents ----------
  cloudAgentFor(repo) { return repo?.address?.startsWith('github.com/') ? Object.values(this.data).find(entry => agentKinds.includes(entry.kind)) || null : null; }
  async startAgent(entry, job) {
    const match = /^github\.com\/([\w.-]+\/[\w.-]+)$/.exec(job.repo?.address || ''); need(match, 'A cloud agent needs a repository on GitHub.', 409);
    const full = match[1], prompt = job.task + '\n\nOpen a pull request with the change. In this environment you may commit to a new branch.';
    if (entry.kind === 'copilot') {
      const task = await this.github(entry, 'POST', `/agents/repos/${full}/tasks`, { prompt, base_ref: job.repo.branch, create_pull_request: true });
      return { state: 'running', note: 'Copilot is working', handle: { kind: 'copilot', full, id: String(task.id) }, link: String(task.html_url || '') };
    }
    if (entry.kind === 'cursor') {
      const { agent, run } = await this.cursor(entry, 'POST', '/v1/agents', { prompt: { text: prompt }, name: job.title.slice(0, 100), repos: [{ url: `https://github.com/${full}`, startingRef: job.repo.branch }], autoCreatePR: true });
      return { state: 'running', note: 'Cursor is working', handle: { kind: 'cursor', id: agent.id, run: run.id }, link: String(agent.url || '') };
    }
    await this.github(entry, 'POST', `/repos/${full}/actions/workflows/${encodeURIComponent(entry.config.workflow)}/dispatches`, { ref: entry.config.ref, inputs: { task: prompt.slice(0, 60000), response_id: job.response_id } });
    return { state: 'done', note: 'Workflow started. Its pull request shows up on GitHub.', result: { agent: 'GitHub workflow', summary: null, files: [], checks: [] }, link: `https://github.com/${full}/actions` };
  }
  // null while the agent still works.
  async pollAgent(entry, handle) {
    const done = (pr, summary, agent) => ({ state: 'done', note: pr ? 'Pull request is open' : 'Finished without a pull request', handle: null, result: { agent, summary: summary ? String(summary).slice(0, 2000) : null, pr_url: pr || null, files: [], checks: [] } });
    if (handle.kind === 'copilot') {
      const task = await this.github(entry, 'GET', `/agents/repos/${handle.full}/tasks/${encodeURIComponent(handle.id)}`), state = String(task.state || '');
      if (['queued', 'in_progress', 'idle', 'waiting_for_user'].includes(state) && state !== 'idle') return null;
      if (['failed', 'timed_out', 'cancelled'].includes(state)) return { state: 'failed', note: `Copilot stopped: ${state.replace('_', ' ')}`, handle: null };
      const pull = (task.artifacts || []).map(item => item.data?.html_url || item.data?.url || (item.data?.number ? `https://github.com/${handle.full}/pull/${item.data.number}` : null)).find(url => /\/pull\/\d+$/.test(url || ''));
      return done(pull, null, 'GitHub Copilot');
    }
    const run = await this.cursor(entry, 'GET', `/v1/agents/${encodeURIComponent(handle.id)}/runs/${encodeURIComponent(handle.run)}`);
    if (['CREATING', 'RUNNING', 'WAITING_FOR_BACKGROUND_WORK'].includes(run.status)) return null;
    if (run.status !== 'FINISHED') return { state: 'failed', note: `Cursor stopped: ${String(run.status).toLowerCase()}`, handle: null };
    return done((run.git?.branches || []).map(branch => branch.prUrl).find(url => /^https:\/\//.test(url || '')), run.result, 'Cursor');
  }
}
