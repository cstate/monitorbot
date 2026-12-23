import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { BlockList, isIP } from 'node:net';
import os from 'node:os';
import { Assets } from './assets.js';
import { isPrivate as listensLocally } from './servers.js';
import { isPrivate } from './surface.js';
import { deviceKinds, groups, owners, proofs, questions, reviewed, ruleKey, threats } from './threat-guide.js';
import { mapLimit, need, newId, nowISO, SecurityError, severityRank } from './util.js';

const MINUTE = 60000, HOUR = 3600000, DAY = 86400000, KEEP = 180 * DAY;
const byId = new Map(threats.map(threat => [threat.id, threat]));
const answered = new Set(['yes', 'no', 'unsure']), lanes = ['everyone', 'only_you', 'off'];
// What a person should do first when no hole is open. The rest follows in the order of the catalogue.
const personal = ['sign-ins/passkeys', 'backups/first', 'backups/separate', 'apple-updates/install', 'sign-ins/second-admin', 'apple-lost/delay', 'agent-access/production', 'ai-bills/limit', 'fakes/call-back', 'mac-fakes/sources', 'apple-account/code', 'edge/updates', 'gadgets/list', 'quantum/vpn'];
// A gate stops strangers, so it answers these findings. It does not answer a bad certificate or a second way in.
const gated = new Set(['admin', 'listing', 'file', 'api', 'cors', 'script-secret', 'source-map', 'version']);
const previews = /(slackbot|facebookexternalhit|twitterbot|whatsapp|telegrambot|discordbot|linkedinbot|skypeuripreview|googlebot|bingbot|applebot|redditbot|iframely|embedly)/i;
const hash = value => createHash('sha256').update(value).digest('hex');
const plural = (count, word) => `${count} ${word}${count === 1 ? '' : 's'}`;
const text = (value, max, message) => { need(typeof value === 'string' && value.trim() && value.length <= max, message); return value.trim().replace(/\s+/g, ' '); };
export function inRanges(ip, ranges) {
  const list = new BlockList(), kind = value => isIP(value) === 6 ? 'ipv6' : 'ipv4';
  for (const range of ranges || []) { const [address, bits] = String(range).split('/'); if (!isIP(address)) continue; if (bits === undefined) list.addAddress(address, kind(address)); else list.addSubnet(address, Number(bits), kind(address)); }
  return isIP(ip) > 0 && list.check(ip, kind(ip));
}

// The Threats tab: which of the 26 threats is open here, what to do first, and who can reach what.
// The texts are in threat-guide.js. The state is main.threats in security.json. It lists weak places, so it goes to no AI provider, push or public page.
export class Guide {
  constructor(service) { this.s = service; this.consoles = new Set(); this.probing = false; this.lastProbe = 0; }
  get data() { return this.s.store.main.threats; }
  threat(id) { const threat = byId.get(id); need(threat, 'Threat not found.', 404); return threat; }
  // The addresses under which people open this MonitorBot. A gate in front of one of them could never be ended.
  seenAt(host) { const name = String(host || '').toLowerCase().replace(/:\d+$/, ''); if (name && this.consoles.size < 20) this.consoles.add(name); }

  // ---------- which threat does a finding belong to ----------
  keyOf(finding) { return ruleKey(finding, finding.advisory_id ? this.s.store.main.advisories[finding.advisory_id] : null); }
  owner(finding) { return owners.get(this.keyOf(finding)) || null; }

  // ---------- one look at everything, for one request ----------
  look() {
    const working = new Set(), waiting = new Map();
    for (const response of this.s.responses.open()) for (const id of response.signal.finding_ids) working.add(id);
    for (const response of this.s.responses.all.all()) if (['asking', 'blocked', 'failed'].includes(response.state) && !response.seen) for (const id of response.signal.finding_ids) { working.delete(id); waiting.set(id, response.id); }
    const gates = this.gates(), open = new Map(), all = [];
    for (const finding of this.s.allFindings()) {
      if (finding.state !== 'open') continue;
      const host = finding.asset?.type === 'host' ? this.s.store.hosts.get(finding.asset.id) : null;
      if (host?.ignored || (host && gates.has(host.name) && gated.has(finding.rule) && this.proof(host, gates.get(host.name)).ok !== false)) continue;
      const key = this.keyOf(finding), entry = { finding, key, threat: owners.get(key) || null, working: working.has(finding.id), waiting: waiting.get(finding.id) || null };
      all.push(entry); if (entry.threat) { if (!open.has(entry.threat)) open.set(entry.threat, []); open.get(entry.threat).push(entry); }
    }
    return { open, all, gates, cover: this.cover() };
  }
  // What the automatic checks reached: for each kind of asset the oldest last check, and what did not answer.
  cover() {
    const { repos, suppliers } = this.s.store.main, now = this.s.now(), out = {};
    const add = (kind, rows) => { const checked = rows.filter(row => row.at); out[kind] = { total: checked.length, at: checked.map(row => row.at).sort()[0] || null, missed: rows.filter(row => row.missed || !row.at).map(row => row.name).slice(0, 20) }; };
    add('surface', this.s.store.hosts.all().filter(host => !host.ignored).map(host => ({ name: host.name, at: host.checked_at, missed: !!host.failed_at })));
    add('server', this.s.store.servers.all().filter(server => !server.paused).map(server => ({ name: server.name, at: server.last_report_at, missed: !!server.last_report_at && now - Date.parse(server.last_report_at) > 45 * MINUTE })));
    add('repo', Object.values(repos).map(repo => { const scans = this.s.store.repo(repo.id).scans.filter(scan => scan.kind !== 'pr' && scan.ended_at), good = scans.filter(scan => ['done', 'partial'].includes(scan.state)).at(-1); return { name: repo.name, at: good?.ended_at || null, missed: scans.at(-1)?.state === 'failed' }; }));
    add('supplier', Object.values(suppliers).map(entry => ({ name: entry.name, at: this.s.store.main.feeds.read_at || nowISO(this.s.now) })));
    add('decoy', this.data.decoys.map(entry => ({ name: entry.name, at: entry.created_at })));
    return out;
  }
  static source(rule) { const kind = rule.split(':')[0]; return ['surface', 'server', 'supplier', 'decoy'].includes(kind) ? kind : kind === 'pentest' ? null : 'repo'; }
  covered(rules, cover) {
    const kinds = [...new Set(rules.map(Guide.source).filter(Boolean))], rows = kinds.map(kind => cover[kind]).filter(row => row.total);
    return { total: rows.reduce((sum, row) => sum + row.total, 0), at: rows.map(row => row.at).sort()[0] || null, missed: [...new Set(rows.flatMap(row => row.missed))], add: kinds.find(kind => !cover[kind].total && kind !== 'decoy') || null };
  }

  // ---------- steps ----------
  answer(id) { return this.data.answers[id]?.value || null; }
  steps(threat) { return threat.steps.filter(step => !step.only || Object.entries(step.only).every(([question, values]) => values.includes(this.answer(question)))); }
  // Some steps for a person leave a trace that cState can see.
  trace(step) {
    if (step.done === 'decoy') return this.data.decoys[0]?.created_at || null;
    if (step.done === 'devices') return this.data.devices[0]?.at || null;
    if (step.done === 'backup') return this.data.backup && this.s.runtime?.monitors.some(monitor => monitor.id === this.data.backup.id) ? this.data.backup.at : null;
    if (step.tested) return this.s.store.tests.all().filter(test => test.state === 'done' && step.tested.every(check => (test.checks || []).includes(check)) && this.s.now() - Date.parse(test.ended_at || test.created_at) < KEEP).map(test => test.ended_at || test.created_at).sort().at(-1) || null;
    return null;
  }
  step(threat, step, look) {
    if (step.after) return { state: 'after' };
    if (step.check) {
      const open = (look.open.get(threat.id) || []).filter(entry => step.check.includes(entry.key));
      if (open.length) return { state: open.every(entry => entry.working) ? 'working' : 'open', open: open.length };
      const { total, at, missed, add } = this.covered(step.check, look.cover);
      return total ? { state: 'clear', checked_at: at, missed } : { state: 'unchecked', add };
    }
    const seen = this.trace(step); if (seen) return { state: 'done', at: seen, by: null, seen: true };
    const saved = this.data.steps[`${threat.id}/${step.id}`];
    if (saved && this.s.now() - Date.parse(saved.at) < KEEP) return { state: 'done', at: saved.at, by: saved.by, seen: false };
    return { state: 'todo', again: !!saved };
  }

  // ---------- one threat ----------
  accepted(threat) { const entry = this.data.accepted[threat.id]; return entry && Date.parse(entry.until) > this.s.now() ? entry : null; }
  relevant(threat) {
    if (!threat.needs) return true;
    const values = threat.needs.map(id => this.answer(id));
    return values.some(value => value === 'yes' || value === 'unsure') ? true : values.every(value => value === 'no') ? false : null;
  }
  summary(threat, look) {
    const open = look.open.get(threat.id) || [], steps = this.steps(threat).map(step => ({ step, now: this.step(threat, step, look) })), mine = steps.filter(({ step }) => !step.check && !step.after), todo = mine.filter(({ now }) => now.state === 'todo').length;
    const checks = steps.filter(({ step }) => step.check), taken = this.accepted(threat), relevant = this.relevant(threat), { at, missed, add } = this.covered(threat.rules, look.cover), unasked = threat.ask && !this.answer(threat.ask);
    const worst = open.map(entry => entry.finding.severity).sort((a, b) => severityRank[a] - severityRank[b])[0] || null;
    let state, line;
    if (taken && open.every(entry => taken.findings.includes(entry.finding.id))) { state = 'accepted'; line = `Risk accepted by ${taken.name}`; }
    else if (open.length && open.every(entry => entry.working)) { state = 'working'; line = 'cState is on it'; }
    else if (open.length) { state = 'open'; line = `${open.length} open`; }
    else if (relevant === false || this.data.hidden[threat.id]) { state = 'hidden'; line = this.data.hidden[threat.id] ? 'You hid this' : 'Not for you, by your answers'; }
    else if (relevant === null || unasked) { state = 'ask'; line = 'Your answer is needed'; }
    else if (checks.length && checks.every(({ now }) => now.state === 'unchecked')) { state = 'unchecked'; line = `Not checked. ${{ surface: 'Add a domain', server: 'Add a server', repo: 'Add a repository', supplier: 'Add a supplier' }[add] || 'Add something to check'}`; }
    else if (todo) { state = 'yours'; line = `${checks.length ? 'Nothing open, ' : ''}${plural(todo, 'step')} for you`; }
    else if (!checks.length) { state = 'done'; line = 'You said done'; }
    else { state = 'clear'; line = 'Nothing open'; }
    return { id: threat.id, group: threat.group, icon: threat.icon, title: threat.title, state, open: open.length, worst, line, checked_at: checks.length ? at : null, missed: checks.length ? missed.length : 0,
      until: state === 'accepted' ? taken.until : null, said_at: state === 'done' ? mine.map(({ now }) => now.at).sort()[0] || null : null, question: state === 'ask' ? (unasked ? threat.ask : threat.needs.find(id => !this.answer(id))) : null };
  }
  get(id) {
    const threat = this.threat(id), look = this.look(), open = look.open.get(id) || [], taken = this.accepted(threat);
    const steps = this.steps(threat).map(step => { const now = this.step(threat, step, look); return { id: step.id, title: step.title, minutes: step.minutes, stops: step.stops, how: step.how || null, commands: step.commands || [], action: step.action || null, auto: !!step.check, after: !!step.after, open: 0, ...now, ...('by' in now ? { by: now.by } : {}) }; });
    const rows = open.map(entry => entry.finding).sort((a, b) => Number(this.s.exploited(b)) - Number(this.s.exploited(a)) || severityRank[a.severity] - severityRank[b.severity]);
    return { ...this.summary(threat, look), happens: threat.happens, proof: proofs[threat.proof], steps, avoid: threat.avoid, sources: threat.sources, reviewed, hidden: !!this.data.hidden[id], accepted: taken ? { reason: taken.reason, until: taken.until, name: taken.name } : null,
      findings: rows.slice(0, 50).map(finding => ({ ...this.s.findingBase(finding, this.s.store.main.repos[finding.repo_id]), response_id: open.find(entry => entry.finding === finding).waiting })), more: Math.max(0, rows.length - 50) };
  }

  // ---------- what to do first ----------
  // At most three rows: open holes, then one question, then small holes and steps that only a person can do.
  first(look) {
    const rows = new Map(), order = new Map(threats.map((threat, index) => [threat.id, index]));
    for (const [id, entries] of look.open) {
      const threat = byId.get(id), taken = this.accepted(threat); if (threat.intrusion) continue;
      for (const entry of entries) {
        if (entry.working || severityRank[entry.finding.severity] > 3 || taken?.findings.includes(entry.finding.id)) continue;
        const { finding } = entry, step = threat.steps.find(item => item.check?.includes(entry.key)) || threat.steps[0], place = finding.repo_id, key = `${id}/${step.id}/${place}`, known = rows.get(key), exploited = this.s.exploited(finding);
        if (known) { known.count++; known.exploited ||= exploited; if (severityRank[finding.severity] < severityRank[known.severity]) { known.severity = finding.severity; known.finding = finding; } known.response_id ||= entry.waiting; continue; }
        rows.set(key, { key, threat, step, finding, exploited, exposed: /^(surface:(port|admin|file|listing|script-secret)|server:listener)/.test(entry.key), severity: finding.severity, count: 1, response_id: entry.waiting });
      }
    }
    const list = [...rows.values()].sort((a, b) => Number(b.exploited) - Number(a.exploited) || Number(b.exposed) - Number(a.exposed) || severityRank[a.severity] - severityRank[b.severity] || order.get(a.threat.id) - order.get(b.threat.id) || a.step.minutes - b.step.minutes || a.key.localeCompare(b.key));
    const shape = ({ key, threat, step, finding, severity, exploited, count, response_id }) => {
      const type = finding.asset?.type || 'repo', name = finding.asset?.name || this.s.store.main.repos[finding.repo_id]?.name || finding.repo_id, reach = step.action?.kind === 'reach';
      const line = `${finding.title}${count > 1 ? `, and ${count - 1} more` : ''}`;
      return { id: key, kind: 'hole', threat: threat.id, step: step.id, title: reach ? `Decide who can reach ${name}` : step.title, line: reach || finding.title.includes(name) ? line : `${name}: ${line}`, minutes: step.minutes, severity, exploited, finding: finding.id, asset: { type, id: finding.asset?.id || finding.repo_id, name }, response_id,
        action: response_id ? { kind: 'open', tab: 'responses', label: 'Open the response' } : step.action || { kind: 'finding', label: 'Open the finding' } };
    };
    const holes = list.filter(row => severityRank[row.severity] <= 2), small = list.filter(row => severityRank[row.severity] > 2), out = holes.slice(0, 3).map(shape), question = questions.find(entry => !this.answer(entry.id));
    if (!out.length && !['surface', 'server', 'repo'].some(kind => look.cover[kind].total) && !Object.keys(this.s.store.main.domains).length) out.push({ id: 'start', kind: 'start', threat: null, step: null, title: 'Let cState look at your domain', line: 'It finds open pages, open ports and old sites. It changes nothing.', minutes: 2, action: { kind: 'open', tab: 'surface', label: 'Add a domain' } });
    const room = 3 - (question ? 1 : 0);
    for (const row of small) if (out.length < room) out.push(shape(row));
    if (out.length < room) for (const [threat, step] of this.own(look)) { if (out.length >= room) break; out.push({ id: `${threat.id}/${step.id}`, kind: 'step', threat: threat.id, step: step.id, title: step.title, line: threat.title, minutes: step.minutes, action: step.action || null }); }
    if (question && out.length < 3) out.push({ id: `question/${question.id}`, kind: 'question', threat: null, step: null, title: question.text, line: null, minutes: null, question: question.id, action: null });
    return { rows: out, holes: holes.length };
  }
  own(look) {
    const rows = threats.filter(threat => this.relevant(threat) === true && !this.data.hidden[threat.id] && !this.accepted(threat) && !(threat.ask && !this.answer(threat.ask))).flatMap(threat => this.steps(threat).filter(step => !step.check && !step.after && this.step(threat, step, look).state === 'todo').map(step => [threat, step]));
    const place = ([threat, step]) => { const index = personal.indexOf(`${threat.id}/${step.id}`); return index < 0 ? personal.length : index; };
    return rows.sort((a, b) => place(a) - place(b));
  }
  // Signs of a break-in never stand in a list with ordinary work. They come before it.
  alarm(look) {
    const rows = (look.open.get('agent-attack') || []).filter(entry => severityRank[entry.finding.severity] <= 1).sort((a, b) => severityRank[a.finding.severity] - severityRank[b.finding.severity]); if (!rows.length) return null;
    return { title: rows[0].finding.title, place: rows[0].finding.asset?.name || null, count: rows.length, finding: rows[0].finding.id, response_id: rows.find(entry => entry.waiting)?.waiting || null };
  }
  // true: a check ran and nothing serious is open anywhere in Security. null: nothing was checked yet.
  clear(look) { return ['surface', 'server', 'repo'].some(kind => look.cover[kind].total) ? !look.all.some(entry => severityRank[entry.finding.severity] <= 1) : null; }

  overview() { const look = this.look(), { rows, holes } = this.first(look); return { open: holes, first: rows.filter(row => row.kind === 'hole').length, total: threats.length }; }
  list() {
    const look = this.look(), { rows, holes } = this.first(look);
    return { first: rows, holes, clear: this.clear(look), alarm: this.alarm(look), reach: this.reach(look), threats: threats.map(threat => this.summary(threat, look)), groups, questions: questions.map(entry => ({ ...entry, answer: this.answer(entry.id) })),
      device_kinds: deviceKinds, decoys: this.data.decoys.map(entry => this.decoySummary(entry)), break: this.breakSummary(this.current()), backup: this.data.backup || null, reviewed };
  }

  // ---------- who can reach what ----------
  gates() {
    const out = new Map();
    for (const response of this.s.responses.all.all()) for (const step of response.steps) if (step.action === 'shield' && step.shield === 'ip_gate' && response.signal.host && step.undo && !step.lowered) out.set(response.signal.host, { response_id: response.id, until: step.undo_at, since: step.ended_at || response.created_at, connection: step.connection });
    return out;
  }
  // ok: true when a stranger was refused, false when the page still opened, null when cState cannot tell.
  proof(host, gate) {
    if (!host.checked_at || host.checked_at <= gate.since) return { ok: null, note: 'The gate is on. cState tests it now' };
    if (host.http?.status === 403 && host.behind === 'Cloudflare') return this.direct(host) ? { ok: false, note: 'The gate is on, but the server also answers past Cloudflare' } : { ok: true, note: 'Only your addresses' };
    if (inRanges(this.data.self?.ip, this.s.store.main.connections[gate.connection]?.config.allow_ips)) return { ok: null, note: 'The gate is on. The address of cState is allowed, so cState cannot test it' };
    return { ok: false, note: 'The gate is on, but the page still opens. Check that this site belongs to the connected Cloudflare zone' };
  }
  direct(host) { return this.s.assets.all(Assets.ref('host', host.name)).some(finding => finding.rule === 'origin' && finding.state === 'open'); }
  reach(look = this.look()) {
    const out = { everyone: [], only_you: [], off: [], unknown: [] }, worst = new Map(), now = this.s.now();
    for (const { finding } of look.all) if (finding.asset && severityRank[finding.severity] <= 2) { const known = worst.get(finding.repo_id); if (!known || severityRank[finding.severity] < severityRank[known]) worst.set(finding.repo_id, finding.severity); }
    const put = (lane, row) => out[lane].push({ said: false, warn: null, public: false, gate: null, closable: false, stale: false, ...row });
    for (const host of this.s.store.hosts.all()) {
      if (host.ignored) continue;
      const gate = look.gates.get(host.name), row = { type: 'host', id: host.name, name: host.name, warn: worst.get(Assets.ref('host', host.name)) || null, public: host.public === true, gate: gate ? { response_id: gate.response_id, until: gate.until } : null, closable: !gate && !this.why(host), checked_at: host.checked_at || null };
      const what = host.product ? `${host.product}${host.sign_in ? ', with a sign-in' : ''}` : host.http ? host.http.title || 'Web page' : `Port ${host.ports.slice(0, 4).join(', ')}`;
      if (host.state === 'dangling') put('off', { ...row, note: 'Points to a name that is gone', closable: false });
      else if (gate) { const { ok, note } = this.proof(host, gate); put(ok ? 'only_you' : ok === false ? 'everyone' : 'unknown', { ...row, note, warn: ok === false ? row.warn || 'high' : null }); }
      else if (host.state === 'live' || host.ports.length) put('everyone', { ...row, note: row.public ? 'Meant to be public' : what, stale: !row.public && now - Date.parse(host.needed_at || host.first_seen) > 90 * DAY });
      else put('unknown', { ...row, note: host.addresses.length && host.addresses.every(isPrivate) ? 'Points to a private address' : 'No answer from outside' });
    }
    for (const server of this.s.store.servers.all()) for (const port of this.listening(server)) {
      const { lane, note } = this.outside(server, port.port), known = this.s.assets.all(Assets.ref('server', server.id)).find(finding => finding.rule === 'listener' && finding.key === String(port.port) && finding.state === 'open');
      put(lane, { type: 'port', id: `${server.id}:${port.port}`, server_id: server.id, port: port.port, name: `${server.name} · ${port.label}`, note, warn: known && lane === 'everyone' ? known.severity : null, checked_at: server.outside?.at || null });
    }
    for (const device of this.data.devices) { const kind = deviceKinds.find(entry => entry.id === device.kind); put(device.lane, { type: 'device', id: device.id, name: device.name, kind: device.kind, note: device.lane === kind?.lane || device.lane === 'off' ? 'Added by hand' : kind?.advice || 'Added by hand', said: true, checked_at: device.at }); }
    for (const [name, at] of Object.entries(this.data.gone)) put('off', { type: 'gone', id: name, name, note: 'No DNS name any more', checked_at: at });
    const rank = row => (row.warn ? 0 : 10) + (row.warn ? severityRank[row.warn] : 0) + (row.public ? 5 : 0), counts = {};
    for (const lane of Object.keys(out)) { out[lane].sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name)); counts[lane] = out[lane].length; out[lane] = out[lane].slice(0, 200); }
    return { ...out, counts };
  }
  // Ports that a server opens for other networks. Web pages stand in the list as hosts.
  listening(server) {
    const seen = new Set(), rows = [], label = port => ({ 22: 'SSH', 21: 'FTP', 25: 'Mail', 3389: 'Remote Desktop' })[port] || this.s.servers.label(port);
    for (const row of server.report?.listeners || []) if (!listensLocally(row.address) && row.proto !== 'udp' && ![80, 443].includes(row.port) && !seen.has(row.port)) { seen.add(row.port); rows.push({ port: row.port, label: label(row.port) ? `${label(row.port)} ${row.port}` : `${row.process || 'Port'} ${row.port}` }); }
    return rows.slice(0, 30);
  }
  outside(server, port) {
    const seen = server.outside; if (!seen) return { lane: 'unknown', note: server.address ? 'Not tested from outside yet' : 'No public address in its report' };
    if (seen.same) return { lane: 'unknown', note: 'cState runs on this server, so it cannot test it from outside' };
    if (seen.open.includes(port)) return { lane: 'everyone', note: 'Answers from outside' };
    if (!seen.tried.includes(port)) return { lane: 'unknown', note: 'Not tested from outside yet' };
    // When no port at all answers, the way from cState to the server may be the closed part.
    return seen.open.length ? { lane: 'only_you', note: 'Closed from outside' } : { lane: 'unknown', note: 'No port of this server answered cState' };
  }
  // Settings of a firewall are no proof: Docker goes around ufw. So cState tries the ports of the report from outside.
  async probe(server) {
    const mine = new Set(Object.values(os.networkInterfaces()).flat().map(entry => entry.address)), address = server.address; if (!address || isPrivate(address)) return;
    const same = mine.has(address) || this.data.self?.ip === address, tried = [...new Set([22, 80, 443, ...this.listening(server).map(row => row.port)])], open = [];
    if (!same) await mapLimit(tried, 6, async port => { if (await this.s.surface.connects(address, port)) open.push(port); });
    const exchanges = open.includes(22) && !server.report?.ssh.kexalgorithms ? await this.s.surface.exchanges(address) : null;
    server.outside = { at: nowISO(this.s.now), ports: this.digest(server), same, tried, open, exchanges }; this.s.store.servers.touch(server.id);
    if (server.report) this.s.servers.settle(server, this.s.servers.settings(server));
  }
  // "Check again" for one server, for a person who waits for the answer.
  async tryServer(id) {
    this.s.assertWritable(); const server = this.s.store.servers.get(id); need(server, 'Server not found.', 404);
    need(server.address && !isPrivate(server.address), 'This server has no public address in its report, so cState cannot try it from outside.', 409); need(this.allowed(server), 'Verify a domain that points to this server first.', 409);
    await this.probe(server); need(!server.outside.same, 'cState runs on this server, so it cannot test it from outside.', 409);
    return { open: server.outside.open, tried: server.outside.tried, checked_at: server.outside.at };
  }
  digest(server) { return `${server.address} ${this.listening(server).map(row => row.port).join(',')}`; }
  // On a hosted MonitorBot only a verified domain proves the right to test an address.
  allowed(server) { return !this.s.plan?.get?.() || this.s.store.hosts.all().some(host => host.addresses.includes(server.address) && this.s.store.main.domains[host.domain_id]?.verified); }

  // ---------- the gate: let only your addresses in ----------
  zones() { return Object.values(this.s.store.main.connections).filter(entry => entry.kind === 'cloudflare'); }
  connectionFor(name) { const list = this.zones(), fits = entry => entry.zone && (name === entry.zone || name.endsWith('.' + entry.zone)); return list.find(fits) || list.find(entry => !entry.zone) || null; }
  // Why cState cannot close this host. null means that it can.
  why(host) {
    if (this.consoles.has(host.name)) return 'You open cState at this address. If the gate locked you out, nobody could end it.';
    if (host.state !== 'live' || !host.http) return 'cState saw no web page here, so there is nothing to close.';
    if (host.behind !== 'Cloudflare') return 'This page does not go through Cloudflare, and cState can close only pages that do.';
    if (!this.zones().length) return 'cState needs a connection to your Cloudflare account first.';
    const entry = this.connectionFor(host.name); if (!entry) return 'This site does not belong to a Cloudflare zone that cState is connected to.';
    if (!entry.config.allow_ips?.length) return 'The Cloudflare connection has no addresses yet. Without them the gate would lock you out.';
    if (this.direct(host)) return 'The server behind Cloudflare also answers directly. Close that way first, or the gate has a hole beside it.';
    return null;
  }
  async gate(name) {
    const host = this.s.surface.host(name);
    for (const entry of this.zones()) if (!entry.zone || this.s.now() - (entry.zone_at || 0) > DAY) { try { entry.zone = (await this.s.connections.cloudflare(entry, 'GET', ''))?.name?.toLowerCase() || null; } catch { entry.zone ||= null; } entry.zone_at = this.s.now(); }
    const ip = host.behind === 'Cloudflare' ? host.addresses.find(address => !isPrivate(address)) : null;
    if (ip) { const answer = await this.s.surface.get(host.name, '/cdn-cgi/trace', { ip, timeout: 5000, limit: 4096 }).catch(() => null), own = /^ip=(.+)$/m.exec(answer?.body || '')?.[1]?.trim(); if (isIP(own || '')) this.data.self = { ip: own, at: nowISO(this.s.now) }; }
    const why = this.why(host), entry = this.connectionFor(host.name), up = this.gates().get(host.name) || null, self = this.data.self?.ip || null; this.s.store.save();
    return { host: host.name, can: !why && !up, why, public: host.public === true, up: up ? { response_id: up.response_id, until: up.until } : null, connection_id: entry?.id || null, zone: entry?.zone || null, allow_ips: entry?.config.allow_ips || [], self, self_allowed: self ? inRanges(self, entry?.config.allow_ips) : null };
  }

  // ---------- answers, ticks and accepted risks ----------
  update(input, principal) {
    this.s.assertWritable(); need(input.answers && typeof input.answers === 'object' && !Array.isArray(input.answers), 'Send answers, for example {"team": "yes"}.');
    for (const [id, value] of Object.entries(input.answers)) { need(questions.some(entry => entry.id === id), `There is no question ${String(id).slice(0, 40)}.`); need(value === null || answered.has(value), 'An answer is yes, no, unsure or null.'); }
    for (const [id, value] of Object.entries(input.answers)) if (value === null) delete this.data.answers[id]; else this.data.answers[id] = { value, by: this.s.who(principal), at: nowISO(this.s.now) };
    this.s.log('threat question answered', Object.keys(input.answers).join(', '), principal); this.s.store.save();
    return this.list();
  }
  change(id, input, principal) {
    this.s.assertWritable(); const threat = this.threat(id), at = nowISO(this.s.now), look = this.look(), steps = input.steps || {};
    need(['steps', 'accept', 'hidden'].some(key => key in input), 'Send steps, accept or hidden.'); need(typeof steps === 'object' && !Array.isArray(steps), 'steps is an object such as {"passkeys": "done"}.');
    for (const [key, value] of Object.entries(steps)) {
      const step = this.steps(threat).find(entry => entry.id === key); need(step, 'Step not found.', 404); need(['done', 'todo'].includes(value), 'A step is done or todo.');
      need(!step.after, 'This step helps only after a break-in. It has no tick.', 409);
      if (step.check) { const open = (look.open.get(id) || []).find(entry => step.check.includes(entry.key)); throw new SecurityError(409, open ? `Not yet. cState still sees this: ${open.finding.title}.` : 'cState sets this tick itself, when a check finds nothing.', 'step_open'); }
    }
    let accept;
    if (input.accept) {
      const until = Date.parse(input.accept.until), reason = text(input.accept.reason, 300, 'Say why you accept this risk (up to 300 characters).');
      need(Number.isFinite(until) && until > this.s.now() && until <= this.s.now() + KEEP + DAY, 'Give an end date in the next 180 days.');
      accept = { by: principal?.id || null, name: this.s.who(principal), reason, until: new Date(until).toISOString(), at, findings: (look.open.get(id) || []).map(entry => entry.finding.id) };
    }
    if ('hidden' in input) need(typeof input.hidden === 'boolean', 'hidden is true or false.');
    if (input.hidden) need(!(look.open.get(id) || []).length, 'cState sees an open hole here, so this threat is yours. Fix it or accept the risk.', 409);
    for (const [key, value] of Object.entries(steps)) { if (value === 'done') this.data.steps[`${id}/${key}`] = { by: this.s.who(principal), at }; else delete this.data.steps[`${id}/${key}`]; this.s.log(value === 'done' ? 'threat step done' : 'threat step opened again', `${threat.title}: ${threat.steps.find(entry => entry.id === key).title}`, principal); }
    if (accept) { this.data.accepted[id] = accept; this.s.log('risk accepted', threat.title, principal); } else if (input.accept === null) { delete this.data.accepted[id]; this.s.log('accepted risk ended', threat.title, principal); }
    if (input.hidden) { this.data.hidden[id] = { by: this.s.who(principal), at }; this.s.log('threat hidden', threat.title, principal); } else if (input.hidden === false) { delete this.data.hidden[id]; this.s.log('threat shown again', threat.title, principal); }
    this.s.store.save();
    return this.get(id);
  }
  // "Check again" for what this threat looks at. Servers report on their own clock, so they are only tried from outside.
  async recheck(id, principal) {
    this.s.assertWritable(); const threat = this.threat(id), kinds = new Set(threat.rules.map(Guide.source)), started = [], hosts = new Set((this.look().open.get(id) || []).filter(entry => entry.finding.asset?.type === 'host').map(entry => entry.finding.asset.id));
    if (kinds.has('surface')) {
      if (hosts.size && hosts.size <= 20) { for (const name of hosts) started.push(name); mapLimit([...hosts], 4, name => this.s.surface.visit(name)).catch(() => {}); }
      else for (const domain of Object.values(this.s.store.main.domains)) if (domain.verified) { this.s.surface.scan(domain.id); started.push(domain.name); }
    }
    if (kinds.has('server')) for (const server of this.s.store.servers.all()) if (server.report && !server.paused && this.allowed(server)) { started.push(server.name); this.probe(server).catch(() => {}); }
    if (kinds.has('repo')) for (const repo of Object.values(this.s.store.main.repos)) if (!this.s.running.has(repo.id)) { started.push(repo.name); this.s.start(repo.id, 'incremental', principal, { ai: false }).catch(error => this.s.logger.error(`Check of ${repo.name} failed: ${error.message}`)); }
    need(started.length, 'There is nothing that cState can check here. Add a domain, a server or a repository.', 409);
    return { started: started.slice(0, 50) };
  }

  // ---------- devices: typed by a person, never scanned ----------
  saveDevice(id, input, principal) {
    this.s.assertWritable(); const known = id ? this.data.devices.find(entry => entry.id === id) : null; need(!id || known, 'Device not found.', 404); need(id || this.data.devices.length < 200, 'There are 200 devices already.');
    const next = { ...(known || { id: newId('dev') }) };
    if (!known || 'name' in input) next.name = text(input.name, 60, 'Name the device, for example Office fridge.');
    if (!known || 'kind' in input) { need(deviceKinds.some(entry => entry.id === input.kind), `kind must be ${deviceKinds.map(entry => entry.id).join(', ')}.`); next.kind = input.kind; }
    if (!known || 'lane' in input) { need(lanes.includes(input.lane), 'lane is everyone, only_you or off.'); next.lane = input.lane; }
    Object.assign(next, { by: this.s.who(principal), at: nowISO(this.s.now) });
    if (known) Object.assign(known, next); else this.data.devices.push(next);
    this.s.log(known ? 'device changed' : 'device added', next.name, principal); this.s.store.save();
    return next;
  }
  removeDevice(id, principal) { const index = this.data.devices.findIndex(entry => entry.id === id); need(index >= 0, 'Device not found.', 404); const [entry] = this.data.devices.splice(index, 1); this.s.log('device removed', entry.name, principal); this.s.store.save(); return { deleted: true }; }

  // ---------- decoys ----------
  decoySummary({ token, ...entry }) { return { ...entry, hits: entry.hits.slice(-10).reverse(), count: entry.count || 0 }; }
  // The token is shown once. Only its hash stays here.
  createDecoy(input, principal) {
    this.s.assertWritable(); need(this.data.decoys.length < 50, 'There are 50 decoys already.');
    const name = text(input.name, 60, 'Say where you put it, for example Notes on web-1.'), token = randomBytes(18).toString('base64url'), entry = { id: newId('dcy'), name, token: hash(token), created_at: nowISO(this.s.now), count: 0, hits: [] };
    this.data.decoys.push(entry); this.s.log('decoy added', name, principal); this.s.store.save();
    return { decoy: this.decoySummary(entry), path: `/d/${token}`, lines: ['# Old admin access', `ADMIN_URL={origin}/d/${token}`, `ADMIN_TOKEN=${randomBytes(20).toString('hex')}`] };
  }
  removeDecoy(id, principal) { const index = this.data.decoys.findIndex(entry => entry.id === id); need(index >= 0, 'Decoy not found.', 404); const [entry] = this.data.decoys.splice(index, 1); this.s.assets.drop(Assets.ref('decoy', id)); this.s.log('decoy removed', entry.name, principal); this.s.store.save(); return { deleted: true }; }
  // Someone opened a decoy. The answer of the server is the same as for a wrong address.
  opened(token, { ip, forwarded, agent } = {}) {
    // Behind a proxy on this machine or network, the proxy knows the address. It adds the address at the end of the list.
    ip = String(ip || '').replace(/^::ffff:/, ''); const told = String(forwarded || '').split(',').at(-1).trim(); if (told && isIP(told) && isPrivate(ip)) ip = told;
    const digest = Buffer.from(hash(String(token))), entry = this.data.decoys.find(item => timingSafeEqual(Buffer.from(item.token), digest));
    if (!entry || previews.test(agent || '')) return false;
    const at = nowISO(this.s.now), last = entry.hits.at(-1); entry.count = (entry.count || 0) + 1;
    // A tool that asks a thousand times makes one line and one alert.
    if (last && last.ip === ip && this.s.now() - Date.parse(last.at) < HOUR) return true;
    entry.hits.push({ at, ip: String(ip || '').slice(0, 60) || null, agent: String(agent || '').replace(/[^\x20-\x7e]/g, '').slice(0, 120) || null }); entry.hits = entry.hits.slice(-50);
    const { opened } = this.s.assets.reconcile({ type: 'decoy', id: entry.id, name: entry.name, kind: 'decoy' }, [], [{ rule: 'hit', key: 'hit', severity: 'high', title: `Someone opened the decoy “${entry.name}”`, detail: entry.hits.slice(-5).map(hit => `${hit.at.slice(0, 16).replace('T', ' ')} UTC from ${hit.ip || 'an unknown address'}${hit.agent ? `, ${hit.agent}` : ''}`).join('\n'), fix: 'Nobody has a reason to open this address. Ask your team first. If it was nobody of yours, look at the place where the decoy lies: who can read it, and what else is there. Dismiss this when you know the answer.' }]);
    if (opened.length) this.s.alertAsset(entry.name, opened, opened[0], false, { page: false }).catch(() => {});
    this.s.store.save();
    return true;
  }

  // ---------- a backup job that reports in ----------
  async watchBackup(input, principal) {
    this.s.assertWritable(); need(this.s.runtime, 'Monitors are not available here.', 409); const hours = input.hours ?? 24, name = text(input.name ?? 'Backup', 60, 'Name the job.');
    need(Number.isInteger(hours) && hours >= 1 && hours <= 720, 'hours is 1 to 720.');
    const cap = this.s.plan?.cap('monitors') ?? null; need(cap === null || this.s.runtime.monitors.length < cap, `Your plan includes ${cap} monitors.`, 409, 'limit_monitors');
    const id = `backup-${randomBytes(3).toString('hex')}`, secret = randomBytes(24).toString('hex');
    await this.s.runtime.addMonitors([{ id, type: 'heartbeat', name, period: hours * 3600, grace: Math.min(6 * 3600, Math.round(hours * 360)), secret }]);
    this.data.backup = { id, name, at: nowISO(this.s.now) }; this.s.log('monitor added', name, principal); this.s.store.save();
    return { monitor_id: id, path: `/v1/heartbeats/${id}/${secret}`, hours };
  }

  // ---------- close for a break ----------
  current() { return this.data.breaks.filter(entry => entry.state !== 'open').at(-1) || null; }
  breakSummary(entry) {
    if (!entry) return null; const gates = this.gates();
    return { id: entry.id, state: entry.state, until: entry.until, duty: entry.duty, by: entry.by, created_at: entry.created_at, hosts: entry.hosts.map(row => { const response = row.response_id ? this.s.store.responses.get(row.response_id) : null, up = gates.get(row.name), failed = response?.steps.find(step => ['failed', 'blocked'].includes(step.state)); return { ...row, state: up && up.response_id === row.response_id ? 'closed' : row.error || failed ? 'failed' : response && ['running', 'asking'].includes(response.state) ? 'closing' : 'open', error: row.error || failed?.note || null }; }) };
  }
  startBreak(input, principal) {
    this.s.assertWritable(); need(!this.current(), 'A break is running already. Open it again first.', 409);
    const until = Date.parse(input.until), names = [...new Set(Array.isArray(input.hosts) ? input.hosts : [])], duty = input.duty ? text(input.duty, 120, 'Say who is on duty in up to 120 characters.') : null;
    need(Number.isFinite(until) && until > this.s.now() + HOUR && until <= this.s.now() + 60 * DAY, 'Give an end date in the next 60 days.'); need(names.length <= 50, 'Close up to 50 sites at once.');
    // Look at every host before the first one closes, so a mistake in the list changes nothing.
    const gates = this.gates(), hosts = names.map(name => { const host = this.s.surface.host(name); need(host.public !== true, `${name} is meant to be public. It stays open.`, 409); need(!gates.has(name), `${name} is closed already.`, 409); const why = this.why(host); need(!why, `${name}: ${why}`, 409); return host; });
    const entry = { id: newId('brk'), state: 'closed', until: new Date(until).toISOString(), duty, by: this.s.who(principal), created_at: nowISO(this.s.now), asked_at: null, ask_id: null, hosts: [] };
    for (const host of hosts) try { const response = this.s.responses.start({ title: `Closed for a break: ${host.name}`, host: host.name, steps: [{ action: 'shield', shield: 'ip_gate', connection: this.connectionFor(host.name).id, minutes: null }] }, principal); entry.hosts.push({ name: host.name, response_id: response.id }); } catch (error) { entry.hosts.push({ name: host.name, response_id: null, error: String(error.message).slice(0, 200) }); }
    this.data.breaks.push(entry); this.data.breaks = this.data.breaks.slice(-20); this.s.log('closed for a break', plural(entry.hosts.length, 'site'), principal); this.s.store.save();
    return this.breakSummary(entry);
  }
  // Runs without a plan too: it takes something away.
  endBreak(id, principal) {
    const entry = this.data.breaks.find(item => item.id === id); need(entry, 'Break not found.', 404); const left = [];
    for (const row of entry.hosts) { const response = row.response_id ? this.s.store.responses.get(row.response_id) : null; if (!response) continue; try { if (this.s.responses.canUndo(response)) this.s.responses.undo(response.id, principal); else if (['running', 'asking', 'blocked'].includes(response.state)) this.s.responses.stop(response.id, principal); } catch (error) { left.push(`${row.name}: ${error.message}`); } }
    need(!left.length, `Could not open: ${left.join(' ')}`.slice(0, 400), 502);
    entry.state = 'open'; entry.ended_at = nowISO(this.s.now); this.s.log('opened after a break', plural(entry.hosts.length, 'site'), principal); this.s.store.save();
    return this.breakSummary(entry);
  }
  answeredAsk(ask) {
    const entry = this.data.breaks.find(item => item.ask_id === ask.id); if (!entry) return; entry.ask_id = null;
    if (ask.state === 'approved') { try { this.endBreak(entry.id, { id: ask.answeredBy }); } catch (error) { this.s.logger.error('Opening after a break failed: ' + error.message); } }
    this.s.store.save();
  }

  // ---------- background work, every 30 seconds ----------
  tick(now) {
    const entry = this.current();
    // Nothing opens by itself. On the end date cState asks, and asks again each day.
    if (entry && Date.parse(entry.until) <= now && !entry.ask_id && (!entry.asked_at || now - Date.parse(entry.asked_at) > DAY) && this.s.asks) {
      entry.asked_at = nowISO(this.s.now); entry.ask_id = 'none';
      this.s.asks.create({ title: `Your break has ended. Open ${plural(entry.hosts.length, 'site')} again?`, detail: entry.hosts.map(row => row.name).join('\n').slice(0, 2000) || null, agent: 'cState Security', expiresIn: 86400 }, { id: 'cstate-security', scopes: ['agent'] }).then(ask => { entry.ask_id = ask.id; this.s.store.save(); }, () => { entry.ask_id = null; });
    }
    if (this.probing || now - this.lastProbe < MINUTE) return;
    const due = this.s.store.servers.all().find(server => server.report && !server.paused && server.address && this.allowed(server) && (!server.outside || server.outside.ports !== this.digest(server) || now - Date.parse(server.outside.at) > 6 * HOUR)); if (!due) return;
    this.probing = true; this.lastProbe = now; this.probe(due).catch(error => this.s.logger.error(`Outside check of ${due.name} failed: ${error.message}`)).finally(() => { this.probing = false; });
  }
  // The surface tells what it saw, so a host that left stays known for 90 days.
  hostGone(name) { this.data.gone[name] = nowISO(this.s.now); const old = this.s.now() - 90 * DAY; for (const [key, at] of Object.entries(this.data.gone)) if (Date.parse(at) < old) delete this.data.gone[key]; }
  hostBack(name) { if (this.data.gone[name]) delete this.data.gone[name]; }
}
