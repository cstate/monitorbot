import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import fs from 'node:fs';
import { cvss3, severityFromScore } from './advisories.js';
import { Assets } from './assets.js';
import { health, healthCovers, parseHealth, topicOf } from './health.js';
import { quantumSsh } from './quantum.js';
import { compareVersions, mapLimit, need, nowISO, sha, severityRank } from './util.js';

const DAY = 86400000, collector = new URL('./collector.sh', import.meta.url);
const hash = value => createHash('sha256').update(value).digest('hex');
const slug = text => String(text).toLowerCase().replace(/[^a-z0-9.-]+/g, '-').replace(/^[-.]+|[-.]+$/g, '').replace(/\.{2,}/g, '.').slice(0, 60);

// Debian package versions: epoch, upstream, revision. "~" sorts before everything, letters before other signs.
export function compareDeb(a, b) {
  const split = value => { const [, epoch = '0', rest] = /^(?:(\d+):)?(.*)$/.exec(String(value)); const cut = rest.lastIndexOf('-'); return [Number(epoch), cut < 0 ? rest : rest.slice(0, cut), cut < 0 ? '0' : rest.slice(cut + 1)]; };
  const order = char => char === undefined ? 0 : char === '~' ? -1 : /[a-z]/i.test(char) ? char.charCodeAt(0) : char.charCodeAt(0) + 256;
  const part = (x, y) => {
    let i = 0, j = 0;
    while (i < x.length || j < y.length) {
      while ((i < x.length && !/\d/.test(x[i])) || (j < y.length && !/\d/.test(y[j]))) {
        const left = i < x.length && !/\d/.test(x[i]) ? order(x[i]) : 0, right = j < y.length && !/\d/.test(y[j]) ? order(y[j]) : 0;
        if (left !== right) return left - right;
        if (i < x.length && !/\d/.test(x[i])) i++; if (j < y.length && !/\d/.test(y[j])) j++;
      }
      const left = /^\d*/.exec(x.slice(i))[0], right = /^\d*/.exec(y.slice(j))[0], diff = BigInt(left || 0) - BigInt(right || 0);
      if (diff) return diff > 0n ? 1 : -1;
      i += left.length; j += right.length;
    }
    return 0;
  };
  const x = split(a), y = split(b);
  return Math.sign(x[0] - y[0] || part(x[1], y[1]) || part(x[2], y[2]));
}

// Who built this package? The version text says it.
export function origin(name, version, os) {
  if (/sury/.test(version) || (/^php\d/.test(name) && /\+0~\d{8}/.test(version))) return 'sury.org';
  if (/pgdg/.test(version)) return 'postgresql.org';
  if (/nodesource/.test(version)) return 'nodesource.com';
  if (/^(docker|containerd)/.test(name) && /~(ubuntu|debian)/.test(version)) return 'docker.com';
  if (name === 'nginx' && new RegExp(`-\\d+~${os.codename || 'x'}$`).test(version)) return 'nginx.org';
  if (/^(redis|valkey)$/.test(name) && /~[a-z]+\d*$/.test(version) && !/ubuntu|deb\d/.test(version)) return 'redis.io';
  if (/^(mysql|mariadb)/.test(name) && /(\+maria~|\d+(ubuntu|debian)\d+\.\d+$)/.test(version) && !/-0ubuntu/.test(version)) return name.startsWith('mysql') ? 'mysql.com' : 'mariadb.org';
  return os.name === 'ubuntu' ? 'Ubuntu' : os.name === 'debian' ? 'Debian' : os.pretty?.split(' ')[0] || 'system';
}
const distro = new Set(['Ubuntu', 'Debian', 'Kali', 'system']);
// Debian testing and unstable have a name and no number. Kali takes its packages from Debian testing.
const debianNumbers = { trixie: '13', forky: '14', duke: '15' }, debianTesting = '14';
const upstreamOf = version => (/^(?:\d+:)?(\d+(?:\.\d+)+)/.exec(version) || [])[1] || null;
// Names people know, and the name that OSV ("Bitnami") and endoflife.date use for the upstream program.
const known = [
  [/^php[\d.]*$/, 'PHP', 'php', 'php'], [/^nginx$/, 'nginx', 'nginx', 'nginx'], [/^apache2|httpd$/, 'Apache', 'apache', 'apache-http-server'], [/^node(js)?$/, 'Node.js', 'node', 'nodejs'], [/^postgres(ql(-\d+)?)?$/, 'PostgreSQL', 'postgresql', 'postgresql'], [/^redis(-server)?$/, 'Redis', 'redis', 'redis'],
  [/^valkey(-server)?$/, 'Valkey', 'valkey', 'valkey'], [/^memcached$/, 'memcached', 'memcached', 'memcached'], [/^(mysql(-[\d.]+)?|mysqld|mysql-community)$/, 'MySQL', 'mysql', 'mysql'], [/^mariadb(d|-[\d.]+)?$/, 'MariaDB', 'mariadb', 'mariadb'], [/^openssh$/, 'OpenSSH', null, null], [/^openssl$/, 'OpenSSL', 'openssl', 'openssl'],
  [/^docker(-ce)?$/, 'Docker', null, 'docker-engine'], [/^caddy$/, 'Caddy', 'caddy', null], [/^haproxy$/, 'HAProxy', 'haproxy', 'haproxy'], [/^traefik$/, 'Traefik', 'traefik', 'traefik'], [/^python$/, 'Python', 'python', 'python'], [/^golang$/, 'Go', 'golang', 'go'], [/^pg$/, 'PostgreSQL', 'postgresql', 'postgresql'], [/^sudo$/, 'sudo', null, null],
];
const nameOf = value => known.find(([pattern]) => pattern.test(value)) || null;
const risky = { 5432: 'PostgreSQL', 3306: 'MySQL', 6379: 'Redis', 11211: 'memcached', 27017: 'MongoDB', 9200: 'Elasticsearch', 2375: 'Docker without a password', 5984: 'CouchDB', 8086: 'InfluxDB', 1433: 'SQL Server', 9000: 'PHP-FPM or an admin page', 15672: 'RabbitMQ', 2379: 'etcd', 10250: 'Kubernetes', 6443: 'Kubernetes', 5601: 'Kibana', 8500: 'Consul', 4000: 'LiteLLM or a development server', 5678: 'n8n', 7860: 'Gradio or Langflow', 8188: 'ComfyUI', 11434: 'Ollama' };
// 0.0.0.0 and :: stand for every network here, so they are not private.
export const isPrivate = address => /^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(address) || /^(::1|fe80|f[cd])/i.test(address);

export function parseReport(text) {
  need(typeof text === 'string' && text.length <= 2 * 1024 * 1024, 'The report is too large.', 413);
  const rows = text.split('\n').map(line => line.split('|').map(value => value.trim().slice(0, 500))), of = kind => rows.filter(row => row[0] === kind).slice(0, 5000), one = kind => of(kind)[0];
  need(one('v')?.[1] === '1' && one('os') && one('end'), 'This is not a complete cState server report.');
  const [, name, version, pretty, codename] = one('os'), auto = one('auto') || [], login = one('login'), firewall = one('fw');
  return { os: { name, version, pretty, codename }, kernel: one('kernel')?.[1] || null, uptime_s: Number(one('up')?.[1]) || 0, reboot_required: !!one('reboot'), root: !!one('root'), pending: one('pending') ? Number(one('pending')[1]) || 0 : null, lists_age_s: one('lists') ? Number(one('lists')[1]) || 0 : null,
    packages: of('pkg').filter(row => /^[\w][\w.+-]*$/.test(row[1]) && row[2]).map(row => ({ name: row[1], version: row[2] })), runtimes: of('run').filter(row => row[2]).map(row => ({ name: row[1], version: row[2] })),
    containers: of('ctr').map(row => ({ name: row[1], image: row[2], ports: row[3] || '' })), container_versions: of('ctrver').map(row => ({ container: row[1], name: row[2], version: row[3] })), stale: of('stale').map(row => ({ name: row[1], count: Number(row[2]) || 1 })),
    addresses: of('addr').map(row => row[1]).filter(Boolean), listeners: of('listen').map(row => { const cut = row[2].lastIndexOf(':'); return { proto: row[1], address: row[2].slice(0, cut).replace(/^\[|\]$/g, '').replace(/%.*/, ''), port: Number(row[2].slice(cut + 1)), process: row[3] || null }; }).filter(row => row.port),
    ssh: Object.fromEntries(of('ssh').map(row => [row[1], row[2]])), users: of('user').map(row => ({ name: row[1], uid: Number(row[2]) })), keys: of('key').map(row => ({ user: row[1], fingerprint: row[2], type: (row[3] || '').replace(/[()]/g, '') })), jobs: of('job').map(row => ({ file: row[1], sum: row[2] })),
    drops: of('drop').map(row => ({ file: row[1], at: row[2], size: Number(row[3]) || 0, owner: row[4], ...(row[5] === 'x' ? { plain: true } : {}) })), login: login ? { accepted: Number(login[1]) || 0, addresses: Number(login[2]) || 0, failed: Number(login[3]) || 0 } : null,
    auto: { timer: auto[1] === 'enabled', on: auto[2] === '1' || (auto[1] === 'enabled' && !auto[2]), origins: auto[3] || '' }, firewall: firewall ? { name: firewall[1], active: ['active', 'running'].includes(firewall[2]) || Number(firewall[2]) > 0 } : null, allow: of('allow').map(row => ({ to: row[1], from: row[2] })), ...parseHealth(of) };
}

export class Servers {
  constructor(service) { this.s = service; this.matching = false; this.looking = new Map(); }
  get all() { return this.s.store.servers; }
  find(id) { const server = this.all.get(String(id)); need(server, 'Server not found.', 404); return server; }
  label(port) { return risky[port] || null; }
  asset(server) { return { type: 'server', id: server.id, name: server.name, kind: 'server' }; }
  collector() { return fs.readFileSync(collector, 'utf8'); }

  // What should run and does not, by name. A finding that you dismissed does not count.
  stopped(server) { return this.s.assets.all(Assets.ref('server', server.id)).filter(finding => ['service', 'program'].includes(finding.rule) && finding.state === 'open' && finding.severity === 'high').map(finding => finding.key).sort(); }
  summary(server, { detail = false } = {}) {
    const report = server.report, late = !server.last_report_at || this.s.now() - Date.parse(server.last_report_at) > 45 * 60000;
    const base = { id: server.id, name: server.name, source: server.source, paused: !!server.paused, checking: this.looking.has(server.id), state: !server.last_report_at ? 'new' : late && !server.paused ? 'silent' : 'ok', last_report_at: server.last_report_at, address: server.address || null, os: report?.os.pretty || null, kernel: report?.kernel || null, uptime_s: report?.uptime_s || 0,
      reboot_required: !!report?.reboot_required, stopped: this.stopped(server), software: server.software || [], counts: this.s.assets.counts(Assets.ref('server', server.id)), packages: report?.packages.length || 0, firewall: report?.firewall ? `${report.firewall.name} ${report.firewall.active ? 'active' : 'off'}` : null,
      auto_updates: !report ? null : !report.auto.on ? 'off' : (server.software || []).some(item => !item.auto_update) ? 'system packages only' : 'on', pending: report?.pending ?? null, error: server.error || null };
    if (!detail) return base;
    return { ...base, listeners: (report?.listeners || []).map(row => ({ ...row, public: !isPrivate(row.address) })), ssh: report?.ssh || {}, users: report?.users || [], keys: report?.keys || [], containers: report?.containers || [], login: report?.login || null, allow: report?.allow || [], expected: server.expected || { listeners: [] }, events: (server.events || []).slice(-100).reverse() };
  }
  list() { return { servers: this.all.all().map(server => this.summary(server)).sort((a, b) => a.name.localeCompare(b.name)) }; }
  get(id) { return this.summary(this.find(id), { detail: true }); }
  packages(id) { const server = this.find(id); return { packages: (server.report?.packages || []).map(item => ({ ...item, source: origin(item.name, item.version, server.report.os) })) }; }

  make(name, source) {
    const id = slug(name); need(id, 'Name the server, for example web-1.'); need(!this.all.get(id), 'A server with this name exists already.', 409); need(this.all.size < 500, 'There are 500 servers already.');
    return this.all.put(id, { id, name: String(name).trim().slice(0, 60), source, created_at: nowISO(this.s.now), last_report_at: null, report: null, software: [], baseline: null, expected: { listeners: [] }, events: [] });
  }
  create(input, principal) {
    this.s.assertWritable(); need(typeof input.name === 'string' && input.name.trim(), 'Name the server, for example web-1.');
    const server = this.make(input.name, 'push'), token = 'css_' + randomBytes(32).toString('hex'); server.token = hash(token);
    this.s.log('server added', server.name, principal); this.s.store.save();
    return { server: this.summary(server), token };
  }
  update(id, input, principal) {
    const server = this.find(id);
    if ('name' in input) { need(typeof input.name === 'string' && input.name.trim() && input.name.length <= 60, 'Name the server.'); server.name = input.name.trim(); }
    if ('paused' in input) { need(typeof input.paused === 'boolean', 'paused must be true or false.'); server.paused = input.paused; }
    if (input.expected) { const rows = input.expected.listeners; need(Array.isArray(rows) && rows.length <= 100 && rows.every(row => typeof row === 'string' && /^[\w.:%[\]*-]{1,80}$/.test(row)), 'expected.listeners is a list such as ["0.0.0.0:5432"].'); server.expected = { listeners: rows }; if (server.report) this.settle(server, this.settings(server)); }
    this.all.touch(server.id); this.s.log('server changed', server.name, principal); this.s.store.save();
    return this.summary(server);
  }
  remove(id, principal) { const server = this.find(id); this.all.delete(server.id); this.s.assets.drop(Assets.ref('server', server.id)); this.s.log('server removed', server.name, principal); this.s.store.save(); return { deleted: true }; }
  authenticate(authorization) {
    const token = /^Bearer (css_[0-9a-f]{64})$/.exec(authorization || '')?.[1]; if (!token) return null;
    const digest = Buffer.from(hash(token)); return this.all.all().find(server => server.token && timingSafeEqual(Buffer.from(server.token), digest)) || null;
  }

  // ---------- a report arrives ----------
  async fromRunner(runner, name, text) {
    need(runner.servers.some(entry => entry === name), 'This runner did not name that server.', 403);
    let server = this.all.get(slug(name));
    if (!server) { server = this.make(name, 'ssh'); server.runner_id = runner.id; this.s.log('server added', server.name, { id: runner.name }); }
    need(server.source === 'ssh', 'This server sends its own reports.', 409);
    return this.receive(server, text);
  }
  failed(runner, name, message) { const server = this.all.get(slug(name)); if (server) { server.error = String(message).slice(0, 300); this.all.touch(server.id); this.s.store.save(); } return { ok: true }; }
  async receive(server, text) {
    if (server.paused) return { ok: true, paused: true };
    const report = parseReport(text), before = server.report; server.report = report; server.last_report_at = nowISO(this.s.now); server.error = null; server.address = report.addresses.find(value => !isPrivate(value) && !value.includes(':')) || server.address || null;
    const first = !server.baseline;
    if (first) server.baseline = { keys: report.keys.map(key => `${key.user} ${key.fingerprint}`), users: report.users.map(user => user.name), jobs: Object.fromEntries(report.jobs.map(job => [job.file, job.sum])), drops: report.drops.map(drop => this.place(drop.file)), root: report.root };
    if (before) this.changes(server, before, report);
    this.all.touch(server.id); this.quiet(server); this.settle(server, this.settings(server));
    const packages = JSON.stringify([report.packages, report.runtimes, report.container_versions]);
    const digest = hash(packages), due = server.digest !== digest || !server.matched_at || this.s.now() - server.matched_at > this.s.store.main.settings.watch_minutes * 60000;
    // The first look reads hundreds of advisories. The server gets its answer now and the look runs on.
    if (due && !this.looking.has(server.id)) this.looking.set(server.id, this.match(server).then(() => { server.digest = digest; this.s.store.save(); }, error => this.s.logger.error(`Advisory check for ${server.name} failed: ${error.message}`)).finally(() => this.looking.delete(server.id)));
    this.s.store.save();
    return { ok: true, first, checking: this.looking.has(server.id), counts: this.s.assets.counts(Assets.ref('server', server.id)) };
  }
  event(server, text) { (server.events ||= []).push({ at: nowISO(this.s.now), text: text.slice(0, 200) }); server.events = server.events.slice(-300); }
  changes(server, before, after) {
    const was = new Map(before.packages.map(item => [item.name, item.version]));
    const changed = after.packages.filter(item => was.has(item.name) && was.get(item.name) !== item.version);
    for (const item of changed.slice(0, 20)) this.event(server, `${item.name} ${was.get(item.name)} → ${item.version}`);
    if (changed.length > 20) this.event(server, `${changed.length - 20} more packages changed`);
    if (after.uptime_s < before.uptime_s) this.event(server, 'Restarted');
    const ports = report => new Set(report.listeners.filter(row => !isPrivate(row.address)).map(row => `${row.proto} ${row.port} (${row.process || 'unknown'})`)), old = ports(before);
    for (const row of ports(after)) if (!old.has(row)) this.event(server, `Now listens on ${row}`);
  }
  // Folders of a release have a date or a commit in the name. One file must not look new after each release.
  place(file) { return file.replace(/\/(?:\d{6,}[\d_-]*|[0-9a-f]{7,40})(?=\/)/g, '/*'); }

  // Findings that need no lookup: open ports, SSH, updates, services and signs of a break-in.
  settings(server) {
    const { report, baseline } = server, out = [], add = (rule, key, severity, title, detail, fix, extra) => out.push({ rule, key, severity, title, detail, fix, ...extra });
    const guarded = report.firewall?.active, open = port => report.allow.some(row => new RegExp(`^${port}(/|$| )`).test(row.to) && /^Anywhere/.test(row.from));
    const listed = new Set();
    for (const row of report.listeners) {
      const label = risky[row.port]; if (!label || isPrivate(row.address) || listed.has(row.port) || (server.expected?.listeners || []).some(entry => entry === `${row.address}:${row.port}` || entry === String(row.port))) continue;
      // A port that answered cState from outside is open, whatever the firewall says. Docker goes around ufw.
      const answers = !!server.outside && !server.outside.same && server.outside.open.includes(row.port);
      listed.add(row.port); const reach = !guarded || open(row.port) || answers;
      add('listener', String(row.port), reach ? 'high' : 'low', reach ? `${label} listens for the whole internet (port ${row.port})` : `Only the firewall protects ${label} (port ${row.port})`,
        `${row.process || 'A program'} listens on ${row.address}:${row.port}. ${answers && guarded && !open(row.port) ? `${report.firewall.name} is active, but the port answers from outside. Docker opens ports past ufw.` : reach ? 'No firewall rule stops other networks.' : `${report.firewall.name} is active and has no rule that opens it. One wrong rule would open it.`}`, `Let it listen on 127.0.0.1 or on the private network only, then restart it.`);
    }
    if (report.firewall && !guarded) add('firewall', 'off', 'medium', 'The firewall is off', `${report.firewall.name} is installed and not active.`, 'Allow SSH first, then turn the firewall on.');
    if (report.ssh.passwordauthentication === 'yes') add('ssh', 'password', 'high', 'SSH accepts passwords', 'Automated attacks guess passwords all day.', 'Set "PasswordAuthentication no" after you check that your key works.');
    if (report.ssh.permitrootlogin === 'yes' && report.ssh.passwordauthentication === 'yes') add('ssh', 'root', 'high', 'Root can sign in with a password', null, 'Set "PermitRootLogin prohibit-password" or "no".');
    if (report.ssh.permitemptypasswords === 'yes') add('ssh', 'empty', 'critical', 'SSH accepts empty passwords', null, 'Set "PermitEmptyPasswords no".');
    const exchanges = report.ssh.kexalgorithms || server.outside?.exchanges;
    if (exchanges && !quantumSsh(exchanges)) add('quantum', 'ssh', 'low', 'SSH has no post-quantum key exchange', 'Sessions that someone stores today can be opened later with a quantum computer.', 'Update OpenSSH to 9.0 or newer. If it is new enough, remove the old KexAlgorithms line from the settings.');
    const outside = (server.software || []).filter(item => item.auto_update === false && item.where === 'system');
    if (!report.auto.on) add('updates', 'off', 'medium', 'Security updates are not automatic', 'Nothing installs security updates on its own.', ['ubuntu', 'debian'].includes(report.os.name) ? 'Install unattended-upgrades and turn it on, or let a cState runner do it with the command "update-packages".' : 'Turn on automatic security updates.');
    else if (outside.length) add('updates', 'sources', 'medium', `${outside.map(item => item.name).filter((name, index, all) => all.indexOf(name) === index).join(', ')} ${outside.length > 1 ? 'are' : 'is'} not updated automatically`, `They come from ${[...new Set(outside.map(item => item.source))].join(', ')}. The automatic updates of this server cover only the system's own packages.`, 'Add these sources to Unattended-Upgrade::Origins-Pattern, or let a cState runner do it with the command "update-packages".');
    if (report.reboot_required) add('restart', 'reboot', report.uptime_s > 14 * 86400 ? 'medium' : 'low', 'A restart is needed to finish an update', 'A new kernel or library is installed, and the old one still runs.', 'Restart the server at a quiet hour.');
    if (report.stale.length) add('restart', 'stale', 'low', `${report.stale.length} program${report.stale.length > 1 ? 's' : ''} still run an old version`, report.stale.map(item => item.name).join(', '), 'Restart these services.');
    if (report.packages.length && !this.ecosystem(report.os)) add('coverage', 'packages', 'medium', `cState cannot check the packages of ${report.os.pretty || report.os.name}`, 'It has no list of known bugs for this system. Only well-known programs from other sources are checked, by their version.', 'Turn on the automatic security updates of the system and follow its security notices.');
    out.push(...health(report, server.source));
    if (baseline) {
      for (const key of report.keys) if (!baseline.keys.includes(`${key.user} ${key.fingerprint}`)) add('new-key', `${key.user} ${key.fingerprint}`, 'high', `New SSH key for ${key.user}`, `${key.type} ${key.fingerprint}. It was not there in the first report.`, 'If you did not add it: remove the key, look at the sign-ins since then and change every secret on this server. If you did, dismiss this.', { topic: 'intrusion' });
      if (baseline.root || !report.root) for (const user of report.users) if (!baseline.users.includes(user.name)) add('new-user', user.name, 'high', `New user with a shell: ${user.name}`, `User id ${user.uid}.`, 'If you did not add this user, treat it as a break-in. If you did, dismiss this.', { topic: 'intrusion' });
      for (const job of report.jobs) if (!(job.file in baseline.jobs) && !/\/(snap|run-)|\.(dpkg|apt)|cstate/.test(job.file)) add('new-job', job.file, 'medium', `New scheduled job or service: ${job.file.split('/').pop()}`, job.file, 'Open the file and check what it starts. If you know it, dismiss this.', { topic: 'intrusion' });
      const places = new Set(), plain = report.drops.filter(drop => drop.plain && !baseline.drops.includes(this.place(drop.file)));
      if (plain.length) add('new-program', 'plain', 'medium', `${plain.length} program${plain.length > 1 ? 's' : ''} without the right to run in a temporary folder`, plain.slice(0, 10).map(drop => `${drop.file}, ${drop.size} bytes, owner ${drop.owner}, changed ${drop.at}`).join('\n'), 'Another program can still start such a file. Find out who wrote it. If you do not know it, copy it for evidence, then delete it.', { topic: 'intrusion' });
      for (const drop of report.drops) { if (drop.plain) continue; const place = this.place(drop.file); if (baseline.drops.includes(place) || places.has(place)) continue; places.add(place); const php = /\.(php\d?|phtml|phar|jsp)$/i.test(drop.file); add('new-program', place, php ? 'critical' : 'high', php ? 'A script appeared in an upload folder' : 'A program appeared in a temporary folder', `${drop.file}, ${drop.size} bytes, owner ${drop.owner}, changed ${drop.at}.`, 'Upload folders must not hold scripts. Copy the file for evidence, then take it away and look at the web log around that time.', { topic: 'intrusion' }); }
    }
    return out;
  }
  settle(server, entries) {
    const outcome = this.s.assets.reconcile(this.asset(server), ['listener', 'firewall', 'ssh', 'updates', 'restart', 'coverage', 'new-key', 'new-user', 'new-job', 'new-program', ...healthCovers(server.report), ...(server.report?.ssh.kexalgorithms || server.outside?.exchanges ? ['quantum'] : [])], entries);
    this.react(server, outcome.opened);
  }
  // The snooze of these findings ended and the problem is still there.
  again(id, findings) {
    const server = this.all.get(id); if (!server || server.paused) return;
    if (findings.some(finding => finding.rule === 'silent')) this.tellSilent(server);
    this.react(server, findings);
  }
  react(server, opened) {
    const groups = new Map();
    for (const finding of opened) {
      if (finding.state !== 'open' || severityRank[finding.severity] > 1) continue;
      const topic = topicOf(finding.rule);
      groups.set(topic, [...(groups.get(topic) || []), finding]);
    }
    for (const [topic, findings] of groups) {
      const worst = findings.sort((a, b) => severityRank[a.severity] - severityRank[b.severity])[0], exploited = findings.some(finding => finding.exploited);
      const response = this.s.responses.signal({ kind: 'server', topic, key: `server:${server.id}:${topic}:${sha(...findings.map(finding => finding.id + (finding.package?.fixed_version || '')).sort()).slice(0, 12)}`, severity: worst.severity, exploited, server_id: server.id, finding_ids: findings.map(finding => finding.id),
        title: `${worst.title}${findings.length > 1 ? ` and ${findings.length - 1} more` : ''}`, action: topic === 'software' ? `Update ${findings.length === 1 ? findings[0].package.name : findings.length + ' packages'} on ${server.name}` : `${worst.title} on ${server.name}`, detail: findings.map(finding => `${finding.title}. ${finding.detail || ''}`).join('\n') });
      if (!response || response.state === 'blocked') this.s.alertAsset(server.name, findings, worst, exploited);
    }
  }

  // ---------- known bugs in what runs ----------
  ecosystem(os) { const major = String(os.version).split('.')[0], number = major || debianNumbers[os.codename || /(\w+)\/sid/.exec(os.pretty)?.[1]]; return os.name === 'ubuntu' ? `Ubuntu:${os.version}${Number(major) % 2 === 0 && /\.04$/.test(os.version) ? ':LTS' : ''}` : os.name === 'debian' ? (number ? `Debian:${number}` : null) : os.name === 'kali' ? `Debian:${debianTesting}` : os.name === 'alpine' ? `Alpine:v${os.version.split('.').slice(0, 2).join('.')}` : os.name === 'rocky' ? `Rocky Linux:${major}` : os.name === 'almalinux' ? `AlmaLinux:${major}` : null; }
  // What to ask: distribution packages by source package, and everything built elsewhere by its upstream version.
  inventory(server) {
    const { report } = server, ecosystem = this.ecosystem(report.os), rows = [], software = new Map();
    const show = (label, version, source, where, slugs) => { const key = `${label} ${version} ${where}`; if (!software.has(key)) software.set(key, { name: label, version, source, where, auto_update: where !== 'system' ? false : distro.has(source) ? report.auto.on : new RegExp(source.split('.')[0], 'i').test(report.auto.origins), eol: slugs?.[3] || null }); return key; };
    // Old kernels stay installed next to the new one. Only the newest counts; a server that still runs an older one gets the "restart" finding.
    const kernels = new Map(); for (const item of report.packages) if (/^linux(-|$)/.test(item.name) && (!kernels.has(item.name) || compareDeb(item.version, kernels.get(item.name)) > 0)) kernels.set(item.name, item.version);
    for (const item of report.packages) {
      if (kernels.has(item.name) && kernels.get(item.name) !== item.version) continue;
      const source = origin(item.name, item.version, report.os), match = nameOf(item.name), foreign = !distro.has(source), version = upstreamOf(item.version);
      const shown = match && version ? show(match[1], version, source, 'system', match) : null;
      if (!foreign && ecosystem) rows.push({ ecosystem, name: item.name, version: item.version, label: match?.[1] || item.name, shown, source, where: 'system', deb: true });
      else if (foreign && match?.[2] && version) rows.push({ ecosystem: 'Bitnami', name: match[2], version, label: match[1], shown, source, where: 'system' });
    }
    for (const item of report.runtimes) { const match = nameOf(item.name); if (match && ![...software.values()].some(entry => entry.name === match[1] && entry.version === item.version)) { const shown = show(match[1], item.version, 'installed by hand', 'system', match); if (match[2]) rows.push({ ecosystem: 'Bitnami', name: match[2], version: item.version, label: match[1], shown, source: 'installed by hand', where: 'system' }); } }
    for (const item of report.container_versions) { const match = nameOf(item.name); if (match) { const version = upstreamOf(item.version) || item.version, shown = show(match[1], version, 'container image', item.container, match); if (match[2]) rows.push({ ecosystem: 'Bitnami', name: match[2], version, label: match[1], shown, source: 'container image', where: item.container }); } }
    return { rows, software };
  }
  // The bugs of each row: fixes have a fix above its version, waiting have no fix yet. rows: [{ ecosystem, name, version, where, deb }].
  async bugs(rows) {
    const cache = this.s.store.os, changed = new Map(), hits = await this.s.advisories.match(rows.map(row => ({ ...row, manifest_path: row.where })), changed), out = [];
    const found = rows.map(row => ({ row, ids: hits.get([row.ecosystem, row.name, row.version, row.where].join('\u0000')) || [] })).filter(entry => entry.ids.length);
    const wanted = [...new Set(found.flatMap(entry => entry.ids))].filter(id => { const known = cache.get(id); return !known || this.s.now() - known.at > 14 * DAY || (known.modified ?? null) !== (changed.get(id) ?? null); });
    await mapLimit(wanted, 32, async id => { try { const response = await this.s.fetchImpl(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`, { signal: AbortSignal.timeout(20000) }); if (response.ok) cache.set(id, { ...shrink(await response.json(), this.s.now()), modified: changed.get(id) ?? null }); } catch { /* the next check asks again */ } });
    const kev = await this.s.advisories.kev().catch(() => new Set(this.s.store.main.kev.ids));
    for (const { row, ids } of found) {
      const compare = row.deb ? compareDeb : compareVersions, fixes = new Map(), waiting = new Map();
      for (const id of ids) {
        const advisory = cache.get(id); if (!advisory) continue;
        const fixed = advisory.fixed[`${row.ecosystem}|${row.name}`] || [], version = fixed.filter(value => compare(value, row.version) > 0).sort(compare)[0] || null; if (!version && fixed.length) continue;
        const bug = { id, version, severity: advisory.backdoor ? 'critical' : advisory.severity, kev: advisory.cves.some(cve => kev.has(cve)), backdoor: !!advisory.backdoor, cve: advisory.cves[0] || id, summary: advisory.summary }, list = version ? fixes : waiting, known = list.get(bug.cve);
        // Two advisories can tell of the same bug, for example the CVE and the notice of the distribution.
        if (!known) { list.set(bug.cve, bug); continue; }
        if (version && compare(version, known.version) > 0) known.version = version; if (severityRank[bug.severity] < severityRank[known.severity]) known.severity = bug.severity; known.kev ||= bug.kev; known.backdoor ||= bug.backdoor;
      }
      const sorted = list => [...list.values()].sort((a, b) => Number(b.backdoor) - Number(a.backdoor) || Number(b.kev) - Number(a.kev) || severityRank[a.severity] - severityRank[b.severity]);
      for (const cve of fixes.keys()) waiting.delete(cve);
      if (fixes.size || waiting.size) out.push({ row, compare, fixes: sorted(fixes), waiting: sorted(waiting) });
    }
    return out;
  }
  async match(server) {
    const { rows, software } = this.inventory(server), findings = [], quiet = [];
    const tell = bugs => bugs.slice(0, 5).map(bug => `${bug.cve}${bug.backdoor ? ' (backdoor)' : bug.kev ? ' (exploited)' : ''}: ${bug.summary}`).join('\n');
    for (const { row, compare, fixes, waiting } of await this.bugs(rows)) {
      const place = row.where === 'system' ? '' : ` in ${row.where}`, name = `${row.label} ${upstreamOf(row.version) || row.version}${place}`;
      // A usual system has hundreds of bugs without a fix, most of them old or minor. Only a backdoor and a bug that attackers use are urgent.
      const urgent = waiting.filter(bug => bug.backdoor || bug.kev), serious = waiting.filter(bug => !urgent.includes(bug) && severityRank[bug.severity] <= 1);
      if (serious.length) quiet.push(`${name}: ${serious.length}`);
      if (urgent.length) findings.push({ rule: 'software-unfixed', key: `${row.name} ${row.where}`, severity: 'critical', exploited: urgent.some(bug => bug.kev), title: `${name}: ${urgent[0].backdoor ? 'this version has a backdoor' : 'attackers use a bug in this version'}, and there is no fix yet`,
        detail: tell(urgent), fix: `${row.where === 'system' ? `Remove ${row.name} or turn it off` : `Stop ${row.where} or use another image`} until there is a fixed version. cState tells you when there is one.`, advisories: urgent.map(bug => ({ id: bug.cve, kev: bug.kev })) });
      if (!fixes.length) continue;
      const exploited = fixes.some(fix => fix.kev), backdoor = fixes[0].backdoor, target = fixes.map(fix => fix.version).sort(compare).at(-1);
      findings.push({ rule: 'software', key: `${row.name} ${row.where}`, severity: exploited ? 'critical' : fixes[0].severity, exploited, title: `${name}: ${backdoor ? 'this version has a backdoor' : exploited ? 'attackers use a bug in this version' : `${fixes.length} known bug${fixes.length > 1 ? 's' : ''} with a fix`}`,
        detail: tell(fixes), fix: `${row.where === 'system' ? `Update ${row.name} to ${target} or later, then restart it.` : `Pull a newer image for ${row.where}. It needs ${row.label} ${target} or later.`}${backdoor ? ' Then check the sign-ins, users and scheduled jobs, because someone could have used the backdoor.' : ''}`,
        package: { name: row.label, version: row.version, fixed_version: target, source: row.source }, advisories: fixes.map(fix => ({ id: fix.cve, kev: fix.kev })) });
      if (row.shown) { const item = software.get(row.shown); item.exploited ||= exploited; item.fixed_version = target; }
    }
    if (quiet.length) findings.push({ rule: 'software-waiting', key: 'packages', severity: 'info', title: `${quiet.length} package${quiet.length > 1 ? 's have' : ' has'} serious bugs without a fix`, detail: quiet.slice(0, 20).join('\n') + (quiet.length > 20 ? `\nand ${quiet.length - 20} more` : ''), fix: 'There is nothing to install yet. cState looks for a fix by itself.' });
    // Old release lines get no more fixes, so an advisory may never name them.
    for (const item of software.values()) {
      const cycle = item.eol ? await this.cycle(item.eol, item.version) : null; delete item.eol; if (!cycle) continue;
      item.latest = cycle.latest || null; item.ends_at = typeof cycle.eol === 'string' ? cycle.eol : null;
      const over = cycle.eol === true || (item.ends_at && Date.parse(item.ends_at) < this.s.now());
      if (over && !distro.has(item.source)) findings.push({ rule: 'software-end', key: `${item.name} ${cycle.cycle} ${item.where}`, severity: 'medium', title: `${item.name} ${cycle.cycle}${item.where === 'system' ? '' : ' in ' + item.where} gets no more security fixes`, detail: item.ends_at ? `Support ended on ${item.ends_at}.` : null, fix: `Move to a newer ${item.name} release line.`, package: { name: item.name, version: item.version, fixed_version: null, source: item.source } });
    }
    server.software = [...software.values()].map(item => ({ exploited: false, fixed_version: null, latest: null, ends_at: null, ...item })).sort((a, b) => Number(b.exploited) - Number(a.exploited) || a.name.localeCompare(b.name)); server.matched_at = this.s.now(); this.all.touch(server.id);
    const outcome = this.s.assets.reconcile(this.asset(server), ['software', 'software-end', 'software-unfixed', 'software-waiting'], findings);
    if (outcome.fixed.length) this.event(server, `${outcome.fixed.length} finding${outcome.fixed.length > 1 ? 's' : ''} fixed`);
    this.react(server, outcome.opened); this.settle(server, this.settings(server));
  }
  async cycle(product, version) {
    const cache = this.s.store.main.feeds, key = 'eol:' + product;
    if (!cache[key] || this.s.now() - cache[key].at > DAY) {
      try { const response = await this.s.fetchImpl(`https://endoflife.date/api/${product}.json`, { signal: AbortSignal.timeout(15000) }); if (response.ok) cache[key] = { at: this.s.now(), rows: (await response.json()).slice(0, 80).map(row => ({ cycle: String(row.cycle), eol: row.eol, latest: row.latest })) }; }
      catch { /* keep the old answer */ }
    }
    return cache[key]?.rows.find(row => version === row.cycle || version.startsWith(row.cycle + '.')) || null;
  }
  // New advisories reach a server that did not change. One request covers a thousand packages.
  async watch() {
    if (this.matching) return; this.matching = true;
    try { for (const server of this.all.all()) if (server.report && !server.paused && !this.looking.has(server.id)) await this.match(server).catch(error => this.s.logger.error(`Advisory check for ${server.name} failed: ${error.message}`)); this.silence(); }
    finally { this.matching = false; }
  }
  silence() { for (const server of this.all.all()) this.quiet(server); }
  // A server that stops sending reports is a device alert, and so is its first report after that.
  quiet(server) {
    const silent = server.last_report_at && !server.paused && this.s.now() - Date.parse(server.last_report_at) > 6 * 3600000;
    const { opened, fixed } = this.s.assets.reconcile(this.asset(server), ['silent'], silent ? [{ rule: 'silent', key: 'report', severity: 'medium', title: `${server.name} sends no reports`, detail: `The last report came at ${server.last_report_at}. ${server.error || ''}`.trim(), fix: server.source === 'ssh' ? 'Check that the runner is on and can reach the server over SSH.' : 'Check the timer cstate-report on the server.' }] : []);
    if (opened.length) this.tellSilent(server);
    else if (fixed.length && !server.paused) this.tell(server, 'ok', `${server.name} sends reports again`);
  }
  tellSilent(server) { this.tell(server, 'problem', `${server.name} sends no reports`, `The last report came at ${server.last_report_at.slice(0, 16).replace('T', ' ')} UTC.`); }
  tell(server, state, title, detail) { this.s.events?.enqueue('device.alert', { device: server.name, kind: 'offline', state, title, ...(detail ? { detail } : {}) }).catch?.(() => {}); }
}

// The words of an advisory about code that someone put in on purpose. "Attackers can install a backdoor" is not one.
const planted = /\bmalicious code (was|has been|is) (discovered|found|injected|added|present)|\bbackdoored\b|\b(has|had|contain(s|ed|ing)?|includ(es|ed|ing)|hidden|embedded|introduc(es|ed|ing))\b[^.;]{0,60}\bbackdoor/i;
const isBackdoor = vuln => planted.test(`${vuln.summary || ''}\n${vuln.details || ''}`) || (vuln.affected || []).some(affected => /backdoor/i.test(affected.ecosystem_specific?.priority_reason || ''));
// Keep only what a server check needs from an OSV record.
export function shrink(vuln, at) {
  const cves = [...new Set(JSON.stringify([vuln.id, vuln.aliases, vuln.upstream, vuln.related]).match(/CVE-\d{4}-\d{4,}/g) || [])].slice(0, 20), fixed = {};
  for (const affected of vuln.affected || []) { const key = `${affected.package?.ecosystem}|${affected.package?.name}`; for (const range of affected.ranges || []) for (const event of range.events || []) if (event.fixed && range.type !== 'GIT' && !(fixed[key] ||= []).includes(event.fixed)) fixed[key].push(event.fixed); }
  const named = { critical: 'critical', high: 'high', important: 'high', medium: 'medium', moderate: 'medium', low: 'low', negligible: 'info', unimportant: 'info' }, vendor = named[String((vuln.severity || []).find(entry => /^(Ubuntu|Debian)$/i.test(entry.type))?.score || vuln.database_specific?.severity || '').toLowerCase()];
  const score = cvss3((vuln.severity || []).find(entry => /CVSS_V3/.test(entry.type))?.score);
  return { at, cves, fixed, severity: vendor || (score !== null ? severityFromScore(score) : 'medium'), summary: String(vuln.summary || vuln.details || vuln.id).split('\n')[0].slice(0, 200), ...(isBackdoor(vuln) ? { backdoor: true } : {}) };
}
