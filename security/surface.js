import { createHash } from 'node:crypto';
import { promises as dns } from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { Assets } from './assets.js';
import { sshExchanges, tlsQuantum } from './quantum.js';
import { apiPages, badPorts, browserSecrets, claimable, edges, files, jwt, names, ports, products, takeover } from './surface-data.js';
import { mapLimit, need, nowISO, severityRank } from './util.js';

const DAY = 86400000, HOUR = 3600000, BODY = 512 * 1024;
const hostPattern = /^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/;
export const isPrivate = ip => /^(0\.|10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|22[4-9]\.|23\d\.|24\d\.|25[0-5]\.)/.test(ip) || /^(::1?$|fe[89ab]|f[cd]|::ffff:)/i.test(ip);
const title = body => (/<title[^>]{0,500}>([^<]{0,200})/i.exec(body)?.[1] || '').replace(/\s+/g, ' ').trim() || null;

// One GET to one address. The name travels in Host and SNI, so DNS cannot change the target between two steps.
export function get(host, path = '/', { ip, port = 443, secure = true, headers = {}, timeout = 10000, limit = BODY, trust = false } = {}) {
  return new Promise((resolve, reject) => {
    const request = (secure ? https : http).request({ host: ip, port, path, method: 'GET', servername: host, rejectUnauthorized: trust, agent: false, timeout, headers: { Host: host, 'User-Agent': 'cState-MonitorBot security check', Accept: '*/*', 'Accept-Encoding': 'identity', ...headers } }, response => {
      const socket = response.socket, certificate = secure ? socket.getPeerCertificate() : null, tls = secure ? { ok: socket.authorized === true, error: socket.authorizationError ? String(socket.authorizationError) : null, expires_at: certificate?.valid_to ? new Date(certificate.valid_to).toISOString() : null, issuer: certificate?.issuer?.O || certificate?.issuer?.CN || null } : null;
      const chunks = []; let size = 0, done = false;
      const end = () => { if (!done) { done = true; clearTimeout(timer); resolve({ status: response.statusCode, headers: response.headers, body: Buffer.concat(chunks).toString('utf8'), tls }); } };
      response.on('data', chunk => { size += chunk.length; chunks.push(chunk); if (size >= limit) { end(); request.destroy(); } }); response.on('end', end); response.on('close', end); response.on('error', end);
    });
    const timer = setTimeout(() => request.destroy(new Error('timeout')), timeout + 5000);
    // A server may change to another protocol (101). Then there is no answer to wait for.
    request.on('upgrade', (_, socket) => { socket.destroy(); clearTimeout(timer); reject(new Error('The server changed the protocol.')); });
    request.on('timeout', () => request.destroy(new Error('timeout'))); request.on('error', error => { clearTimeout(timer); reject(error); }); request.end();
  });
}
const connects = (ip, port, timeout = 2500) => new Promise(resolve => { const socket = net.connect({ host: ip, port, timeout }); const end = value => { socket.destroy(); resolve(value); }; socket.once('connect', () => end(true)); socket.once('timeout', () => end(false)); socket.once('error', () => end(false)); });

// The host name that a monitor checks. A changed monitor has a new site object, so the answer can be kept.
const hostNames = new WeakMap();
const hostNameOf = site => {
  if (!hostNames.has(site)) { let name = null; try { name = new URL(site.url || `https://${site.host}`).hostname; } catch { /* no address */ } hostNames.set(site, name); }
  return hostNames.get(site);
};

export class Surface {
  // resolver, get and connects can be replaced for a check without a network.
  constructor(service, tools = {}) { this.s = service; this.running = new Map(); this.resolver = tools.resolver || new dns.Resolver({ timeout: 3000, tries: 2 }); this.get = tools.get || get; this.connects = tools.connects || connects; this.quantum = tools.quantum || tlsQuantum; this.exchanges = tools.exchanges || sshExchanges; }
  get domains() { return this.s.store.main.domains; }
  get hosts() { return this.s.store.hosts; }
  domain(id) { const domain = this.domains[id]; need(domain, 'Domain not found.', 404); return domain; }
  host(name) { const host = this.hosts.get(String(name)); need(host, 'Host not found.', 404); return host; }
  of(domain) { return this.hosts.all().filter(host => host.domain_id === domain.id); }

  summary(domain) {
    const hosts = this.of(domain).filter(host => !host.ignored);
    return { id: domain.id, name: domain.name, verified: domain.verified, verify: domain.verified ? null : { record: `_cstate.${domain.name}`, value: domain.proof }, active: domain.active, last_scan_at: domain.last_scan_at, scanning: this.running.get(domain.id) || false, hosts: hosts.length, open: hosts.reduce((sum, host) => sum + this.s.assets.all(Assets.ref('host', host.name)).filter(finding => finding.state === 'open' && severityRank[finding.severity] <= 2).length, 0), error: domain.error || null };
  }
  hostSummary(host) {
    const { hash, checked_at, ...rest } = host, server = this.s.store.servers.all().find(entry => entry.address && host.addresses.includes(entry.address)), monitor = this.s.runtime?.monitors.find(entry => hostNameOf(entry.site) === host.name);
    return { ...rest, new: this.s.now() - Date.parse(host.first_seen) < 7 * DAY && host.first_seen !== this.domains[host.domain_id]?.first_scan_at, server_id: server?.id || null, monitor_id: monitor?.id || null, counts: this.s.assets.counts(Assets.ref('host', host.name)), checked_at: checked_at || null };
  }
  list() { return { domains: Object.values(this.domains).map(domain => this.summary(domain)) }; }
  listHosts({ domain, state, q } = {}) {
    const rows = this.hosts.all().filter(host => (!domain || host.domain_id === domain) && (!state || host.state === state) && (!q || `${host.name} ${host.product || ''} ${host.http?.title || ''}`.toLowerCase().includes(String(q).toLowerCase()))).map(host => this.hostSummary(host));
    const weight = host => host.counts.critical * 1000 + host.counts.high * 100 + host.counts.medium * 10 + host.counts.low;
    return { hosts: rows.sort((a, b) => Number(a.ignored) - Number(b.ignored) || weight(b) - weight(a) || Number(b.new) - Number(a.new) || a.name.localeCompare(b.name)) };
  }

  async create(input, principal) {
    this.s.assertWritable();
    const name = String(input.name || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/\.$/, '');
    need(hostPattern.test(name), 'Give a domain name such as example.com.'); need(input.confirm_rights === true, 'Confirm that this domain is yours, or that its owner lets you check it.');
    const id = name.replace(/\./g, '-'); need(!this.domains[id], 'That domain is added already.', 409); need(Object.keys(this.domains).length < 100, 'There are 100 domains already.');
    // On a hosted MonitorBot a TXT record proves the right to send requests. On your own server you are the one who sends them.
    const hosted = !!this.s.plan?.get?.(), proof = 'cstate-' + createHash('sha256').update(this.s.key).update(name).digest('hex').slice(0, 32);
    this.domains[id] = { id, name, verified: !hosted, proof, active: true, added_at: nowISO(this.s.now), last_scan_at: null, first_scan_at: null, last_names_at: 0 };
    this.s.log('domain added', name, principal); this.s.store.save();
    if (!hosted) this.scan(id); else await this.verify(id, principal).catch(() => {});
    return this.summary(this.domains[id]);
  }
  async verify(id, principal) {
    const domain = this.domain(id); if (domain.verified) return this.summary(domain);
    const rows = await this.resolver.resolveTxt(`_cstate.${domain.name}`).catch(() => []);
    need(rows.some(row => row.join('') === domain.proof), `No TXT record _cstate.${domain.name} with this value yet. DNS can take a few minutes.`, 409, 'domain_not_verified');
    domain.verified = true; this.s.log('domain verified', domain.name, principal); this.s.store.save(); this.scan(id);
    return this.summary(domain);
  }
  update(id, input, principal) { const domain = this.domain(id); if ('active' in input) { need(typeof input.active === 'boolean', 'active must be true or false.'); domain.active = input.active; } this.s.log('domain changed', domain.name, principal); this.s.store.save(); return this.summary(domain); }
  remove(id, principal) { const domain = this.domain(id); for (const host of this.of(domain)) { this.hosts.delete(host.name); this.s.assets.drop(Assets.ref('host', host.name)); } delete this.domains[id]; this.s.log('domain removed', domain.name, principal); this.s.store.save(); return { deleted: true }; }
  updateHost(name, input, principal) {
    const host = this.host(name);
    // Every field first: a refused change must change nothing.
    if ('public' in input) need([true, false, null].includes(input.public), 'public must be true, false or null.');
    if ('ignored' in input) need(typeof input.ignored === 'boolean', 'ignored must be true or false.');
    if ('note' in input) need(typeof input.note === 'string' && input.note.length <= 500, 'The note is up to 500 characters.');
    if ('public' in input) { host.public = input.public; if (input.public) for (const finding of this.s.assets.all(Assets.ref('host', name))) if (finding.rule === 'admin' && finding.state === 'open') { finding.state = 'dismissed'; finding.state_reason = 'Meant to be public'; finding.state_by = this.s.who(principal); finding.events.push({ at: nowISO(this.s.now), kind: 'dismissed', by: this.s.who(principal), note: 'Meant to be public' }); } }
    if ('ignored' in input) host.ignored = input.ignored;
    // "Still needed?" comes back after 90 days.
    if (input.needed === true) host.needed_at = nowISO(this.s.now);
    if ('note' in input) host.note = input.note;
    this.hosts.touch(name); this.s.log('host changed', name, principal); this.s.store.save();
    return this.hostSummary(host);
  }
  async monitor(name, principal) {
    const host = this.host(name); need(this.s.runtime, 'Monitors are not available here.', 409); need(host.state === 'live' && host.http, 'This host has no web page to watch.', 409);
    const cap = this.s.plan?.cap('monitors') ?? null; need(cap === null || this.s.runtime.monitors.length < cap, `Your plan includes ${cap} monitors.`, 409, 'limit_monitors');
    const id = ('web-' + name.replace(/[^a-z0-9]+/g, '-')).slice(0, 60).replace(/-+$/, ''); await this.s.runtime.addMonitors([{ id, type: 'http', name, url: `https://${name}/` }]); this.s.log('monitor added', name, principal);
    return { host: this.hostSummary(host), monitor_id: id };
  }

  // ---------- finding hosts ----------
  async discover(domain, note) {
    const found = new Map(), add = (name, by) => { const value = String(name).toLowerCase().replace(/^\*\./, '').replace(/\.$/, ''); if (hostPattern.test(value) && (value === domain.name || value.endsWith('.' + domain.name)) && found.size < 2000) found.set(value, new Set([...(found.get(value) || []), by])); };
    add(domain.name, 'names'); for (const host of this.of(domain)) for (const by of host.found_by) add(host.name, by);
    for (const monitor of this.s.runtime?.monitors || []) try { add(new URL(monitor.site.url || `https://${monitor.site.host}`).hostname, 'monitor'); } catch { /* not a web address */ }
    note('Reading certificate logs');
    const json = async url => { const response = await this.s.fetchImpl(url, { signal: AbortSignal.timeout(45000), headers: { Accept: 'application/json', 'User-Agent': 'cState-MonitorBot' } }); if (!response.ok) throw new Error(`${new URL(url).host} answered ${response.status}`); return response.json(); };
    // Two independent readers of the same public logs. One is enough.
    const logs = await Promise.allSettled([json(`https://crt.sh/?q=${encodeURIComponent('%.' + domain.name)}&output=json&exclude=expired`).then(rows => rows.slice(0, 20000).forEach(row => String(row.name_value).split('\n').forEach(name => add(name, 'certificates')))),
      json(`https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(domain.name)}&include_subdomains=true&expand=dns_names`).then(rows => rows.forEach(row => (row.dns_names || []).forEach(name => add(name, 'certificates'))))]);
    domain.error = logs.every(entry => entry.status === 'rejected') ? 'The certificate logs did not answer. Only known and common names were checked.' : null;
    if (!domain.verified) return found;
    note('Trying common names');
    const wild = await this.resolver.resolve4(`cstate-${createHash('sha256').update(domain.proof).digest('hex').slice(0, 12)}.${domain.name}`).catch(() => []);
    await mapLimit(names.map(name => `${name}.${domain.name}`).filter(name => !found.has(name)), 20, async name => {
      const addresses = await this.resolver.resolve4(name).catch(() => null), alias = addresses ? null : await this.resolver.resolveCname(name).catch(() => null);
      if (alias || (addresses && !(wild.length && addresses.every(address => wild.includes(address))))) add(name, 'names');
    });
    return found;
  }
  async mail(domain) {
    const [mx, txt, ns, dmarc] = await Promise.all([this.resolver.resolveMx(domain.name).catch(() => []), this.resolver.resolveTxt(domain.name).catch(() => []), this.resolver.resolveNs(domain.name).catch(() => []), this.resolver.resolveTxt(`_dmarc.${domain.name}`).catch(() => [])]);
    const spf = txt.map(row => row.join('')).find(row => /^v=spf1/i.test(row)), policy = dmarc.map(row => row.join('')).find(row => /^v=DMARC1/i.test(row)), out = [];
    domain.records = { mx: mx.map(row => row.exchange), spf: spf || null, ns };
    if (!policy) out.push({ rule: 'mail', key: 'dmarc', severity: mx.length ? 'medium' : 'low', title: `Anyone can send mail as ${domain.name}`, detail: 'There is no DMARC record.', fix: `Add a TXT record _dmarc.${domain.name} with "v=DMARC1; p=quarantine". Start with p=none and a report address if you send mail from many places.` });
    else if (/p=none/i.test(policy)) out.push({ rule: 'mail', key: 'dmarc', severity: 'low', title: `DMARC for ${domain.name} only watches`, detail: policy.slice(0, 200), fix: 'Read the reports, then change p=none to p=quarantine.' });
    if (!spf && mx.length) out.push({ rule: 'mail', key: 'spf', severity: 'low', title: `${domain.name} has no SPF record`, detail: null, fix: 'Add a TXT record that lists the services that send your mail.' });
    return out;
  }

  // ---------- one host ----------
  async check(domain, name, found_by, known, { origins = [] } = {}) {
    const at = nowISO(this.s.now), findings = [], add = (rule, key, severity, title_, detail, fix, extra) => findings.push({ rule, key, severity, title: title_, detail, fix, ...extra });
    const cname = (await this.resolver.resolveCname(name).catch(() => []))[0]?.toLowerCase() || null, addresses = [...await this.resolver.resolve4(name).catch(() => []), ...await this.resolver.resolve6(name).catch(() => [])];
    const host = { ...(known || { first_seen: at, public: null, ignored: false, note: '' }), name, domain_id: domain.id, found_by: [...found_by], addresses, cname, last_seen: at, checked_at: at, ports: [], http: null, tls: null, product: null, sign_in: false, behind: null, state: addresses.length ? 'quiet' : cname ? 'dangling' : 'gone' };
    if (host.state === 'gone') return { host: known ? host : null, findings };
    if (host.state === 'dangling') {
      const missing = await this.resolver.resolveCname(cname).then(() => false, error => ['ENOTFOUND', 'NXDOMAIN'].includes(error.code));
      add('dangling', cname, claimable.test(cname) && missing ? 'high' : 'medium', `${name} points to a name that is gone`, `It is an alias for ${cname}, which has no address.${claimable.test(cname) && missing ? ' Anyone can register that name and then answer as your site, with a valid certificate.' : ''}`, `Remove the DNS record ${name}, or point it to something you own.`);
      return { host, findings };
    }
    const open = addresses.filter(address => !isPrivate(address)), ip = open[0];
    if (!ip) { add('private', 'address', 'info', `${name} shows a private address`, addresses.join(', '), 'Move internal names to an internal DNS server if the name tells too much.'); return { host, findings }; }

    const page = async (path, options = {}) => { try { return await this.get(name, path, { ip, secure: web.secure, port: web.port, ...options }); } catch { return null; } };
    const web = { secure: true, port: 443 };
    let first = await page('/', { trust: true }), broken = null;
    if (!first) { first = await page('/', { trust: false }); broken = first?.tls?.error || null; }
    if (!first) { web.secure = false; web.port = 80; first = await page('/'); if (first && !/^https:/.test(first.headers.location || '')) add('tls', 'none', 'medium', `${name} has no HTTPS`, 'Only plain HTTP answers.', 'Get a certificate and send visitors to HTTPS.'); }
    const cdn = first ? edges.find(([, test]) => test(first.headers)) : null; host.behind = cdn?.[0] || null;
    // The shared addresses of a CDN say nothing about your own server.
    if (!host.behind) { const list = Object.keys(ports).map(Number), answers = await mapLimit(list, 15, port => this.connects(ip, port)); host.ports = list.filter((port, index) => answers[index]); if (host.ports.length > 20) host.ports = []; }
    else host.ports = [web.port];
    for (const port of host.ports) if (badPorts[port]) add('port', String(port), badPorts[port], `Port ${port} is open to the internet: ${ports[port]}`, `${ip}:${port} accepts connections.`, badPorts[port] === 'medium' ? 'Close the port, or put a sign-in or a VPN in front of it.' : 'Close it in the firewall now. Let the service listen on a private address, and look at its log for connections you do not know.');
    if (!first) return { host, findings };

    host.state = 'live';
    if (first.tls) {
      host.tls = { expires_at: first.tls.expires_at, issuer: first.tls.issuer, ok: !broken }; const left = first.tls.expires_at ? (Date.parse(first.tls.expires_at) - this.s.now()) / DAY : 99;
      if (left < 0) add('tls', 'expired', 'high', `The certificate of ${name} has expired`, `It ended on ${first.tls.expires_at.slice(0, 10)}.`, 'Renew it, and check why the automatic renewal did not run.');
      else if (broken) add('tls', 'invalid', 'medium', `Browsers do not trust the certificate of ${name}`, broken, 'Use a certificate for this exact name.');
      else if (left < 10) add('tls', 'soon', 'medium', `The certificate of ${name} ends in ${Math.ceil(left)} days`, 'Automatic renewal normally runs earlier.', 'Check the renewal.');
    }
    if (web.secure) {
      host.quantum = await this.quantum(ip, name).catch(() => null);
      if (host.quantum === false) add('quantum', 'tls', 'low', `${name} has no post-quantum key exchange`, `Traffic that someone stores today can be opened later with a quantum computer.${host.behind ? ` ${host.behind} answers this. Your own server was not checked.` : ''}`, host.behind ? `Turn on TLS 1.3 with X25519MLKEM768 at ${host.behind}, and at your own server.` : 'Turn on TLS 1.3 with the group X25519MLKEM768. nginx and Apache need OpenSSL 3.5 or newer. Keep X25519 beside it for old browsers.');
    }
    // Follow redirects on the same host only.
    let shown = first; for (let hop = 0; hop < 3 && shown && [301, 302, 303, 307, 308].includes(shown.status); hop++) { if (!shown.headers.location) break; let next; try { next = new URL(shown.headers.location, `http${web.secure ? 's' : ''}://${name}/`); } catch { break; } if (next.hostname !== name) break; if (next.protocol === 'https:' && !web.secure) break; shown = await page(next.pathname + next.search) || shown; if (shown === first) break; }
    host.http = { status: first.status, title: title(shown.body), server: String(first.headers['server'] || '').slice(0, 80) || null, location: first.headers.location ? String(first.headers.location).slice(0, 300) : null };
    const all = JSON.stringify(shown.headers) + shown.body, product = products.find(([, pattern]) => pattern.test(all));
    host.sign_in = /<input[^>]+type=["']?password/i.test(shown.body); host.product = product?.[0] || null;
    if (product && !host.public) {
      const [label, , openly, edge] = product;
      if (openly && !host.sign_in && shown.status === 200) add('admin', label, 'high', `${label} is open to everyone`, 'It answers without a sign-in.', 'Put it behind a VPN, an identity-aware proxy or a firewall rule.');
      else if (edge) add('admin', label, 'high', `${label} faces the internet`, 'Attackers look for these devices first, and new bugs in them are used within hours.', 'Install the newest version today, limit who can reach the admin page, and watch the news of the vendor.');
      else add('admin', label, 'medium', `The sign-in page of ${label} is open to the internet`, `${host.http.title || ''}`.trim() || null, 'Limit it to your addresses or a VPN. If it must be public, mark it as meant to be public.');
    }
    if (/^<title>Index of \//m.test(shown.body) || /<h1>Index of \//.test(shown.body)) add('listing', '/', 'medium', `${name} lists its files`, title(shown.body), 'Turn off directory listing.');

    // A page that answers the same to every address hides nothing; compare with an address that cannot exist.
    const nothing = await page(`/cstate-${createHash('sha256').update(name).digest('hex').slice(0, 16)}`, { limit: 65536 });
    await mapLimit(files, 5, async ([path, test, severity, title_, detail]) => { const answer = await page(path, { limit: 65536 }); if (answer?.status === 200 && test(answer.body, answer.headers['content-type'] || '') && !(nothing?.status === 200 && nothing.body === answer.body)) add('file', path, severity, `${title_} on ${name}`, `https://${name}${path}${detail ? '. ' + detail : ''}`, severity === 'critical' ? 'Block it now, then change every password and key in it. Assume that someone has a copy.' : 'Block it in the web server.', { exploited: false }); });
    const apis = (await mapLimit(apiPages, 5, async ([path, test]) => { const answer = await page(path, { limit: 65536 }); return answer?.status === 200 && test(answer.body) ? path.split('?')[0] : null; })).filter(Boolean);
    if (apis.length && !host.public) add('api', 'description', 'low', `${name} describes its whole API to everyone`, apis.join(', '), 'Show it only to signed-in users, unless it is a public API. Then mark the host as meant to be public.');
    // An MCP server gives tools to AI apps. One read request; a server with a sign-in answers 401.
    const tools = host.public ? null : await page('/mcp', { headers: { Accept: 'application/json, text/event-stream' }, timeout: 4000, limit: 4096 });
    if (tools && ![401, 403].includes(tools.status) && /^\s*\{[^]*"jsonrpc"\s*:\s*"2\.0"/.test(tools.body) && !product) add('admin', 'MCP server', 'medium', `An MCP server on ${name} answers without a sign-in`, `https://${name}/mcp`, 'Ask for a sign-in, or let only your addresses in. If everyone may use its tools, mark the host as meant to be public.');
    const echo = await page('/', { headers: { Origin: 'https://cstate-check.invalid' }, limit: 1024 });
    if (echo?.headers['access-control-allow-origin'] === 'https://cstate-check.invalid' && echo.headers['access-control-allow-credentials'] === 'true') add('cors', 'origin', 'high', `${name} lets every website act as a signed-in visitor`, 'It repeats any Origin and allows credentials.', 'Allow only the origins you know.');
    await this.scripts(name, shown, page, add);
    await this.versions(name, first, add);
    if (host.behind) for (const origin of origins) {
      if (addresses.includes(origin.address)) continue;
      const direct = await this.get(name, '/', { ip: origin.address, timeout: 5000, limit: 65536 }).catch(() => null);
      if (direct && direct.status < 400 && first.status < 400 && title(direct.body) && title(direct.body) === title(first.body)) { add('origin', origin.address, 'medium', `${name} also answers past ${host.behind}`, `${origin.name} (${origin.address}) serves the same page directly. An attacker can go around the firewall of ${host.behind}.`, `Let ports 80 and 443 of ${origin.name} accept only the addresses of ${host.behind}.`); break; }
    }
    return { host, findings };
  }
  async scripts(name, shown, page, add) {
    const list = [...shown.body.matchAll(/<script[^>]+src=["']([^"']+)["']/gi)].map(match => { try { return new URL(match[1], `https://${name}/`); } catch { return null; } }).filter(url => url?.hostname === name).slice(0, 15), seen = new Set();
    const look = (body, where) => {
      for (const match of body.matchAll(/\bsb_secret_[A-Za-z0-9_-]{20,}/g)) if (!seen.has(match[0])) { seen.add(match[0]); add('script-secret', 'db:' + createHash('sha256').update(match[0]).digest('hex').slice(0, 16), 'critical', `The admin key of the database is in the page code of ${name}`, `${where} holds a Supabase secret key. It goes past every access rule.`, 'Make a new secret key in Supabase and delete this one. The browser gets only the publishable key.'); }
      for (const format of browserSecrets) { format.regex.lastIndex = 0; for (const match of body.matchAll(format.regex)) { if (seen.has(match[0]) || /example|xxxx|your[_-]/i.test(match[0])) continue; seen.add(match[0]); add('script-secret', createHash('sha256').update(match[0]).digest('hex').slice(0, 16), 'critical', `${format.title} in the page code of ${name}`, `${where} holds ${match[0].slice(0, 6)}…`, 'Revoke the key at its provider now. Then call that service from your server and not from the browser.'); } }
      jwt.lastIndex = 0; for (const match of body.matchAll(jwt)) { try { const role = JSON.parse(Buffer.from(match[0].split('.')[1], 'base64url')).role; if (/service_role|admin/.test(role || '') && !seen.has(match[0])) { seen.add(match[0]); add('script-secret', 'db:' + createHash('sha256').update(match[0]).digest('hex').slice(0, 16), 'critical', `An admin token is in the page code of ${name}`, `${where} holds a token with the role "${role}".`, 'Replace the token now. The browser gets only the public one.'); } } catch { /* not a token with a role */ } }
    };
    look(shown.body, 'The page');
    await mapLimit(list, 4, async url => { const answer = await page(url.pathname + url.search, { limit: 3 * 1024 * 1024 }); if (answer?.status !== 200) return; look(answer.body, url.pathname);
      const map = /sourceMappingURL=([^\s*]+\.map)\s*(?:\*\/)?\s*$/.exec(answer.body.slice(-400))?.[1]; if (map && !seen.has('map') && !map.startsWith('data:')) { let path; try { path = new URL(map, url).pathname; } catch { return; } const source = await page(path, { limit: 2048 }); if (source?.status === 200 && /"version"\s*:\s*3/.test(source.body)) { seen.add('map'); add('source-map', 'map', 'low', `${name} publishes the source of its scripts`, path, 'Do not upload source maps, or limit who can read them.'); } } });
  }
  async versions(name, first, add) {
    const rows = [...`${first.headers.server || ''} ${first.headers['x-powered-by'] || ''}`.matchAll(/(nginx|Apache|PHP|OpenSSL|Tomcat)\/(\d+\.\d+(?:\.\d+)?)/gi)].map(match => ({ ecosystem: 'Bitnami', name: match[1].toLowerCase(), version: match[2], label: match[1], where: name }));
    if (!rows.length) return;
    const bugs = (await this.s.servers.bugs(rows).catch(() => [])).filter(bug => bug.fixes.length);
    for (const { row, fixes, compare } of bugs) { const exploited = fixes.some(fix => fix.kev), target = fixes.map(fix => fix.version).sort(compare).at(-1); add('version', row.name, exploited ? 'critical' : fixes[0].severity === 'critical' ? 'high' : 'medium', `${row.label} ${row.version} on ${name}: ${exploited ? 'attackers use a bug in this version' : `${fixes.length} known bug${fixes.length > 1 ? 's' : ''}`}`, `The answer of the server names this version. A Linux distribution can fix bugs without a new number, so check the package. ${fixes.slice(0, 3).map(fix => fix.cve).join(', ')}`, `Update ${row.label} to ${target} or later, and hide the version.`, { exploited, verdict: exploited ? 'confirmed' : 'plausible', advisories: fixes.map(fix => ({ id: fix.cve, kev: fix.kev })) }); }
    if (!bugs.length) add('version-shown', 'header', 'info', `${name} tells the version of ${rows.map(row => row.label).join(' and ')}`, rows.map(row => `${row.label} ${row.version}`).join(', '), 'Hide it (server_tokens off, expose_php=Off). It helps attackers to pick targets.');
  }

  // ---------- the whole domain ----------
  scan(id) {
    const domain = this.domain(id); if (this.running.has(id)) return this.summary(domain);
    this.running.set(id, { step: 'Starting', done: 0, total: 0 });
    this.last = this.run(domain).catch(error => { domain.error = String(error.message).slice(0, 200); this.s.logger.error(`Surface check of ${domain.name} failed: ${error.message}`); }).finally(() => { this.running.delete(id); this.s.store.save(); });
    return this.summary(domain);
  }
  async run(domain, { only } = {}) {
    const progress = this.running.get(domain.id) || {}, note = step => { progress.step = step; }, first = !domain.first_scan_at;
    const found = await this.discover(domain, note), mail = await this.mail(domain); domain.last_names_at = this.s.now();
    if (domain.verified) {
      // Between two full checks only new hosts get a look, so a forgotten test site shows up within the hour.
      const list = [...found].filter(([name]) => !only || !this.hosts.get(name)); note('Checking hosts'); Object.assign(progress, { done: 0, total: list.length });
      const origins = this.origins(domain);
      await mapLimit(list, 6, async ([name, by]) => {
        if (this.s.stopping || !this.domains[domain.id]) return;
        await this.keep(domain, name, by, { origins, first, mail }); progress.done++;
      });
    }
    if (first) domain.first_scan_at = domain.added_at;
    if (!only) domain.last_scan_at = nowISO(this.s.now);
    this.s.news.detect(); this.s.store.save();
  }
  // Addresses of your own machines. A page behind a CDN must not answer there as well.
  origins(domain) {
    return [...this.s.store.servers.all().filter(server => server.address).map(server => ({ name: server.name, address: server.address })), ...this.of(domain).filter(host => !host.behind && host.state === 'live').map(host => ({ name: host.name, address: host.addresses.find(address => net.isIPv4(address)) })).filter(entry => entry.address)].filter((entry, index, all) => all.findIndex(other => other.address === entry.address) === index).slice(0, 10);
  }
  // Check one host and store what it found.
  async keep(domain, name, by, { origins = [], first = false, mail = [] } = {}) {
    const known = this.hosts.get(name), asset = { type: 'host', id: name, name, kind: 'surface' }, covered = ['dangling', 'private', 'port', 'tls', 'admin', 'listing', 'file', 'api', 'cors', 'script-secret', 'source-map', 'version', 'version-shown', 'origin'];
    const { host, findings } = await this.check(domain, name, by, known, { origins }).catch(error => { this.s.logger.error(`Check of ${name} failed: ${error.message}`); if (known) { known.failed_at = nowISO(this.s.now); this.hosts.touch(name); } return {}; });
    if (!host || !this.domains[domain.id]) return null;
    // A name that is gone leaves the list. Its open findings are fixed.
    if (host.state === 'gone') { this.hosts.delete(name); this.s.assets.reconcile(asset, [...covered, 'quantum'], []); this.s.guide.hostGone(name); return null; }
    if (first) host.first_seen = domain.added_at; delete host.failed_at; this.hosts.put(name, host); this.s.guide.hostBack(name);
    if (name === domain.name) findings.push(...mail);
    // No clear answer about the key exchange leaves the old finding as it is.
    const outcome = this.s.assets.reconcile(asset, [...covered, ...(name === domain.name ? ['mail'] : []), ...(typeof host.quantum === 'boolean' ? ['quantum'] : [])], findings);
    if (!host.ignored) this.react(name, outcome.opened);
    return host;
  }
  // "Check again" for one host, and the test after a gate went up or down.
  async visit(name) {
    const known = this.hosts.get(name), domain = known && this.domains[known.domain_id]; if (!domain?.verified) return null;
    const mail = name === domain.name ? await this.mail(domain) : [], host = await this.keep(domain, name, known.found_by, { origins: this.origins(domain), mail }); this.s.store.save();
    return host;
  }
  // The same for a person who waits for the answer. A name that left DNS gives null.
  async checkNow(name) {
    this.s.assertWritable(); const known = this.host(name); need(this.domains[known.domain_id]?.verified, 'Verify the domain first.', 409);
    await this.visit(name); const host = this.hosts.get(name);
    return host ? this.hostSummary(host) : null;
  }
  // The snooze of these findings ended and the problem is still there.
  again(name, findings) { const host = this.hosts.get(name); if (host && !host.ignored) this.react(name, findings); }
  react(name, opened) {
    for (const finding of opened) {
      if (finding.state !== 'open' || finding.verdict !== 'confirmed' || severityRank[finding.severity] > 1) continue;
      const response = this.s.responses.signal({ kind: 'surface', key: `surface:${finding.id}`, severity: finding.severity, exploited: finding.exploited, host: name, title: finding.title, detail: `${finding.detail || ''}\n${finding.fix || ''}`, finding_ids: [finding.id] });
      if (!response || response.state === 'blocked') this.s.alertAsset(name, [finding], finding, finding.exploited);
    }
  }
  // Names every hour, everything once a day.
  tick(now) {
    for (const domain of Object.values(this.domains)) {
      if (!domain.active || !domain.verified || this.running.size) continue;
      if (!domain.last_scan_at || now - Date.parse(domain.last_scan_at) >= DAY) { this.scan(domain.id); return; }
      if (now - domain.last_names_at >= HOUR) { this.running.set(domain.id, { step: 'Looking for new hosts', done: 0, total: 0 }); this.run(domain, { only: 'new' }).catch(error => this.s.logger.error(`Host search for ${domain.name} failed: ${error.message}`)).finally(() => this.running.delete(domain.id)); return; }
    }
  }
}
