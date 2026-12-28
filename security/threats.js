import { XMLParser } from 'fast-xml-parser';
import { suppliers as known } from './surface-data.js';
import { mapLimit, need, nowISO } from './util.js';

const HOUR = 3600000, DAY = 86400000;
// Feeds with short headlines. An item counts only when it names something you use.
const feeds = [
  ['BleepingComputer', 'https://www.bleepingcomputer.com/feed/'], ['The Hacker News', 'https://feeds.feedburner.com/TheHackersNews'], ['Security Affairs', 'https://securityaffairs.com/feed'],
  ['SANS ISC', 'https://isc.sans.edu/rssfeed_full.xml'], ['CISA', 'https://www.cisa.gov/cybersecurity-advisories/all.xml', 15],
];
const breach = /\b(breach(es|ed)?|hacked|data theft|stolen|steal|leak(s|ed)?|compromised?|intrusion|ransomware|unauthori[sz]ed access|supply[- ]chain attack)\b/i;
const exploited = /\b(exploit(s|ed|ing|ation)?|zero[- ]?days?|0[- ]?days?|in the wild|under attack|mass[- ]scanning|backdoor(s|ed)?|trojani[sz]ed|malicious (code|versions?|releases?|updates?))\b/i;
// The name is only a tool or a lure in these headlines.
const lure = /\b(fake|phishing|impersonat\w*|lure[sd]?|abus(e|es|ed|ing)|spoof\w*|disguised|posing|typosquat\w*|webinar|how to|best practices|patch tuesday|guide)\b/i;
const packageWords = /\b(npm|pypi|packagist|composer|crates?|rubygems|package|library|maintainer|supply[- ]chain)\b/i;
// Packages of a Linux system. A headline must also speak of Linux or packages, and names that are ordinary words do not count.
const systemWords = /\b(linux|debian|ubuntu|kali|fedora|red hat|distributions?|distros?|open[- ]source|packages?|librar(y|ies)|maintainers?|upstream|supply[- ]chain)\b/i;
const ordinary = new Set('apport audit automat base bash blinker cairo constantly dash file flite highway incremental lame less linux mesa nettle newt norm opus parted patch pollinate rich screen shadow shine snappy snowball sphinx supervisor tiff time twisted wheel yarl'.split(' '));
const slug = text => String(text).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 60);
const plain = value => String(value?.['#text'] ?? value ?? '').replace(/<!\[CDATA\[|\]\]>/g, '').replace(/<[^>]+>/g, ' ').replace(/&#(\d+);/g, (_, code) => String.fromCodePoint(Math.min(Number(code), 0x10ffff))).replace(/&(amp|lt|gt|quot|apos|nbsp);/g, (_, name) => ({ amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' })[name]).replace(/\s+/g, ' ').trim();
const whole = word => new RegExp(`(?<![\\w-])${word.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![\\w-])`, /^[A-Z0-9]{2,4}$/.test(word) ? '' : 'i');

export class News {
  constructor(service) { this.s = service; this.reading = false; this.parser = new XMLParser({ ignoreAttributes: false, removeNSPrefix: true, processEntities: false }); }
  get data() { return this.s.store.main.suppliers; }
  get items() { return this.s.store.main.news; }

  // ---------- suppliers ----------
  list() {
    return { suppliers: Object.values(this.data).map(entry => ({ ...entry, news: this.items.filter(item => item.breach && item.matches.some(match => match.type === 'supplier' && match.name === entry.name && match.hit !== false) && this.s.now() - Date.parse(item.at) < 30 * DAY).length })).sort((a, b) => b.news - a.news || a.name.localeCompare(b.name)) };
  }
  create(input, principal) {
    this.s.assertWritable(); need(typeof input.name === 'string' && input.name.trim().length >= 2 && input.name.length <= 60, 'Name the supplier, for example Stripe.');
    const words = input.words === undefined ? [input.name.trim()] : input.words; need(Array.isArray(words) && words.length && words.length <= 10 && words.every(word => typeof word === 'string' && word.trim().length >= 2 && word.length <= 60), 'words lists 1 to 10 names that headlines use.');
    const id = slug(input.name); need(id, 'Name the supplier, for example Stripe.'); need(Object.keys(this.data).length < 300, 'There are 300 suppliers already.');
    this.s.store.main.hidden_suppliers = this.s.store.main.hidden_suppliers.filter(value => value !== id);
    this.data[id] = { id, name: input.name.trim(), why: 'Added by you', words: words.map(word => word.trim()), confirmed: true, added_at: nowISO(this.s.now) };
    this.s.log('supplier added', this.data[id].name, principal); this.s.store.save();
    return this.list().suppliers.find(entry => entry.id === id);
  }
  // A removed supplier stays away, also when a DNS record names it again.
  remove(id, principal) { const entry = this.data[id]; need(entry, 'Supplier not found.', 404); delete this.data[id]; this.s.store.main.hidden_suppliers.push(id); this.s.assets.drop('supplier:' + id); this.s.log('supplier removed', entry.name, principal); this.s.store.save(); return { deleted: true }; }
  detect() {
    const found = (table, value, why) => { for (const [pattern, name, words] of table) if (pattern.test(value)) { const id = slug(name); if (!this.data[id] && !this.s.store.main.hidden_suppliers.includes(id)) this.data[id] = { id, name, why, words: words || [name], confirmed: false, added_at: nowISO(this.s.now) }; return; } };
    for (const domain of Object.values(this.s.store.main.domains)) {
      const records = domain.records || {};
      for (const value of records.mx || []) found(known.mx, value, `MX record of ${domain.name}`); for (const value of records.ns || []) found(known.ns, value, `Name server of ${domain.name}`);
      for (const value of String(records.spf || '').split(/\s+/)) if (/^include:/i.test(value)) found(known.spf, value, `SPF record of ${domain.name}`);
    }
    for (const host of this.s.store.hosts.all()) if (host.cname) found(known.cname, host.cname, `DNS record ${host.name}`);
    for (const repo of Object.values(this.s.store.main.repos)) { if (/github\.com[/:]/.test(repo.url)) found([[/./, 'GitHub']], 'x', `Repository ${repo.name}`); for (const component of this.s.store.repo(repo.id).components) if (component.direct) found(known.packages, component.name, `Package ${component.name} in ${repo.name}`); }
  }

  // ---------- news ----------
  news({ limit = 50 } = {}) { return { news: [...this.items].sort((a, b) => b.at.localeCompare(a.at)).slice(0, Math.min(200, Math.max(1, Number(limit) || 50))) }; }
  parse(source, text) {
    const document = this.parser.parse(text), rows = document.rss?.channel?.item || document.feed?.entry || document.RDF?.item || [], out = [];
    for (const row of (Array.isArray(rows) ? rows : [rows]).slice(0, 60)) {
      const at = Date.parse(plain(row.pubDate || row.published || row.updated || row.date)), links = Array.isArray(row.link) ? row.link : [row.link], first = links.find(entry => !entry?.['@_rel'] || entry['@_rel'] === 'alternate') ?? links[0], link = typeof first === 'object' ? first?.['@_href'] : plain(first);
      if (Number.isFinite(at) && /^https?:\/\//.test(link || '')) out.push({ source, title: plain(row.title).slice(0, 240), text: plain(row.description || row.summary || row.encoded).slice(0, 600), url: String(link).slice(0, 500), at: new Date(at).toISOString() });
    }
    return out;
  }
  // What you use, with the words that name it.
  using() {
    const list = Object.values(this.data).map(entry => ({ type: 'supplier', name: entry.name, id: entry.id, patterns: entry.words.map(whole) })), software = new Map(), packages = new Map();
    for (const server of this.s.store.servers.all()) for (const item of server.software || []) software.set(item.name, [...new Set([...(software.get(item.name) || []), `${item.version} on ${server.name}`])]);
    for (const host of this.s.store.hosts.all()) if (host.product) software.set(host.product, [...new Set([...(software.get(host.product) || []), host.name])]);
    for (const [name, where] of software) list.push({ type: 'software', name, where, patterns: [whole(name)] });
    const shown = new Set([...software.keys()].map(name => name.toLowerCase())), system = new Map();
    for (const server of this.s.store.servers.all()) for (const item of server.report?.packages || []) if (item.name.length >= 4 && !ordinary.has(item.name) && !shown.has(item.name.toLowerCase())) system.set(item.name, [...new Set([...(system.get(item.name) || []), `${item.version} on ${server.name}`])]);
    for (const [name, where] of system) list.push({ type: 'software', system: true, name, where, patterns: [whole(name)] });
    for (const repo of Object.values(this.s.store.main.repos)) for (const component of this.s.store.repo(repo.id).components) if (component.direct && component.name.length >= 4) packages.set(component.name, [...new Set([...(packages.get(component.name) || []), repo.name])]);
    for (const [name, where] of packages) list.push({ type: 'package', name, where, patterns: [whole(name)] });
    return list;
  }
  judge(item, using = this.using()) {
    const matches = using.filter(entry => entry.patterns.some(pattern => pattern.test(item.title)) && (entry.type !== 'package' || packageWords.test(item.title + ' ' + item.text)) && (!entry.system || systemWords.test(item.title + ' ' + item.text))), lured = lure.test(item.title);
    // "Attackers use stolen credentials to access X" is not a breach at X. The name comes first, or right after the breach word.
    const at = breach.exec(item.title)?.index ?? -1;
    for (const match of matches) if (match.type === 'supplier') match.hit = at >= 0 && match.patterns.some(pattern => { const place = pattern.exec(item.title)?.index ?? -1; return place >= 0 && (place < at || /\b(at|of|hits?|hacks?|breach(es)?|breached|compromised?s?)\s+$/i.test(item.title.slice(0, place))); });
    return { matches, breach: !lured && breach.test(item.title), exploited: !lured && exploited.test(item.title) };
  }
  async read() {
    if (this.reading) return; this.reading = true;
    try {
      const cache = this.s.store.main.feeds, fresh = [];
      await mapLimit(feeds, 5, async ([source, url, every = 5]) => {
        const state = cache['news:' + source] ||= { at: 0 }; if (this.s.now() - state.at < every * 60000 - 5000) return; state.at = this.s.now();
        try {
          const response = await this.s.fetchImpl(url, { signal: AbortSignal.timeout(20000), headers: { 'User-Agent': 'cState-MonitorBot', Accept: 'application/rss+xml, application/xml, text/xml', ...(state.etag ? { 'If-None-Match': state.etag } : {}), ...(state.modified ? { 'If-Modified-Since': state.modified } : {}) } });
          if (response.status === 304) return; if (!response.ok) throw new Error(`answered ${response.status}`);
          fresh.push(...this.parse(source, await response.text())); state.etag = response.headers.get('etag'); state.modified = response.headers.get('last-modified'); state.error = null;
        } catch (error) { state.error = String(error.message).slice(0, 160); }
      });
      await this.take(fresh);
    } finally { this.reading = false; }
  }
  async take(rows) {
    const using = this.using(), seen = new Set(this.items.map(item => item.url)); let changed = false;
    for (const row of rows) {
      if (seen.has(row.url) || this.s.now() - Date.parse(row.at) > 72 * HOUR) continue; seen.add(row.url);
      const { matches, ...kind } = this.judge(row, using); if (!matches.length || (!kind.breach && !kind.exploited)) continue;
      const item = { id: 'news-' + slug(row.source) + '-' + Math.abs([...row.url].reduce((sum, char) => (sum * 31 + char.charCodeAt(0)) | 0, 7)).toString(36), title: row.title, url: row.url, source: row.source, at: row.at, ...kind, matches: matches.map(({ type, name, where, hit }) => ({ type, name, ...(hit === undefined ? {} : { hit }), ...(where ? { where: where.slice(0, 5) } : {}) })) };
      this.items.push(item); changed = true;
      await this.react(item, matches);
    }
    if (!changed) return;
    this.s.store.main.news = this.items.filter(item => this.s.now() - Date.parse(item.at) < 60 * DAY).slice(-500); this.s.store.save();
  }
  async react(item, matches) {
    for (const match of matches.filter(entry => entry.type === 'supplier')) {
      if (!item.breach || !match.hit) continue;
      // One headline can be wrong. Two independent sources, or CISA, make it a signal.
      const reports = this.items.filter(other => other.breach && other.matches.some(entry => entry.type === 'supplier' && entry.name === match.name && entry.hit !== false) && Math.abs(Date.parse(other.at) - Date.parse(item.at)) < 7 * DAY), sources = new Set(reports.map(other => other.source)), sure = sources.size > 1 || sources.has('CISA');
      const first = reports.map(other => other.at).sort()[0].slice(0, 10), { opened } = this.s.assets.reconcile({ type: 'supplier', id: match.id, name: match.name, kind: 'supplier' }, [], [{ rule: 'breach', key: first.slice(0, 7), severity: 'high', verdict: sure ? 'confirmed' : 'plausible', title: `${match.name} may have a breach: ${item.title}`.slice(0, 200),
        detail: reports.slice(-5).map(other => `${other.source}: ${other.title}\n${other.url}`).join('\n'), fix: `Read the notice from ${match.name}. Then change every key, token and password you share with it, and check that the old ones fail. Remove app access you do not need. Look at sign-ins and API calls since ${first}.` }]);
      const finding = this.s.assets.all('supplier:' + match.id).filter(entry => entry.state === 'open').at(-1); if (!finding) continue;
      if (!sure) { if (opened.length) this.s.alertAsset(match.name, [finding], finding, false); continue; }
      finding.verdict = 'confirmed';
      const response = this.s.responses.signal({ kind: 'supplier', key: `supplier:${match.id}:${finding.id}`, supplier: match.id, severity: 'high', title: `${match.name}: breach reported by ${[...sources].join(' and ')}`, detail: `${finding.detail}\n\n${finding.fix}`, finding_ids: [finding.id] });
      if (!response) this.s.alertAsset(match.name, [finding], finding, false);
    }
    // Software and packages: the version decides, so look at once and do not wait for the next round.
    const used = matches.filter(entry => entry.type !== 'supplier'); if (!used.length || !item.exploited) return;
    this.s.store.main.watch.last_at = null;
    const title = `In the news: ${item.title}`.slice(0, 180), repo = used[0].where?.[0] || used[0].name;
    this.s.events?.enqueue('security.finding', { severity: 'info', repo, count: used.length, title }).catch?.(() => {});
    try { this.s.notify?.('security.finding', { id: 'news:' + item.id, title, severity: 'info', repo }); } catch { /* push is best effort */ }
  }
}
