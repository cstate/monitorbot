import { compareVersions, mapLimit, severityRank } from './util.js';

const OSV = 'https://api.osv.dev';
const EPSS = 'https://api.first.org/data/v1/epss';
const KEV = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const DAY = 86400000;

async function getJson(fetchImpl, url, init = {}, timeout = 20000) {
  const response = await fetchImpl(url, { ...init, signal: AbortSignal.timeout(timeout), headers: { 'Content-Type': 'application/json', ...init.headers } });
  if (!response.ok) throw new Error(`${new URL(url).host} answered ${response.status}`);
  return response.json();
}

// CVSS v3 base score from a vector string. Returns null for other versions.
export function cvss3(vector) {
  if (!/^CVSS:3\.[01]\//.test(vector || '')) return null;
  const m = Object.fromEntries(vector.split('/').slice(1).map(part => part.split(':')));
  const av = { N: .85, A: .62, L: .55, P: .2 }[m.AV], ac = { L: .77, H: .44 }[m.AC], ui = { N: .85, R: .62 }[m.UI];
  const scope = m.S === 'C';
  const pr = (scope ? { N: .85, L: .68, H: .5 } : { N: .85, L: .62, H: .27 })[m.PR];
  const weight = { H: .56, L: .22, N: 0 };
  if ([av, ac, ui, pr].some(value => value === undefined)) return null;
  const iss = 1 - (1 - weight[m.C]) * (1 - weight[m.I]) * (1 - weight[m.A]);
  const impact = scope ? 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 : 6.42 * iss;
  if (impact <= 0) return 0;
  const raw = scope ? Math.min(1.08 * (impact + 8.22 * av * ac * pr * ui), 10) : Math.min(impact + 8.22 * av * ac * pr * ui, 10);
  return Math.ceil(raw * 10 - 1e-9) / 10;
}
export const severityFromScore = score => score >= 9 ? 'critical' : score >= 7 ? 'high' : score >= 4 ? 'medium' : score > 0 ? 'low' : 'info';
const named = { CRITICAL: 'critical', HIGH: 'high', MODERATE: 'medium', MEDIUM: 'medium', LOW: 'low' };

// A fix in a Git range is a commit, not a version that a package manager can install.
export const isCommit = version => /^[0-9a-f]{40}$/i.test(String(version));
// PyPI reads PyYAML, pyyaml and py_yaml style names as the same package.
export const packageName = (ecosystem, name) => /^PyPI/i.test(ecosystem || '') ? String(name).toLowerCase().replace(/[-_.]+/g, '-') : name;
export const fixesPackage = (fix, component) => (!fix.ecosystem || fix.ecosystem === component.ecosystem) && !isCommit(fix.version) && (!fix.name || packageName(component.ecosystem, fix.name) === packageName(component.ecosystem, component.name));

// Reduce an OSV record to what MonitorBot stores.
export function summarizeVuln(vuln) {
  const vector = (vuln.severity || []).find(entry => /CVSS_V3/.test(entry.type))?.score;
  const score = cvss3(vector);
  const label = named[String(vuln.database_specific?.severity || '').toUpperCase()];
  let severity = score !== null ? severityFromScore(score) : label || 'medium';
  if (/^MAL-/.test(vuln.id)) severity = 'critical';
  const fixed = [];
  for (const affected of vuln.affected || []) for (const range of affected.ranges || []) for (const event of range.events || [])
    if (event.fixed && range.type !== 'GIT') fixed.push({ ecosystem: affected.package?.ecosystem, name: affected.package?.name, version: event.fixed });
  const cwe = (vuln.database_specific?.cwe_ids || [])[0] || null;
  return { id: vuln.id, aliases: vuln.aliases || [], summary: vuln.summary || String(vuln.details || '').split('\n')[0].slice(0, 200) || vuln.id, details: String(vuln.details || '').slice(0, 1500),
    severity, cvss: score, cwe, fixed, malicious: /^MAL-/.test(vuln.id), published_at: vuln.published || null, fetched_at: Date.now() };
}

export class Advisories {
  constructor({ store, fetchImpl = fetch, now = Date.now, logger = console }) { Object.assign(this, { store, fetchImpl, now, logger }); }

  // Ask OSV which stored components have advisories. Returns Map(componentKey -> [advisory id]).
  // changed: a Map that gets the time of the last change of each advisory.
  async match(components, changed = null) {
    const queue = components.map(component => ({ component, query: { package: { name: component.name, ecosystem: component.ecosystem }, version: component.ecosystem === 'Go' ? component.version.replace(/^v/, '') : component.version } }));
    const hits = new Map();
    while (queue.length) {
      const chunk = queue.splice(0, 1000);
      const data = await getJson(this.fetchImpl, OSV + '/v1/querybatch', { method: 'POST', body: JSON.stringify({ queries: chunk.map(entry => entry.query) }) }, 60000);
      (data.results || []).forEach((result, index) => {
        const { component, query } = chunk[index], vulns = result.vulns || [], id = key(component);
        for (const vuln of vulns) changed?.set(vuln.id, vuln.modified || null);
        if (vulns.length) hits.set(id, [...new Set([...(hits.get(id) || []), ...vulns.map(vuln => vuln.id)])]);
        // A long answer comes in parts. A kernel can have ten thousand advisories; its finding needs no more than the first ones.
        if (result.next_page_token && (hits.get(id)?.length || 0) < 2000 && result.next_page_token !== query.page_token) queue.push({ component, query: { ...query, page_token: result.next_page_token } });
      });
    }
    return hits;
  }

  async details(ids) {
    const cache = this.store.main.advisories, stale = this.now() - 7 * DAY;
    const wanted = [...new Set(ids)].filter(id => !cache[id] || cache[id].fetched_at < stale);
    await mapLimit(wanted, 8, async id => {
      try { cache[id] = { ...cache[id], ...summarizeVuln(await getJson(this.fetchImpl, `${OSV}/v1/vulns/${encodeURIComponent(id)}`)) }; }
      catch (error) { this.logger.error(`Advisory ${id} could not be read: ${error.message}`); }
    });
    return cache;
  }

  async enrich(ids) {
    const cache = this.store.main.advisories;
    const cves = [...new Set(ids.flatMap(id => [id, ...(cache[id]?.aliases || [])]).filter(id => /^CVE-/.test(id)))];
    const kev = await this.kev().catch(error => { this.logger.error('KEV feed failed: ' + error.message); return new Set(this.store.main.kev.ids); });
    for (let start = 0; start < cves.length; start += 40) {
      const chunk = cves.slice(start, start + 40);
      try {
        const data = await getJson(this.fetchImpl, `${EPSS}?cve=${chunk.join(',')}`);
        for (const row of data.data || []) for (const id of ids) if (cache[id] && (id === row.cve || cache[id].aliases?.includes(row.cve))) cache[id].epss = Math.max(cache[id].epss || 0, Number(row.epss));
      } catch (error) { this.logger.error('EPSS lookup failed: ' + error.message); break; }
    }
    for (const id of ids) {
      const advisory = cache[id];
      if (!advisory) continue;
      advisory.kev = [id, ...advisory.aliases].some(alias => kev.has(alias));
      if (advisory.kev && severityRank[advisory.severity] > severityRank.critical) advisory.severity = 'critical';
    }
  }

  async kev() {
    const saved = this.store.main.kev;
    if (this.now() - saved.at < 6 * 3600000 && saved.ids.length) return new Set(saved.ids);
    const data = await getJson(this.fetchImpl, KEV);
    this.store.main.kev = { at: this.now(), ids: (data.vulnerabilities || []).map(entry => entry.cveID) };
    return new Set(this.store.main.kev.ids);
  }

  // The lowest fixed version above the installed one, or null. Advisories list one fix per release branch.
  fixedFor(advisory, component) {
    const options = (advisory.fixed || []).filter(entry => fixesPackage(entry, component)).map(entry => entry.version).sort(compareVersions);
    return options.find(version => compareVersions(version, component.version) > 0) || null;
  }
}
export const key = component => [component.ecosystem, component.name, component.version, component.manifest_path].join('\u0000');
