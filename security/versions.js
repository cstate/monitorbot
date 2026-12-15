import { compareVersions, isPrerelease, mapLimit } from './util.js';

const DAY = 86400000;
const depsSystems = { npm: 'npm', PyPI: 'pypi', Go: 'go', 'crates.io': 'cargo', RubyGems: 'rubygems' };

async function getJson(fetchImpl, url) {
  const response = await fetchImpl(url, { signal: AbortSignal.timeout(20000), headers: { Accept: 'application/json' } });
  if (!response.ok) throw new Error(`${new URL(url).host} answered ${response.status}`);
  return response.json();
}

// Release lists come from deps.dev (npm, PyPI, Go, Cargo, RubyGems) and the Packagist API (Composer).
// Each answer is cached for a day. A package with no source gets no update row.
export class Versions {
  constructor({ store, fetchImpl = fetch, now = Date.now, logger = console }) { Object.assign(this, { store, fetchImpl, now, logger }); }

  async releases(component) {
    const cacheKey = component.ecosystem + '\u0000' + component.name, cache = this.store.main.versions;
    if (cache[cacheKey] && this.now() - cache[cacheKey].at < DAY) return cache[cacheKey].releases;
    let releases;
    if (component.ecosystem === 'Packagist') {
      const data = await getJson(this.fetchImpl, `https://repo.packagist.org/p2/${component.name}.json`);
      releases = (data.packages?.[component.name] || []).map(entry => ({ version: String(entry.version).replace(/^v/, ''), published_at: entry.time || null }));
    } else if (depsSystems[component.ecosystem]) {
      const data = await getJson(this.fetchImpl, `https://api.deps.dev/v3/systems/${depsSystems[component.ecosystem]}/packages/${encodeURIComponent(component.name)}`);
      releases = (data.versions || []).map(entry => ({ version: entry.versionKey.version, published_at: entry.publishedAt || null }));
    } else return null;
    cache[cacheKey] = { at: this.now(), releases };
    return releases;
  }

  // updates: one row per direct component that is behind. advisoriesFor(component) lists
  // { id, fixed_version } for the advisories that affect the installed version.
  async updates(components, advisoriesFor = () => []) {
    const direct = components.filter(component => component.direct);
    const rows = await mapLimit(direct, 6, async component => {
      let releases;
      try { releases = await this.releases(component); } catch (error) { this.logger.error(`Release list for ${component.name} failed: ${error.message}`); return null; }
      if (!releases?.length) return null;
      const stable = releases.filter(entry => !isPrerelease(entry.version) && compareVersions(entry.version, component.version) > 0)
        .sort((a, b) => compareVersions(a.version, b.version));
      if (!stable.length) return null;
      const major = String(component.version).replace(/^v/, '').split('.')[0];
      const newest = stable[stable.length - 1], sameMajor = stable.filter(entry => entry.version.replace(/^v/, '').split('.')[0] === major);
      const inRange = sameMajor.length ? sameMajor[sameMajor.length - 1] : null;
      const advisories = advisoriesFor(component);
      const removes = advisories.filter(entry => entry.fixed_version && compareVersions(newest.version, entry.fixed_version) >= 0).map(entry => entry.id);
      return { repo_id: component.repo_id, package: component.name, ecosystem: component.ecosystem, current: component.version,
        newest_in_range: inRange?.version || null, newest: newest.version, removes,
        too_new: !!newest.published_at && this.now() - Date.parse(newest.published_at) < 7 * DAY, direct: true };
    });
    return rows.filter(Boolean).sort((a, b) => b.removes.length - a.removes.length || a.package.localeCompare(b.package));
  }
}
