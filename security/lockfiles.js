import path from 'node:path';
import YAML from 'yaml';

// Lockfiles are parsed as text. Nothing is installed, built or run.
// They are untrusted: match one line at a time, never the whole text, so a long file cannot hold up the service.
// Ecosystem names are OSV's names, so they go straight into advisory queries.
const lock = (ecosystem, name, version, direct, manifest) => ({ ecosystem, name, version, direct: !!direct, manifest_path: manifest });

function npmLock(text, file, siblings) {
  const data = JSON.parse(text), out = [];
  const roots = new Set(Object.keys({ ...data.packages?.['']?.dependencies, ...data.packages?.['']?.devDependencies }));
  const manifest = siblings.get('package.json');
  if (manifest) { try { const pkg = JSON.parse(manifest); for (const key of Object.keys({ ...pkg.dependencies, ...pkg.devDependencies, ...pkg.optionalDependencies })) roots.add(key); } catch { /* ignore broken manifest */ } }
  if (data.packages) {
    for (const [key, entry] of Object.entries(data.packages)) {
      if (!key || entry.link || !entry.version) continue;
      const name = entry.name || key.split('node_modules/').pop();
      const nested = key.split('node_modules/').length > 2;
      out.push(lock('npm', name, entry.version, !nested && roots.has(name), file));
    }
  } else {
    const walk = (deps, top) => { for (const [name, entry] of Object.entries(deps || {})) { if (entry.version) out.push(lock('npm', name, entry.version, top && roots.has(name), file)); walk(entry.dependencies, false); } };
    walk(data.dependencies, true);
  }
  return out;
}
function pnpmLock(text, file) {
  const data = YAML.parse(text), out = [], direct = new Set();
  for (const importer of [data, ...Object.values(data.importers || {})]) for (const group of ['dependencies', 'devDependencies', 'optionalDependencies'])
    for (const name of Object.keys(importer?.[group] || {})) direct.add(name);
  for (const key of Object.keys(data.packages || {})) {
    // v6+: "/name@1.2.3" or "name@1.2.3"; v5: "/name/1.2.3". Strip peer suffixes "(react@18)".
    const clean = key.split('(', 1)[0].replace(/^\//, '');
    // Version 5 with peers: "/name/1.2.3_react@18.0.0".
    const old = clean.match(/^((?:@[^/@]+\/)?[^/@]+)\/(\d[^/_]*)(?:_|$)/), at = clean.lastIndexOf('@');
    let name, version;
    if (old) [, name, version] = old; else if (at > 0) { name = clean.slice(0, at); version = clean.slice(at + 1); } else { const slash = clean.lastIndexOf('/'); name = clean.slice(0, slash); version = clean.slice(slash + 1); }
    if (name && /^\d/.test(version)) out.push(lock('npm', name, version, direct.has(name), file));
  }
  return out;
}
function yarnLock(text, file, siblings) {
  const out = [], direct = new Set();
  const manifest = siblings.get('package.json');
  if (manifest) { try { const pkg = JSON.parse(manifest); for (const key of Object.keys({ ...pkg.dependencies, ...pkg.devDependencies })) direct.add(key); } catch { /* ignore */ } }
  for (const block of text.split(/\n{2,}/)) {
    const lines = block.split('\n'), head = lines.find(line => line && !line.startsWith('#') && !line.startsWith(' '));
    const version = lines.find(line => /^\s+version:?\s/.test(line))?.trim().match(/^version:?\s+"?([^"\s]+)/)?.[1];
    if (!head || !version || head.startsWith('__metadata')) continue;
    const first = head.replace(/:$/, '').split(',')[0].trim().replace(/^"|"$/g, '');
    const at = first.indexOf('@', 1);
    const name = at > 0 ? first.slice(0, at) : first;
    out.push(lock('npm', name, version, direct.has(name), file));
  }
  return out;
}
function composerLock(text, file, siblings) {
  const data = JSON.parse(text), direct = new Set();
  const manifest = siblings.get('composer.json');
  if (manifest) { try { const pkg = JSON.parse(manifest); for (const key of Object.keys({ ...pkg.require, ...pkg['require-dev'] })) direct.add(key); } catch { /* ignore */ } }
  return [...(data.packages || []), ...(data['packages-dev'] || [])].filter(p => p.name && p.version)
    .map(p => lock('Packagist', p.name, String(p.version).replace(/^v/, ''), direct.has(p.name), file));
}
function gemfileLock(text, file) {
  const out = [], direct = new Set();
  const dependencies = text.split(/\nDEPENDENCIES\n/)[1]?.split(/\n\n/)[0] || '';
  for (const line of dependencies.split('\n')) { const name = line.trim().match(/^([\w.-]+)/)?.[1]; if (name) direct.add(name); }
  let specs = false;
  for (const line of text.split('\n')) {
    if (line === '  specs:') { specs = true; continue; }
    if (!line.startsWith('    ')) specs = false;
    const match = specs && line.length < 400 && line.match(/^ {4}([\w.-]+) \(([^)]+)\)$/);
    if (match) out.push(lock('RubyGems', match[1], match[2].replace(/-(?:x86_64|arm64|java|universal|x64|aarch64)[\w-]*$/, ''), direct.has(match[1]), file));
  }
  return out;
}
// A small TOML reader: [[package]] tables with name and version keys. poetry.lock, uv.lock and Cargo.lock use this shape.
function tomlPackages(text) {
  const rows = []; let current = null;
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (line === '[[package]]') { current = {}; rows.push(current); continue; }
    if (line.startsWith('[')) { current = null; continue; }
    const match = current && line.match(/^(name|version|source)\s*=\s*(?:"([^"]*)"|\{[^}]*\})/);
    if (match) current[match[1]] = match[2] ?? 'table';
  }
  return rows.filter(row => row.name && row.version);
}
const pyName = name => name.toLowerCase().replace(/[-_.]+/g, '-');
function poetryLock(text, file, siblings) {
  const direct = new Set();
  const manifest = siblings.get('pyproject.toml');
  for (const line of (manifest || '').split('\n')) { const name = line.trim().match(/^([A-Za-z0-9_.-]+)\s*=\s*["{]/)?.[1]; if (name) direct.add(pyName(name)); }
  return tomlPackages(text).map(p => lock('PyPI', p.name, p.version, direct.has(pyName(p.name)), file));
}
function uvLock(text, file) {
  return tomlPackages(text).map(p => lock('PyPI', p.name, p.version, false, file));
}
function cargoLock(text, file) {
  return tomlPackages(text).filter(p => p.source !== undefined).map(p => lock('crates.io', p.name, p.version, false, file));
}
function requirements(text, file) {
  const out = [];
  for (const line of text.split('\n')) {
    const match = line.trim().match(/^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9._!+-]+)/);
    if (match) out.push(lock('PyPI', match[1], match[2], true, file));
  }
  return out;
}
function goMod(text, file) {
  const out = []; let block = false;
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (/^require\s*\(/.test(line)) { block = true; continue; }
    if (block && line.startsWith(')')) { block = false; continue; }
    if (!block && !/^require\s/.test(line)) continue;
    const match = (block ? line : line.slice(7).trim()).match(/^(\S+)\s+(v[\w.+-]+)(\s*\/\/\s*indirect)?/);
    if (match) out.push(lock('Go', match[1], match[2], !match[3], file));
  }
  return out;
}
function goSum(text, file, siblings) {
  if (siblings.has('go.mod')) return []; // go.mod is the better source
  const seen = new Map();
  for (const line of text.split('\n')) { const match = line.match(/^(\S+)\s+(v[^\s/]+)(\/go\.mod)?\s/); if (match && !match[3]) seen.set(match[1] + '@' + match[2], match); }
  return [...seen.values()].map(match => lock('Go', match[1], match[2], false, file));
}
function packageResolved(text, file) {
  const data = JSON.parse(text), pins = data.pins || data.object?.pins || [];
  return pins.map(pin => {
    const url = pin.location || pin.repositoryURL, version = pin.state?.version;
    return url && version ? lock('SwiftURL', url.replace(/\.git$/, ''), version, true, file) : null;
  }).filter(Boolean);
}

export const lockfileNames = ['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock', 'composer.lock', 'Gemfile.lock', 'poetry.lock', 'uv.lock', 'Cargo.lock', 'go.mod', 'go.sum', 'Package.resolved'];
const parsers = { 'package-lock.json': npmLock, 'npm-shrinkwrap.json': npmLock, 'pnpm-lock.yaml': pnpmLock, 'yarn.lock': yarnLock, 'composer.lock': composerLock,
  'Gemfile.lock': gemfileLock, 'poetry.lock': poetryLock, 'uv.lock': uvLock, 'Cargo.lock': cargoLock, 'go.mod': goMod, 'go.sum': goSum, 'Package.resolved': packageResolved };
export const isLockfile = name => Object.hasOwn(parsers, name) || /^requirements[\w.-]*\.txt$/.test(name);

// files: Map of repository-relative path to text. Returns de-duplicated components.
export function parseComponents(files) {
  const found = [], problems = [];
  for (const [file, text] of files) {
    const name = path.posix.basename(file), directory = path.posix.dirname(file);
    const parser = parsers[name] || (/^requirements[\w.-]*\.txt$/.test(name) ? requirements : null);
    if (!parser) continue;
    const siblings = new Map();
    for (const sibling of ['package.json', 'composer.json', 'pyproject.toml', 'go.mod']) {
      const key = directory === '.' ? sibling : directory + '/' + sibling;
      if (files.has(key)) siblings.set(sibling, files.get(key));
    }
    try { found.push(...parser(text, file, siblings)); } catch (error) { problems.push({ file, error: error.message }); }
  }
  const unique = new Map();
  for (const component of found) {
    const key = [component.ecosystem, component.name, component.version, component.manifest_path].join('\u0000');
    const known = unique.get(key);
    if (!known) unique.set(key, component); else known.direct ||= component.direct;
  }
  return { components: [...unique.values()], problems };
}
