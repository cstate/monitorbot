import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { isLockfile } from './lockfiles.js';

export const defaultLimits = { max_bytes: 400 * 1024 * 1024, max_file_bytes: 400 * 1024, max_files: 40000, max_ms: 20 * 60 * 1000 };
const skipDirectories = new Set(['.git', 'node_modules', 'vendor', 'dist', 'build', 'out', 'target', '.next', '.nuxt', '.venv', 'venv', '__pycache__', 'coverage', '.gradle', 'Pods', 'DerivedData', '.idea', 'bower_components', 'storage', '.cache']);
const binaryExtensions = new Set(['.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.pdf', '.zip', '.gz', '.tar', '.woff', '.woff2', '.ttf', '.otf', '.eot', '.mp3', '.mp4', '.mov', '.exe', '.dll', '.so', '.dylib', '.class', '.jar', '.bin', '.psd', '.sketch', '.wasm', '.map', '.lock.bak']);
const languages = { '.js': 'javascript', '.mjs': 'javascript', '.cjs': 'javascript', '.jsx': 'javascript', '.ts': 'typescript', '.tsx': 'typescript', '.php': 'php', '.py': 'python', '.rb': 'ruby',
  '.go': 'go', '.rs': 'rust', '.java': 'java', '.kt': 'kotlin', '.swift': 'swift', '.cs': 'csharp', '.c': 'c', '.h': 'c', '.cpp': 'cpp', '.vue': 'vue', '.svelte': 'svelte', '.astro': 'astro',
  '.sh': 'shell', '.sql': 'sql', '.yml': 'yaml', '.yaml': 'yaml', '.json': 'json', '.toml': 'toml', '.env': 'env', '.html': 'html', '.blade.php': 'php', '.twig': 'twig' };
const sourceLanguages = new Set(['javascript', 'typescript', 'php', 'python', 'ruby', 'go', 'rust', 'java', 'kotlin', 'swift', 'csharp', 'c', 'cpp', 'vue', 'svelte', 'astro', 'shell']);
const frameworkHints = [['express', /["']express["']/], ['next', /["']next["']/], ['laravel', /laravel\/framework/], ['symfony', /symfony\/framework-bundle/], ['django', /\bdjango\b/i], ['flask', /\bflask\b/i], ['fastapi', /\bfastapi\b/i], ['rails', /\brails\b/], ['react', /["']react["']/], ['vue', /["']vue["']/], ['gin', /gin-gonic\/gin/], ['fastify', /["']fastify["']/], ['hono', /["']hono["']/]];
const routePatterns = [/\b(?:app|router|server|api)\.(?:get|post|put|patch|delete|all|use)\s*\(\s*['"`]/, /\bRoute::(?:get|post|put|patch|delete|any|resource|apiResource)\b/, /@(?:app|bp|router)\.(?:route|get|post|put|delete)\b/,
  /\bpath\(\s*['"]/, /\b(?:get|post|put|delete)\s+['"]\/[\w/:-]*['"]\s+do\b/, /\bhttp\.HandleFunc\(/, /export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE)\b/];

export const languageOf = file => languages[path.extname(file)] || null;
export const isSource = file => sourceLanguages.has(languageOf(file));

// Walk the checkout. Skips vendored, generated and binary files. Stops at a limit and says which one.
export function inventory(directory, limits = {}, { now = Date.now } = {}) {
  const max = { ...defaultLimits, ...limits }, started = now();
  const result = { directory, textBytes: 0, files: [], texts: new Map(), languages: {}, frameworks: [], lockfiles: [], manifests: [], entry_points: [], bytes: 0, limit: null, skipped: 0 };
  const manifestNames = new Set(['package.json', 'composer.json', 'pyproject.toml', 'go.mod', 'Cargo.toml', 'Gemfile', 'Package.swift']);
  const hints = new Set();
  const walk = relative => {
    if (result.limit) return;
    let entries;
    try { entries = fs.readdirSync(path.join(directory, relative), { withFileTypes: true }); } catch { return; }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (result.limit) return;
      if (now() - started > max.max_ms) { result.limit = 'limit_time'; return; }
      const file = relative ? relative + '/' + entry.name : entry.name;
      if (entry.isSymbolicLink()) { result.skipped++; continue; }
      if (entry.isDirectory()) { if (!skipDirectories.has(entry.name)) walk(file); continue; }
      if (!entry.isFile()) continue;
      if (result.files.length >= max.max_files) { result.limit = 'limit_files'; return; }
      const full = path.join(directory, file);
      const size = fs.statSync(full).size;
      if (result.bytes + size > max.max_bytes) { result.limit = 'limit_size'; return; }
      result.bytes += size;
      const extension = path.extname(entry.name);
      const lock = isLockfile(entry.name), manifest = manifestNames.has(entry.name);
      if (binaryExtensions.has(extension) || size > max.max_file_bytes && !lock && !manifest || /\.min\.(?:js|css)$/.test(entry.name)) { result.skipped++; continue; }
      if (size > 8 * 1024 * 1024) { result.skipped++; continue; }
      const buffer = fs.readFileSync(full);
      if (buffer.subarray(0, 8000).includes(0)) { result.skipped++; continue; }
      const text = buffer.toString('utf8');
      const language = languageOf(entry.name);
      result.files.push({ path: file, size, hash: createHash('sha1').update(buffer).digest('hex'), language });
      if (language) result.languages[language] = (result.languages[language] || 0) + 1;
      if (lock || manifest || /^requirements[\w.-]*\.txt$/.test(entry.name) || entry.name === 'pyproject.toml') {
        result.texts.set(file, text);
        (lock ? result.lockfiles : result.manifests).push(file);
        for (const [name, pattern] of frameworkHints) if (manifest && pattern.test(text)) hints.add(name);
      }
      if (isSource(entry.name) || entry.name.endsWith('.blade.php')) {
        // Keep source text in memory up to a cap. Later steps read the rest from disk.
        if ((result.textBytes += size) < 96 * 1024 * 1024) result.texts.set(file, text);
        const lines = text.split('\n');
        for (let index = 0; index < lines.length && result.entry_points.length < 400; index++)
          if (routePatterns.some(pattern => pattern.test(lines[index]))) result.entry_points.push({ file, line: index + 1, text: lines[index].trim().slice(0, 160) });
      }
    }
  };
  walk('');
  const known = new Set(result.files.map(file => file.path));
  // Only files the walk found can be read, so a name from an AI answer never leaves the checkout.
  result.text = file => result.texts.get(file) ?? (known.has(file) ? (() => { try { return fs.readFileSync(path.join(directory, file), 'utf8'); } catch { return ''; } })() : '');
  // True for a file that is in the checkout but was not read (too large, binary, a link, past a limit) or not read to its end.
  // Nobody knows what such a file holds now, so nothing in it may be called fixed.
  result.cut = new Set();
  result.unread = file => result.cut.has(file) || !known.has(file) && (() => {
    try { fs.lstatSync(path.join(directory, file)); return true; } catch (error) { return !['ENOENT', 'ENOTDIR'].includes(error.code); }
  })();
  result.frameworks = [...hints].sort();
  result.structure = createHash('sha1').update(result.manifests.concat(result.lockfiles).sort().join('|') + '#' + [...new Set(result.entry_points.map(point => point.file))].sort().join('|')).digest('hex');
  return result;
}
