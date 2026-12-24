import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';
import { isBinary } from './inventory.js';
import { isLockfile } from './lockfiles.js';
import { mapLimit, SecurityError } from './util.js';

const run = promisify(execFile);
const safeUrl = /^(?:https:\/\/|ssh:\/\/|git@)[\w.@:/~+-]+$/;

// The checkout is untrusted input. Hooks are off, submodules and LFS are never fetched,
// and git never asks for a password.
function environment(repo, secret, extra = {}) {
  const env = { PATH: process.env.PATH, HOME: process.env.HOME || '/tmp', GIT_TERMINAL_PROMPT: '0', GIT_LFS_SKIP_SMUDGE: '1', GIT_CONFIG_NOSYSTEM: '1', GIT_LITERAL_PATHSPECS: '1',
    GIT_ALLOW_PROTOCOL: 'https:ssh:file', LC_ALL: 'C', ...extra };
  const config = [['core.hooksPath', '/dev/null'], ['submodule.recurse', 'false'], ['protocol.file.allow', 'user'], ['core.fsmonitor', 'false'], ['advice.detachedHead', 'false']];
  if (repo.auth_kind === 'token' && secret) {
    // The token travels in the environment, never on a command line and never into .git/config.
    const login = secret.includes(':') ? secret : 'x-access-token:' + secret;
    config.push(['http.extraHeader', 'Authorization: Basic ' + Buffer.from(login).toString('base64')]);
  }
  if (repo.auth_kind === 'app' && secret) {
    // A GitHub App installation token. The user name is x-access-token. The header is limited to the GitHub host.
    config.push([`http.${new URL(repo.url).origin}/.extraHeader`, 'Authorization: Basic ' + Buffer.from('x-access-token:' + secret).toString('base64')]);
  }
  env.GIT_CONFIG_COUNT = String(config.length);
  config.forEach(([name, value], index) => { env['GIT_CONFIG_KEY_' + index] = name; env['GIT_CONFIG_VALUE_' + index] = value; });
  return env;
}

export function remoteUrl(repo) {
  if (repo.auth_kind === 'local') return 'file://' + path.resolve(repo.url);
  return repo.url;
}
// The host that receives the credentials, with its protocol. A folder on this server has none.
export function remoteHost(repo) {
  if (repo.auth_kind === 'local') return '';
  const short = repo.url.match(/^[^/@]+@([^:/]+):/);
  if (short) return 'ssh://' + short[1].toLowerCase();
  const url = new URL(repo.url);
  return `${url.protocol}//${url.host.toLowerCase()}`;
}
export function validateRemote(repo) {
  if (repo.auth_kind === 'app') {
    if (!/^https:\/\/github\.com\/[\w.-]+\/[\w.-]+\.git$/.test(repo.url)) throw new SecurityError(400, 'A GitHub repository uses an https://github.com/owner/name.git address.');
    return;
  }
  if (repo.auth_kind === 'local') {
    if (!path.isAbsolute(repo.url)) throw new SecurityError(400, 'A local repository needs an absolute path.');
    if (!fs.existsSync(path.join(repo.url, '.git')) && !fs.existsSync(path.join(repo.url, 'HEAD'))) throw new SecurityError(400, 'That folder is not a git repository.');
    return;
  }
  if (!safeUrl.test(repo.url)) throw new SecurityError(400, 'Use an HTTPS or SSH git URL.');
  if (repo.auth_kind === 'ssh' && !/^(?:ssh:\/\/|git@)/.test(repo.url)) throw new SecurityError(400, 'An SSH repository needs an ssh:// or git@ URL.');
  if (repo.auth_kind === 'token' && !/^https:\/\//.test(repo.url)) throw new SecurityError(400, 'A token needs an HTTPS URL.');
}

export class Git {
  constructor({ timeout = 120000, binary = 'git', maxCheckoutMb = Number(process.env.MONITORBOT_SECURITY_MAX_CHECKOUT_MB) || 5000 } = {}) { Object.assign(this, { timeout, binary, maxCheckoutMb }); }

  // A repository must not fill the disk, because the whole service needs room to save its state.
  // Look at the free space while git writes, and stop git when the checkout grows too large.
  async guard(directory, signal, work) {
    const parent = path.dirname(directory); fs.mkdirSync(parent, { recursive: true });
    const free = () => { const { bavail, blocks, bsize } = fs.statfsSync(parent); return { free: bavail * bsize, least: Math.min(1e9, blocks * bsize * 0.05) }; };
    const start = free().free, controller = new AbortController();
    let reason = null;
    const look = () => {
      const now = free();
      if (now.free < now.least) reason = 'The disk of this server is almost full, so the repository was not read.';
      else if (start - now.free > this.maxCheckoutMb * 1e6) reason = `The repository is larger than ${this.maxCheckoutMb} MB. Set MONITORBOT_SECURITY_MAX_CHECKOUT_MB to allow more.`;
      if (reason) controller.abort();
    };
    look(); if (reason) throw new SecurityError(507, reason, 'checkout_too_large');
    const timer = setInterval(look, 200);
    try { return await work(AbortSignal.any([controller.signal, ...(signal ? [signal] : [])])); }
    catch (error) {
      if (!reason) throw error;
      fs.rmSync(directory, { recursive: true, force: true });
      throw new SecurityError(507, reason, 'checkout_too_large');
    } finally { clearInterval(timer); }
  }

  async available() { try { await run(this.binary, ['--version']); return true; } catch { return false; } }

  async git(args, { cwd, repo, secret, signal } = {}) {
    const keyFile = repo?.auth_kind === 'ssh' && secret ? await this.keyFile(repo, secret) : null;
    const env = environment(repo || {}, secret, keyFile ? { GIT_SSH_COMMAND: `ssh -i ${keyFile} -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=accept-new` } : {});
    try {
      return (await run(this.binary, args, { cwd, env, timeout: this.timeout, maxBuffer: 16 * 1024 * 1024, signal })).stdout;
    } catch (error) {
      let text = String(error.stderr || error.message).split('\n').filter(Boolean).slice(-2).join(' ');
      // No token may reach an error text: not the one in use, alone or as `login:token`, and nothing shaped like a GitHub token.
      for (const value of [secret, secret?.slice(secret.indexOf(':') + 1)]) if (value?.length >= 8) text = text.split(value).join('***');
      text = text.replace(/Authorization: Basic \S+/g, 'Authorization: ***').replace(/\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,})\b/g, '***').replace(/\/\/[^/@\s]+:[^/@\s]+@/g, '//***@');
      throw new SecurityError(502, 'git failed: ' + text.slice(0, 300));
    } finally { if (keyFile) fs.rmSync(keyFile, { force: true }); }
  }
  async keyFile(repo, secret) {
    const file = path.join(process.env.TMPDIR || '/tmp', `monitorbot-key-${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2)}`);
    fs.writeFileSync(file, secret.endsWith('\n') ? secret : secret + '\n', { mode: 0o600 });
    return file;
  }

  // Latest commit of a branch on the remote, with no clone.
  async head(repo, secret) {
    const out = await this.git(['ls-remote', remoteUrl(repo), `refs/heads/${repo.default_branch}`], { repo, secret });
    const lines = out.trim().split('\n').filter(Boolean).map(line => line.split('\t'));
    const branch = lines.find(([, ref]) => ref === `refs/heads/${repo.default_branch}`);
    if (!branch) throw new SecurityError(404, `Branch ${repo.default_branch} was not found.`, 'branch_missing');
    return branch[0];
  }

  // Shallow clone or update. Returns the commit now checked out.
  fetch(repo, secret, directory, { signal } = {}) { return this.guard(directory, signal, limited => this.update(repo, secret, directory, limited)); }
  async update(repo, secret, directory, signal) {
    const url = remoteUrl(repo);
    if (repo.auth_kind === 'local') return this.borrow(repo, directory, signal);
    if (fs.existsSync(path.join(directory, '.git'))) {
      await this.git(['fetch', '--depth', '1', '--no-tags', '--no-recurse-submodules', url, repo.default_branch], { cwd: directory, repo, secret, signal });
      await this.git(['reset', '--hard', 'FETCH_HEAD'], { cwd: directory, repo, secret, signal });
      await this.git(['clean', '-fdx'], { cwd: directory, repo, secret, signal });
    } else {
      fs.mkdirSync(path.dirname(directory), { recursive: true });
      await this.git(['clone', '--depth', '1', '--no-tags', '--single-branch', '--no-recurse-submodules', '--branch', repo.default_branch, '--', url, directory], { repo, secret, signal });
    }
    return (await this.git(['rev-parse', 'HEAD'], { cwd: directory, signal })).trim();
  }

  // A folder on this computer. The checkout borrows its objects, so a repository of many gigabytes is not copied.
  // A file that no scan reads becomes an empty hole of the same size: the scan still sees that it exists.
  async borrow(repo, directory, signal) {
    const source = path.resolve(repo.url), options = { cwd: directory, repo, signal }, big = 512 * 1024;
    if (!fs.existsSync(path.join(directory, '.git'))) {
      fs.mkdirSync(path.dirname(directory), { recursive: true });
      await this.git(['clone', '--shared', '--no-checkout', '--no-tags', '--single-branch', '--no-recurse-submodules', '--branch', repo.default_branch, '--', source, directory], { repo, signal });
    }
    await this.git(['fetch', '--quiet', '--no-tags', '--no-recurse-submodules', source, repo.default_branch], options);
    const commit = (await this.git(['rev-parse', 'FETCH_HEAD'], options)).trim(), holes = [];
    // mode, type, hash, size, then a tab and the name
    for (const row of (await this.git(['ls-tree', '-r', '-l', '-z', '--full-tree', commit], options)).split('\0').filter(Boolean)) {
      const tab = row.indexOf('\t'), [mode, type, , size] = row.slice(0, tab).split(/ +/), name = row.slice(tab + 1);
      if (type === 'blob' && mode !== '120000' && (Number(size) > big || Number(size) && isBinary(path.basename(name))) && !(Number(size) <= 8 * 1024 * 1024 && isLockfile(path.basename(name)))) holes.push([name, Number(size)]);
    }
    await this.git(['update-ref', '--no-deref', 'HEAD', commit], options);
    await this.git(['read-tree', '--reset', commit], options);
    if (holes.length) await this.input(['update-index', '-z', '--skip-worktree', '--stdin'], holes.map(([name]) => name + '\0').join(''), options);
    await this.git(['checkout-index', '--all', '--force', '--quiet'], options);
    await this.git(['clean', '-fdxq'], options);
    for (const [name, size] of holes) {
      const file = path.join(directory, name);
      try { fs.mkdirSync(path.dirname(file), { recursive: true }); fs.rmSync(file, { force: true }); fs.closeSync(fs.openSync(file, 'wx')); fs.truncateSync(file, size); } catch { /* the scan then does not know this file */ }
    }
    return commit;
  }
  // The same as git(), for a command that reads a long list.
  input(args, text, { cwd, repo, signal }) {
    return new Promise((resolve, reject) => {
      const child = execFile(this.binary, args, { cwd, env: environment(repo || {}, ''), timeout: this.timeout, maxBuffer: 1024 * 1024, signal }, error => error ? reject(new SecurityError(502, 'git failed: ' + String(error.message).slice(0, 300))) : resolve());
      child.stdin.on('error', () => { /* the callback has the reason */ }); child.stdin.end(text);
    });
  }

  // Pull request checks. A small repository of its own holds the objects of the commits to check.
  // The commits are fetched by hash, one level deep, and nothing is checked out.
  async fetchCommits(repo, secret, directory, shas, { signal } = {}) {
    for (const sha of shas) if (!/^[0-9a-f]{40}$/.test(sha)) throw new SecurityError(400, 'That is not a commit hash.');
    if (!fs.existsSync(path.join(directory, '.git'))) {
      fs.mkdirSync(directory, { recursive: true });
      await this.git(['init', '--quiet'], { cwd: directory, signal });
    }
    await this.guard(directory, signal, limited => this.git(['fetch', '--quiet', '--depth', '1', '--no-tags', '--no-recurse-submodules', remoteUrl(repo), ...[...new Set(shas)]], { cwd: directory, repo, secret, signal: limited }));
  }

  // Write the regular files of a commit into a folder. entries: [{ from, to }]: read `from` at the commit, write it as `to`.
  // Symlinks, submodules, files over the size limit and unsafe names are skipped. Returns the paths written and the skipped count.
  async materialize(directory, commit, entries, target, { maxBytes = 400 * 1024, bigNames = () => false, signal } = {}) {
    if (!/^[0-9a-f]{40}$/.test(commit)) throw new SecurityError(400, 'That is not a commit hash.');
    const safe = name => typeof name === 'string' && name && !name.includes('\0') && !path.isAbsolute(name) && !name.split('/').some(part => part === '..' || part === '.git' || part === '');
    const wanted = entries.filter(entry => safe(entry.from) && safe(entry.to));
    const written = []; let skipped = entries.length - wanted.length;
    fs.rmSync(target, { recursive: true, force: true });
    fs.mkdirSync(target, { recursive: true });
    if (!wanted.length) return { written, skipped };
    const listing = await this.git(['ls-tree', '-r', '-z', '--full-tree', commit, '--', ...wanted.map(entry => entry.from)], { cwd: directory, signal });
    const regular = new Map();
    for (const row of listing.split('\0').filter(Boolean)) {
      const tab = row.indexOf('\t'), [mode, type] = row.slice(0, tab).split(' '), name = row.slice(tab + 1);
      if (type === 'blob' && (mode === '100644' || mode === '100755')) regular.set(name, mode);
    }
    const env = environment({}, '');
    await mapLimit(wanted, 8, async entry => {
      if (!regular.has(entry.from)) { skipped++; return; }
      try {
        const { stdout } = await run(this.binary, ['cat-file', 'blob', `${commit}:${entry.from}`], { cwd: directory, env, timeout: this.timeout, encoding: 'buffer', maxBuffer: 9 * 1024 * 1024, signal });
        if (stdout.length > maxBytes && !bigNames(entry.to)) { skipped++; return; }
        const file = path.resolve(target, entry.to);
        if (!file.startsWith(path.resolve(target) + path.sep)) { skipped++; return; }
        fs.mkdirSync(path.dirname(file), { recursive: true });
        fs.writeFileSync(file, stdout);
        written.push(entry.to);
      } catch { skipped++; }
    });
    return { written, skipped };
  }
}
