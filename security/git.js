import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';
import { SecurityError } from './util.js';

const run = promisify(execFile);
const safeUrl = /^(?:https:\/\/|ssh:\/\/|git@)[\w.@:/~+-]+$/;

// The checkout is untrusted input. Hooks are off, submodules and LFS are never fetched,
// and git never asks for a password.
function environment(repo, secret, extra = {}) {
  const env = { PATH: process.env.PATH, HOME: process.env.HOME || '/tmp', GIT_TERMINAL_PROMPT: '0', GIT_LFS_SKIP_SMUDGE: '1', GIT_CONFIG_NOSYSTEM: '1',
    GIT_ALLOW_PROTOCOL: 'https:ssh:file', LC_ALL: 'C', ...extra };
  const config = [['core.hooksPath', '/dev/null'], ['submodule.recurse', 'false'], ['protocol.file.allow', 'user'], ['core.fsmonitor', 'false'], ['advice.detachedHead', 'false']];
  if (repo.auth_kind === 'token' && secret) {
    // The token travels in the environment, never on a command line and never into .git/config.
    const login = secret.includes(':') ? secret : 'x-access-token:' + secret;
    config.push(['http.extraHeader', 'Authorization: Basic ' + Buffer.from(login).toString('base64')]);
  }
  env.GIT_CONFIG_COUNT = String(config.length);
  config.forEach(([name, value], index) => { env['GIT_CONFIG_KEY_' + index] = name; env['GIT_CONFIG_VALUE_' + index] = value; });
  return env;
}

export function remoteUrl(repo) {
  if (repo.auth_kind === 'local') return 'file://' + path.resolve(repo.url);
  return repo.url;
}
export function validateRemote(repo) {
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
  constructor({ timeout = 120000, binary = 'git' } = {}) { Object.assign(this, { timeout, binary }); }

  async available() { try { await run(this.binary, ['--version']); return true; } catch { return false; } }

  async git(args, { cwd, repo, secret, signal } = {}) {
    const keyFile = repo?.auth_kind === 'ssh' && secret ? await this.keyFile(repo, secret) : null;
    const env = environment(repo || {}, secret, keyFile ? { GIT_SSH_COMMAND: `ssh -i ${keyFile} -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=accept-new` } : {});
    try {
      return (await run(this.binary, args, { cwd, env, timeout: this.timeout, maxBuffer: 16 * 1024 * 1024, signal })).stdout;
    } catch (error) {
      const text = String(error.stderr || error.message).split('\n').filter(Boolean).slice(-2).join(' ').slice(0, 300);
      throw new SecurityError(502, 'git failed: ' + text.replace(/Authorization: Basic \S+/g, 'Authorization: ***'));
    } finally { if (keyFile) fs.rmSync(keyFile, { force: true }); }
  }
  async keyFile(repo, secret) {
    const file = path.join(process.env.TMPDIR || '/tmp', `monitorbot-key-${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2)}`);
    fs.writeFileSync(file, secret.endsWith('\n') ? secret : secret + '\n', { mode: 0o600 });
    return file;
  }

  // Latest commit of a branch on the remote, with no clone.
  async head(repo, secret) {
    const out = await this.git(['ls-remote', remoteUrl(repo), `refs/heads/${repo.default_branch}`, 'HEAD'], { repo, secret });
    const lines = out.trim().split('\n').filter(Boolean).map(line => line.split('\t'));
    const branch = lines.find(([, ref]) => ref === `refs/heads/${repo.default_branch}`) || lines[0];
    if (!branch) throw new SecurityError(404, `Branch ${repo.default_branch} was not found.`);
    return branch[0];
  }

  // Shallow clone or update. Returns the commit now checked out.
  async fetch(repo, secret, directory, { signal } = {}) {
    const url = remoteUrl(repo);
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
}
