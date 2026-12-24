import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { breather, mask } from './util.js';

const run = promisify(execFile);

// Built-in token formats. They run when Gitleaks is not installed, and their matches
// are also masked in every AI prompt. All of them are high-confidence shapes.
export const tokenFormats = [
  { id: 'aws-access-key', title: 'AWS access key id', regex: /\b(AKIA|ASIA)[A-Z0-9]{16}\b/g },
  { id: 'github-token', title: 'GitHub token', regex: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b/g },
  { id: 'gitlab-token', title: 'GitLab token', regex: /\bglpat-[A-Za-z0-9_-]{20,}\b/g },
  { id: 'slack-token', title: 'Slack token', regex: /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g },
  { id: 'stripe-live-key', title: 'Stripe live secret key', regex: /\b[sr]k_live_[A-Za-z0-9]{20,}\b/g },
  { id: 'google-api-key', title: 'Google API key', regex: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { id: 'anthropic-key', title: 'Anthropic API key', regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g },
  { id: 'openai-key', title: 'OpenAI API key', regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{40,}\b/g },
  { id: 'private-key', title: 'Private key block', regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----/g },
  { id: 'jwt', title: 'JSON Web Token', regex: /\beyJ[A-Za-z0-9_-]{10,8000}\.eyJ[A-Za-z0-9_-]{10,8000}\.[A-Za-z0-9_-]{10,8000}\b/g },
];
const placeholders = /(?:example|your[_-]?|xxxx|changeme|placeholder|dummy|sample|fake|test_?key)/i;
const secretFile = /(?:^|\/)(?:\.env(?:\.[\w.-]+)?|id_rsa|id_ed25519|.*\.pem)$/;

export function scanText(file, text) {
  const hits = [], lines = text.split('\n');
  for (let index = 0; index < lines.length; index++) {
    const line = lines[index];
    if (line.length > 2000) continue;
    for (const format of tokenFormats) {
      format.regex.lastIndex = 0;
      for (const match of line.matchAll(format.regex)) {
        if (placeholders.test(line)) continue;
        hits.push({ rule: format.id, title: format.title, file, line: index + 1, secret: match[0] });
      }
    }
  }
  return hits;
}

// NAME=value rows of an environment file where the name says that the value is a secret. [{ line, secret }]
function envSecrets(text) {
  const out = [];
  text.split('\n').forEach((row, index) => {
    const at = row.indexOf('='), name = row.slice(0, at).trim().replace(/^export\s+/, '');
    if (at < 1 || name.length > 200 || !/^[A-Z0-9_]+$/.test(name) || !/SECRET|TOKEN|PASS|PWD|KEY|CREDENTIAL/.test(name)) return;
    const value = row.slice(at + 1).trim();
    if (/^\S{12,}/.test(value) && !placeholders.test(value) && !/^["']?\$\{?/.test(value)) out.push({ line: index + 1, secret: value.replace(/^["']|["']$/g, '') });
  });
  return out;
}
// The secret values of one file, for masking only.
export const secretsIn = (file, text) => [...scanText(file, text), ...(secretFile.test(file) ? envSecrets(text) : [])].map(hit => hit.secret);

const keyStart = /-----BEGIN (?:[A-Z0-9]{1,20} ){0,3}PRIVATE KEY(?: BLOCK)?-----/, keyText = /[A-Za-z0-9+/=]{16,}/g;
const keyRow = /^(?:\d+: )?[\s"'`]*(?:[A-Za-z0-9+/=]+|[A-Za-z-]{4,20}: .*)?[\s"'`,;\\]*$/;
// Hide the body of every private key. The number of lines stays the same, also when the end of the key is missing.
function maskKeys(text) {
  if (!text.includes('PRIVATE KEY')) return text;
  let left = 0;
  return text.split('\n').map(line => {
    const at = line.search(keyStart);
    if (at >= 0) { left = line.indexOf('-----END', at) < 0 ? 400 : 0; return line.slice(0, at) + line.slice(at).replace(keyText, '…'); }
    if (!left) return line;
    left = line.includes('-----END') || !keyRow.test(line) ? 0 : left - 1;
    return left ? line.replace(/^((?:\d+: )?\s*)[^\r]*?(\r?)$/, '$1…$2') : line.replace(keyText, '…');
  }).join('\n');
}

// Replace every known secret value in a text with a mask, for prompts and excerpts. Line numbers do not change.
export function maskSecrets(text, extra = []) {
  let out = maskKeys(text);
  for (const format of tokenFormats) { format.regex.lastIndex = 0; out = out.replace(format.regex, value => mask(value)); }
  const values = new Set(extra.filter(Boolean).flatMap(value => value.includes('\n') ? [value, ...value.split('\n').map(row => row.trim()).filter(row => row.length >= 16 && !row.startsWith('-----'))] : [value]));
  for (const value of [...values].sort((a, b) => b.length - a.length)) if (value.length >= 6 && out.includes(value)) out = out.split(value).join(mask(value.replaceAll('\n', ' ')) + '\n'.repeat(value.split('\n').length - 1));
  return out;
}


export class Secrets {
  constructor({ binary = process.env.MONITORBOT_GITLEAKS || '', config = process.env.MONITORBOT_GITLEAKS_CONFIG || fileURLToPath(new URL('./gitleaks.toml', import.meta.url)), timeout = 120000 } = {}) { Object.assign(this, { binary, config, timeout }); }
  get installed() { return !!this.binary && fs.existsSync(this.binary); }

  // Values of the environment files. They are masked also when Gitleaks does not report them.
  known(inv) { return inv.files.filter(file => secretFile.test(file.path)).flatMap(file => envSecrets(inv.text(file.path)).map(row => row.secret)); }

  // Returns { hits: [{ rule, title, file, line, secret }], values, whole, note }. A hit's secret is masked by the caller.
  // values: more secrets to mask. whole: the tool read the checkout by itself, also the files that the inventory skipped.
  async scan(directory, inv) {
    if (this.installed) {
      const report = path.join(os.tmpdir(), `gitleaks-${process.pid}-${Date.now()}.json`);
      // The scanned repository must not choose what Gitleaks reports. --config wins over its .gitleaks.toml, and its comments do not count.
      // Gitleaks always reads .gitleaksignore in the source folder, so that file has another name during the scan.
      const ignore = path.join(directory, '.gitleaksignore'), aside = path.join(directory, `.gitleaksignore-${process.pid}-${Date.now()}`);
      let moved = false;
      try {
        try { fs.renameSync(ignore, aside); moved = true; } catch (error) { if (error.code !== 'ENOENT') throw error; }
        await run(this.binary, ['detect', '--no-git', '--source', directory, '--config', this.config, '--ignore-gitleaks-allow', '--report-format', 'json', '--report-path', report, '--exit-code', '0', '--no-banner'], { timeout: this.timeout, maxBuffer: 8 * 1024 * 1024 });
        const rows = fs.existsSync(report) ? JSON.parse(fs.readFileSync(report, 'utf8') || '[]') : [];
        return { hits: rows.map(row => ({ rule: row.RuleID, title: row.Description || row.RuleID, file: path.relative(directory, path.resolve(directory, row.File)), line: row.StartLine, secret: row.Secret })), values: this.known(inv), whole: true, note: 'Gitleaks' };
      } catch (error) { return { hits: [], values: this.known(inv), note: 'Gitleaks failed: ' + String(error.message).slice(0, 120), failed: true }; }
      finally { fs.rmSync(report, { force: true }); if (moved) try { fs.renameSync(aside, ignore); } catch { /* the next fetch restores the checkout */ } }
    }
    const hits = [], breathe = breather();
    for (const file of inv.files) {
      await breathe();
      if (!file.language && !secretFile.test(file.path)) continue;
      const text = inv.text(file.path);
      if (secretFile.test(file.path)) for (const { line, secret } of envSecrets(text)) hits.push({ rule: 'env-secret', title: 'Secret value in an environment file', file: file.path, line, secret });
      hits.push(...scanText(file.path, text));
    }
    return { hits, note: `gitleaks not installed; checked ${tokenFormats.length} built-in token formats` };
  }
}
