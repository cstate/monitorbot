import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { mask } from './util.js';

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
  { id: 'jwt', title: 'JSON Web Token', regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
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

// Replace every known secret value in a text with a mask, for prompts and excerpts.
export function maskSecrets(text, extra = []) {
  let out = text;
  for (const format of tokenFormats) { format.regex.lastIndex = 0; out = out.replace(format.regex, value => mask(value)); }
  for (const value of extra) if (value && value.length >= 6) out = out.split(value).join(mask(value));
  return out;
}

export function maskLine(line, secret) { return line.split(secret).join(mask(secret)); }

export class Secrets {
  constructor({ binary = process.env.MONITORBOT_GITLEAKS || '', timeout = 120000 } = {}) { Object.assign(this, { binary, timeout }); }
  get installed() { return !!this.binary && fs.existsSync(this.binary); }

  // Returns { hits: [{ rule, title, file, line, secret }], note }. A hit's secret is masked by the caller.
  async scan(directory, inv) {
    if (this.installed) {
      const report = path.join(os.tmpdir(), `gitleaks-${process.pid}-${Date.now()}.json`);
      try {
        await run(this.binary, ['detect', '--no-git', '--source', directory, '--report-format', 'json', '--report-path', report, '--exit-code', '0', '--no-banner'], { timeout: this.timeout, maxBuffer: 8 * 1024 * 1024 });
        const rows = fs.existsSync(report) ? JSON.parse(fs.readFileSync(report, 'utf8') || '[]') : [];
        return { hits: rows.map(row => ({ rule: row.RuleID, title: row.Description || row.RuleID, file: path.relative(directory, path.resolve(directory, row.File)), line: row.StartLine, secret: row.Secret })), note: 'Gitleaks' };
      } catch (error) { return { hits: [], note: 'Gitleaks failed: ' + String(error.message).slice(0, 120), failed: true }; }
      finally { fs.rmSync(report, { force: true }); }
    }
    const hits = [];
    for (const file of inv.files) {
      if (secretFile.test(file.path) && /^[A-Z_]*(?:SECRET|TOKEN|PASSWORD|KEY)[A-Z_]*=\S{12,}/m.test(inv.text(file.path))) {
        const line = inv.text(file.path).split('\n').findIndex(row => /^[A-Z_]*(?:SECRET|TOKEN|PASSWORD|KEY)[A-Z_]*=\S{12,}/.test(row));
        const value = inv.text(file.path).split('\n')[line].split('=').slice(1).join('=').trim();
        if (!placeholders.test(value) && !/^["']?\$\{?/.test(value)) hits.push({ rule: 'env-secret', title: 'Secret value in an environment file', file: file.path, line: line + 1, secret: value.replace(/^["']|["']$/g, '') });
      }
      if (!file.language && !secretFile.test(file.path)) continue;
      hits.push(...scanText(file.path, inv.text(file.path)));
    }
    return { hits, note: `gitleaks not installed; checked ${tokenFormats.length} built-in token formats` };
  }
}
