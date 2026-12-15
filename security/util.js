import { createHash, randomBytes } from 'node:crypto';

export const severities = ['critical', 'high', 'medium', 'low', 'info'];
export const severityRank = Object.fromEntries(severities.map((name, index) => [name, index]));
export const sha = (...parts) => createHash('sha256').update(parts.join('\u0000')).digest('hex');
export const newId = prefix => `${prefix}-${randomBytes(6).toString('hex')}`;
export const nowISO = (now = Date.now) => new Date(now()).toISOString();
export const cents = value => Math.round(value * 100) / 100;

// Mask a secret for storage, prompts and answers: keep the first four characters.
export function mask(value) {
  const text = String(value);
  return text.length <= 8 ? '*'.repeat(text.length) : text.slice(0, 4) + '*'.repeat(Math.min(text.length - 4, 24));
}

// Compare dotted versions the way package managers do, closely enough to order releases.
// A pre-release (1.0.0-rc.1) sorts before the release (1.0.0).
export function compareVersions(a, b) {
  const split = value => {
    const [core, pre = ''] = String(value).replace(/^[vV=]/, '').replace(/\+.*$/, '').split(/-(.+)/);
    return { core: core.split(/[.]/).map(part => (/^\d+$/.test(part) ? Number(part) : part)), pre: pre ? pre.split(/[.-]/) : [] };
  };
  const x = split(a), y = split(b);
  const length = Math.max(x.core.length, y.core.length);
  for (let index = 0; index < length; index++) {
    const left = x.core[index] ?? 0, right = y.core[index] ?? 0;
    if (left === right) continue;
    if (typeof left === 'number' && typeof right === 'number') return left < right ? -1 : 1;
    return String(left) < String(right) ? -1 : 1;
  }
  if (!x.pre.length && !y.pre.length) return 0;
  if (!x.pre.length) return 1;
  if (!y.pre.length) return -1;
  for (let index = 0; index < Math.max(x.pre.length, y.pre.length); index++) {
    const left = x.pre[index], right = y.pre[index];
    if (left === undefined) return -1;
    if (right === undefined) return 1;
    if (left === right) continue;
    const numbers = /^\d+$/.test(left) && /^\d+$/.test(right);
    return (numbers ? Number(left) < Number(right) : left < right) ? -1 : 1;
  }
  return 0;
}
export const isPrerelease = version => /[-](?:alpha|beta|rc|pre|dev|canary|next|snapshot)/i.test(String(version)) || /\d(?:a|b|rc)\d*$/i.test(String(version));

export function age(from, now = Date.now()) {
  return Math.max(0, Math.floor((now - Date.parse(from)) / 86400000));
}

export async function mapLimit(items, limit, work) {
  const results = new Array(items.length);
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) { const index = next++; results[index] = await work(items[index], index); }
  }));
  return results;
}

export class SecurityError extends Error {
  constructor(status, message, code) { super(message); this.status = status; if (code) this.code = code; }
}
export const need = (condition, message, status = 400, code) => { if (!condition) throw new SecurityError(status, message, code); };
