import fs from 'node:fs';
import path from 'node:path';
import { ApiError } from './errors.js';

// Plan limits that cState Cloud sends to a hosted MonitorBot (PUT /api/limits).
// A MonitorBot that never got a PUT has no limits: self-hosted installs are never limited.
export const planStates = ['active', 'read_only', 'stopped'];
const counts = ['seats', 'pages', 'monitors', 'history_days', 'security_repos'];
const isoTime = value => typeof value === 'string' && /^\d{4}-\d{2}-\d{2}(?:T[\d:.]+(?:Z|[+-]\d{2}:?\d{2}))?$/.test(value) && Number.isFinite(Date.parse(value));

export class PlanLimits {
  constructor({ directory, now = Date.now }) {
    this.now = now;
    this.file = path.join(path.resolve(directory), 'limits.json');
    this.value = null;
    if (fs.existsSync(this.file)) {
      if (fs.lstatSync(this.file).isSymbolicLink()) throw new Error('limits.json must not be a symlink.');
      this.value = JSON.parse(fs.readFileSync(this.file, 'utf8'));
    }
  }

  get() { return this.value ? { ...this.value } : null; }
  // No limits stored means no limits, and the workspace is active.
  state() { return this.value?.state || 'active'; }
  // The number a plan allows, or null when there is no limit.
  cap(name) { const value = this.value?.[name]; return Number.isInteger(value) ? value : null; }

  // Validate a body from Cloud. Throws a plain 400 with the field name.
  static parse(body, now = Date.now()) {
    if (!body || typeof body !== 'object' || Array.isArray(body)) throw new ApiError(400, 'Expected a JSON object.');
    const out = {};
    for (const name of counts) {
      const value = body[name];
      if (value === null) { out[name] = null; continue; }
      if (!Number.isInteger(value) || value < 0 || value > 1000000) throw new ApiError(400, `${name} must be a whole number of 0 or more, or null for no limit.`);
      out[name] = value;
    }
    if (!planStates.includes(body.state)) throw new ApiError(400, `state must be ${planStates.join(', ')}.`);
    out.state = body.state;
    if (body.until !== null && body.until !== undefined && !isoTime(body.until)) throw new ApiError(400, 'until must be an ISO 8601 time or null.');
    out.until = body.until ?? null;
    if (!isoTime(body.issued_at)) throw new ApiError(400, 'issued_at must be an ISO 8601 time.');
    if (Date.parse(body.issued_at) > now + 10 * 60000) throw new ApiError(400, 'issued_at is in the future.');
    out.issued_at = new Date(Date.parse(body.issued_at)).toISOString();
    return out;
  }

  // Store the limits. An update older than the stored one is refused; a repeat of the same one is accepted.
  put(body) {
    const next = PlanLimits.parse(body, this.now());
    if (this.value && Date.parse(next.issued_at) < Date.parse(this.value.issued_at)) throw new ApiError(409, 'These limits are older than the ones stored.', 'limits_stale');
    next.received_at = new Date(this.now()).toISOString();
    const temp = `${this.file}.${process.pid}.tmp`;
    fs.writeFileSync(temp, JSON.stringify(next), { mode: 0o600 });
    fs.renameSync(temp, this.file);
    this.value = next;
    return this.get();
  }
}
