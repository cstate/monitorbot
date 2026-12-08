import { randomUUID, createHash } from 'node:crypto';
import {serviceAccess} from './access.js';
import { ApiError, requireValue } from './errors.js';

export const recordSections = Object.freeze({ incident: 'issues', experiment: 'experiments',
  'release-note': 'release-notes', changelog: 'changelog', roadmap: 'roadmap',
  'eval-report': 'evals', 'agent-run': 'agent-runs', decision: 'decisions', 'research-note': 'research' });
const fields = ['id', 'recordType', 'kind', 'title', 'date', 'state', 'severity', 'pin', 'affected', 'summary', 'body', 'scheduledStart', 'scheduledEnd', 'resolvedAt'];
const slug = /^[a-z0-9][a-z0-9-]{0,79}$/;
function string(value, name, max, empty = false) {
  requireValue(typeof value === 'string' && value.length <= max && (empty || value.trim().length > 0) && !value.includes('\0'), `${name} must be a string of at most ${max} characters.`);
  return value;
}
export function normalizeRecord(input, previous, forcedType) {
  requireValue(input && typeof input === 'object' && !Array.isArray(input), 'Expected a JSON object.');
  requireValue(Object.keys(input).every(key => fields.includes(key)), 'Unknown record field.');
  const type = previous?.recordType || forcedType || input.recordType || 'incident';
  requireValue(Object.hasOwn(recordSections, type), 'Unsupported recordType.');
  requireValue(!input.recordType || input.recordType === type, 'recordType cannot change.');
  requireValue(!previous || !Object.hasOwn(input, 'id') || input.id === previous.id, 'id cannot change.');
  requireValue(!previous || !Object.hasOwn(input, 'date') || input.date === previous.date, 'date cannot change.');
  const value = { ...previous, ...input, recordType: type };
  const id = value.id || randomUUID();
  requireValue(typeof id === 'string' && slug.test(id), 'id must be a lowercase slug, up to 80 characters.');
  const date = value.date || new Date().toISOString();
  requireValue(typeof date === 'string' && /^\d{4}-\d\d-\d\dT.*(?:Z|[+-]\d\d:\d\d)$/.test(date) && Number.isFinite(Date.parse(date)), 'date must be an ISO timestamp with timezone.');
  const state = value.state ?? (['incident', 'experiment', 'roadmap'].includes(type) ? 'active' : 'completed');
  requireValue(['active', 'completed', 'archived'].includes(state), 'Invalid state.');
  const severity = value.severity ?? (type === 'incident' ? 'notice' : 'none');
  requireValue((type === 'incident' ? ['notice', 'disrupted', 'down'] : ['none', 'notice', 'disrupted', 'down']).includes(severity), 'Invalid severity.');
  requireValue(value.pin === undefined || typeof value.pin === 'boolean', 'pin must be boolean.');
  const affected = value.affected ?? [];
  requireValue(Array.isArray(affected) && affected.length <= 100, 'affected must be an array of at most 100 system names.');
  affected.forEach(name => string(name, 'affected name', 200));
  requireValue(!input.resolvedAt || type==='incident'&&state!=='active'&&typeof input.resolvedAt==='string'&&Number.isFinite(Date.parse(input.resolvedAt))&&Date.parse(input.resolvedAt)>=Date.parse(date),'resolvedAt must follow the incident date and requires a completed/archived incident.');
  requireValue(!previous?.resolvedAt || !input.resolvedAt || input.resolvedAt===previous.resolvedAt,'resolvedAt cannot change after resolution.');
  const window = {};
  if(value.scheduledStart || value.scheduledEnd){
    requireValue(type==='incident'&&value.kind==='maintenance','Scheduled windows belong to maintenance records.');
    requireValue([value.scheduledStart,value.scheduledEnd].every(v=>typeof v==='string'&&/T.*(?:Z|[+-]\d\d:\d\d)$/.test(v)&&Number.isFinite(Date.parse(v)))&&Date.parse(value.scheduledEnd)>Date.parse(value.scheduledStart),'Maintenance end must follow start, with explicit timezones.');
    Object.assign(window,{scheduledStart:value.scheduledStart,scheduledEnd:value.scheduledEnd});
  }
  return { ...window, id, recordType: type, kind: string(value.kind ?? type, 'kind', 80),
    title: string(value.title, 'title', 300), date, state, severity, pin: value.pin ?? false,
    affected: [...new Set(affected)], summary: string(value.summary ?? '', 'summary', 2000, true),
    body: string(value.body ?? '', 'body', 100000, true), revision: (previous?.revision || 0) + 1,
    updatedAt: new Date().toISOString(),
    resolvedAt: type === 'incident' && state !== 'active' ? (previous?.resolvedAt || input.resolvedAt || new Date().toISOString()) : null };
}
export function recordMarkdown(record) {
  const frontmatter = { title: record.title, date: record.date, id: record.id,
    affected: record.affected, severity: record.severity, pin: record.pin, summary: record.summary,
    recordKind: record.kind, automated: true, lastmod: record.updatedAt };
  if (record.recordType === 'incident') {
    frontmatter.section = 'issue'; frontmatter.resolved = record.state !== 'active';
    if(['maintenance','announcement'].includes(record.kind)){frontmatter.informational=true;frontmatter.resolved=true;}
    if(record.scheduledStart)Object.assign(frontmatter,{scheduledStart:record.scheduledStart,scheduledEnd:record.scheduledEnd});
    if (record.resolvedAt) frontmatter.resolvedWhen = record.resolvedAt;
  } else {
    frontmatter.recordType = record.recordType; frontmatter.state = record.state;
  }
  // JSON is valid YAML frontmatter and cannot be escaped by a quoted title or newline.
  return `---\n${JSON.stringify(frontmatter, null, 2)}\n---\n\n${record.body}\n`;
}
export function contentPath(record) {
  return `content/${recordSections[record.recordType]}/monitorbot-${record.id}.md`;
}
export class RecordService {
  constructor({ store, deployer, dryRun = true, events }) { Object.assign(this, { store, deployer, dryRun, events }); }
  list() { return Object.values(this.store.data.records); }
  get(id) { const value = Object.hasOwn(this.store.data.records, id) ? this.store.data.records[id] : null; if (!value) throw new ApiError(404, 'Record not found.'); return value; }
  savePending(pending) {
    const previous = this.store.data.pending;
    this.store.data.pending = pending;
    try { this.store.save(); }
    catch (error) { this.store.data.pending = previous; throw error; }
  }
  async write(input, { id, expectedRevision, requestKey, fingerprint, forcedType, privateSource, emitEvents=true, preserveUnknownResolution=false, principal } = {}) {
    serviceAccess(principal,'write');
    return this.store.exclusive(async () => {
      this.store.pruneDeliveries();
      const prior = requestKey && this.store.data.deliveries[requestKey];
      if (prior) {
        requireValue(prior.fingerprint === fingerprint, 'Idempotency key was already used for a different request.', 409);
        return { ...prior.result, replayed: true };
      }
      this.store.assertDeliveryCapacity();
      requireValue(!this.store.data.pending || this.store.data.pending.key === requestKey,
        'A previous deployment is unfinished. Retry its original request with the same idempotency key.', 409);
      const previous = id ? this.get(id) : undefined;
      if (previous) requireValue(expectedRevision === previous.revision, 'If-Match revision is stale or missing.', 412);
      const record = normalizeRecord(input, previous, forcedType);
      if (!previous) requireValue(!Object.hasOwn(this.store.data.records, record.id), 'Record already exists.', 409);
      if(preserveUnknownResolution&&!previous&&record.recordType==='incident'&&record.state!=='active'&&!input.resolvedAt)record.resolvedAt=null;
      if(privateSource || previous?.privateSource)record.privateSource=privateSource || previous.privateSource;
      const filePath = contentPath(record);
      const result = { record, filePath, dryRun: this.dryRun };
      if (!this.dryRun) {
        if(emitEvents)this.events?.assertCapacity('record.published', record);
        // Persist the exact intended write before publishing; failed requests can be retried safely.
        requireValue(requestKey, 'Idempotency-Key is required for writes.');
        if (this.store.data.pending) {
          requireValue(this.store.data.pending.fingerprint === fingerprint, 'Pending request differs.', 409);
          Object.assign(result, this.store.data.pending.result);
        } else this.savePending({ key: requestKey, fingerprint, result });
        try { await this.deployer.deploy(recordMarkdown(result.record), result.filePath, { create: !previous }); }
        catch (error) {
          // A known pre-write collision did not publish anything and must not block other records.
          if (error.status === 409) this.savePending(null);
          throw error;
        }
      }
      // Publish acknowledgements, revisions, replay keys, and outbox entries
      // become visible together only if their final durable save succeeds.
      const previousState = this.store.data;
      this.store.data = { ...previousState, records: { ...previousState.records },
        deliveries: { ...previousState.deliveries }, events: [...previousState.events] };
      try {
        if (!this.dryRun) {
          this.store.data.records[result.record.id] = result.record;
          this.store.data.pending = null;
          if(emitEvents)await this.events?.enqueue('record.published', { id: result.record.id, title: result.record.title, recordType: result.record.recordType, kind: result.record.kind, state: result.record.state,
            severity: result.record.severity, affected: result.record.affected, summary: result.record.summary, revision: result.record.revision, filePath: result.filePath, previousState: previous?.state ?? null });
        }
        if (requestKey) this.store.data.deliveries[requestKey] = { fingerprint, result, expires: Date.now() + 86400000 };
        this.store.save();
      } catch (error) { this.store.data = previousState; throw error; }
      return result;
    });
  }
}
export function fingerprint(method, pathname, raw) {
  return createHash('sha256').update(method + '\n' + pathname + '\n').update(raw).digest('hex');
}
