import { randomUUID, createHash } from 'node:crypto';
import {serviceAccess} from './access.js';
import { ApiError, requireValue } from './errors.js';

export const recordSections = Object.freeze({ incident: 'issues', experiment: 'experiments',
  'release-note': 'release-notes', changelog: 'changelog', roadmap: 'roadmap',
  'eval-report': 'evals', 'agent-run': 'agent-runs', decision: 'decisions', 'research-note': 'research' });
const fields = ['id', 'recordType', 'kind', 'title', 'date', 'state', 'severity', 'pin', 'affected', 'summary', 'body', 'scheduledStart', 'scheduledEnd', 'resolvedAt'];
// What a post can say in fixed places. All of it is optional, so an old post stays valid.
const factNames = ['works', 'broken', 'workaround', 'nextUpdate', 'impactStart', 'impacts', 'seenAt', 'confirmedAt', 'unconfirmed', 'falseAlarm', 'places'];
const slug = /^[a-z0-9][a-z0-9-]{0,79}$/;
function string(value, name, max, empty = false) {
  requireValue(typeof value === 'string' && value.length <= max && (empty || value.trim().length > 0) && !value.includes('\0'), `${name} must be a string of at most ${max} characters.`);
  return value;
}
function factsOf(value, incident, date, affected) {
  const made = {};
  for (const key of factNames) {
    const one = value[key];
    // Null, an empty text and false take a fact away.
    if (!one) continue;
    requireValue(incident, `${key} belongs to an incident.`);
    if (['works', 'broken', 'workaround'].includes(key)) string(one, key, 1000);
    else if (['unconfirmed', 'falseAlarm'].includes(key)) requireValue(typeof one === 'boolean', `${key} must be boolean.`);
    else if (key === 'places') requireValue(typeof one === 'string' && /^\d{1,3}\/\d{1,3}$/.test(one), 'places is a text such as 2/3.');
    else if (key === 'impacts') {
      requireValue(typeof one === 'object' && !Array.isArray(one), 'impacts gives a severity to each component.');
      for (const [name, severity] of Object.entries(one)) {
        requireValue(affected.includes(name), `impacts names ${name}, but affected does not.`);
        requireValue(['notice', 'disrupted', 'down'].includes(severity), 'A severity in impacts is notice, disrupted or down.');
      }
      if (!Object.keys(one).length) continue;
    } else {
      requireValue(typeof one === 'string' && /^\d{4}-\d\d-\d\dT.*(?:Z|[+-]\d\d:\d\d)$/.test(one) && Number.isFinite(Date.parse(one)), `${key} must be an ISO timestamp with timezone.`);
      requireValue(key !== 'impactStart' || Date.parse(one) <= Date.parse(date), 'impactStart is the start of the problem. It cannot be later than the post.');
    }
    made[key] = one;
  }
  return made;
}
// Where each update of the text ends (in bytes), and its time. An update is new text after the old text. Any other change of the text starts again.
function marksOf(previous, body, now) {
  const old = previous?.body || '', known = previous?.marks || [];
  if (previous?.recordType !== 'incident' || previous.file || !old.trim() || body.includes('{{<') || !body.startsWith(old)) return [];
  if (!body.slice(old.length).trim()) return known;
  return [...(known.length ? known : [{ at: previous.date, end: Buffer.byteLength(old) }]), { at: now, end: Buffer.byteLength(body) }];
}
// The text with the time of each update, as the status page reads it.
function markedBody(record) {
  if (!record.marks?.length) return record.body;
  const bytes = Buffer.from(record.body); let made = '', from = 0;
  for (const { at, end } of record.marks) {
    if (end < from || end > bytes.length) return record.body;
    made += `${from ? '\n\n' : ''}${bytes.subarray(from, end).toString().trim()} {{< track "${at}" >}}`; from = end;
  }
  return made + bytes.subarray(from).toString();
}
export function normalizeRecord(input, previous, forcedType) {
  requireValue(input && typeof input === 'object' && !Array.isArray(input), 'Expected a JSON object.');
  requireValue(Object.keys(input).every(key => fields.includes(key) || factNames.includes(key)), 'Unknown record field.');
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
  const facts = factsOf(value, type === 'incident', date, affected), updatedAt = new Date().toISOString(), marks = marksOf(previous, String(value.body ?? ''), updatedAt);
  // The worst part gives the whole post its severity.
  const worst = ['down', 'disrupted', 'notice'].find(one => Object.values(facts.impacts || {}).includes(one)) || severity, ends = facts.falseAlarm ? 'completed' : state;
  return { ...window, ...facts, ...(marks.length ? { marks } : {}), id, recordType: type, kind: string(value.kind ?? type, 'kind', 80),
    title: string(value.title, 'title', 300), date, state: ends, severity: worst, pin: value.pin ?? false,
    affected: [...new Set(affected)], summary: string(value.summary ?? '', 'summary', 2000, true),
    body: string(value.body ?? '', 'body', 100000, true), revision: (previous?.revision || 0) + 1,
    updatedAt,
    resolvedAt: type === 'incident' && ends !== 'active' ? (previous?.resolvedAt || input.resolvedAt || updatedAt) : null,
    // A post that was in the site before Monitor. Only setup/site.js sets these.
    ...(previous?.file ? { file: previous.file, front: previous.front || {} } : {}) };
}
export function recordMarkdown(record) {
  const frontmatter = { title: record.title, date: record.date, id: record.id,
    affected: record.affected, severity: record.severity, pin: record.pin, summary: record.summary,
    recordKind: record.kind, automated: true, lastmod: record.updatedAt };
  if (record.recordType === 'incident') {
    frontmatter.section = 'issue'; frontmatter.resolved = record.state !== 'active';
    if(['maintenance','announcement'].includes(record.kind)){frontmatter.informational=true;frontmatter.resolved=true;}
    for(const key of factNames)if(record[key])frontmatter[key]=record[key];
    if(record.falseAlarm)frontmatter.informational=true;
    if(record.scheduledStart)Object.assign(frontmatter,{scheduledStart:record.scheduledStart,scheduledEnd:record.scheduledEnd});
    if (record.resolvedAt) frontmatter.resolvedWhen = record.resolvedAt;
  } else {
    frontmatter.recordType = record.recordType; frontmatter.state = record.state;
  }
  // The date and the unknown settings stay as the person wrote them.
  Object.assign(frontmatter, record.front);
  // JSON is valid YAML frontmatter and cannot be escaped by a quoted title or newline.
  return `---\n${JSON.stringify(frontmatter, null, 2)}\n---\n\n${markedBody(record)}\n`;
}
export function contentPath(record) {
  if (record.file) return record.file;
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
      this.store.makeDeliveryRoom();
      // An earlier publication must finish first, or the files on the status site get out of order.
      if (this.store.data.pending && this.store.data.pending.key !== requestKey) {
        try { await this.finish(); }
        catch (error) { console.error('An earlier publication is still unfinished: ' + error.message); }
        requireValue(!this.store.data.pending, 'An earlier publication is unfinished. MonitorBot repeats it by itself. Send this request again in a minute.', 409);
      }
      const previous = id ? this.get(id) : undefined;
      if (previous) requireValue(expectedRevision === previous.revision, 'If-Match revision is stale or missing.', 412);
      const record = normalizeRecord(input, previous, forcedType);
      if (!previous) requireValue(!Object.hasOwn(this.store.data.records, record.id), 'Record already exists.', 409);
      if(preserveUnknownResolution&&!previous&&record.recordType==='incident'&&record.state!=='active'&&!input.resolvedAt)record.resolvedAt=null;
      if(privateSource || previous?.privateSource)record.privateSource=privateSource || previous.privateSource;
      const result = { record, filePath: contentPath(record), dryRun: this.dryRun };
      if (!this.dryRun) {
        // Persist the exact intended write before publishing; failed requests can be retried safely.
        requireValue(requestKey, 'Idempotency-Key is required for writes.');
        if (this.store.data.pending) requireValue(this.store.data.pending.fingerprint === fingerprint, 'Pending request differs.', 409);
        else { this.savePending({ key: requestKey, fingerprint, result, emitEvents }); this.nextTry = 0; this.tries = 0; }
        return this.finish();
      }
      return this.settle(() => { if (requestKey) this.store.data.deliveries[requestKey] = { fingerprint, result, expires: Date.now() + 86400000 }; }, result);
    });
  }
  // Publish the reserved record and close its reservation. Call this inside store.exclusive only.
  async finish() {
    const { key, fingerprint, result, emitEvents = true } = this.store.data.pending, record = result.record, previous = this.store.data.records[record.id];
    try { await this.deployer.deploy(recordMarkdown(record), result.filePath, { create: !previous }); }
    catch (error) {
      // A known pre-write collision did not publish anything and must not block other records.
      if (error.status === 409) this.savePending(null);
      // The next try waits 5 seconds, then twice as long each time, up to 5 minutes.
      else this.nextTry = Date.now() + Math.min(300000, 5000 * 2 ** Math.min(this.tries++, 6));
      throw error;
    }
    return this.settle(async () => {
      this.store.data.records[record.id] = record;
      this.store.data.pending = null;
      if(emitEvents)await this.events?.enqueue('record.published', { id: record.id, title: record.title, recordType: record.recordType, kind: record.kind, state: record.state,
        severity: record.severity, affected: record.affected, summary: record.summary, revision: record.revision, filePath: result.filePath, previousState: previous?.state ?? null });
      this.store.data.deliveries[key] = { fingerprint, result, expires: Date.now() + 86400000 };
    }, result);
  }
  // Publish acknowledgements, revisions, replay keys, and outbox entries
  // become visible together only if their final durable save succeeds.
  async settle(change, result) {
    const previousState = this.store.data;
    this.store.data = { ...previousState, records: { ...previousState.records },
      deliveries: { ...previousState.deliveries }, events: [...previousState.events] };
    try { await change(); this.store.save(); }
    catch (error) { this.store.data = previousState; throw error; }
    return result;
  }
  // Try the unfinished publication now. A failure stays with the main loop.
  async retry() { this.nextTry = 0; await this.tick().catch(error => console.error('An earlier publication is still unfinished: ' + error.message)); }
  // The main loop calls this. A publication that failed goes out as soon as the status site can be reached again.
  async tick(now = Date.now()) {
    if (this.dryRun || this.running || !this.store.data.pending || now < (this.nextTry || 0)) return;
    this.running = true;
    try {
      await this.store.exclusive(async () => {
        const title = this.store.data.pending?.result.record.title;
        if (title) { await this.finish(); console.log('Published after an earlier failure: ' + title); }
      });
    } finally { this.running = false; }
  }
}
export function fingerprint(method, pathname, raw) {
  return createHash('sha256').update(method + '\n' + pathname + '\n').update(raw).digest('hex');
}
