import path from 'path';
import config from '../config/config.js';
import Deployer from './deployer.js';
import fs from 'fs';
import chalk from 'chalk';
import { normalizeRecord, recordMarkdown, recordSections } from '../api/records.js';
import { randomUUID } from 'node:crypto';
import { monitorIdentity } from './monitorIdentity.js';

class IncidentManager {
	constructor(options = {}) {
		this.config = options.config || config;
		this.deployer = options.deployer || new Deployer();
		this.newId = options.newId || randomUUID;
		this.stateFilePath = path.join(options.stateDirectory || process.env.MONITORBOT_STATE_DIR || process.cwd(), 'incident_state.json');
		this.state = this.loadState();
		this.publications = [];
	}

	stateKey(type, site, mode = this.getOutputMode(type, site)) {
		const identity = monitorIdentity(type, site, this.config);
		const key = `monitor:${type}:${identity.id}:${mode}`;
		const legacyKey = `${site.name}-${type}${mode === 'incident' ? '' : '-' + mode}`;
		if (Object.hasOwn(this.state, legacyKey)) {
			const legacy = this.state[legacyKey];
			const ownsHistory = legacy.incidentCreated || legacy.recordCreated || legacy.record || legacy.pending;
			if (identity.ambiguousLegacy && ownsHistory) {
				throw new Error(`Ambiguous legacy incident state for ${site.name}/${type}. Assign its existing state entry to the correct monitor id before running checks.`);
			}
			const current = this.state[key];
			if (ownsHistory && current && (current.incidentCreated || current.recordCreated || current.record || current.pending)) {
				throw new Error(`Legacy and monitor-id histories both exist for ${site.name}/${type}; reconcile them before running checks.`);
			}
			if (!identity.ambiguousLegacy && (!current || ownsHistory)) {
				this.state[key] = { ...legacy, incidentId: legacy.incidentId || `${type}-${site.name.replace(/\s+/g, '-').toLowerCase()}` };
			}
			// A subthreshold counter has no published history and can safely reset.
			delete this.state[legacyKey];
			this.saveState();
		}
		return key;
	}

	slug(value) {
		return String(value).toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40) || 'monitor';
	}

	newRecordId(type, site) {
		return `${`${this.slug(type)}-${this.slug(monitorIdentity(type, site, this.config).id)}`.slice(0, 42)}-${this.newId()}`;
	}

	takePublications() { return this.publications.splice(0); }

	hasOpenCycle(type, site) {
		const state = this.state[this.stateKey(type, site)];
		return !!(state?.pending || state?.incidentCreated ||
			state?.recordCreated && state.state !== 'completed' && state.state !== 'archived' ||
			state?.record?.state === 'active');
	}

	publication(id, title, site, recordType, kind, state, severity, summary = '') {
		return { id, title, recordType, kind, state, severity, affected: [site.name], summary };
	}

	async finishPending(key) {
		const pending = this.state[key]?.pending;
		if (!pending) return;
		await this.deployer.deploy(pending.content, pending.filePath, { create: pending.create });
		const reserved = this.state[key];
		this.state[key] = pending.nextState;
		try { this.saveState(); } catch (error) { this.state[key] = reserved; throw error; }
		// previousState: null marks a new record, so chat alerts can say "opened".
		if (pending.publication) this.publications.push({ ...pending.publication, filePath: pending.filePath, ...(pending.create ? { previousState: null } : {}) });
	}

	async publish(key, nextState, content, filePath, create = false, publication) {
		const previous = this.state[key] || {};
		this.state[key] = { ...previous, pending: { content, filePath, create, nextState, publication } };
		this.saveState(); // Freeze the exact document and identity before any external write.
		try { await this.finishPending(key); }
		catch (error) {
			// A create conflict is a proven non-write. Leave the failed check's
			// counter intact, but allocate a fresh identity on the next attempt.
			if (error.status === 409 && create) { this.state[key] = previous; this.saveState(); }
			throw error;
		}
	}

	async createOrUpdateIncident(type, title, description, severity, site) {
		const outputMode = this.getOutputMode(type, site);
		const key = this.stateKey(type, site, outputMode);
		await this.finishPending(key);
		const places = [site, site.cstate, site.monitorbot];
		const way = places.map(place => place?.publishModes?.[type]).find(Boolean) || places.map(place => place?.publish).find(Boolean) || this.config.publish || 'auto';
		if (way === 'never' && outputMode !== 'incident') return;
		if (Object.hasOwn(recordSections, outputMode) && !['incident', 'experiment'].includes(outputMode)) {
			return this.writeOperationalRecord(type, title, description, site, outputMode);
		}
		if (outputMode === 'experiment') return this.createOrUpdateExperimentRecord(type, title, description, severity, site);
		if (outputMode === 'announcement' || outputMode === 'maintenance') {
			return this.createOrUpdateInformationalIssue(type, title, description, severity, site, outputMode);
		}
		const previous = this.state[key] || {};
		// A person said that this is a false alarm. It stays so until the checks pass again.
		if (previous.denied || way === 'never' && !previous.incidentCreated) return;
		// A notice is a warning, such as a certificate that ends soon. The site works, so a notice never counts towards an outage.
		const warning = this.normalizeIncidentSeverity(severity) === 'notice';
		const state = { ...previous, consecutiveFailures: (previous.consecutiveFailures || 0) + 1, outageFailures: warning ? 0 : (previous.outageFailures ?? previous.consecutiveFailures ?? 0) + 1, lastFailure: Date.now(), updates: [...(previous.updates || [])] };
		const now = new Date().toISOString();
		const initialDelay = Math.max(1, this.config.initialDelay || 1);
		delete state.okSince;
		state.seenAt = previous.seenAt || (state.incidentCreated ? undefined : now);
		state.about = { name: site.name, type, title, detail: description };
		if (!state.incidentCreated && state.consecutiveFailures >= initialDelay) {
			state.severity = this.normalizeIncidentSeverity(severity);
			if (way === 'ask') { state.waiting = true; this.state[key] = state; return this.saveState(); }
			if (!warning) state.unconfirmed = true;
			return this.openIncident(key, state, type, title, site);
		}
		if (state.incidentCreated && warning && state.severity === 'down') {
			state.severity = 'notice';
			return this.publish(key, state, this.generateIncidentMarkdown(state.incidentId, title,
				this.formatIncidentUpdates(state), 'notice', state.initialIncidentDate, false, null, site, state), state.incidentFile, false, this.publication(state.incidentId, title, site, 'incident', 'incident', 'active', 'notice'));
		}
		if (state.incidentCreated && state.outageFailures >= this.config.escalationThreshold && state.severity !== 'down') {
			this.prependIncidentUpdate(state, this.config.incidentMessages.escalated, now);
			state.severity = 'down';
			return this.publish(key, state, this.generateIncidentMarkdown(state.incidentId, title,
				this.formatIncidentUpdates(state), 'down', state.initialIncidentDate, false, null, site, state), state.incidentFile, false, this.publication(state.incidentId, title, site, 'incident', 'incident', 'active', 'down'));
		}
		this.state[key] = state;
		this.saveState();
	}

	async openIncident(key, state, type, title, site) {
		const now = new Date().toISOString();
		state.incidentId = this.newRecordId(type, site);
		state.initialIncidentDate = now;
		state.incidentFile = `content/issues/${now.slice(0, 10)}-${state.incidentId}.md`;
		state.updates = [this.formatIncidentUpdate(this.config.incidentMessages.initial
			.replace('{{type}}', () => type).replace('{{site.name}}', () => site.name), now)];
		state.incidentCreated = true;
		delete state.waiting;
		return this.publishIncident(key, state, title, null, state, true, site);
	}

	// Publishes the document of an incident as `state` describes it. `resolvedWhen` is null while it is open.
	publishIncident(key, state, title, resolvedWhen, nextState, create, site) {
		return this.publish(key, nextState, this.generateIncidentMarkdown(state.incidentId, title, this.formatIncidentUpdates(state), state.severity, state.initialIncidentDate, !!resolvedWhen, resolvedWhen, site, state),
			state.incidentFile, create, this.publication(state.incidentId, title, site, 'incident', 'incident', resolvedWhen ? 'completed' : 'active', state.severity));
	}

	// The incidents that wait for the word of a person, by their key: open and not confirmed, or not public yet.
	questions() {
		return Object.fromEntries(Object.entries(this.state).filter(([, state]) => state.waiting || state.incidentCreated && state.unconfirmed)
			.map(([key, state]) => [key, { ...state.about, waiting: !!state.waiting }]));
	}

	// A person confirms what the checks see, or calls it a false alarm.
	async decide(key, yes) {
		await this.finishPending(key);
		const previous = this.state[key];
		if (!previous?.waiting && !previous?.unconfirmed) return;
		const { unconfirmed: _, ...state } = previous, now = new Date().toISOString(), { name, type, title } = previous.about, site = { name };
		state.updates = [...(previous.updates || [])];
		if (yes) {
			state.confirmedAt = now;
			return previous.waiting ? this.openIncident(key, state, type, title, site) : this.publishIncident(key, state, title, null, state, false, site);
		}
		const denied = { denied: true };
		if (previous.waiting) { this.state[key] = denied; return this.saveState(); }
		state.falseAlarm = true;
		return this.publishIncident(key, state, title, now, denied, false, site);
	}

	async resolveIncidentIfExisting(type, site) {
		const mode = this.getOutputMode(type, site);
		const key = this.stateKey(type, site, mode);
		await this.finishPending(key);
		const previous = this.state[key];
		if (!previous) return;
		if (mode === 'experiment') return this.completeExperimentRecordIfExisting(type, site);
		if (Object.hasOwn(recordSections, mode) && mode !== 'incident') {
			if (previous.record?.state === 'active') return this.writeOperationalRecord(type, `${site.name} update completed`, 'Checks are passing again.', site, mode, true);
		} else if (mode === 'incident' && previous.incidentCreated) {
			if (!previous.incidentFile || !previous.initialIncidentDate) throw new Error('Open incident state has no path/date; inspect incident_state.json before resolving it.');
			// One good check is not the end. The page says so only when the checks pass for some time. The end is then the first good check.
			const hold = this.config.clearAfter ?? 120000, interval = site.interval || this.config.checkInterval || 0, since = previous.okSince;
			if (interval < hold && (!since || Date.now() - since < hold)) {
				if (!since) { this.state[key] = { ...previous, okSince: Date.now() }; this.saveState(); }
				return;
			}
			const now = new Date(since || Date.now()).toISOString();
			const state = { ...previous, updates: [...(previous.updates || [])] };
			delete state.unconfirmed;
			this.prependIncidentUpdate(state, this.config.incidentMessages.resolved.replace('{{site.name}}', () => site.name), now);
			return this.publish(key, {}, this.generateIncidentMarkdown(state.incidentId,
				`${site.name} is back online!`, this.formatIncidentUpdates(state), state.severity,
				state.initialIncidentDate, true, now, site, state), state.incidentFile, false, this.publication(state.incidentId, `${site.name} is back online!`, site, 'incident', 'incident', 'completed', state.severity));
		}
		// A passing probe breaks the consecutive-failure streak even before any
		// document exists, and ends informational/completed-record cycles.
		this.state[key] = {};
		this.saveState();
	}

	generateIncidentMarkdown(
		id,
		title,
		description,
		severity,
		date,
		resolved,
		resolvedWhen,
		site,
		state = {}
	) {
		// Who saw the problem, and who confirmed it.
		const stamps = ['seenAt', 'confirmedAt'].filter(name => state[name]).map(name => `\n${name}: ${state[name]}`).join('')
			+ ['unconfirmed', 'falseAlarm'].filter(name => state[name]).map(name => `\n${name}: true`).join('') + (state.falseAlarm ? '\ninformational: true' : '');
		const resolvedWhenLine = resolvedWhen
			? `\nresolvedWhen: ${this.formatDateValue(resolvedWhen)}`
			: '';
		const frontmatter = `---
title: ${this.formatYamlString(title)}
date: ${this.formatDateValue(date)}
resolved: ${resolved}${resolvedWhenLine}
severity: "${this.normalizeIncidentSeverity(severity)}"
affected:
  - ${this.formatYamlString(site.name)}
id: ${this.formatYamlString(id)}
section: issue
automated: true${stamps}
---

${description}`;
		return frontmatter;
	}

	async createOrUpdateExperimentRecord(type, title, description, severity, site) {
		const key = this.stateKey(type, site, 'experiment');
		const previous = this.state[key] || {};
		const now = new Date().toISOString();
		const id = previous.recordId || (previous.recordCreated ? this.recordId(type, site) : this.newRecordId(type, site));
		const file = previous.recordFile || `content/experiments/${now.slice(0, 10)}-${id}.md`;
		const recordConfig = this.getRecordConfig(type, site);
		const next = { recordCreated: true, recordId: id, recordFile: file, initialRecordDate: previous.initialRecordDate || now, state: recordConfig.state || 'active' };
		const data = this.generateExperimentRecordMarkdown({ id, title,
			description: this.formatRecordBody(description, now), date: next.initialRecordDate,
			state: next.state, severity: recordConfig.severity || this.experimentSeverity(severity),
			pin: recordConfig.pin ?? false, summary: recordConfig.summary || description, site });
		return this.publish(key, next, data, file, !previous.recordCreated, this.publication(id, title, site, 'experiment', 'experiment', next.state, recordConfig.severity || this.experimentSeverity(severity), recordConfig.summary || description));
	}

	async completeExperimentRecordIfExisting(type, site) {
		const key = this.stateKey(type, site, 'experiment');
		const state = this.state[key];
		if (!state?.recordCreated || !state.recordFile) return;
		const now = new Date().toISOString();
		const options = this.getRecordConfig(type, site);
		const data = this.generateExperimentRecordMarkdown({ id: state.recordId || this.recordId(type, site),
			title: options.resolvedTitle || `${site.name} experiment completed`,
			description: this.formatRecordBody(options.resolvedSummary || `"${site.name}" is passing checks again.`, now),
			date: state.initialRecordDate || now, state: 'completed', severity: 'none',
			pin: options.pin ?? false, summary: options.resolvedSummary || `"${site.name}" is passing checks again.`, site });
		return this.publish(key, {}, data, state.recordFile, false, this.publication(state.recordId, options.resolvedTitle || `${site.name} experiment completed`, site, 'experiment', 'experiment', 'completed', 'none'));
	}

	async createOrUpdateInformationalIssue(type, title, description, severity, site, recordKind) {
		const key = this.stateKey(type, site, recordKind);
		const previous = this.state[key] || {};
		const now = new Date().toISOString();
		const id = previous.recordId || this.newRecordId(type, site);
		const file = previous.recordFile || `content/issues/${now.slice(0, 10)}-${id}.md`;
		const options = this.getRecordConfig(type, site);
		const next = { recordId: id, recordFile: file, initialRecordDate: previous.initialRecordDate || now };
		return this.publish(key, next, this.generateInformationalIssueMarkdown({ id, title,
			description: this.formatRecordBody(description, now), date: next.initialRecordDate, recordKind,
			severity: this.normalizeIncidentSeverity(options.severity || 'notice', 'notice'),
			pin: options.pin ?? (recordKind === 'announcement'), summary: options.summary || description, site }), file, !previous.recordFile, this.publication(id, title, site, 'incident', recordKind, 'completed', options.severity || 'notice', options.summary || description));
	}

	async writeOperationalRecord(type, title, body, site, recordType, completed = false) {
		const key = this.stateKey(type, site, recordType);
		const previous = this.state[key]?.record;
		const options = this.getRecordConfig(type, site);
		const record = normalizeRecord({ id: previous?.id || this.newRecordId(type, site), recordType,
			title: options.title || title, body, kind: options.kind || recordType,
			state: completed ? 'completed' : (options.state || (recordType === 'roadmap' ? 'active' : 'completed')),
			severity: options.severity || 'none', pin: options.pin ?? false,
			summary: options.summary || body, affected: [site.name] }, previous);
		const file = this.state[key]?.recordFile || `content/${recordSections[recordType]}/${record.id}.md`;
		return this.publish(key, completed ? {} : { record, recordFile: file }, recordMarkdown(record), file, !previous, record);
	}

	generateExperimentRecordMarkdown({
		id,
		title,
		description,
		date,
		state = 'active',
		severity = 'none',
		pin = false,
		summary = '',
		site,
	}) {
		return `---
title: ${this.formatYamlString(title)}
date: ${this.formatDateValue(date)}
recordType: experiment
recordKind: experiment
state: ${this.normalizeRecordState(state)}
severity: ${this.normalizeRecordSeverity(severity)}
pin: ${Boolean(pin)}
affected:
  - ${this.formatYamlString(site.name)}
summary: ${this.formatYamlString(summary)}
id: ${this.formatYamlString(id)}
automated: true
---

${description}`;
	}

	generateInformationalIssueMarkdown({
		id,
		title,
		description,
		date,
		recordKind,
		severity = 'notice',
		pin = false,
		summary = '',
		site,
	}) {
		return `---
title: ${this.formatYamlString(title)}
date: ${this.formatDateValue(date)}
resolved: true
informational: true
severity: "${this.normalizeIncidentSeverity(severity, 'notice')}"
affected:
  - ${this.formatYamlString(site.name)}
id: ${this.formatYamlString(id)}
section: issue
recordKind: ${recordKind}
pin: ${Boolean(pin)}
summary: ${this.formatYamlString(summary)}
automated: true
---

${description}`;
	}

	getOutputMode(type, site) {
		const mode = site.outputModes?.[type]
			|| site.cstate?.outputModes?.[type]
			|| site.monitorbot?.outputModes?.[type]
			|| site.outputMode
			|| site.cstate?.outputMode
			|| site.monitorbot?.outputMode
			|| this.config.outputModes?.[type]
			|| this.config.outputMode
			|| 'incident';
		return [...Object.keys(recordSections), 'announcement', 'maintenance'].includes(mode)
			? mode
			: 'incident';
	}

	getRecordConfig(type, site) {
		return site.records?.[type]
			|| site.cstate?.records?.[type]
			|| site.monitorbot?.records?.[type]
			|| site.record
			|| site.cstate?.record
			|| site.monitorbot?.record
			|| {};
	}

	recordId(type, site) {
		const explicitId = this.getRecordConfig(type, site).id || site.id;
		if (explicitId) {
			return `${type}-${String(explicitId).replace(/\s+/g, '-').toLowerCase()}`;
		}
		return `${type}-${site.name.replace(/\s+/g, '-').toLowerCase()}`;
	}

	formatRecordBody(message, timestamp) {
		return `${message}\n\n{{< track "${timestamp}" >}}\n`;
	}

	normalizeIncidentSeverity(severity, fallback = 'disrupted') {
		return ['notice', 'disrupted', 'down'].includes(severity) ? severity : fallback;
	}

	normalizeRecordSeverity(severity) {
		return ['none', 'notice'].includes(severity) ? severity : 'none';
	}

	normalizeRecordState(state) {
		return ['active', 'completed', 'archived'].includes(state) ? state : 'active';
	}

	experimentSeverity(severity) {
		return severity === 'notice' ? 'notice' : 'none';
	}

	formatDateValue(value) {
		return value instanceof Date ? value.toISOString() : value;
	}

	formatYamlString(value) {
		return JSON.stringify(value || '');
	}

	formatIncidentUpdate(message, timestamp) {
		return `*${message}* {{< track "${timestamp}" >}}\n`;
	}

	prependIncidentUpdate(state, message, timestamp) {
		if (!Array.isArray(state.updates)) {
			state.updates = [];
		}
		state.updates.unshift(this.formatIncidentUpdate(message, timestamp));
	}

	formatIncidentUpdates(state) {
		return Array.isArray(state.updates) ? state.updates.join('') : '';
	}

	loadState() {
		try {
			const data = JSON.parse(fs.readFileSync(this.stateFilePath, 'utf8'));
			if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error('Invalid incident state.');
			return data;
		} catch (error) {
			if (error.code === 'ENOENT') {
				// The very first write was cut off just before it got its name. Use it when it is complete.
				try { const left = JSON.parse(fs.readFileSync(this.stateFilePath + '.tmp', 'utf8')); if (left && typeof left === 'object' && !Array.isArray(left)) return left; } catch { /* not there, or not complete */ }
				return {};
			}
			throw new Error('Cannot load incident_state.json; restore or repair it before running monitors.', { cause: error });
		}
	}

	saveState() {
		const data = JSON.stringify(this.state, null, 2);
		fs.mkdirSync(path.dirname(this.stateFilePath), { recursive: true, mode: 0o700 });
		// A hard stop during a write leaves the .tmp file. The state file is still the last complete state, so the unfinished one can go.
		fs.rmSync(this.stateFilePath + '.tmp', { force: true });
		fs.writeFileSync(this.stateFilePath + '.tmp', data, { mode: 0o600, flag: 'wx' });
		fs.renameSync(this.stateFilePath + '.tmp', this.stateFilePath);
	}
}

export default IncidentManager;
