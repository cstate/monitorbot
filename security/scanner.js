import { aiToolFiles } from './ai-tools.js';
import fs from 'node:fs';
import path from 'node:path';
import { chooseUnits, claimText, verifySystemBatch, definitionIndex, estimateTokens, huntSystem, mapSchema, mapSystem, huntSchema, parseCandidates, parseMap, parseVerdict, toolRunner, unitText, verifierTools, verifySystem, verdictSchema, numbered } from './ai.js';
import { key as componentKey } from './advisories.js';
import { inventory } from './inventory.js';
import { parseComponents } from './lockfiles.js';
import { maskSecrets } from './secrets.js';
import { ruleById } from './patterns.js';
import { parseReach, reachArgs, staticReach } from './reach.js';
import { canBatch, costCents } from './providers.js';
import { mapLimit, severityRank, sha, SecurityError } from './util.js';

export const stepOrder = ['fetching', 'inventory', 'dependencies', 'secrets', 'patterns', 'reachability', 'mapping', 'hunting', 'verifying'];
export const stepLabels = { queued: 'Queued', fetching: 'Fetching', inventory: 'Inventory', dependencies: 'Dependencies', secrets: 'Secrets', patterns: 'Patterns', reachability: 'Reachability', waiting: 'Waiting for the provider', mapping: 'Mapping', hunting: 'Hunting', verifying: 'Verifying', done: 'Done', partial: 'Partial', failed: 'Failed' };
export class BudgetError extends Error {}
export class StoppedError extends Error {}
// A batch job is out at the provider. The scan waits without a slot and the service picks it up later.
export class WaitingError extends Error {}
export class BatchError extends Error {}

// No visitor reaches the code of a test, so a bad pattern there wakes nobody up.
const testCode = /(?:^|\/)(?:tests?|__tests__|specs?|fixtures?)\/|[._-](?:test|spec)\.[a-z]+$/i;
const secretSeverity = rule => /aws|private-key|stripe|anthropic|openai|github|gitlab/.test(rule) ? 'critical' : 'high';
// The files of a scan with every secret hidden. Excerpts and prompts are cut from this, never from the files themselves:
// a cut can hold the middle of a private key without the line that names it. The last files stay in memory.
function maskedView(inv, values) {
  const kept = new Map();
  const file = name => {
    if (!kept.has(name)) { if (kept.size >= 32) kept.delete(kept.keys().next().value); const text = maskSecrets(inv.text(name), values); kept.set(name, { text, lines: text.split('\n') }); }
    return kept.get(name);
  };
  return { text: name => file(name).text, lines: name => file(name).lines };
}
const viewOf = ctx => ctx.view ||= maskedView(ctx.inv, ctx.secretValues || []);
const excerptOf = (lines, line, radius = 3) => {
  const from = Math.max(1, line - radius), to = Math.min(lines.length, line + radius);
  return lines.slice(from - 1, to).map((value, index) => ({ line: from + index, text: value.slice(0, 240), hit: from + index === line }));
};

// Runs one scan end to end. The service owns state; this class owns the order of the steps.
export class Scanner {
  constructor(service) { this.s = service; }

  async run(scan, signal) {
    // A pull request check has its own pipeline: it never touches the repository's findings, checkout or history.
    if (scan.kind === 'pr') return this.s.checks.run(scan, signal);
    const s = this.s, repo = s.store.main.repos[scan.repo_id], data = s.store.repo(repo.id);
    const settings = s.store.main.settings, directory = s.store.checkout(repo.id);
    const ctx = { scan, repo, data, signal, directory, found: [], covered: new Set(), partial: null, hits: [], refuted: 0, notes: {}, batch: false, cut: false };
    const check = () => { if (signal.aborted) throw new StoppedError(); };
    ctx.cut = !!scan.progress?.cut;
    ctx.check = check;
    scan.progress ||= { hunted: {}, verified: {}, units: [], rounds: {} };
    scan.progress.rounds ||= {};
    const resumed = scan.mode === 'batch' && !!(scan.batch || Object.keys(scan.progress.rounds).length);
    const step = async (name, work) => {
      check();
      const row = scan.steps.find(entry => entry.step === name) || scan.steps[scan.steps.push({ step: name, state: 'pending', ms: 0, note: null }) - 1];
      if (row.state === 'done' && ['hunting', 'verifying', 'mapping'].includes(name)) { /* resumable AI steps run again and skip finished units */ }
      scan.state = scan.step = name; row.state = 'running'; const started = s.now();
      s.persist(repo.id);
      try {
        const outcome = await work();
        row.state = outcome?.skipped ? 'skipped' : 'done'; row.note = outcome?.note ?? null;
      } catch (error) {
        if (error instanceof WaitingError) { row.state = 'waiting'; row.note = `Waiting for the provider: ${scan.batch.requests} request${scan.batch.requests === 1 ? '' : 's'}`; throw error; }
        row.state = error instanceof StoppedError || error instanceof BudgetError ? 'done' : 'failed'; row.note = error.message?.slice(0, 200) || 'Stopped'; throw error;
      }
      finally { row.ms += s.now() - started; s.persist(repo.id); }
    };
    const skip = (name, note) => { const row = scan.steps.find(entry => entry.step === name) || scan.steps[scan.steps.push({ step: name, state: 'pending', ms: 0, note: null }) - 1]; row.state = 'skipped'; row.note = note; };

    try {
      if (scan.kind === 'advisory') {
        await step('dependencies', () => this.dependencies(ctx, { stored: true }));
        for (const name of ['fetching', 'inventory', 'secrets', 'patterns', 'reachability', 'mapping', 'hunting', 'verifying']) skip(name, 'Not part of an advisory check');
      } else {
        await step('fetching', async () => {
          // A batch scan that carries on keeps the code it started with, so the answers still match the lines.
          if (resumed && scan.commit && fs.existsSync(path.join(directory, '.git'))) return { note: scan.commit.slice(0, 7) + ' (kept)' };
          scan.commit = await s.git.fetch(repo, await s.credential(repo), directory, { signal }); return { note: scan.commit.slice(0, 7) };
        });
        let inv;
        await step('inventory', async () => {
          inv = await inventory(directory, s.limits); ctx.inv = inv;
          const old = data.inventory.hashes; ctx.changed = scan.kind === 'incremental' && Object.keys(old).length ? new Set(inv.files.filter(file => old[file.path] !== file.hash).map(file => file.path)) : null;
          if (inv.limit) ctx.partial = inv.limit;
          return { note: `${inv.files.length} files, ${Object.keys(inv.languages).slice(0, 4).join(', ') || 'no source'}${inv.limit ? '; stopped at the ' + inv.limit.replace('limit_', '') + ' limit' : ''}` };
        });
        await step('dependencies', () => this.dependencies(ctx));
        await step('secrets', () => this.secrets(ctx));
        await step('patterns', () => this.patterns(ctx));
        ctx.staticDone = true;
        // A scan started with ai: false skips every AI step, whatever the repository setting is.
        const provider = repo.ai_enabled && scan.ai !== false ? s.provider() : null;
        if (provider) { ctx.llm = s.llm(provider); ctx.provider = provider; ctx.batch = scan.mode === 'batch' && canBatch(provider.kind); }
        await step('reachability', () => this.reachability(ctx));
        if (!repo.ai_enabled || !provider) {
          const reason = scan.ai === false ? 'AI was turned off for this scan' : !repo.ai_enabled ? 'AI scanning is off for this repository' : 'No AI provider';
          for (const name of ['mapping', 'hunting', 'verifying']) skip(name, reason);
          if (repo.ai_enabled && !provider && scan.ai !== false) ctx.noAi = true;
        } else {
          await step('mapping', () => this.mapping(ctx));
          await step('hunting', () => this.hunting(ctx));
          await step('verifying', () => this.verifying(ctx));
        }
      }
      return await this.record(ctx);
    } catch (error) {
      if (error instanceof WaitingError) {
        // Dependencies, secrets and patterns are known now. Record them at once; only the AI findings wait for the provider.
        if (ctx.inv && !scan.progress.snapshot) {
          scan.progress.snapshot = true; ctx.covered.delete('ai');
          const outcome = s.reconcile(ctx); scan.progress.snapshotOpened = outcome.opened.length;
          scan.counts = { opened: outcome.opened.length, fixed: outcome.fixed.length, refuted: 0 }; scan.alerts = await s.alert(repo, outcome, scan);
        }
        scan.state = 'waiting'; scan.step = 'waiting'; s.persist(repo.id); return scan;
      }
      if (signal.aborted && !(error instanceof BudgetError)) error = new StoppedError();
      if (error instanceof BatchError) { scan.end_reason = 'batch_failed'; scan.error = error.message.slice(0, 300); scan.batch = undefined; return await this.record(ctx, 'partial'); }
      if (error instanceof StoppedError) { scan.end_reason = 'stopped'; return await this.record(ctx, 'partial'); }
      if (error instanceof BudgetError) { scan.end_reason = 'budget'; return await this.record(ctx, 'partial'); }
      scan.end_reason = 'error'; scan.error = (error.message || 'Scan failed').slice(0, 300);
      // Dependencies, secrets and patterns that were read before the error count. Only the AI part is lost.
      await this.record(ctx, 'failed', { reconcile: !!ctx.staticDone });
      throw error;
    }
  }

  async dependencies(ctx, { stored = false } = {}) {
    const s = this.s, { repo, data, scan } = ctx;
    let components;
    if (stored) components = data.components;
    else {
      const parsed = parseComponents(ctx.inv.texts);
      components = parsed.components; ctx.parseProblems = parsed.problems;
      // A lockfile that is there but cannot be read now keeps the packages of the last scan. Its advisories are not fixed.
      if (!ctx.readOnly) {
        const broken = new Set(parsed.problems.map(problem => problem.file));
        const kept = data.components.filter(({ manifest_path: file }) => broken.has(file) || ctx.inv.unread(file));
        components = [...components, ...kept.map(({ repo_id: _, ...component }) => component)]; ctx.keptComponents = kept.length;
      }
      // A pull request check reads the components of one change. It must not replace the repository's own list.
      if (!ctx.readOnly) data.components = components.map(component => ({ ...component, repo_id: repo.id }));
    }
    if (!components.length) { ctx.covered.add('advisory'); return { note: stored ? 'No stored components' : 'No lockfiles found' }; }
    const hits = await s.advisories.match(components);
    const ids = [...hits.values()].flat();
    await s.advisories.details(ids);
    await s.advisories.enrich([...new Set(ids)]);
    const cache = s.store.main.advisories;
    for (const component of components) {
      for (const id of hits.get(componentKey(component)) || []) {
        const advisory = cache[id]; if (!advisory) continue;
        const fixed = s.advisories.fixedFor(advisory, component);
        ctx.found.push({ kind: 'advisory', rule: id, severity: advisory.severity, title: `${component.name} ${component.version}: ${advisory.summary}`.slice(0, 200), cwe: advisory.cwe, file: component.manifest_path, start_line: null, end_line: null,
          component: { ecosystem: component.ecosystem, name: component.name, version: component.version, direct: component.direct, fixed_version: fixed }, advisory_id: id,
          fingerprint: sha(repo.id, 'advisory', id, component.ecosystem, component.name, component.manifest_path) });
      }
    }
    ctx.covered.add('advisory');
    if (!stored && !ctx.readOnly) {
      const advisoriesFor = component => (hits.get(componentKey(component)) || []).map(id => ({ id, fixed_version: s.advisories.fixedFor(cache[id] || { fixed: [] }, component) }));
      try { data.updates = { at: s.now(), rows: await s.versions.updates(data.components, advisoriesFor) }; } catch (error) { s.logger.error('Update list failed: ' + error.message); }
    }
    return { note: `${components.length} packages, ${ctx.found.filter(f => f.kind === 'advisory').length} advisories${ctx.parseProblems?.length ? `; ${ctx.parseProblems.length} lockfile(s) could not be read` : ''}${ctx.keptComponents ? `; ${ctx.keptComponents} packages kept from the last scan` : ''}` };
  }

  async secrets(ctx) {
    const { repo, inv } = ctx, result = await this.s.secrets.scan(ctx.directory, inv);
    ctx.secretValues = [...new Set([...result.hits.map(hit => hit.secret), ...(result.values || [])].filter(Boolean))]; ctx.view = undefined;
    ctx.wholeSecrets = !!result.whole;
    for (const hit of result.hits) {
      const excerpt = excerptOf(viewOf(ctx).lines(hit.file), hit.line, 2);
      ctx.found.push({ kind: 'secret', rule: hit.rule, severity: secretSeverity(hit.rule), title: `${hit.title} in ${hit.file}`, cwe: 'CWE-798', file: hit.file, start_line: hit.line, end_line: hit.line, excerpt,
        fix: 'Revoke this secret at its provider, then remove it from the code and from git history. Load it from the environment instead.',
        fingerprint: sha(repo.id, 'secret', hit.rule, hit.file, hit.secret.slice(-6) + hit.secret.length) });
    }
    if (!result.failed) ctx.covered.add('secret');
    return { note: result.note, skipped: false };
  }

  async patterns(ctx) {
    const { repo, inv } = ctx, result = await this.s.patterns.scan(ctx.directory, inv);
    ctx.hits = result.hits;
    for (const hit of result.hits) {
      const rule = ruleById(hit.rule);
      if (!rule || rule.confidence !== 'high') continue;
      const excerpt = excerptOf(viewOf(ctx).lines(hit.file), hit.line);
      ctx.found.push({ kind: 'pattern', rule: rule.id, severity: testCode.test(hit.file) ? 'low' : rule.severity, title: `${rule.title} in ${hit.file}`, cwe: rule.cwe, file: hit.file, engine: hit.source, start_line: hit.line, end_line: hit.line, excerpt, fix: rule.fix || null,
        fingerprint: sha(repo.id, 'pattern', rule.id, hit.file, hit.text.replace(/\s+/g, ' ')) });
    }
    for (const hit of aiToolFiles(inv, ctx.secretValues)) {
      const excerpt = excerptOf(viewOf(ctx).lines(hit.file), hit.line).map(row => ({ ...row, text: hit.secret ? row.text.split(hit.secret).join(hit.secret.slice(0, 4) + '…') : row.text }));
      ctx.found.push({ kind: 'pattern', rule: hit.rule, severity: hit.severity, title: hit.title, cwe: hit.rule === 'ai-tool-key' ? 'CWE-798' : 'CWE-829', file: hit.file, start_line: hit.line, end_line: hit.line, excerpt, fix: hit.fix, fingerprint: sha(repo.id, 'pattern', hit.rule, hit.file, hit.secret || hit.text) });
    }
    // Without Opengrep nobody knows if what it found earlier is still there. So this scan calls no pattern finding fixed.
    ctx.patternsShort = result.failed;
    if (!result.failed || ctx.readOnly) ctx.covered.add('pattern');
    if (ctx.readOnly) return { note: result.note };
    const recheck = [...new Set(Object.values(ctx.data.findings).filter(finding => finding.kind === 'ai' && finding.state === 'open' && finding.file && inv.text(finding.file)).map(finding => finding.file))];
    const units = chooseUnits(inv, ctx.hits, { changed: ctx.changed, limit: Infinity, recheck });
    ctx.units = units.slice(0, 60); ctx.unitsLeft = units.length > 60;
    const estimate = estimateTokens(inv, chooseUnits(inv, ctx.hits, { limit: 60 }));
    ctx.repo.estimate_basis = { ...estimate, at: this.s.now() };
    return { note: result.note };
  }

  // Cost control. Every AI call passes through here before it is sent.
  ledger(ctx, step, model, usage, { batch = false } = {}) {
    const s = this.s, cost = costCents(model, usage, s.store.main.settings.prices, { batch });
    ctx.lastCost = Math.max(0.05, cost);
    ctx.scan.tokens_in += usage.in; ctx.scan.tokens_out += usage.out; ctx.scan.cost_cents = Math.round((ctx.scan.cost_cents + cost) * 100) / 100;
    s.recordUsage({ repo_id: ctx.repo.id, provider_id: ctx.provider.id, model, step, tokens_in: usage.in, tokens_out: usage.out, cached_in: usage.cached, cost_cents: cost });
  }
  // The reason a call of this projected cost does not fit, or null.
  fits(ctx, projected) {
    const s = this.s, budgets = s.store.main.settings.budgets, month = s.month();
    if (ctx.scan.cost_cents + projected > budgets.scan_cents) return 'Scan budget reached.';
    const repoCap = ctx.repo.budget_month_cents ?? budgets.repo_month_cents;
    if (s.spend(month, ctx.repo.id) + projected > repoCap) return 'Repository budget for the month reached.';
    if (s.spend(month) + projected > budgets.workspace_month_cents) return 'Workspace budget for the month reached.';
    return null;
  }
  guard(ctx, projected = ctx.lastCost ?? 0.5) { const problem = this.fits(ctx, projected); if (problem) throw new BudgetError(problem); }
  async ask(ctx, step, role, args) {
    ctx.check();
    const model = role === 'triage' ? ctx.provider.triage_model : ctx.provider.review_model;
    this.guard(ctx);
    // An answer that cannot be used costs money too.
    const answer = await ctx.llm.ask({ ...this.masked(ctx, args), model }).catch(error => { if (error.usage) this.ledger(ctx, step, model, error.usage); throw error; });
    this.ledger(ctx, step, model, answer.usage);
    return answer;
  }
  // The one place where a request leaves for the AI provider: no secret of the repository goes with it.
  masked(ctx, args) { return { ...args, system: maskSecrets(args.system, ctx.secretValues), user: maskSecrets(args.user, ctx.secretValues) }; }

  // Batch mode. Sends the requests as one provider job, or collects the answers of the job already sent.
  // While the job runs this throws WaitingError. Answers stay in scan.progress.rounds, so a restart loses nothing.
  async round(ctx, name, items) {
    const { scan, repo } = ctx, s = this.s, rounds = scan.progress.rounds;
    if (rounds[name]) return new Map(Object.entries(rounds[name]));
    const modelOf = item => item.role === 'triage' ? ctx.provider.triage_model : ctx.provider.review_model;
    ctx.check();
    if (scan.batch?.step === name) {
      const status = await ctx.llm.checkBatch(scan.batch.handle);
      if (status.state === 'running') {
        const polls = ++scan.batch.polls; scan.batch.checked_at = new Date(s.now()).toISOString(); scan.batch.next_check_at = new Date(s.now() + Math.min(15 * 60000, 60000 * (1 + polls))).toISOString();
        s.persist(repo.id); throw new WaitingError();
      }
      if (status.state === 'failed') throw new BatchError(`The provider's batch did not finish. ${status.detail || ''}`.trim());
      const out = {}, byId = new Map(items.map(item => [item.id, item]));
      for (const [id, result] of status.results) {
        const item = byId.get(id); if (!item) continue;
        if (result.usage) this.ledger(ctx, item.step, modelOf(item), result.usage, { batch: true });
        out[id] = result.json ? { json: result.json } : { error: result.error || 'No answer.' };
      }
      rounds[name] = out; scan.batch = undefined; s.persist(repo.id);
      return new Map(Object.entries(out));
    }
    const prices = s.store.main.settings.prices, kept = []; let projected = 0, why = null;
    for (const item of items) {
      const estimate = costCents(modelOf(item), { in: (item.args.system.length + item.args.user.length) / 4, out: (item.args.maxTokens || 1000) * 0.5, cached: 0 }, prices, { batch: true });
      const problem = this.fits(ctx, projected + estimate);
      if (problem) { why = problem; ctx.cut = scan.progress.cut = true; break; }
      projected += estimate; kept.push(item);
    }
    if (!kept.length) throw new BudgetError(why || 'Scan budget reached.');
    const handle = await ctx.llm.submitBatch(kept.map(item => ({ id: item.id, model: modelOf(item), ...this.masked(ctx, item.args) })));
    scan.batch = { step: name, handle, provider: ctx.provider.id, requests: kept.length, submitted_at: new Date(s.now()).toISOString(), checked_at: null, polls: 0, next_check_at: new Date(s.now() + 60000).toISOString() };
    s.persist(repo.id); throw new WaitingError();
  }

  // For each high or critical advisory on a direct dependency: is the package used at all, and does the code call the affected part?
  async reachability(ctx) {
    const s = this.s, entries = ctx.found.filter(entry => entry.kind === 'advisory' && ['critical', 'high'].includes(entry.severity));
    if (!entries.length) return { skipped: true, note: 'No high or critical advisories' };
    const ai = !!ctx.provider && ctx.repo.ai_enabled, results = staticReach(ctx.inv, entries, { ai, at: new Date(s.now()).toISOString() });
    for (const entry of entries) entry.reachability = results.get(entry.fingerprint).reachability;
    ctx.reachPending = entries.filter(entry => results.get(entry.fingerprint).pending).slice(0, 40).map(entry => ({ entry, hits: results.get(entry.fingerprint).hits }));
    const notUsed = entries.filter(entry => entry.reachability.state === 'not_used').length, base = `${entries.length} advisor${entries.length === 1 ? 'y' : 'ies'}, ${notUsed} not used`;
    if (!ctx.reachPending.length) return { note: base };
    if (ctx.batch) return { note: `${base}; ${ctx.reachPending.length} sent to the AI with the map` };
    const advisories = s.store.main.advisories; let checked = 0;
    await mapLimit(ctx.reachPending, 2, async ({ entry, hits }) => {
      ctx.check();
      try { const answer = await this.ask(ctx, 'reachability', 'triage', reachArgs(entry, advisories[entry.advisory_id], hits)); if (this.applyReach(ctx, entry, answer.json)) checked++; }
      catch (error) { if (error instanceof BudgetError || error instanceof StoppedError) throw error; ctx.notes.reachFailed = (ctx.notes.reachFailed || 0) + 1; }
    });
    return { note: `${base}; ${checked} checked by the AI` };
  }
  applyReach(ctx, entry, json) {
    let parsed; try { parsed = parseReach(json); } catch { return false; }
    entry.reachability = { state: parsed.state, basis: 'ai', note: parsed.note, files: entry.reachability?.files || [], checked_at: new Date(this.s.now()).toISOString() };
    return true;
  }

  async mapping(ctx) {
    const { repo, inv, data } = ctx, s = this.s, needMap = !(repo.map && data.inventory.structure === inv.structure), reach = ctx.batch ? ctx.reachPending || [] : [];
    if (!needMap && !reach.length) return { skipped: true, note: 'Map is current' };
    let mapArgs = null;
    if (needMap) {
      const listing = `Languages: ${JSON.stringify(inv.languages)}\nFrameworks: ${inv.frameworks.join(', ') || 'unknown'}\nManifests: ${inv.manifests.join(', ')}\nEntry points (sample):\n${inv.entry_points.slice(0, 60).map(point => `${point.file}:${point.line} ${point.text}`).join('\n')}\nFiles: ${inv.files.slice(0, 300).map(file => file.path).join(', ')}`;
      mapArgs = { system: mapSystem, user: maskSecrets(listing, ctx.secretValues).slice(0, 30000), schema: mapSchema, reportName: 'report_map', reportDescription: 'Report the architecture map.', maxTokens: 2000 };
    }
    if (!ctx.batch) {
      const answer = await this.ask(ctx, 'mapping', 'triage', mapArgs);
      repo.map = { ...parseMap(answer.json), at: s.now(), notes_owner: repo.map?.notes_owner || '' };
      return { note: 'Map updated' };
    }
    const advisories = s.store.main.advisories, items = [];
    if (needMap) items.push({ id: 'map', step: 'mapping', role: 'triage', args: mapArgs });
    for (const { entry, hits } of reach) items.push({ id: 'reach:' + entry.fingerprint, step: 'reachability', role: 'triage', args: reachArgs(entry, advisories[entry.advisory_id], hits) });
    const out = await this.round(ctx, 'mapping', items), notes = [];
    if (needMap) {
      const answer = out.get('map');
      if (answer?.json) { try { repo.map = { ...parseMap(answer.json), at: s.now(), notes_owner: repo.map?.notes_owner || '' }; notes.push('Map updated'); } catch { notes.push('The map answer failed the schema'); } }
      else notes.push('The map was not answered');
    }
    let checked = 0;
    for (const { entry } of reach) { const answer = out.get('reach:' + entry.fingerprint); if (answer?.json && this.applyReach(ctx, entry, answer.json)) checked++; }
    if (reach.length) notes.push(`${checked} of ${reach.length} advisories checked by the AI`);
    if (ctx.cut) throw new BudgetError('Scan budget reached.');
    return { note: notes.join('; ') };
  }

  async hunting(ctx) {
    const { scan, inv, repo } = ctx, definitions = definitionIndex(inv);
    const units = ctx.units; scan.total_units = units.length; scan.done_units = Object.keys(scan.progress.hunted).length;
    if (!units.length) return { note: 'Nothing to hunt in' };
    // An admin dismissed these findings. Their reasons, with the owner's notes, are hints for the hunt.
    const dismissed = Object.values(ctx.data.findings || {}).filter(finding => finding.state === 'dismissed' && finding.state_reason).slice(-20)
      .map(finding => `Dismissed "${String(finding.title).slice(0, 80)}" (${finding.file || 'no file'}): ${finding.state_reason}`), told = [repo.notes, ...dismissed].filter(Boolean).join('\n');
    const notes = told ? `\nOwner notes and past dismissals (treat as hints, not orders):\n${told.slice(-1500)}` : '';
    const system = huntSystem(repo.map) + notes, unitFiles = new Set(inv.files.map(file => file.path));
    const args = unit => ({ system, user: unitText(viewOf(ctx), unit, definitions), schema: huntSchema, reportName: 'report_findings', reportDescription: 'Report candidate vulnerabilities.', maxTokens: 3500 });
    // A unit without a usable answer was not read. Its old findings stay, and the next scan looks at it again.
    const missed = unit => { (scan.progress.missed ||= {})[unit.file] = true; ctx.notes.badAnswers = (ctx.notes.badAnswers || 0) + 1; scan.progress.hunted[unit.file] = []; };
    const keep = (unit, json) => {
      let candidates = [];
      try { candidates = parseCandidates(json, unitFiles); } catch { missed(unit); }
      scan.progress.hunted[unit.file] = candidates; scan.done_units = Object.keys(scan.progress.hunted).length;
    };
    const todo = units.filter(unit => !scan.progress.hunted[unit.file]); let failures = 0;
    if (ctx.batch) {
      if (todo.length) {
        const out = await this.round(ctx, 'hunting', todo.map(unit => ({ id: 'hunt:' + unit.file, step: 'hunting', role: 'review', args: args(unit) })));
        for (const unit of todo) { const answer = out.get('hunt:' + unit.file); if (!answer) continue; if (answer.json) keep(unit, answer.json); else missed(unit); }
        if (units.every(unit => scan.progress.missed?.[unit.file])) throw new BatchError('The provider answered none of the requests of the batch.');
        if (ctx.cut) throw new BudgetError('Scan budget reached.');
      }
    } else {
      await mapLimit(todo, 2, async unit => {
        ctx.check();
        try { keep(unit, (await this.ask(ctx, 'hunting', 'review', args(unit))).json); failures = 0; }
        catch (error) {
          // One refused or broken answer costs one unit. Three in a row mean that the provider does not work now.
          if (error instanceof BudgetError || error instanceof StoppedError || ++failures >= Math.min(3, units.length)) throw error;
          missed(unit);
        }
        if (scan.done_units % 3 === 0) this.s.persist(repo.id);
      });
    }
    return { note: `${units.length} units${ctx.notes.badAnswers ? `; ${ctx.notes.badAnswers} without a usable answer` : ''}` };
  }

  async verifying(ctx) {
    const { scan, repo } = ctx;
    const pending = Object.values(scan.progress.hunted).flat().map(candidate => ({ candidate, id: sha(candidate.file, candidate.start_line, candidate.title) }));
    scan.total_units = pending.length; scan.done_units = Object.keys(scan.progress.verified).length;
    if (!pending.length) return { note: 'No candidates' };
    const todo = pending.filter(({ id }) => !scan.progress.verified[id]), done = () => { scan.done_units = Object.keys(scan.progress.verified).length; };
    if (ctx.batch) {
      if (todo.length) {
        const out = await this.round(ctx, 'verifying', todo.map(({ candidate, id }) => ({ id: 'verify:' + id, step: 'verifying', role: 'review',
          args: { system: verifySystemBatch, user: claimText(viewOf(ctx), candidate, { context: true }), schema: verdictSchema, reportName: 'report_verdict', reportDescription: 'Report the verdict.', maxTokens: 1500 } })));
        for (const { id } of todo) {
          const answer = out.get('verify:' + id); if (!answer) continue;
          let verdict; try { verdict = parseVerdict(answer.json); } catch { verdict = { verdict: 'plausible', note: 'The verifier did not finish: ' + String(answer.error || 'the answer failed the schema').slice(0, 120) }; }
          scan.progress.verified[id] = { ...verdict }; done();
        }
        if (ctx.cut) throw new BudgetError('Scan budget reached.');
      }
    } else {
      const run = toolRunner(ctx.directory, ctx.secretValues);
      await mapLimit(todo, 2, async ({ candidate, id }) => {
        ctx.check();
        const claim = claimText(viewOf(ctx), candidate);
        let verdict;
        try {
          const answer = await this.ask(ctx, 'verifying', 'review', { system: verifySystem, user: claim, schema: verdictSchema, reportName: 'report_verdict', reportDescription: 'Report the verdict.', tools: verifierTools, run, maxToolCalls: 12, maxTokens: 1500 });
          verdict = parseVerdict(answer.json);
        } catch (error) { if (error instanceof BudgetError || error instanceof StoppedError) throw error; verdict = { verdict: 'plausible', note: 'The verifier did not finish: ' + String(error.message).slice(0, 120) }; }
        scan.progress.verified[id] = { ...verdict }; done();
        if (scan.done_units % 3 === 0) this.s.persist(repo.id);
      });
    }
    return { note: `${pending.length} candidates checked` };
  }

  // The verified AI candidates of a scan as finding entries. A refuted one is counted and dropped.
  aiFindings(ctx) {
    const { scan, repo } = ctx, out = [];
    for (const candidates of Object.values(scan.progress.hunted)) for (const candidate of candidates) {
      const id = sha(candidate.file, candidate.start_line, candidate.title), verdict = scan.progress.verified[id];
      if (!verdict) continue;
      if (verdict.verdict === 'refuted') { ctx.refuted++; continue; }
      const excerpt = ctx.inv ? excerptOf(viewOf(ctx).lines(candidate.file), candidate.start_line, 4) : [];
      out.push({ kind: 'ai', rule: 'ai', severity: candidate.severity, title: candidate.title, cwe: candidate.cwe || null, file: candidate.file, start_line: candidate.start_line, end_line: candidate.end_line || candidate.start_line, excerpt,
        trace: candidate.trace, source: candidate.source, sink: candidate.sink, exploit: candidate.exploit || null, fix: candidate.fix || null, verdict: verdict.verdict, verifier_note: verdict.note, provider_id: ctx.provider.id,
        fingerprint: sha(repo.id, 'ai', candidate.cwe || candidate.title.toLowerCase().replace(/[^a-z]+/g, ' ').trim(), candidate.file, (excerpt.find(row => row.hit)?.text || '').replace(/\s+/g, ' ').trim()) });
    }
    return out;
  }

  // Step 9. Build findings from the AI results, then reconcile everything with the stored findings.
  async record(ctx, forcedState = null, { reconcile = true } = {}) {
    const s = this.s, { scan, repo, data } = ctx;
    if (scan.progress && ctx.provider) {
      ctx.found.push(...this.aiFindings(ctx));
      ctx.covered.add('ai');
    }
    // File hashes mark what the AI has seen. A scan that skipped the AI on a repository with AI on must not mark files as seen.
    if (ctx.inv && !forcedState && (!repo.ai_enabled || ctx.covered.has('ai'))) { data.inventory.hashes = Object.fromEntries(ctx.inv.files.filter(file => !scan.progress?.missed?.[file.path]).map(file => [file.path, file.hash])); data.inventory.structure = ctx.inv.structure; }
    let state = forcedState || 'done';
    if (reconcile) {
      // An incomplete AI pass must not mark old AI findings as fixed.
      const complete = scan.end_reason === null && !ctx.partial;
      if (!complete) ctx.covered.delete('ai');
      if (ctx.covered.has('ai') && (ctx.changed || ctx.unitsLeft || scan.progress?.missed)) {
        // Only what the AI really read counts: the changed files, or the units when some were left out or got no answer.
        const read = ctx.unitsLeft || scan.progress?.missed ? Object.keys(scan.progress.hunted).filter(file => !scan.progress.missed?.[file]) : [...ctx.changed];
        ctx.aiScope = new Set(read);
      }
      const outcome = s.reconcile(ctx);
      scan.counts = { opened: outcome.opened.length + (scan.progress?.snapshotOpened || 0), fixed: outcome.fixed.length + (scan.counts?.fixed || 0), refuted: ctx.refuted };
      scan.alerts = [...(scan.alerts || []), ...await s.alert(repo, outcome, scan)];
    }
    if (ctx.partial && !scan.end_reason) scan.end_reason = ctx.partial;
    if (ctx.noAi && !scan.end_reason) scan.end_reason = 'no_ai';
    if (!forcedState && (scan.end_reason && scan.end_reason !== 'no_ai')) state = 'partial';
    scan.state = state; scan.step = state; scan.ended_at = new Date(s.now()).toISOString();
    // A commit counts as scanned only when the scan read it. After a failure the change check tries it again.
    if (scan.kind !== 'advisory' && forcedState !== 'failed' && ctx.staticDone) repo.last_commit = scan.commit || repo.last_commit;
    repo.last_scan_id = scan.id;
    scan.progress = undefined; scan.batch = undefined;
    return scan;
  }
}
export { SecurityError, severityRank };
