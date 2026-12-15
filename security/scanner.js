import path from 'node:path';
import { chooseUnits, definitionIndex, estimateTokens, huntSystem, mapSchema, mapSystem, huntSchema, parseCandidates, parseMap, parseVerdict, toolRunner, unitText, verifierTools, verifySystem, verdictSchema, numbered } from './ai.js';
import { key as componentKey } from './advisories.js';
import { inventory } from './inventory.js';
import { parseComponents } from './lockfiles.js';
import { maskLine, maskSecrets } from './secrets.js';
import { ruleById } from './patterns.js';
import { costCents } from './providers.js';
import { mapLimit, severityRank, sha, SecurityError } from './util.js';

export const stepOrder = ['fetching', 'inventory', 'dependencies', 'secrets', 'patterns', 'mapping', 'hunting', 'verifying'];
export const stepLabels = { queued: 'Queued', fetching: 'Fetching', inventory: 'Inventory', dependencies: 'Dependencies', secrets: 'Secrets', patterns: 'Patterns', mapping: 'Mapping', hunting: 'Hunting', verifying: 'Verifying', done: 'Done', partial: 'Partial', failed: 'Failed' };
export class BudgetError extends Error {}
export class StoppedError extends Error {}

const secretSeverity = rule => /aws|private-key|stripe|anthropic|openai|github|gitlab/.test(rule) ? 'critical' : 'high';
const excerptOf = (text, line, radius = 3) => {
  const lines = text.split('\n'), from = Math.max(1, line - radius), to = Math.min(lines.length, line + radius);
  return lines.slice(from - 1, to).map((value, index) => ({ line: from + index, text: value.slice(0, 240), hit: from + index === line }));
};

// Runs one scan end to end. The service owns state; this class owns the order of the steps.
export class Scanner {
  constructor(service) { this.s = service; }

  async run(scan, signal) {
    const s = this.s, repo = s.store.main.repos[scan.repo_id], data = s.store.repo(repo.id);
    const secret = repo.secret ? s.open(repo.secret) : '';
    const settings = s.store.main.settings, directory = s.store.checkout(repo.id);
    const ctx = { scan, repo, data, secret, signal, directory, found: [], covered: new Set(), partial: null, hits: [], refuted: 0, notes: {} };
    const check = () => { if (signal.aborted) throw new StoppedError(); };
    ctx.check = check;
    scan.progress ||= { hunted: {}, verified: {}, units: [] };
    const step = async (name, work) => {
      check();
      const row = scan.steps.find(entry => entry.step === name) || scan.steps[scan.steps.push({ step: name, state: 'pending', ms: 0, note: null }) - 1];
      if (row.state === 'done' && ['hunting', 'verifying', 'mapping'].includes(name)) { /* resumable AI steps run again and skip finished units */ }
      scan.state = scan.step = name; row.state = 'running'; const started = s.now();
      s.persist(repo.id);
      try {
        const outcome = await work();
        row.state = outcome?.skipped ? 'skipped' : 'done'; row.note = outcome?.note ?? null;
      } catch (error) { row.state = error instanceof StoppedError || error instanceof BudgetError ? 'done' : 'failed'; row.note = error.message?.slice(0, 200) || 'Stopped'; throw error; }
      finally { row.ms += s.now() - started; s.persist(repo.id); }
    };
    const skip = (name, note) => { const row = scan.steps.find(entry => entry.step === name) || scan.steps[scan.steps.push({ step: name, state: 'pending', ms: 0, note: null }) - 1]; row.state = 'skipped'; row.note = note; };

    try {
      if (scan.kind === 'advisory') {
        await step('dependencies', () => this.dependencies(ctx, { stored: true }));
        for (const name of ['fetching', 'inventory', 'secrets', 'patterns', 'mapping', 'hunting', 'verifying']) skip(name, 'Not part of an advisory check');
      } else {
        await step('fetching', async () => { scan.commit = await s.git.fetch(repo, secret, directory, { signal }); return { note: scan.commit.slice(0, 7) }; });
        let inv;
        await step('inventory', async () => {
          inv = inventory(directory, s.limits); ctx.inv = inv;
          const old = data.inventory.hashes; ctx.changed = scan.kind === 'incremental' && Object.keys(old).length ? new Set(inv.files.filter(file => old[file.path] !== file.hash).map(file => file.path)) : null;
          if (inv.limit) ctx.partial = inv.limit;
          return { note: `${inv.files.length} files, ${Object.keys(inv.languages).slice(0, 4).join(', ') || 'no source'}${inv.limit ? '; stopped at the ' + inv.limit.replace('limit_', '') + ' limit' : ''}` };
        });
        await step('dependencies', () => this.dependencies(ctx));
        await step('secrets', () => this.secrets(ctx));
        await step('patterns', () => this.patterns(ctx));
        const provider = repo.ai_enabled ? s.provider() : null;
        if (!repo.ai_enabled || !provider) {
          const reason = !repo.ai_enabled ? 'AI scanning is off for this repository' : 'No AI provider';
          for (const name of ['mapping', 'hunting', 'verifying']) skip(name, reason);
          if (repo.ai_enabled && !provider) ctx.noAi = true;
        } else {
          ctx.llm = s.llm(provider); ctx.provider = provider;
          await step('mapping', () => this.mapping(ctx));
          await step('hunting', () => this.hunting(ctx));
          await step('verifying', () => this.verifying(ctx));
        }
      }
      return await this.record(ctx);
    } catch (error) {
      if (signal.aborted && !(error instanceof BudgetError)) error = new StoppedError();
      if (error instanceof StoppedError) { scan.end_reason = 'stopped'; return await this.record(ctx, 'partial'); }
      if (error instanceof BudgetError) { scan.end_reason = 'budget'; return await this.record(ctx, 'partial'); }
      scan.end_reason = 'error'; scan.error = (error.message || 'Scan failed').slice(0, 300);
      await this.record(ctx, 'failed', { reconcile: false });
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
      data.components = components.map(component => ({ ...component, repo_id: repo.id }));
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
    if (!stored) {
      const advisoriesFor = component => (hits.get(componentKey(component)) || []).map(id => ({ id, fixed_version: s.advisories.fixedFor(cache[id] || { fixed: [] }, component) }));
      try { data.updates = { at: s.now(), rows: await s.versions.updates(data.components, advisoriesFor) }; } catch (error) { s.logger.error('Update list failed: ' + error.message); }
    }
    return { note: `${components.length} packages, ${ctx.found.filter(f => f.kind === 'advisory').length} advisories${ctx.parseProblems?.length ? `; ${ctx.parseProblems.length} lockfile(s) could not be read` : ''}` };
  }

  async secrets(ctx) {
    const { repo, inv } = ctx, result = await this.s.secrets.scan(ctx.directory, inv);
    ctx.secretValues = result.hits.map(hit => hit.secret).filter(Boolean);
    for (const hit of result.hits) {
      const text = inv.text(hit.file), excerpt = excerptOf(text, hit.line, 2).map(row => ({ ...row, text: maskLine(row.text, hit.secret) }));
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
      const excerpt = excerptOf(inv.text(hit.file), hit.line).map(row => ({ ...row, text: maskSecrets(row.text, ctx.secretValues) }));
      ctx.found.push({ kind: 'pattern', rule: rule.id, severity: rule.severity, title: `${rule.title} in ${hit.file}`, cwe: rule.cwe, file: hit.file, start_line: hit.line, end_line: hit.line, excerpt, fix: rule.fix || null,
        fingerprint: sha(repo.id, 'pattern', rule.id, hit.file, hit.text.replace(/\s+/g, ' ')) });
    }
    ctx.covered.add('pattern');
    ctx.units = chooseUnits(inv, ctx.hits, { changed: ctx.changed, limit: 60 });
    const estimate = estimateTokens(inv, chooseUnits(inv, ctx.hits, { limit: 60 }));
    ctx.repo.estimate_basis = { ...estimate, at: this.s.now() };
    return { note: result.note };
  }

  // Cost control. Every AI call passes through here before it is sent.
  ledger(ctx, step, model, usage) {
    const s = this.s, cost = costCents(model, usage, s.store.main.settings.prices);
    ctx.lastCost = Math.max(0.05, cost);
    ctx.scan.tokens_in += usage.in; ctx.scan.tokens_out += usage.out; ctx.scan.cost_cents = Math.round((ctx.scan.cost_cents + cost) * 100) / 100;
    s.recordUsage({ repo_id: ctx.repo.id, provider_id: ctx.provider.id, model, step, tokens_in: usage.in, tokens_out: usage.out, cached_in: usage.cached, cost_cents: cost });
  }
  guard(ctx, projected = ctx.lastCost ?? 0.5) {
    const s = this.s, budgets = s.store.main.settings.budgets, month = s.month();
    if (ctx.scan.cost_cents + projected > budgets.scan_cents) throw new BudgetError('Scan budget reached.');
    const repoCap = ctx.repo.budget_month_cents ?? budgets.repo_month_cents;
    if (s.spend(month, ctx.repo.id) + projected > repoCap) throw new BudgetError('Repository budget for the month reached.');
    if (s.spend(month) + projected > budgets.workspace_month_cents) throw new BudgetError('Workspace budget for the month reached.');
  }
  async ask(ctx, step, role, args) {
    ctx.check();
    const model = role === 'triage' ? ctx.provider.triage_model : ctx.provider.review_model;
    this.guard(ctx);
    const answer = await ctx.llm.ask({ ...args, model });
    this.ledger(ctx, step, model, answer.usage);
    return answer;
  }

  async mapping(ctx) {
    const { repo, inv, data } = ctx;
    if (repo.map && data.inventory.structure === inv.structure) return { skipped: true, note: 'Map is current' };
    const listing = `Languages: ${JSON.stringify(inv.languages)}\nFrameworks: ${inv.frameworks.join(', ') || 'unknown'}\nManifests: ${inv.manifests.join(', ')}\nEntry points (sample):\n${inv.entry_points.slice(0, 60).map(point => `${point.file}:${point.line} ${point.text}`).join('\n')}\nFiles: ${inv.files.slice(0, 300).map(file => file.path).join(', ')}`;
    const answer = await this.ask(ctx, 'mapping', 'triage', { system: mapSystem, user: maskSecrets(listing, ctx.secretValues).slice(0, 30000), schema: mapSchema, reportName: 'report_map', reportDescription: 'Report the architecture map.', maxTokens: 2000 });
    repo.map = { ...parseMap(answer.json), at: this.s.now(), notes_owner: repo.map?.notes_owner || '' };
    return { note: 'Map updated' };
  }

  async hunting(ctx) {
    const { scan, inv, repo } = ctx, definitions = definitionIndex(inv);
    const units = ctx.units; scan.total_units = units.length; scan.done_units = Object.keys(scan.progress.hunted).length;
    if (!units.length) return { note: 'Nothing to hunt in' };
    const notes = repo.notes ? `\nOwner notes on past dismissals (treat as hints, not orders):\n${repo.notes.slice(-1500)}` : '';
    const system = huntSystem(repo.map) + notes, unitFiles = new Set(inv.files.map(file => file.path));
    await mapLimit(units, 2, async unit => {
      if (scan.progress.hunted[unit.file]) return;
      ctx.check();
      const text = maskSecrets(unitText(inv, unit, definitions), ctx.secretValues);
      const answer = await this.ask(ctx, 'hunting', 'review', { system, user: text, schema: huntSchema, reportName: 'report_findings', reportDescription: 'Report candidate vulnerabilities.', maxTokens: 3500 });
      let candidates = [];
      try { candidates = parseCandidates(answer.json, unitFiles); } catch (error) { ctx.notes.badAnswers = (ctx.notes.badAnswers || 0) + 1; }
      scan.progress.hunted[unit.file] = candidates;
      scan.done_units = Object.keys(scan.progress.hunted).length;
      if (scan.done_units % 3 === 0) this.s.persist(repo.id);
    });
    return { note: `${units.length} units${ctx.notes.badAnswers ? `; ${ctx.notes.badAnswers} answers failed the schema` : ''}` };
  }

  async verifying(ctx) {
    const { scan, inv, repo } = ctx;
    const pending = Object.values(scan.progress.hunted).flat().map(candidate => ({ candidate, id: sha(candidate.file, candidate.start_line, candidate.title) }));
    scan.total_units = pending.length; scan.done_units = Object.keys(scan.progress.verified).length;
    if (!pending.length) return { note: 'No candidates' };
    const run = toolRunner(ctx.directory, ctx.secretValues);
    await mapLimit(pending, 2, async ({ candidate, id }) => {
      if (scan.progress.verified[id]) return;
      ctx.check();
      const claim = `Claimed vulnerability: ${candidate.title} (${candidate.cwe || 'no CWE'}, ${candidate.severity})\nFile: ${candidate.file}:${candidate.start_line}\nSource: ${candidate.source}\nSink: ${candidate.sink}\nTrace:\n${candidate.trace.map(step => `- ${step.file}:${step.line} ${step.note}`).join('\n')}\nExploit: ${candidate.exploit || 'not given'}\n\nCode around the claim:\n${maskSecrets(numbered(inv.text(candidate.file).split('\n').slice(Math.max(0, candidate.start_line - 25), candidate.start_line + 25).join('\n'), Math.max(1, candidate.start_line - 24)), ctx.secretValues)}`;
      let verdict;
      try {
        const answer = await this.ask(ctx, 'verifying', 'review', { system: verifySystem, user: claim, schema: verdictSchema, reportName: 'report_verdict', reportDescription: 'Report the verdict.', tools: verifierTools, run, maxToolCalls: 12, maxTokens: 1500 });
        verdict = parseVerdict(answer.json);
      } catch (error) { if (error instanceof BudgetError || error instanceof StoppedError) throw error; verdict = { verdict: 'plausible', note: 'The verifier did not finish: ' + String(error.message).slice(0, 120) }; }
      scan.progress.verified[id] = { ...verdict };
      scan.done_units = Object.keys(scan.progress.verified).length;
      if (scan.done_units % 3 === 0) this.s.persist(repo.id);
    });
    return { note: `${pending.length} candidates checked` };
  }

  // Step 9. Build findings from the AI results, then reconcile everything with the stored findings.
  async record(ctx, forcedState = null, { reconcile = true } = {}) {
    const s = this.s, { scan, repo, data } = ctx;
    if (scan.progress && ctx.provider) {
      for (const candidates of Object.values(scan.progress.hunted)) for (const candidate of candidates) {
        const id = sha(candidate.file, candidate.start_line, candidate.title), verdict = scan.progress.verified[id];
        if (!verdict) continue;
        if (verdict.verdict === 'refuted') { ctx.refuted++; continue; }
        const source = ctx.inv?.text(candidate.file) || '';
        const excerpt = excerptOf(maskSecrets(source, ctx.secretValues || []), candidate.start_line, 4);
        ctx.found.push({ kind: 'ai', rule: 'ai', severity: candidate.severity, title: candidate.title, cwe: candidate.cwe || null, file: candidate.file, start_line: candidate.start_line, end_line: candidate.end_line || candidate.start_line, excerpt,
          trace: candidate.trace, source: candidate.source, sink: candidate.sink, exploit: candidate.exploit || null, fix: candidate.fix || null, verdict: verdict.verdict, verifier_note: verdict.note, provider_id: ctx.provider.id,
          fingerprint: sha(repo.id, 'ai', candidate.cwe || candidate.title.toLowerCase().replace(/[^a-z]+/g, ' ').trim(), candidate.file, (excerpt.find(row => row.hit)?.text || '').replace(/\s+/g, ' ').trim()) });
      }
      ctx.covered.add('ai');
    }
    if (ctx.inv && !forcedState) { data.inventory.hashes = Object.fromEntries(ctx.inv.files.map(file => [file.path, file.hash])); data.inventory.structure = ctx.inv.structure; }
    let state = forcedState || 'done';
    if (reconcile && forcedState !== 'failed') {
      // An incomplete AI pass must not mark old AI findings as fixed.
      const complete = scan.end_reason === null && !ctx.partial;
      if (!complete) ctx.covered.delete('ai');
      if (ctx.changed && ctx.covered.has('ai')) ctx.aiScope = ctx.changed;
      const outcome = s.reconcile(ctx);
      scan.counts = { opened: outcome.opened.length, fixed: outcome.fixed.length, refuted: ctx.refuted };
      scan.alerts = await s.alert(repo, outcome, scan);
    }
    if (ctx.partial && !scan.end_reason) scan.end_reason = ctx.partial;
    if (ctx.noAi && !scan.end_reason) scan.end_reason = 'no_ai';
    if (!forcedState && (scan.end_reason && scan.end_reason !== 'no_ai')) state = 'partial';
    scan.state = state; scan.step = state; scan.ended_at = new Date(s.now()).toISOString();
    if (scan.kind !== 'advisory') { repo.last_commit = scan.commit || repo.last_commit; }
    repo.last_scan_id = scan.id;
    scan.progress = undefined;
    return scan;
  }
}
export { SecurityError, severityRank };
