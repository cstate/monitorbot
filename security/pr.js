import path from 'node:path';
import { chooseUnits } from './ai.js';
import { inventory, isSource } from './inventory.js';
import { isLockfile } from './lockfiles.js';
import { BudgetError, StoppedError } from './scanner.js';
import { nowISO, severityRank } from './util.js';

// Pull request checks. A pull request event queues a scan of kind "pr". The scan looks only at the files the change touches,
// compares them with the same files at the commit the branch started from, and posts a GitHub Check Run named "cState Security".
// Only findings that are new in the change count. Nothing here writes to the repository's findings, checkout or history.

export const prFailLevels = ['high', 'critical', 'none'];
export const checkName = 'cState Security';
const MAX_FILES = 300, MAX_ANNOTATIONS = 50;
const manifestsBesideLockfiles = ['package.json', 'composer.json', 'pyproject.toml', 'go.mod'];
const annotationLevel = { critical: 'failure', high: 'failure', medium: 'warning', low: 'notice', info: 'notice' };
const SEVERITY_LABEL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
const clean = (text, max = 200) => String(text ?? '').replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max);

// success: nothing new. failure: a new finding at or above fail_on. neutral: new findings below that level, or fail_on none.
// gap: what the check could not read. "change" means that the change itself caused it, for example a broken lockfile or too many files.
// That fails the check, or such a change would be a way past it. "tool" means that a service or a scanner did not work.
export function conclusionFor(failOn, findings, gap = null) {
  if (gap === 'change' && failOn !== 'none') return 'failure';
  if (!findings.length) return gap ? 'neutral' : 'success';
  if (failOn === 'none') return 'neutral';
  const blocking = failOn === 'critical' ? ['critical'] : ['critical', 'high'];
  return findings.some(finding => blocking.includes(finding.severity)) ? 'failure' : 'neutral';
}

const countText = findings => ['critical', 'high', 'medium', 'low', 'info'].map(name => [name, findings.filter(finding => finding.severity === name).length]).filter(([, count]) => count).map(([name, count]) => `${count} ${name}`).join(', ');

function annotationFor(finding) {
  const line = finding.start_line || 1, hit = (finding.excerpt || []).find(row => row.hit);
  const parts = [finding.title];
  if (finding.kind === 'advisory' && finding.component?.fixed_version) parts.push(`Fix: update ${finding.component.name} to ${finding.component.fixed_version} or later.`);
  else if (finding.fix) parts.push(`Fix: ${finding.fix}`);
  if (finding.exploit) parts.push(`How it is exploited: ${finding.exploit}`);
  if (hit?.text) parts.push(`Code: ${hit.text.trim()}`);
  return { path: finding.file, start_line: line, end_line: finding.end_line && finding.end_line >= line ? finding.end_line : line, annotation_level: annotationLevel[finding.severity] || 'warning',
    title: clean(`${SEVERITY_LABEL[finding.severity] || 'Finding'}: ${finding.title}`, 255), message: parts.filter(Boolean).join('\n').slice(0, 8000) };
}

// The text of the completed check. It never says the code is safe.
export function renderResult({ findings, unconfirmed, files, ran, problems, extra, gap = null }) {
  const shown = findings.slice(0, MAX_ANNOTATIONS), annotations = shown.filter(finding => finding.file).map(annotationFor);
  const counted = findings.length ? `${findings.length} new finding${findings.length === 1 ? '' : 's'}: ${countText(findings)}` : 'No new findings in this change', title = !gap ? counted : findings.length ? `${counted}. Not checked completely` : 'Not checked completely';
  const lines = [`**${gap && !findings.length ? 'cState could not check all of this change.' : counted + '.'}**`, ''];
  lines.push(`cState Security checked ${files.checked} changed file${files.checked === 1 ? '' : 's'}${files.truncated ? ` (GitHub names only the first ${MAX_FILES})` : ''} for known package advisories, secrets and code patterns${ran.ai ? ' and ran an AI review' : ''}. Only findings that are new in this change count.`);
  if (findings.length > MAX_ANNOTATIONS) lines.push('', `GitHub shows the first ${MAX_ANNOTATIONS} of ${findings.length} findings. The rest are in cState.`);
  if (unconfirmed) lines.push('', `${unconfirmed} AI finding${unconfirmed === 1 ? ' was' : 's were'} not confirmed and ${unconfirmed === 1 ? 'is' : 'are'} not listed.`);
  if (problems.length) lines.push('', '**Not checked:**', ...problems.map(problem => `- ${problem}`));
  if (extra.length) lines.push('', ...extra);
  if (ran.notes.length) lines.push('', '**What ran**', ...ran.notes.map(note => `- ${note}`));
  lines.push('', 'This check looks for known problems. A clean result is not a review of the code.');
  return { title, summary: lines.join('\n').slice(0, 60000), annotations };
}

export class PrChecks {
  constructor(service) { this.s = service; this.announcing = new Map(); }

  // ---------- the GitHub Check Run (an error here never stops the scan) ----------
  async checkRun(repo, pr, body) {
    const s = this.s, full = repo.github.full_name;
    try {
      const token = await s.github.token({ installation_id: repo.github.installation_id, repository: full, permissions: { checks: 'write' } });
      if (pr.check_run_id) await s.github.updateCheckRun(token, full, pr.check_run_id, body);
      else pr.check_run_id = (await s.github.createCheckRun(token, full, { name: checkName, head_sha: pr.head_sha, external_id: pr.external_id, ...body })).id;
      pr.check_error = null;
      return true;
    } catch (error) {
      pr.check_error = s.github.scrub(error.message).slice(0, 200);
      s.logger.error(`The check run for ${repo.name} pull request ${pr.number} failed: ${pr.check_error}`);
      return false;
    }
  }
  // Show a waiting check on the pull request as soon as the event arrives.
  announce(repo, scan) {
    scan.pr.external_id = scan.id;
    const job = this.checkRun(repo, scan.pr, { status: 'queued', output: { title: 'Waiting to check this change', summary: 'cState Security checks this change when the current scan of the repository ends.' } })
      .finally(() => { this.announcing.delete(scan.id); this.s.persist(repo.id); });
    this.announcing.set(scan.id, job);
  }
  // A newer commit replaced a check that had been announced.
  supersede(repo, pr) {
    if (!pr.check_run_id) return;
    this.checkRun(repo, { ...pr }, { status: 'completed', conclusion: 'cancelled', completed_at: nowISO(this.s.now), output: { title: 'Replaced by a newer commit', summary: 'A newer commit of this pull request has its own cState Security check.' } });
  }

  // ---------- the scan ----------
  async run(scan, signal) {
    const s = this.s, repo = s.store.main.repos[scan.repo_id], data = s.store.repo(repo.id), pr = scan.pr, full = repo.github?.full_name;
    // The scan is no longer waiting. A newer commit must not take it for a queued one.
    scan.state = scan.step = 'fetching';
    await this.announcing.get(scan.id);
    pr.external_id = scan.id;
    const check = () => { if (signal.aborted) throw new StoppedError(); };
    const ctx = { scan, repo, data, signal, check, found: [], covered: new Set(), refuted: 0, notes: {}, batch: false, cut: false, readOnly: true, secretValues: [], hits: [] };
    scan.progress ||= { hunted: {}, verified: {}, units: [], rounds: {} };
    // Reasons why this is not a complete check: from the change itself, or from a tool or service.
    const gaps = { change: [], tool: [] };
    const problems = [], extra = [], ran = { ai: false, notes: [] }, files = { checked: 0, total: 0, truncated: false };
    const row = name => scan.steps.find(entry => entry.step === name) || scan.steps[scan.steps.push({ step: name, state: 'pending', ms: 0, note: null }) - 1];
    const step = async (name, work, { soft = false } = {}) => {
      check();
      const entry = row(name), started = s.now();
      scan.state = scan.step = name; entry.state = 'running'; s.persist(repo.id);
      try { const outcome = await work(); entry.state = outcome?.skipped ? 'skipped' : 'done'; entry.note = outcome?.note ?? null; if (outcome?.note && !outcome.skipped) ran.notes.push(`${name[0].toUpperCase() + name.slice(1)}: ${outcome.note}`); }
      catch (error) {
        if (error instanceof StoppedError || error instanceof BudgetError) { entry.state = 'done'; entry.note = error instanceof BudgetError ? 'Stopped at the budget' : 'Stopped'; throw error; }
        entry.state = 'failed'; entry.note = s.github.scrub(error.message).slice(0, 200);
        if (!soft) throw error;
        problems.push(`${name[0].toUpperCase() + name.slice(1)}: ${entry.note}`);
      } finally { entry.ms += s.now() - started; s.persist(repo.id); }
    };
    const skip = (name, note) => { const entry = row(name); entry.state = 'skipped'; entry.note = note; };
    const finish = state => { scan.state = scan.step = state; scan.ended_at = nowISO(s.now); scan.progress = undefined; };
    let conclusion = 'neutral', report = null;

    try {
      if (!repo.github || repo.auth_kind !== 'app') throw Object.assign(new Error('The repository is not linked to GitHub.'), { plain: true });
      if (!repo.pr_check?.enabled) {
        skip('fetching', 'Pull request checks are off for this repository.');
        pr.conclusion = 'skipped'; scan.end_reason = 'stopped'; finish('partial'); return scan;
      }
      await this.checkRun(repo, pr, { status: 'in_progress', started_at: nowISO(s.now), output: { title: 'Checking this change', summary: 'cState Security is checking the changed files.' } });

      const objects = s.store.prObjects(repo.id), headDir = s.store.prFiles(repo.id, 'head'), baseDir = s.store.prFiles(repo.id, 'base');
      let changed = [], baseSha = pr.base_sha;
      await step('fetching', async () => {
        const token = await s.credential(repo);
        const listed = [], seen = new Set();
        for (let page = 1; page <= 4; page++) {
          const answer = await s.github.compare(token, full, pr.base_sha || pr.base_ref, pr.head_sha, page);
          if (page === 1 && /^[0-9a-f]{40}$/.test(answer.merge_base_commit?.sha || '')) baseSha = answer.merge_base_commit.sha;
          const batch = Array.isArray(answer.files) ? answer.files : [];
          for (const file of batch) if (typeof file.filename === 'string' && !seen.has(file.filename)) { seen.add(file.filename); listed.push(file); }
          if (batch.length < 100) break;
        }
        const kept = listed.filter(file => file.status !== 'removed');
        // GitHub names at most 300 files, so 300 can mean more.
        files.total = kept.length; files.truncated = listed.length >= MAX_FILES;
        if (files.truncated) gaps.change.push(`The change has ${MAX_FILES} files or more. Only the first ${MAX_FILES} were checked.`);
        changed = kept.slice(0, MAX_FILES);
        await s.git.fetchCommits(repo, token, objects, [pr.head_sha, baseSha], { signal });
        return { note: `${pr.head_sha.slice(0, 7)}, ${changed.length} changed file${changed.length === 1 ? '' : 's'}` };
      });

      const baseCtx = { scan, repo, data, found: [], covered: new Set(), readOnly: true, secretValues: [], hits: [], check };
      await step('inventory', async () => {
        // Manifests that sit beside a changed lockfile are needed to tell direct packages from the rest.
        const names = new Set(changed.map(file => file.filename)), beside = [];
        for (const file of changed) if (isLockfile(path.posix.basename(file.filename))) {
          const directory = path.posix.dirname(file.filename);
          for (const name of manifestsBesideLockfiles) { const sibling = directory === '.' ? name : directory + '/' + name; if (!names.has(sibling)) { names.add(sibling); beside.push(sibling); } }
        }
        const big = name => isLockfile(path.posix.basename(name));
        const headEntries = [...changed.map(file => ({ from: file.filename, to: file.filename })), ...beside.map(name => ({ from: name, to: name }))];
        const baseEntries = [...changed.filter(file => file.status !== 'added').map(file => ({ from: file.previous_filename || file.filename, to: file.filename })), ...beside.map(name => ({ from: name, to: name }))];
        const head = await s.git.materialize(objects, pr.head_sha, headEntries, headDir, { maxBytes: s.limits.max_file_bytes, bigNames: big, signal });
        await s.git.materialize(objects, baseSha, baseEntries, baseDir, { maxBytes: s.limits.max_file_bytes, bigNames: big, signal });
        ctx.inv = await inventory(headDir, s.limits); ctx.directory = headDir;
        baseCtx.inv = await inventory(baseDir, s.limits); baseCtx.directory = baseDir;
        const read = new Set(ctx.inv.files.map(file => file.path)), missed = changed.map(file => file.filename).filter(name => !read.has(name)), list = names => names.slice(0, 5).map(name => clean(name, 120)).join(', ') + (names.length > 5 ? ` and ${names.length - 5} more` : '');
        const locks = missed.filter(name => isLockfile(path.posix.basename(name))), sources = missed.filter(name => isSource(name) && !/\.min\.js$/.test(name));
        if (locks.length) gaps.change.push(`Lockfile not read (too large or not a regular file): ${list(locks)}.`);
        if (sources.length) gaps.tool.push(`Code not read (too large or not a regular file): ${list(sources)}.`);
        if (ctx.inv.limit) gaps.change.push('The change is larger than a scan may read.');
        files.checked = changed.filter(file => read.has(file.filename)).length;
        return { note: `${files.checked} of ${changed.length} changed files read${head.skipped ? `, ${head.skipped} skipped (binary, large or not a regular file)` : ''}` };
      });

      // Each static step runs on the change and on the same files at the starting commit. If either side fails, that kind of finding is dropped, so nothing old is reported as new.
      const both = (kind, work) => async () => {
        let base = false;
        try {
          const outcome = await work(baseCtx); base = baseCtx.covered.has(kind);
          const headOutcome = await work(ctx);
          if (!base || !ctx.covered.has(kind)) throw new Error('The tool did not finish, so these findings are left out.');
          return headOutcome ?? outcome;
        }
        catch (error) {
          // A local tool that reads the old files but not the new ones stopped because of the change. Advisories need a service on the internet.
          if (!(error instanceof StoppedError)) (base && kind !== 'advisory' ? gaps.change : gaps.tool).push(null); ctx.found = ctx.found.filter(finding => finding.kind !== kind); baseCtx.found = baseCtx.found.filter(finding => finding.kind !== kind); throw error; }
      };
      await step('dependencies', both('advisory', context => s.scanner.dependencies(context)), { soft: true });
      await step('secrets', both('secret', context => s.scanner.secrets(context)), { soft: true });
      await step('patterns', both('pattern', context => s.scanner.patterns(context)), { soft: true });
      // A lockfile that cannot be read after the change, but could be before it, hides its packages.
      const broken = new Set((baseCtx.parseProblems || []).map(problem => problem.file));
      for (const { file } of ctx.parseProblems || []) (broken.has(file) ? gaps.tool : gaps.change).push(`Lockfile that cannot be read: ${clean(file, 120)}.`);
      // Opengrep must work on both sides, or an old finding looks new.
      if (baseCtx.patternsShort || ctx.patternsShort) {
        for (const context of [baseCtx, ctx]) context.found = context.found.filter(finding => finding.engine !== 'opengrep');
        gaps.tool.push('Opengrep did not finish. Only the built-in patterns were used.');
      }
      problems.push(...[...gaps.change, ...gaps.tool].filter(Boolean));
      check();

      // AI review: only when the repository allows it, a provider exists and the scan budget has room. It always runs live.
      const provider = s.provider();
      if (repo.pr_check.ai && repo.ai_enabled && provider) {
        ctx.provider = provider; ctx.llm = s.llm(provider); ran.ai = true;
        ctx.units = chooseUnits(ctx.inv, ctx.hits, { limit: 20 });
        try { await step('hunting', () => s.scanner.hunting(ctx)); await step('verifying', () => s.scanner.verifying(ctx)); }
        catch (error) {
          if (error instanceof StoppedError) throw error;
          if (error instanceof BudgetError) { scan.end_reason = 'budget'; problems.push('The AI review stopped at the scan budget. It lists what it had confirmed.'); }
          else problems.push(`AI review: ${s.github.scrub(error.message).slice(0, 160)}`);
        }
        ctx.found.push(...s.scanner.aiFindings(ctx));
      } else {
        const why = !repo.pr_check.ai ? 'The AI review of pull requests is off.' : !repo.ai_enabled ? 'AI scanning is off for this repository.' : 'No AI provider.';
        skip('hunting', why); skip('verifying', why);
        if (repo.pr_check.ai) problems.push(`AI review: ${why}`);
      }

      // Only new findings count. A finding is not new when the repository already has it (open, dismissed or snoozed) or the starting commit has it.
      const known = new Set(Object.entries(data.findings).filter(([, finding]) => finding.state !== 'fixed').map(([fingerprint]) => fingerprint));
      for (const finding of baseCtx.found) known.add(finding.fingerprint);
      const unique = new Map();
      for (const finding of ctx.found) if (!known.has(finding.fingerprint) && finding.file && !unique.has(finding.fingerprint)) unique.set(finding.fingerprint, finding);
      const fresh = [...unique.values()].sort((a, b) => severityRank[a.severity] - severityRank[b.severity] || String(a.file).localeCompare(b.file) || (a.start_line || 0) - (b.start_line || 0));
      const confirmed = fresh.filter(finding => (finding.verdict || 'confirmed') === 'confirmed'), unconfirmed = fresh.length - confirmed.length;
      const gap = gaps.change.length ? 'change' : gaps.tool.length ? 'tool' : null;
      conclusion = conclusionFor(repo.pr_check.fail_on, confirmed, gap);
      report = renderResult({ findings: confirmed, unconfirmed, files, ran, problems, extra, gap });
      Object.assign(pr, { conclusion, new_findings: confirmed.length, unconfirmed, files_checked: files.checked,
        findings: confirmed.slice(0, MAX_ANNOTATIONS).map(finding => ({ kind: finding.kind, severity: finding.severity, title: clean(finding.title), file: finding.file, start_line: finding.start_line ?? null })) });
      scan.counts = { opened: confirmed.length, fixed: 0, refuted: ctx.refuted };
      finish(scan.end_reason ? 'partial' : 'done');
    } catch (error) {
      // A stop that cut a git command short surfaces as a git error. It is still a stop.
      if (signal.aborted && !(error instanceof BudgetError)) error = new StoppedError();
      if (error instanceof StoppedError) {
        conclusion = 'cancelled'; pr.conclusion = 'cancelled'; scan.end_reason = 'stopped';
        report = { title: pr.superseded ? 'Replaced by a newer commit' : 'Check stopped', summary: pr.superseded ? 'A newer commit of this pull request has its own cState Security check.' : 'A person stopped this check before it finished. No result is given.', annotations: [] };
        finish('partial');
      } else {
        const message = s.github.scrub(error.message).slice(0, 300);
        conclusion = 'neutral'; pr.conclusion = 'neutral'; scan.end_reason = 'error'; scan.error = message;
        report = { title: 'cState could not check this change', summary: `cState Security could not finish this check: ${message}\n\nThis does not block the pull request. Push another commit or ask an admin to look at the MonitorBot logs.`, annotations: [] };
        s.logger.error(`Pull request check ${scan.id} failed: ${message}`);
        finish('failed');
      }
    }
    // Publish. A failure here is recorded on the scan and does not change its result.
    if (report && repo.github) {
      const body = { status: 'completed', conclusion, completed_at: nowISO(s.now), output: { title: report.title, summary: report.summary, ...(report.annotations.length ? { annotations: report.annotations } : {}) } };
      await this.checkRun(repo, pr, body);
    }
    return scan;
  }
}
