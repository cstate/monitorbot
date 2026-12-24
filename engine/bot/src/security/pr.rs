//! Pull request checks. A pull request event queues a scan of kind "pr". The scan looks only at the files the change touches,
//! compares them with the same files at the commit the branch started from, and posts a GitHub Check Run named "cState Security".
//! Only findings that are new in the change count. Nothing here writes to the repository's findings, checkout or history.
use std::{
    collections::{HashMap, HashSet},
    rc::Weak,
};

use super::{
    ai::choose_units,
    inventory::{inventory, is_source},
    lockfiles::is_lockfile,
    scanner::{Ctx, set_state, skip_step, step_row, stopped_error},
    service::SecurityService,
    store::SecurityStore,
    util::severity_rank,
};
use crate::prelude::*;

const CHECK_NAME: &str = "cState Security";
const MAX_FILES: usize = 300;
const MAX_ANNOTATIONS: usize = 50;
const MANIFESTS_BESIDE_LOCKFILES: [&str; 4] = ["package.json", "composer.json", "pyproject.toml", "go.mod"];

pub fn pr_fail_levels() -> V {
    arr!["high", "critical", "none"]
}

fn clean(text: &V, max: usize) -> String {
    let text = re!(r"[\u0000-\u001f\u007f]", "g").swap(text.text_or_nullish(), " ");
    text::cut(text::trim(&re!(r"\s+", "g").swap(text, " ")), max).into()
}
fn plural<'a>(count: usize, one: &'a str, many: &'a str) -> &'a str {
    if count == 1 { one } else { many }
}
fn capital(name: &str) -> String {
    name.chars().next().map_or(String::new(), |first| first.to_uppercase().collect::<String>() + &name[first.len_utf8()..])
}
fn base_name(file: &str) -> &str {
    file.rsplit('/').next().unwrap_or("")
}
fn is_hash(sha: &V) -> bool {
    re!("^[0-9a-f]{40}$").test(sha.s())
}

/// success: nothing new. failure: a new finding at or above `fail_on`. neutral: new findings below that level, or `fail_on` none.
/// `gap`: what the check could not read. "change" means that the change itself caused it, for example a broken lockfile or too many files.
/// That fails the check, or such a change would be a way past it. "tool" means that a service or a scanner did not work.
fn conclusion_for(fail_on: &V, findings: &V, gap: Option<&str>) -> &'static str {
    if gap == Some("change") && *fail_on != "none" {
        return "failure";
    }
    if findings.is_empty() {
        return if gap.is_some() { "neutral" } else { "success" };
    }
    let blocks = |finding: &V| finding.get("severity") == "critical" || *fail_on != "critical" && finding.get("severity") == "high";
    if *fail_on != "none" && findings.some(blocks) { "failure" } else { "neutral" }
}
fn count_text(findings: &V) -> String {
    let count = |name: &str| findings.list().iter().filter(|finding| finding.get("severity") == name).count();
    super::util::SEVERITIES.iter().map(|name| (count(name), name)).filter(|(count, _)| *count > 0).map(|(count, name)| format!("{count} {name}")).collect::<Vec<_>>().join(", ")
}
fn annotation_for(finding: &V) -> V {
    let get = |key: &str| finding.get(key);
    let (line, title, part) = (get("start_line").or(1), get("title"), get("component"));
    let (level, label) = match get("severity").s() {
        "critical" => ("failure", "Critical"),
        "high" => ("failure", "High"),
        "medium" => ("warning", "Medium"),
        "low" => ("notice", "Low"),
        "info" => ("notice", "Info"),
        _ => ("warning", "Finding"),
    };
    let mut parts = vec![title.text_or_empty()];
    if get("kind") == "advisory" && part.get("fixed_version").truthy() {
        parts.push(format!("Fix: update {} to {} or later.", part.get("name"), part.get("fixed_version")));
    } else if get("fix").truthy() {
        parts.push(format!("Fix: {}", get("fix")));
    }
    if get("exploit").truthy() {
        parts.push(format!("How it is exploited: {}", get("exploit")));
    }
    let code = get("excerpt").find(|row| row.get("hit").truthy()).get("text");
    if code.truthy() {
        parts.push(format!("Code: {}", text::trim(code.s())));
    }
    parts.retain(|part| !part.is_empty());
    let end = Some(get("end_line")).filter(|end| end.truthy() && end.num() >= line.num()).unwrap_or_else(|| line.clone());
    obj! {
        "path": get("file"), "start_line": line, "end_line": end, "annotation_level": level, "title": clean(&v(format!("{label}: {title}")), 255), "message": text::cut(&parts.join("\n"), 8000)
    }
}

/// What a check looked at.
#[derive(Default)]
struct Files {
    checked: Cell<usize>,
    truncated: Cell<bool>,
}
struct Report {
    title: String,
    summary: String,
    annotations: V,
}
/// The text of the completed check. It never says the code is safe.
fn render_result(findings: &V, unconfirmed: usize, files: &Files, ai: bool, notes: &V, problems: &V, gap: Option<&str>) -> Report {
    let (count, checked) = (findings.len(), files.checked.get());
    let counted = if count > 0 { format!("{count} new finding{}: {}", plural(count, "", "s"), count_text(findings)) } else { "No new findings in this change".into() };
    let title = match gap {
        None => counted.clone(),
        Some(_) if count > 0 => format!("{counted}. Not checked completely"),
        Some(_) => "Not checked completely".into(),
    };
    let mut lines = vec![format!("**{}**", if gap.is_some() && count == 0 { "cState could not check all of this change.".into() } else { counted + "." }), String::new()];
    lines.push(format!(
        "cState Security checked {checked} changed file{}{} for known package advisories, secrets and code patterns{}. Only findings that are new in this change count.",
        plural(checked, "", "s"),
        if files.truncated.get() { format!(" (GitHub names only the first {MAX_FILES})") } else { String::new() },
        if ai { " and ran an AI review" } else { "" }
    ));
    let mut add = |rows: Vec<String>| {
        lines.push(String::new());
        lines.extend(rows);
    };
    let listed = |head: &str, rows: &V| std::iter::once(head.to_string()).chain(rows.list().iter().map(|row| format!("- {row}"))).collect::<Vec<_>>();
    if count > MAX_ANNOTATIONS {
        add(vec![format!("GitHub shows the first {MAX_ANNOTATIONS} of {count} findings. The rest are in cState.")]);
    }
    if unconfirmed > 0 {
        add(vec![format!("{unconfirmed} AI finding{} not confirmed and {} not listed.", plural(unconfirmed, " was", "s were"), plural(unconfirmed, "is", "are"))]);
    }
    if !problems.is_empty() {
        add(listed("**Not checked:**", problems));
    }
    if !notes.is_empty() {
        add(listed("**What ran**", notes));
    }
    add(vec!["This check looks for known problems. A clean result is not a review of the code.".into()]);
    let annotations = findings.slice(0, Some(MAX_ANNOTATIONS as isize)).filter(|finding| finding.get("file").truthy()).map(annotation_for);
    Report { title, summary: text::cut(&lines.join("\n"), 60000).into(), annotations }
}

/// One check while it runs.
struct Job {
    s: Rc<SecurityService>,
    scan: V,
    repo: V,
    pr: V,
    signal: Signal,
    /// Reasons why this is not a complete check: from the change itself, or from a tool or service. Null is a reason that a problem names already.
    change: V,
    tool: V,
    problems: V,
    /// What ran, for the text of the check.
    notes: V,
    files: Files,
}
/// The static steps. Each one finds one kind of finding.
#[derive(Clone, Copy)]
enum Static {
    Dependencies,
    Secrets,
    Patterns,
}

pub struct PrChecks {
    service: Weak<SecurityService>,
    store: Rc<SecurityStore>,
    /// The id of a scan → a signal that comes when its waiting check is on the pull request.
    announcing: RefCell<HashMap<String, Signal>>,
}
impl PrChecks {
    pub fn new(service: &Weak<SecurityService>, store: Rc<SecurityStore>) -> Result<PrChecks> {
        Ok(PrChecks { service: service.clone(), store, announcing: RefCell::default() })
    }
    fn s(&self) -> Rc<SecurityService> {
        self.service.upgrade().expect("the service lives as long as its parts")
    }

    // ---------- the GitHub Check Run (an error here never stops the scan) ----------

    async fn check_run(&self, repo: &V, pr: &V, body: &V) {
        let (s, full) = (self.s(), repo.dig("github.full_name"));
        let work = async {
            let token = v(s.github.token(&obj! { "installation_id": repo.dig("github.installation_id"), "repository": &full, "permissions": obj! { "checks": "write" } }).await?);
            let id = pr.get("check_run_id");
            if id.truthy() {
                s.github.update_check_run(&token, &full, &id, body).await?;
            } else {
                let made = s.github.create_check_run(&token, &full, &obj! { "name": CHECK_NAME, "head_sha": pr.get("head_sha"), "external_id": pr.get("external_id"), ..body }).await?;
                pr.set("check_run_id", made.get("id"));
            }
            pr.set("check_error", V::Null);
            Ok::<(), Error>(())
        };
        if let Err(error) = work.await {
            let why = s.github.scrub(&error.message);
            let why = text::cut(&why, 200);
            pr.set("check_error", why);
            log_error!("The check run for {} pull request {} failed: {why}", repo.get("name"), pr.get("number"));
        }
    }
    /// Show a waiting check on the pull request as soon as the event arrives.
    pub fn announce(&self, repo: &V, scan: &V) {
        let (s, repo, pr, id, shown) = (self.s(), repo.clone(), scan.get("pr"), scan.get("id"), Signal::new());
        pr.set("external_id", &id);
        self.announcing.borrow_mut().insert(id.text(), shown.clone());
        spawn(async move {
            let body = obj! { "status": "queued", "output": obj! { "title": "Waiting to check this change", "summary": "cState Security checks this change when the current scan of the repository ends." } };
            s.checks.check_run(&repo, &pr, &body).await;
            s.checks.announcing.borrow_mut().remove(&id.text());
            if let Err(error) = s.persist(&repo.get("id")) {
                log_error!("Security state was not saved: {error}");
            }
            shown.abort();
        });
    }
    /// A newer commit replaced a check that had been announced.
    pub fn supersede(&self, repo: &V, pr: &V) -> Result<()> {
        if pr.get("check_run_id").falsy() {
            return Ok(());
        }
        let (s, repo, pr) = (self.s(), repo.clone(), pr.spread());
        let body = obj! {
            "status": "completed", "conclusion": "cancelled", "completed_at": now_iso(),
            "output": obj! { "title": "Replaced by a newer commit", "summary": "A newer commit of this pull request has its own cState Security check." }
        };
        spawn(async move { s.checks.check_run(&repo, &pr, &body).await });
        Ok(())
    }

    // ---------- the scan ----------

    pub async fn run(&self, scan: &V, signal: &Signal) -> Result<V> {
        let (s, pr) = (self.s(), scan.get("pr"));
        let repo = self.store.main.get("repos").by(&scan.get("repo_id"));
        // The scan is no longer waiting. A newer commit must not take it for a queued one.
        set_state(scan, "fetching");
        let shown = self.announcing.borrow().get(scan.get("id").s()).cloned();
        if let Some(shown) = shown {
            shown.wait().await;
        }
        pr.set("external_id", scan.get("id"));
        scan.or_set("progress", || obj! { "hunted": obj! {}, "verified": obj! {}, "units": arr![], "rounds": obj! {} });
        let job = Job { s: s.clone(), scan: scan.clone(), repo: repo.clone(), pr: pr.clone(), signal: signal.clone(), change: arr![], tool: arr![], problems: arr![], notes: arr![], files: Files::default() };
        let (conclusion, report) = match self.check(&job).await {
            Ok(Some(done)) => done,
            Ok(None) => return Ok(scan.clone()),
            // A stop that cut a git command short surfaces as a git error. It is still a stop.
            Err(error) if error.is("StoppedError") || signal.aborted() && !error.is("BudgetError") => {
                pr.set("conclusion", "cancelled");
                scan.set("end_reason", "stopped");
                let (title, summary) = if pr.get("superseded").truthy() {
                    ("Replaced by a newer commit", "A newer commit of this pull request has its own cState Security check.")
                } else {
                    ("Check stopped", "A person stopped this check before it finished. No result is given.")
                };
                finish(scan, "partial");
                ("cancelled", Report { title: title.into(), summary: summary.into(), annotations: arr![] })
            }
            Err(error) => {
                let message = s.github.scrub(&error.message);
                let message = text::cut(&message, 300);
                pr.set("conclusion", "neutral");
                scan.set("end_reason", "error");
                scan.set("error", message);
                log_error!("Pull request check {} failed: {message}", scan.get("id"));
                finish(scan, "failed");
                let summary = format!("cState Security could not finish this check: {message}\n\nThis does not block the pull request. Push another commit or ask an admin to look at the MonitorBot logs.");
                ("neutral", Report { title: "cState could not check this change".into(), summary, annotations: arr![] })
            }
        };
        // Publish. A failure here is recorded on the scan and does not change its result.
        if repo.get("github").truthy() {
            let Report { title, summary, annotations } = report;
            let shown = (!annotations.is_empty()).then(|| obj! { "annotations": annotations });
            let body = obj! { "status": "completed", "conclusion": conclusion, "completed_at": now_iso(), "output": obj! { "title": title, "summary": summary, ..shown } };
            self.check_run(&repo, &pr, &body).await;
        }
        Ok(scan.clone())
    }

    /// The conclusion and its text. None when the check is off.
    async fn check(&self, job: &Job) -> Result<Option<(&'static str, Report)>> {
        let Job { s, scan, repo, pr, signal, change, tool, problems, notes, files } = job;
        let (id, full, setting) = (repo.get("id"), repo.dig("github.full_name"), repo.get("pr_check"));
        if repo.get("github").falsy() || repo.get("auth_kind") != "app" {
            throw!("The repository is not linked to GitHub.");
        }
        if setting.get("enabled").falsy() {
            skip_step(scan, "fetching", "Pull request checks are off for this repository.");
            pr.set("conclusion", "skipped");
            scan.set("end_reason", "stopped");
            finish(scan, "partial");
            return Ok(None);
        }
        self.check_run(repo, pr, &obj! { "status": "in_progress", "started_at": now_iso(), "output": obj! { "title": "Checking this change", "summary": "cState Security is checking the changed files." } }).await;

        let objects = self.store.pr_objects(id.s());
        let (head_folder, base_folder) = (self.store.pr_files(id.s(), "head"), self.store.pr_files(id.s(), "base"));
        let (changed, base) = (RefCell::new(V::arr()), RefCell::new(pr.get("base_sha")));
        let head = pr.get("head_sha");
        job.step("fetching", false, async {
            let token = s.credential(repo, &V::Undefined).await?;
            let (listed, mut seen) = (V::arr(), HashSet::new());
            for page in 1..=4 {
                let answer = s.github.compare(&v(&token), &full, &pr.get("base_sha").or(pr.get("base_ref")), &head, &v(page)).await?;
                let start = answer.dig("merge_base_commit.sha");
                if page == 1 && is_hash(&start) {
                    base.replace(start);
                }
                let batch = answer.get("files").list();
                for file in &batch {
                    if let V::Str(name) = file.get("filename")
                        && seen.insert(name)
                    {
                        listed.push(file);
                    }
                }
                if batch.len() < 100 {
                    break;
                }
            }
            let kept = listed.filter(|file| file.get("status") != "removed");
            // GitHub names at most 300 files, so 300 can mean more.
            if listed.len() >= MAX_FILES {
                files.truncated.set(true);
                change.push(format!("The change has {MAX_FILES} files or more. Only the first {MAX_FILES} were checked."));
            }
            let kept = kept.slice(0, Some(MAX_FILES as isize));
            let count = kept.len();
            changed.replace(kept);
            let start = base.borrow().text();
            s.git.fetch_commits(repo, &token, &objects, &[&head.text(), &start], Some(signal)).await?;
            Ok(obj! { "note": format!("{}, {count} changed file{}", text::cut(head.s(), 7), plural(count, "", "s")) })
        })
        .await?;
        let (changed, base) = (changed.into_inner(), base.into_inner());

        let more = || obj! { "found": arr![], "covered": obj! {}, "refuted": 0, "notes": obj! {}, "batch": false, "cut": false, "readOnly": true, "secretValues": arr![], "hits": arr![] };
        let data = self.store.repo(id.s());
        let ctx = Ctx::new(scan, repo, &data, signal.clone(), head_folder, more());
        let base_ctx = Ctx::new(scan, repo, &data, signal.clone(), base_folder, more());
        job.step("inventory", false, async {
            // Manifests that sit beside a changed lockfile are needed to tell direct packages from the rest.
            let name_of = |file: &V| file.get("filename").text();
            let mut names: HashSet<String> = changed.list().iter().map(name_of).collect();
            let mut beside = Vec::new();
            for name in changed.list().iter().map(name_of).filter(|name| is_lockfile(base_name(name))) {
                let folder = &name[..name.len() - base_name(&name).len()];
                beside.extend(MANIFESTS_BESIDE_LOCKFILES.iter().map(|manifest| format!("{folder}{manifest}")).filter(|sibling| names.insert(sibling.clone())));
            }
            let pair = |from: &V, to: &V| obj! { "from": from, "to": to };
            let beside: V = beside.iter().map(|name| pair(&v(name), &v(name))).collect();
            let head_entries = changed.map(|file| pair(&file.get("filename"), &file.get("filename"))).concat(&beside);
            let base_entries = changed.filter(|file| file.get("status") != "added").map(|file| pair(&file.get("previous_filename").or(file.get("filename")), &file.get("filename"))).concat(&beside);
            let big = |name: &str| is_lockfile(base_name(name));
            let max = s.limits.get("max_file_bytes").num();
            let written = s.git.materialize(&objects, head.s(), &head_entries, &ctx.directory, max, &big, Some(signal)).await?;
            s.git.materialize(&objects, base.s(), &base_entries, &base_ctx.directory, max, &big, Some(signal)).await?;
            let inv = Rc::new(inventory(&ctx.directory, &s.limits).await?);
            ctx.inv.replace(Some(inv.clone()));
            base_ctx.inv.replace(Some(Rc::new(inventory(&base_ctx.directory, &s.limits).await?)));
            let read = |name: &V| inv.known.contains(name.s());
            let missed: Vec<V> = changed.list().iter().map(|file| file.get("filename")).filter(|name| !read(name)).collect();
            let list = |names: &[V]| {
                let shown = names.iter().take(5).map(|name| clean(name, 120)).collect::<Vec<_>>().join(", ");
                if names.len() > 5 { format!("{shown} and {} more", names.len() - 5) } else { shown }
            };
            let locks: Vec<V> = missed.iter().filter(|name| big(name.s())).cloned().collect();
            let sources: Vec<V> = missed.iter().filter(|name| is_source(name.s()) && !name.s().ends_with(".min.js")).cloned().collect();
            if !locks.is_empty() {
                change.push(format!("Lockfile not read (too large or not a regular file): {}.", list(&locks)));
            }
            if !sources.is_empty() {
                tool.push(format!("Code not read (too large or not a regular file): {}.", list(&sources)));
            }
            if inv.limit.truthy() {
                change.push("The change is larger than a scan may read.");
            }
            files.checked.set(changed.len() - missed.len());
            let skipped = written.get("skipped");
            let skipped = if skipped.truthy() { format!(", {skipped} skipped (binary, large or not a regular file)") } else { String::new() };
            Ok(obj! { "note": format!("{} of {} changed files read{skipped}", files.checked.get(), changed.len()) })
        })
        .await?;

        job.step("dependencies", true, job.both(Static::Dependencies, &ctx, &base_ctx)).await?;
        job.step("secrets", true, job.both(Static::Secrets, &ctx, &base_ctx)).await?;
        job.step("patterns", true, job.both(Static::Patterns, &ctx, &base_ctx)).await?;
        // A lockfile that cannot be read after the change, but could be before it, hides its packages.
        let broken = base_ctx.get("parseProblems");
        for problem in ctx.get("parseProblems").list() {
            let file = problem.get("file");
            let gap = if broken.some(|before| before.get("file") == file) { tool } else { change };
            gap.push(format!("Lockfile that cannot be read: {}.", clean(&file, 120)));
        }
        // Opengrep must work on both sides, or an old finding looks new.
        if base_ctx.get("patternsShort").truthy() || ctx.get("patternsShort").truthy() {
            for side in [&base_ctx, &ctx] {
                side.set("found", side.get("found").filter(|finding| finding.get("engine") != "opengrep"));
            }
            tool.push("Opengrep did not finish. Only the built-in patterns were used.");
        }
        change.concat(tool).list().into_iter().filter(V::truthy).for_each(|gap| problems.push(gap));
        ctx.check()?;

        // AI review: only when the repository allows it, a provider exists and the scan budget has room. It always runs live.
        let (provider, enabled) = (s.provider(), repo.get("ai_enabled").truthy());
        let ai = setting.get("ai").truthy() && enabled && provider.truthy();
        if ai {
            ctx.set("provider", &provider);
            ctx.llm.replace(Some(Rc::new(s.llm(&provider)?)));
            ctx.set("units", choose_units(&ctx.inv(), &ctx.get("hits"), &obj! { "limit": 20 }));
            let review = async {
                job.step("hunting", false, s.scanner.hunting(&ctx)).await?;
                job.step("verifying", false, s.scanner.verifying(&ctx)).await
            };
            match review.await {
                Err(error) if error.is("StoppedError") => return Err(error),
                Err(error) if error.is("BudgetError") => {
                    scan.set("end_reason", "budget");
                    problems.push("The AI review stopped at the scan budget. It lists what it had confirmed.");
                }
                Err(error) => problems.push(format!("AI review: {}", text::cut(&s.github.scrub(&error.message), 160))),
                Ok(()) => {}
            }
            let found = ctx.get("found").concat(&s.scanner.ai_findings(&ctx)?);
            ctx.set("found", found);
        } else {
            let why = if setting.get("ai").falsy() { "The AI review of pull requests is off." } else if !enabled { "AI scanning is off for this repository." } else { "No AI provider." };
            skip_step(scan, "hunting", why);
            skip_step(scan, "verifying", why);
            if setting.get("ai").truthy() {
                problems.push(format!("AI review: {why}"));
            }
        }

        // Only new findings count. A finding is not new when the repository already has it (open, dismissed or snoozed) or the starting commit has it.
        let mut known: HashSet<String> = data.get("findings").entries().into_iter().filter(|(_, finding)| finding.get("state") != "fixed").map(|(fingerprint, _)| fingerprint.to_string()).collect();
        known.extend(base_ctx.get("found").list().iter().map(|finding| finding.get("fingerprint").text()));
        let fresh = ctx.get("found").filter(|finding| finding.get("file").truthy() && known.insert(finding.get("fingerprint").text()));
        fresh.sort_by(|a, b| {
            let number = |difference: f64| difference.partial_cmp(&0.0).unwrap_or(std::cmp::Ordering::Equal);
            number(severity_rank(&a.get("severity")) - severity_rank(&b.get("severity")))
                .then_with(|| text::locale_compare(a.get("file").s(), b.get("file").s()))
                .then_with(|| number(a.get("start_line").or(0).num() - b.get("start_line").or(0).num()))
        });
        let confirmed = fresh.filter(|finding| finding.get("verdict").or("confirmed") == "confirmed");
        let unconfirmed = fresh.len() - confirmed.len();
        let gap = if !change.is_empty() { Some("change") } else if !tool.is_empty() { Some("tool") } else { None };
        let conclusion = conclusion_for(&setting.get("fail_on"), &confirmed, gap);
        let report = render_result(&confirmed, unconfirmed, files, ai, notes, problems, gap);
        let row = |finding: &V| obj! { "kind": finding.get("kind"), "severity": finding.get("severity"), "title": clean(&finding.get("title"), 200), "file": finding.get("file"), "start_line": finding.get("start_line").or_null() };
        pr.assign(&obj! {
            "conclusion": conclusion, "new_findings": confirmed.len(), "unconfirmed": unconfirmed, "files_checked": files.checked.get(), "findings": confirmed.slice(0, Some(MAX_ANNOTATIONS as isize)).map(row)
        });
        scan.set("counts", obj! { "opened": confirmed.len(), "fixed": 0, "refuted": ctx.get("refuted") });
        finish(scan, if scan.get("end_reason").truthy() { "partial" } else { "done" });
        Ok(Some((conclusion, report)))
    }
}
fn finish(scan: &V, state: &str) {
    set_state(scan, state);
    scan.set("ended_at", now_iso());
    scan.set("progress", V::Undefined);
}

impl Job {
    /// `soft`: a step that fails is a problem in the text of the check and does not end the check.
    async fn step(&self, name: &str, soft: bool, work: impl Future<Output = Result<V>>) -> Result<()> {
        if self.signal.aborted() {
            return Err(stopped_error());
        }
        let (row, id, started) = (step_row(&self.scan, name), self.repo.get("id"), js::now());
        set_state(&self.scan, name);
        row.set("state", "running");
        self.s.persist(&id)?;
        let done = match work.await {
            Ok(outcome) => {
                let (note, skipped) = (outcome.get("note"), outcome.get("skipped").truthy());
                row.set("state", if skipped { "skipped" } else { "done" });
                row.set("note", note.or_null());
                if note.truthy() && !skipped {
                    self.notes.push(format!("{}: {note}", capital(name)));
                }
                Ok(())
            }
            Err(error) if error.is("StoppedError") || error.is("BudgetError") => {
                row.set("state", "done");
                row.set("note", if error.is("BudgetError") { "Stopped at the budget" } else { "Stopped" });
                Err(error)
            }
            Err(error) => {
                let note = self.s.github.scrub(&error.message);
                let note = text::cut(&note, 200);
                row.set("state", "failed");
                row.set("note", note);
                if soft {
                    self.problems.push(format!("{}: {note}", capital(name)));
                    Ok(())
                } else {
                    Err(error)
                }
            }
        };
        row.bump("ms", js::now() - started);
        self.s.persist(&id)?;
        done
    }
    /// A static step runs on the change and on the same files at the starting commit. If either side fails, that kind of finding is
    /// dropped, so nothing old is reported as new.
    async fn both(&self, step: Static, head: &Ctx, base: &Ctx) -> Result<V> {
        let kind = match step {
            Static::Dependencies => "advisory",
            Static::Secrets => "secret",
            Static::Patterns => "pattern",
        };
        let run = async |ctx: &Ctx| match step {
            Static::Dependencies => self.s.scanner.dependencies(ctx, false).await,
            Static::Secrets => self.s.scanner.secrets(ctx).await,
            Static::Patterns => self.s.scanner.patterns(ctx).await,
        };
        let covers = |ctx: &Ctx| ctx.get("covered").has(kind);
        let mut read_base = false;
        let work = async {
            let before = run(base).await?;
            read_base = covers(base);
            let after = run(head).await?;
            if !read_base || !covers(head) {
                throw!("The tool did not finish, so these findings are left out.");
            }
            Ok(after.nullish(before))
        };
        let done = work.await;
        if let Err(error) = &done {
            // A local tool that reads the old files but not the new ones stopped because of the change. Advisories need a service on the internet.
            if !error.is("StoppedError") {
                if read_base && kind != "advisory" { &self.change } else { &self.tool }.push(V::Null);
            }
            for ctx in [head, base] {
                ctx.set("found", ctx.get("found").filter(|finding| finding.get("kind") != kind));
            }
        }
        done
    }
}
