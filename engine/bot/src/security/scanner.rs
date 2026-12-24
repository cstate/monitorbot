//! Runs one scan from start to end. The service owns the state; this module owns the order of the steps.
use std::{collections::HashMap, path::PathBuf, rc::Weak};

use futures_util::future::try_join_all;

use super::{
    advisories,
    ai::{self, Texts, ToolRun},
    ai_tools::ai_tool_files,
    inventory::{Inventory, inventory},
    lockfiles::parse_components,
    patterns::rule_by_id,
    providers::{Ask, Llm, can_batch, cost_cents},
    reach::{parse_reach, reach_args, static_reach},
    secrets::mask_secrets,
    service::SecurityService,
    store::SecurityStore,
    util::{Breather, sha},
};
use crate::prelude::*;

/// The state of one scan while it runs: `ctx` on Node.
pub struct Ctx {
    pub scan: V,
    pub repo: V,
    pub data: V,
    pub signal: Signal,
    pub directory: PathBuf,
    pub inv: RefCell<Option<Rc<Inventory>>>,
    pub llm: RefCell<Option<Rc<Llm>>>,
    /// Every other field of `ctx`, with its name on Node: `found`, `hits`, `notes`, `provider`, `changed`, `secretValues`…
    /// A Set or a Map (`covered`, `aiScope`) is an object: the members are the keys, and `true` is the value of a Set.
    pub more: V,
}
impl Ctx {
    /// `more` holds the fields that the caller sets at the start.
    pub fn new(scan: &V, repo: &V, data: &V, signal: Signal, directory: PathBuf, more: V) -> Ctx {
        Ctx { scan: scan.clone(), repo: repo.clone(), data: data.clone(), signal, directory, inv: RefCell::new(None), llm: RefCell::new(None), more }
    }
    pub fn get(&self, name: &str) -> V {
        self.more.get(name)
    }
    pub fn set(&self, name: &str, value: impl Into<V>) {
        self.more.set(name, value);
    }
    /// The files of the checkout. Call it after the inventory step only.
    pub fn inv(&self) -> Rc<Inventory> {
        self.inv.borrow().clone().expect("the inventory step ran")
    }
    /// A second handle on the same scan, for requests that can outlive their step.
    fn share(&self) -> Rc<Ctx> {
        let more = Ctx::new(&self.scan, &self.repo, &self.data, self.signal.clone(), self.directory.clone(), self.more.clone());
        more.inv.replace(self.inv.borrow().clone());
        more.llm.replace(self.llm.borrow().clone());
        Rc::new(more)
    }
    pub(super) fn check(&self) -> Result<()> {
        if self.signal.aborted() { Err(stopped_error()) } else { Ok(()) }
    }
    fn read_only(&self) -> bool {
        self.get("readOnly").truthy()
    }
    fn found(&self, entry: V) {
        self.get("found").push(entry);
    }
    fn covers(&self, kind: &str) {
        self.get("covered").set(kind, true);
    }
    /// The secrets that must not leave this computer.
    fn secret_values(&self) -> Vec<String> {
        self.get("secretValues").list().iter().map(V::text).collect()
    }
}

pub fn step_order() -> V {
    arr!["fetching", "inventory", "dependencies", "secrets", "patterns", "reachability", "mapping", "hunting", "verifying"]
}
pub fn step_labels() -> V {
    obj! {
        "queued": "Queued", "fetching": "Fetching", "inventory": "Inventory", "dependencies": "Dependencies", "secrets": "Secrets", "patterns": "Patterns", "reachability": "Reachability",
        "waiting": "Waiting for the provider", "mapping": "Mapping", "hunting": "Hunting", "verifying": "Verifying", "done": "Done", "partial": "Partial", "failed": "Failed"
    }
}
pub fn budget_error() -> Error {
    Error::named("BudgetError", "")
}
pub fn stopped_error() -> Error {
    Error::named("StoppedError", "")
}
/// A batch job is out at the provider. The scan waits without a slot and the service picks it up later.
fn waiting_error() -> Error {
    Error::named("WaitingError", "")
}
fn batch_error(message: impl Into<String>) -> Error {
    Error::named("BatchError", message)
}
fn over_budget(message: &str) -> Error {
    Error { message: message.into(), ..budget_error() }
}
/// The errors that end a scan early and are no fault of one request.
fn ends_scan(error: &Error) -> bool {
    error.is("BudgetError") || error.is("StoppedError")
}

/// The row of a step in `scan.steps`. A step that has none gets one.
pub(super) fn step_row(scan: &V, name: &str) -> V {
    let row = scan.get("steps").find(|row| row.get("step") == name);
    if row.truthy() {
        return row;
    }
    let row = obj! { "step": name, "state": "pending", "ms": 0, "note": V::Null };
    scan.get("steps").push(&row);
    row
}
pub(super) fn skip_step(scan: &V, name: &str, note: &str) {
    let row = step_row(scan, name);
    row.set("state", "skipped");
    row.set("note", note);
}
/// `scan.state = scan.step = state`
pub(super) fn set_state(scan: &V, state: &str) {
    scan.set("step", state);
    scan.set("state", state);
}
fn noted(note: impl Into<V>) -> Result<V> {
    Ok(obj! { "note": note })
}

/// No visitor reaches the code of a test, so a bad pattern there wakes nobody up.
fn is_test_code(file: &str) -> bool {
    re!(r"(?:^|\/)(?:tests?|__tests__|specs?|fixtures?)\/|[._-](?:test|spec)\.[a-z]+$", "i").test(file)
}
fn secret_severity(rule: &str) -> &'static str {
    if re!("aws|private-key|stripe|anthropic|openai|github|gitlab").test(rule) { "critical" } else { "high" }
}

/// The files of a scan with every secret hidden. Excerpts and prompts are cut from this, never from the files themselves:
/// a cut can hold the middle of a private key without the line that names it. The last files stay in memory, in `ctx.view`.
struct View<'a>(&'a Ctx);
impl View<'_> {
    fn file(&self, name: &str) -> V {
        let kept = self.0.more.or_set("view", V::obj);
        let known = kept.get(name);
        if known.truthy() {
            return known;
        }
        if kept.len() >= 32 {
            kept.delete(&kept.keys()[0]);
        }
        let text = mask_secrets(&self.0.inv().text(name), &self.0.secret_values());
        let file = obj! { "lines": text.split('\n').collect::<V>(), "text": text };
        kept.set(name, &file);
        file
    }
    /// The lines of a file around `line`, as a finding shows them.
    fn excerpt(&self, file: &V, line: &V, radius: f64) -> V {
        let (lines, line) = (self.file(file.s()).get("lines"), line.num());
        if line.is_nan() {
            return V::arr();
        }
        let (from, to) = ((line - radius).max(1.0), (line + radius).min(lines.len() as f64));
        lines.slice(from as isize - 1, Some(to as isize)).list().iter().enumerate().map(|(at, text)| obj! { "line": from + at as f64, "text": text::cut(text.s(), 240), "hit": from + at as f64 == line }).collect()
    }
}
impl Texts for View<'_> {
    fn text(&self, file: &str) -> Rc<str> {
        match self.file(file).get("text") {
            V::Str(text) => text,
            _ => Rc::from(""),
        }
    }
}

/// Runs `work` for each number below `count`, two at a time. The first error ends the wait. A request that is out then still
/// comes back, because it costs money and the ledger must have it; the next item after it stops at a check.
async fn two_at_a_time(count: usize, work: impl Fn(usize) -> LocalBoxFuture<'static, Result<()>> + 'static) -> Result<()> {
    let shared = Rc::new((Cell::new(0), work));
    let workers: Vec<_> = (0..count.min(2))
        .map(|_| {
            let shared = shared.clone();
            tokio::task::spawn_local(async move {
                let (next, work) = &*shared;
                while next.get() < count {
                    work(next.replace(next.get() + 1)).await?;
                }
                Ok(())
            })
        })
        .collect();
    let ended = |worker: tokio::task::JoinHandle<Result<()>>| async { worker.await.unwrap_or_else(|cause| Err(Error::new(format!("Internal error: {}", cause.try_into_panic().map_or_else(|_| "stopped".into(), |cause| js::rt::reason(&*cause)))))) };
    try_join_all(workers.into_iter().map(ended)).await.map(|_| ())
}

/// The answers of a scan so far. Undefined after the scan has ended: a late answer finds no place any more.
fn progress(scan: &V, part: &str) -> Result<V> {
    let progress = scan.get("progress");
    if progress.is_obj() { Ok(progress.or_set(part, V::obj)) } else { Err(Error::named("TypeError", format!("Cannot read properties of undefined (reading '{part}')"))) }
}
fn missed(scan: &V, file: &V) -> bool {
    scan.dig("progress.missed").get(file.s()).truthy()
}
/// The names in a Set.
fn members(files: impl IntoIterator<Item = V>) -> V {
    V::from_entries(files.into_iter().map(|file| (file.text(), v(true))))
}
fn model_of(ctx: &Ctx, role: &V) -> String {
    ctx.get("provider").get(if *role == "triage" { "triage_model" } else { "review_model" }).text()
}

pub struct Scanner {
    service: Weak<SecurityService>,
    store: Rc<SecurityStore>,
}
impl Scanner {
    pub fn new(service: &Weak<SecurityService>, store: Rc<SecurityStore>) -> Result<Scanner> {
        Ok(Scanner { service: service.clone(), store })
    }
    fn s(&self) -> Rc<SecurityService> {
        self.service.upgrade().expect("the service lives as long as its parts")
    }

    pub async fn run(&self, scan: &V, signal: &Signal) -> Result<V> {
        let s = self.s();
        // A pull request check has its own pipeline: it never touches the repository's findings, checkout or history.
        if scan.get("kind") == "pr" {
            return s.checks.run(scan, signal).await;
        }
        let repo = self.store.main.get("repos").by(&scan.get("repo_id"));
        let id = repo.get("id");
        let cut = scan.dig("progress.cut").truthy();
        let ctx = Ctx::new(scan, &repo, &self.store.repo(id.s()), signal.clone(), self.store.checkout(id.s()), obj! {
            "found": arr![], "covered": obj! {}, "partial": V::Null, "hits": arr![], "refuted": 0, "notes": obj! {}, "batch": false, "cut": cut
        });
        scan.or_set("progress", || obj! { "hunted": obj! {}, "verified": obj! {}, "units": arr![], "rounds": obj! {} }).or_set("rounds", V::obj);

        let work = async {
            self.steps(&ctx).await?;
            self.record(&ctx, &V::Null, true).await
        };
        let mut error = match work.await {
            Ok(scan) => return Ok(scan),
            Err(error) => error,
        };
        if error.is("WaitingError") {
            // Dependencies, secrets and patterns are known now. Record them at once; only the AI findings wait for the provider.
            let progress = scan.get("progress");
            if ctx.inv.borrow().is_some() && progress.get("snapshot").falsy() {
                progress.set("snapshot", true);
                ctx.get("covered").delete("ai");
                let outcome = s.reconcile(&ctx)?;
                let (opened, fixed) = (outcome.get("opened").len(), outcome.get("fixed").len());
                progress.set("snapshotOpened", opened);
                scan.set("counts", obj! { "opened": opened, "fixed": fixed, "refuted": 0 });
                let alerts = s.alert(&repo, &outcome, scan).await?;
                scan.set("alerts", alerts);
            }
            set_state(scan, "waiting");
            s.persist(&id)?;
            return Ok(scan.clone());
        }
        if signal.aborted() && !error.is("BudgetError") {
            error = stopped_error();
        }
        let partial = v("partial");
        match error.name {
            "BatchError" => {
                scan.set("end_reason", "batch_failed");
                scan.set("error", text::cut(&error.message, 300));
                scan.set("batch", V::Undefined);
                self.record(&ctx, &partial, true).await
            }
            "StoppedError" => {
                scan.set("end_reason", "stopped");
                self.record(&ctx, &partial, true).await
            }
            "BudgetError" => {
                scan.set("end_reason", "budget");
                self.record(&ctx, &partial, true).await
            }
            _ => {
                scan.set("end_reason", "error");
                scan.set("error", if error.message.is_empty() { "Scan failed" } else { text::cut(&error.message, 300) });
                // Dependencies, secrets and patterns that were read before the error count. Only the AI part is lost.
                self.record(&ctx, &v("failed"), ctx.get("staticDone").truthy()).await?;
                Err(error)
            }
        }
    }

    async fn step(&self, ctx: &Ctx, name: &str, work: impl Future<Output = Result<V>>) -> Result<()> {
        ctx.check()?;
        let (s, id, scan) = (self.s(), ctx.repo.get("id"), &ctx.scan);
        let row = step_row(scan, name);
        set_state(scan, name);
        row.set("state", "running");
        let started = js::now();
        s.persist(&id)?;
        let done = work.await;
        match &done {
            Ok(outcome) => {
                row.set("state", if outcome.get("skipped").truthy() { "skipped" } else { "done" });
                row.set("note", outcome.get("note").or_null());
            }
            Err(error) if error.is("WaitingError") => {
                let count = scan.dig("batch.requests");
                row.set("state", "waiting");
                row.set("note", format!("Waiting for the provider: {count} request{}", if count == 1 { "" } else { "s" }));
            }
            Err(error) => {
                row.set("state", if ends_scan(error) { "done" } else { "failed" });
                row.set("note", if error.message.is_empty() { "Stopped" } else { text::cut(&error.message, 200) });
            }
        }
        row.bump("ms", js::now() - started);
        s.persist(&id)?;
        done.map(|_| ())
    }

    async fn steps(&self, ctx: &Ctx) -> Result<()> {
        let (s, scan, repo) = (self.s(), &ctx.scan, &ctx.repo);
        if scan.get("kind") == "advisory" {
            self.step(ctx, "dependencies", self.dependencies(ctx, true)).await?;
            for name in ["fetching", "inventory", "secrets", "patterns", "reachability", "mapping", "hunting", "verifying"] {
                skip_step(scan, name, "Not part of an advisory check");
            }
            return Ok(());
        }
        let resumed = scan.get("mode") == "batch" && (scan.get("batch").truthy() || !scan.dig("progress.rounds").is_empty());
        self.step(ctx, "fetching", async {
            // A batch scan that carries on keeps the code it started with, so the answers still match the lines.
            let commit = scan.get("commit");
            if resumed && commit.truthy() && ctx.directory.join(".git").exists() {
                return noted(format!("{} (kept)", text::cut(commit.s(), 7)));
            }
            let secret = s.credential(repo, &V::Undefined).await?;
            let commit = s.git.fetch(repo, &secret, &ctx.directory, Some(&ctx.signal)).await?;
            scan.set("commit", &commit);
            noted(text::cut(&commit, 7))
        })
        .await?;
        self.step(ctx, "inventory", self.inventory(ctx)).await?;
        self.step(ctx, "dependencies", self.dependencies(ctx, false)).await?;
        self.step(ctx, "secrets", self.secrets(ctx)).await?;
        self.step(ctx, "patterns", self.patterns(ctx)).await?;
        ctx.set("staticDone", true);
        // A scan started with ai: false skips every AI step, whatever the repository setting is.
        let (enabled, off) = (repo.get("ai_enabled").truthy(), scan.get("ai") == false);
        let provider = if enabled && !off { s.provider() } else { V::Null };
        if provider.truthy() {
            ctx.llm.replace(Some(Rc::new(s.llm(&provider)?)));
            ctx.set("batch", scan.get("mode") == "batch" && can_batch(provider.get("kind").s()));
            ctx.set("provider", &provider);
        }
        self.step(ctx, "reachability", self.reachability(ctx)).await?;
        if provider.falsy() {
            let reason = if off { "AI was turned off for this scan" } else if !enabled { "AI scanning is off for this repository" } else { "No AI provider" };
            for name in ["mapping", "hunting", "verifying"] {
                skip_step(scan, name, reason);
            }
            if enabled && !off {
                ctx.set("noAi", true);
            }
            return Ok(());
        }
        self.step(ctx, "mapping", self.mapping(ctx)).await?;
        self.step(ctx, "hunting", self.hunting(ctx)).await?;
        self.step(ctx, "verifying", self.verifying(ctx)).await
    }

    async fn inventory(&self, ctx: &Ctx) -> Result<V> {
        let inv = inventory(&ctx.directory, &self.s().limits).await?;
        let old = ctx.data.dig("inventory.hashes");
        let changed = if ctx.scan.get("kind") == "incremental" && !old.is_empty() { members(inv.files.list().iter().filter(|file| old.by(&file.get("path")) != file.get("hash")).map(|file| file.get("path"))) } else { V::Null };
        ctx.set("changed", changed);
        let (limit, languages) = (inv.limit.clone(), inv.languages.keys());
        if limit.truthy() {
            ctx.set("partial", &limit);
        }
        let named = if languages.is_empty() { "no source".into() } else { languages[..languages.len().min(4)].join(", ") };
        let stopped = if limit.truthy() { format!("; stopped at the {} limit", limit.text().replacen("limit_", "", 1)) } else { String::new() };
        let note = format!("{} files, {named}{stopped}", inv.files.len());
        ctx.inv.replace(Some(Rc::new(inv)));
        noted(note)
    }

    /// `stored`: use the components of the last scan and not the files.
    pub async fn dependencies(&self, ctx: &Ctx, stored: bool) -> Result<V> {
        let (s, repo, data, read_only) = (self.s(), &ctx.repo, &ctx.data, ctx.read_only());
        let mut components = data.get("components");
        if !stored {
            let inv = ctx.inv();
            let texts = V::from_entries(inv.lockfiles.concat(&inv.manifests).list().iter().map(|file| (file.text(), v(inv.text(file.s())))));
            let parsed = parse_components(&texts);
            let problems = parsed.get("problems");
            components = parsed.get("components");
            ctx.set("parseProblems", &problems);
            // A lockfile that is there but cannot be read now keeps the packages of the last scan. Its advisories are not fixed.
            // A pull request check reads the components of one change. It must not replace the repository's own list.
            if !read_only {
                let mut held: HashMap<String, bool> = HashMap::new();
                let kept = data.get("components").filter(|component| {
                    let file = component.get("manifest_path");
                    *held.entry(file.text()).or_insert_with(|| problems.some(|problem| problem.get("file") == file) || inv.unread(file.s()))
                });
                components = components.concat(&kept.map(|component| component.without(&["repo_id"])));
                ctx.set("keptComponents", kept.len());
                data.set("components", components.map(|component| obj! { ..component, "repo_id": repo.get("id") }));
            }
        }
        if components.is_empty() {
            ctx.covers("advisory");
            return noted(if stored { "No stored components" } else { "No lockfiles found" });
        }
        let hits = s.advisories.match_(&components).await?;
        let ids: V = hits.values().iter().flat_map(V::list).collect();
        s.advisories.details(&ids).await?;
        s.advisories.enrich(&ids.unique()).await?;
        let (cache, mut breather, mut count) = (self.store.main.get("advisories"), Breather::new(), 0);
        for component in components.list() {
            for id in hits.get(&advisories::key(&component)).list() {
                breather.breathe().await;
                let (advisory, get) = (cache.by(&id), |key: &str| component.get(key));
                if advisory.falsy() {
                    continue;
                }
                let title = format!("{} {}: {}", get("name"), get("version"), advisory.get("summary"));
                let fingerprint = sha(&[repo.get("id").s(), "advisory", id.s(), get("ecosystem").s(), get("name").s(), get("manifest_path").s()]);
                count += 1;
                ctx.found(obj! {
                    "kind": "advisory", "rule": &id, "severity": advisory.get("severity"), "title": text::cut(&title, 200), "cwe": advisory.get("cwe"), "file": get("manifest_path"), "start_line": V::Null, "end_line": V::Null,
                    "component": obj! { "ecosystem": get("ecosystem"), "name": get("name"), "version": get("version"), "direct": get("direct"), "fixed_version": s.advisories.fixed_for(&advisory, &component) }, "advisory_id": &id,
                    "fingerprint": fingerprint
                });
            }
        }
        ctx.covers("advisory");
        if !stored && !read_only {
            let advisories_for = |component: &V| {
                hits.get(&advisories::key(component)).or_else(V::arr).map(|id| obj! { "id": id, "fixed_version": s.advisories.fixed_for(&cache.by(id).or_else(|| obj! { "fixed": arr![] }), component) })
            };
            let at = js::now();
            match s.versions.updates(&data.get("components"), &advisories_for).await {
                Ok(rows) => data.set("updates", obj! { "at": at, "rows": rows }),
                Err(error) => log_error!("Update list failed: {error}"),
            }
        }
        let (broken, kept) = (ctx.get("parseProblems").len(), ctx.get("keptComponents"));
        noted(format!(
            "{} packages, {count} advisories{}{}",
            components.len(),
            if broken > 0 { format!("; {broken} lockfile(s) could not be read") } else { String::new() },
            if kept.truthy() { format!("; {kept} packages kept from the last scan") } else { String::new() }
        ))
    }

    pub async fn secrets(&self, ctx: &Ctx) -> Result<V> {
        let (inv, id) = (ctx.inv(), ctx.repo.get("id"));
        let result = self.s().secrets.scan(&ctx.directory, &inv).await?;
        let hits = result.get("hits");
        ctx.set("secretValues", hits.map(|hit| hit.get("secret")).concat(&result.get("values")).filter(V::truthy).unique());
        ctx.set("view", V::Undefined);
        ctx.set("wholeSecrets", result.get("whole").truthy());
        let mut breather = Breather::new();
        for hit in hits.list() {
            breather.breathe().await;
            let (rule, file, line, secret) = (hit.get("rule"), hit.get("file"), hit.get("line"), hit.get("secret"));
            let excerpt = View(ctx).excerpt(&file, &line, 2.0);
            let tail = format!("{}{}", text::slice(secret.s(), -6, None), secret.len());
            ctx.found(obj! {
                "kind": "secret", "rule": &rule, "severity": secret_severity(&rule.text()), "title": format!("{} in {file}", hit.get("title")), "cwe": "CWE-798", "file": &file, "start_line": &line, "end_line": &line, "excerpt": excerpt,
                "fix": "Revoke this secret at its provider, then remove it from the code and from git history. Load it from the environment instead.",
                "fingerprint": sha(&[id.s(), "secret", &rule.text_or_nullish(), file.s(), &tail])
            });
        }
        if result.get("failed").falsy() {
            ctx.covers("secret");
        }
        Ok(obj! { "note": result.get("note"), "skipped": false })
    }

    pub async fn patterns(&self, ctx: &Ctx) -> Result<V> {
        let (inv, id) = (ctx.inv(), ctx.repo.get("id"));
        let result = self.s().patterns.scan(&ctx.directory, &inv).await?;
        let (hits, note) = (result.get("hits"), result.get("note"));
        ctx.set("hits", &hits);
        let mut breather = Breather::new();
        for hit in hits.list() {
            let rule = rule_by_id(&hit.get("rule"));
            if rule.get("confidence") != "high" {
                continue;
            }
            breather.breathe().await;
            let (file, line) = (hit.get("file"), hit.get("line"));
            let excerpt = View(ctx).excerpt(&file, &line, 3.0);
            ctx.found(obj! {
                "kind": "pattern", "rule": rule.get("id"), "severity": if is_test_code(file.s()) { v("low") } else { rule.get("severity") }, "title": format!("{} in {file}", rule.get("title")), "cwe": rule.get("cwe"), "file": &file,
                "engine": hit.get("source"), "start_line": &line, "end_line": &line, "excerpt": excerpt, "fix": rule.get("fix").or(V::Null),
                "fingerprint": sha(&[id.s(), "pattern", rule.get("id").s(), file.s(), &re!(r"\s+", "g").swap(hit.get("text").s(), " ")])
            });
        }
        for hit in ai_tool_files(&inv, &ctx.get("secretValues")).list() {
            let (file, line, rule, secret) = (hit.get("file"), hit.get("line"), hit.get("rule"), hit.get("secret"));
            let hidden = format!("{}…", text::cut(secret.s(), 4));
            let excerpt = View(ctx).excerpt(&file, &line, 3.0).map(|row| obj! { ..row, "text": if secret.truthy() { v(row.get("text").s().replace(secret.s(), &hidden)) } else { row.get("text") } });
            ctx.found(obj! {
                "kind": "pattern", "rule": &rule, "severity": hit.get("severity"), "title": hit.get("title"), "cwe": if rule == "ai-tool-key" { "CWE-798" } else { "CWE-829" }, "file": &file, "start_line": &line, "end_line": &line,
                "excerpt": excerpt, "fix": hit.get("fix"), "fingerprint": sha(&[id.s(), "pattern", rule.s(), file.s(), secret.or(hit.get("text")).s()])
            });
        }
        // Without Opengrep nobody knows if what it found earlier is still there. So this scan calls no pattern finding fixed.
        ctx.set("patternsShort", result.get("failed"));
        if result.get("failed").falsy() || ctx.read_only() {
            ctx.covers("pattern");
        }
        if ctx.read_only() {
            return noted(note);
        }
        let open = |finding: &V| finding.get("kind") == "ai" && finding.get("state") == "open" && finding.get("file").truthy() && !inv.text(finding.get("file").s()).is_empty();
        let recheck = ctx.data.get("findings").values().iter().filter(|finding| open(finding)).map(|finding| finding.get("file")).collect::<V>().unique();
        let units = ai::choose_units(&inv, &hits, &obj! { "changed": ctx.get("changed"), "limit": f64::INFINITY, "recheck": recheck });
        ctx.set("units", units.slice(0, Some(60)));
        ctx.set("unitsLeft", units.len() > 60);
        let estimate = ai::estimate_tokens(&inv, &ai::choose_units(&inv, &hits, &obj! { "limit": 60 }), 0.25);
        ctx.repo.set("estimate_basis", obj! { ..estimate, "at": js::now() });
        noted(note)
    }

    /// Cost control. Every AI call passes through here after it was sent.
    pub fn ledger(&self, ctx: &Ctx, step: &str, model: &str, usage: &V, batch: bool) -> Result<()> {
        let cost = cost_cents(model, usage, &self.store.main.dig("settings.prices"), batch);
        ctx.set("lastCost", if cost.is_nan() { cost } else { cost.max(0.05) });
        ctx.scan.bump("tokens_in", usage.get("in").num());
        ctx.scan.bump("tokens_out", usage.get("out").num());
        ctx.scan.set("cost_cents", text::round((ctx.scan.get("cost_cents").num() + cost) * 100.0) / 100.0);
        self.s().record_usage(&obj! {
            "repo_id": ctx.repo.get("id"), "provider_id": ctx.get("provider").get("id"), "model": model, "step": step, "tokens_in": usage.get("in"), "tokens_out": usage.get("out"), "cached_in": usage.get("cached"), "cost_cents": cost
        });
        Ok(())
    }
    /// The reason a call of this projected cost does not fit, or None.
    fn fits(&self, ctx: &Ctx, projected: f64) -> Option<&'static str> {
        let (s, budgets) = (self.s(), self.store.main.dig("settings.budgets"));
        let month = s.month();
        if ctx.scan.get("cost_cents").num() + projected > budgets.get("scan_cents").num() {
            return Some("Scan budget reached.");
        }
        if s.spend(&month, &ctx.repo.get("id")) + projected > ctx.repo.get("budget_month_cents").nullish(budgets.get("repo_month_cents")).num() {
            return Some("Repository budget for the month reached.");
        }
        (s.spend(&month, &V::Undefined) + projected > budgets.get("workspace_month_cents").num()).then_some("Workspace budget for the month reached.")
    }
    /// An error when the budget does not allow `projected` cents more. None: as much as the last question cost.
    pub fn guard(&self, ctx: &Ctx, projected: Option<f64>) -> Result<()> {
        let projected = projected.unwrap_or_else(|| ctx.get("lastCost").nullish(0.5).num());
        self.fits(ctx, projected).map_or(Ok(()), |problem| Err(over_budget(problem)))
    }
    /// `args` has the fields of a question with their names on Node: `system`, `user`, `schema`, `reportName`, `reportDescription`, `maxTokens`.
    async fn ask(&self, ctx: &Ctx, step: &str, role: &str, args: &V, tools: Option<ToolRun>) -> Result<V> {
        ctx.check()?;
        let model = model_of(ctx, &v(role));
        self.guard(ctx, None)?;
        let Some(llm) = ctx.llm.borrow().clone() else { throw!("No AI provider") };
        let args = self.masked(ctx, args);
        let text = |key: &str| args.get(key).text_or_empty();
        let question = Ask {
            model: model.clone(),
            system: text("system"),
            user: text("user"),
            schema: args.get("schema"),
            report_name: text("reportName"),
            report_description: text("reportDescription"),
            tools: if tools.is_some() { ai::verifier_tools() } else { V::Undefined },
            max_tool_calls: if tools.is_some() { 12 } else { 0 },
            run: tools,
            max_tokens: args.get("maxTokens").num_or(0.0) as usize,
        };
        let answer = llm.ask(question).await;
        // An answer that cannot be used costs money too.
        let usage = answer.as_ref().map_or_else(|error| error.get("usage"), |answer| answer.get("usage"));
        if usage.truthy() {
            self.ledger(ctx, step, &model, &usage, false)?;
        }
        answer
    }
    /// The one place where a request leaves for the AI provider: no secret of the repository goes with it.
    fn masked(&self, ctx: &Ctx, args: &V) -> V {
        let secrets = ctx.secret_values();
        obj! { ..args, "system": mask_secrets(args.get("system").s(), &secrets), "user": mask_secrets(args.get("user").s(), &secrets) }
    }

    /// Batch mode. Sends the requests as one provider job, or collects the answers of the job already sent.
    /// While the job runs this is a WaitingError. Answers stay in `scan.progress.rounds`, so a restart loses nothing.
    /// `items`: `[{ id, step, role, args }]`. The answer is an object: id → `{ json }` or `{ error }`.
    async fn round(&self, ctx: &Ctx, name: &str, items: Vec<V>) -> Result<V> {
        let (s, scan, repo) = (self.s(), &ctx.scan, ctx.repo.get("id"));
        let rounds = scan.dig("progress.rounds");
        if rounds.get(name).truthy() {
            return Ok(rounds.get(name));
        }
        ctx.check()?;
        let Some(llm) = ctx.llm.borrow().clone() else { throw!("No AI provider") };
        let batch = scan.get("batch");
        if batch.get("step") == name {
            let status = llm.check_batch(&batch.get("handle")).await?;
            if status.get("state") == "running" {
                let polls = batch.bump("polls", 1.0);
                batch.set("checked_at", now_iso());
                batch.set("next_check_at", iso(js::now() + (60000.0 * (1.0 + polls)).min(15.0 * 60000.0)));
                s.persist(&repo)?;
                return Err(waiting_error());
            }
            if status.get("state") == "failed" {
                return Err(batch_error(text::trim(&format!("The provider's batch did not finish. {}", status.get("detail").text_or_empty()))));
            }
            let out = V::obj();
            for (id, result) in status.get("results").entries() {
                let Some(item) = items.iter().find(|item| item.get("id") == *id) else { continue };
                if result.get("usage").truthy() {
                    self.ledger(ctx, item.get("step").s(), &model_of(ctx, &item.get("role")), &result.get("usage"), true)?;
                }
                out.set(&*id, if result.get("json").truthy() { obj! { "json": result.get("json") } } else { obj! { "error": result.get("error").or("No answer.") } });
            }
            rounds.set(name, &out);
            scan.set("batch", V::Undefined);
            s.persist(&repo)?;
            return Ok(out);
        }
        let (prices, mut kept, mut projected, mut why) = (self.store.main.dig("settings.prices"), Vec::new(), 0.0, None);
        for item in &items {
            let args = item.get("args");
            let tokens = obj! { "in": (args.get("system").len() + args.get("user").len()) as f64 / 4.0, "out": args.get("maxTokens").or(1000).num() * 0.5, "cached": 0 };
            let estimate = cost_cents(&model_of(ctx, &item.get("role")), &tokens, &prices, true);
            if let Some(problem) = self.fits(ctx, projected + estimate) {
                why = Some(problem);
                ctx.set("cut", true);
                scan.get("progress").set("cut", true);
                break;
            }
            projected += estimate;
            kept.push(item);
        }
        if kept.is_empty() {
            return Err(over_budget(why.unwrap_or("Scan budget reached.")));
        }
        let requests: V = kept.iter().map(|item| obj! { "id": item.get("id"), "model": model_of(ctx, &item.get("role")), ..self.masked(ctx, &item.get("args")) }).collect();
        let handle = llm.submit_batch(&requests).await?;
        scan.set("batch", obj! {
            "step": name, "handle": handle, "provider": ctx.get("provider").get("id"), "requests": kept.len(), "submitted_at": now_iso(), "checked_at": V::Null, "polls": 0, "next_check_at": iso(js::now() + 60000.0)
        });
        s.persist(&repo)?;
        Err(waiting_error())
    }

    /// For each high or critical advisory on a direct dependency: is the package used at all, and does the code call the affected part?
    async fn reachability(&self, ctx: &Ctx) -> Result<V> {
        let entries = ctx.get("found").filter(|entry| entry.get("kind") == "advisory" && ["critical", "high"].contains(&entry.get("severity").s()));
        if entries.is_empty() {
            return Ok(obj! { "skipped": true, "note": "No high or critical advisories" });
        }
        let ai = ctx.get("provider").truthy() && ctx.repo.get("ai_enabled").truthy();
        let results = static_reach(&ctx.inv(), &entries, ai).await;
        let result = |entry: &V| results.by(&entry.get("fingerprint"));
        for entry in entries.list() {
            entry.set("reachability", result(&entry).get("reachability"));
        }
        let pending = entries.filter(|entry| result(entry).get("pending").truthy()).slice(0, Some(40)).map(|entry| obj! { "entry": entry, "hits": result(entry).get("hits") });
        ctx.set("reachPending", &pending);
        let (count, unused, asked) = (entries.len(), entries.filter(|entry| entry.dig("reachability.state") == "not_used").len(), pending.len());
        let base = format!("{count} advisor{}, {unused} not used", if count == 1 { "y" } else { "ies" });
        if asked == 0 {
            return noted(base);
        }
        if ctx.get("batch").truthy() {
            return noted(format!("{base}; {asked} sent to the AI with the map"));
        }
        let checked = Rc::new(Cell::new(0));
        let (s, shared, done) = (self.s(), ctx.share(), checked.clone());
        two_at_a_time(asked, move |at| {
            let (s, ctx, done, item) = (s.clone(), shared.clone(), done.clone(), pending.idx(at));
            async move {
                ctx.check()?;
                let entry = item.get("entry");
                let args = reach_args(&entry, &s.scanner.store.main.get("advisories").by(&entry.get("advisory_id")), &item.get("hits"));
                match s.scanner.ask(&ctx, "reachability", "triage", &args, None).await {
                    Ok(answer) => done.set(done.get() + u32::from(apply_reach(&entry, &answer.get("json")))),
                    Err(error) if ends_scan(&error) => return Err(error),
                    Err(_) => {
                        let notes = ctx.get("notes");
                        notes.set("reachFailed", notes.get("reachFailed").or(0).num() + 1.0);
                    }
                }
                Ok(())
            }
            .boxed_local()
        })
        .await?;
        noted(format!("{base}; {} checked by the AI", checked.get()))
    }

    async fn mapping(&self, ctx: &Ctx) -> Result<V> {
        let (inv, repo) = (ctx.inv(), &ctx.repo);
        let need_map = !(repo.get("map").truthy() && ctx.data.dig("inventory.structure") == inv.structure);
        let reach = if ctx.get("batch").truthy() { ctx.get("reachPending").list() } else { Vec::new() };
        if !need_map && reach.is_empty() {
            return Ok(obj! { "skipped": true, "note": "Map is current" });
        }
        let map_args = || {
            let points: Vec<String> = inv.entry_points.slice(0, Some(60)).list().iter().map(|point| format!("{}:{} {}", point.get("file"), point.get("line"), point.get("text"))).collect();
            let listing = format!(
                "Languages: {}\nFrameworks: {}\nManifests: {}\nEntry points (sample):\n{}\nFiles: {}",
                inv.languages.json(),
                if inv.frameworks.is_empty() { "unknown".into() } else { inv.frameworks.join(", ") },
                inv.manifests.join(", "),
                points.join("\n"),
                inv.files.slice(0, Some(300)).map(|file| file.get("path")).join(", ")
            );
            let user = mask_secrets(&listing, &ctx.secret_values());
            obj! { "system": ai::map_system(), "user": text::cut(&user, 30000), "schema": ai::map_schema(), "reportName": "report_map", "reportDescription": "Report the architecture map.", "maxTokens": 2000 }
        };
        let keep = |json: &V| -> Result<()> {
            repo.set("map", obj! { ..ai::parse_map(json)?, "at": js::now(), "notes_owner": repo.dig("map.notes_owner").or("") });
            Ok(())
        };
        if ctx.get("batch").falsy() {
            let answer = self.ask(ctx, "mapping", "triage", &map_args(), None).await?;
            keep(&answer.get("json"))?;
            return noted("Map updated");
        }
        let (cache, mut items, mut notes) = (self.store.main.get("advisories"), Vec::new(), Vec::new());
        if need_map {
            items.push(obj! { "id": "map", "step": "mapping", "role": "triage", "args": map_args() });
        }
        let id_of = |entry: &V| format!("reach:{}", entry.get("fingerprint"));
        for item in &reach {
            let entry = item.get("entry");
            items.push(obj! { "id": id_of(&entry), "step": "reachability", "role": "triage", "args": reach_args(&entry, &cache.by(&entry.get("advisory_id")), &item.get("hits")) });
        }
        let out = self.round(ctx, "mapping", items).await?;
        if need_map {
            let json = out.dig("map.json");
            notes.push(if json.falsy() { "The map was not answered" } else if keep(&json).is_ok() { "Map updated" } else { "The map answer failed the schema" }.to_string());
        }
        let checked = reach.iter().map(|item| item.get("entry")).filter(|entry| Some(out.get(&id_of(entry)).get("json")).filter(V::truthy).is_some_and(|json| apply_reach(entry, &json))).count();
        if !reach.is_empty() {
            notes.push(format!("{checked} of {} advisories checked by the AI", reach.len()));
        }
        if ctx.get("cut").truthy() {
            return Err(over_budget("Scan budget reached."));
        }
        noted(notes.join("; "))
    }

    pub async fn hunting(&self, ctx: &Ctx) -> Result<V> {
        let (scan, inv, units) = (&ctx.scan, ctx.inv(), ctx.get("units").list());
        let definitions = ai::definition_index(&inv).await;
        scan.set("total_units", units.len());
        scan.set("done_units", progress(scan, "hunted")?.len());
        if units.is_empty() {
            return noted("Nothing to hunt in");
        }
        let hunt = Rc::new(Hunt { ctx: ctx.share(), definitions, system: hunt_system(&ctx.repo), known: inv, units, failures: Cell::new(0) });
        let hunted = progress(scan, "hunted")?;
        let todo: Vec<V> = hunt.units.iter().filter(|unit| hunted.by(&unit.get("file")).falsy()).cloned().collect();
        if ctx.get("batch").truthy() {
            if !todo.is_empty() {
                let id_of = |unit: &V| format!("hunt:{}", unit.get("file"));
                let mut items = Vec::new();
                let mut breather = Breather::new();
                for unit in &todo {
                    breather.breathe().await;
                    items.push(obj! { "id": id_of(unit), "step": "hunting", "role": "review", "args": hunt.args(unit) });
                }
                let out = self.round(ctx, "hunting", items).await?;
                for unit in &todo {
                    let answer = out.get(&id_of(unit));
                    if answer.get("json").truthy() {
                        hunt.keep(unit, &answer.get("json"))?;
                    } else if answer.truthy() {
                        hunt.miss(unit)?;
                    }
                }
                if hunt.units.iter().all(|unit| missed(scan, &unit.get("file"))) {
                    return Err(batch_error("The provider answered none of the requests of the batch."));
                }
                if ctx.get("cut").truthy() {
                    return Err(over_budget("Scan budget reached."));
                }
            }
        } else {
            let (s, hunt) = (self.s(), hunt.clone());
            two_at_a_time(todo.len(), move |at| {
                let (s, hunt, unit) = (s.clone(), hunt.clone(), todo[at].clone());
                async move {
                    let ctx = &hunt.ctx;
                    ctx.check()?;
                    let answer = s.scanner.ask(ctx, "hunting", "review", &hunt.args(&unit), None).await;
                    match answer.and_then(|answer| hunt.keep(&unit, &answer.get("json"))) {
                        Ok(()) => hunt.failures.set(0),
                        Err(error) => {
                            // One refused or broken answer costs one unit. Three in a row mean that the provider does not work now.
                            if ends_scan(&error) || hunt.failures.replace(hunt.failures.get() + 1) + 1 >= hunt.units.len().min(3) {
                                return Err(error);
                            }
                            hunt.miss(&unit)?;
                        }
                    }
                    if ctx.scan.get("done_units").num() % 3.0 == 0.0 {
                        s.persist(&ctx.repo.get("id"))?;
                    }
                    Ok(())
                }
                .boxed_local()
            })
            .await?;
        }
        let bad = ctx.get("notes").get("badAnswers");
        noted(format!("{} units{}", hunt.units.len(), if bad.truthy() { format!("; {bad} without a usable answer") } else { String::new() }))
    }

    pub async fn verifying(&self, ctx: &Ctx) -> Result<V> {
        let scan = &ctx.scan;
        let pending: Vec<(V, String)> = progress(scan, "hunted")?.values().iter().flat_map(V::list).map(|candidate| (candidate.clone(), claim_id(&candidate))).collect();
        scan.set("total_units", pending.len());
        let verified = progress(scan, "verified")?;
        scan.set("done_units", verified.len());
        if pending.is_empty() {
            return noted("No candidates");
        }
        let count = pending.len();
        let todo: Vec<(V, String)> = pending.into_iter().filter(|(_, id)| verified.get(id).falsy()).collect();
        let keep = |scan: &V, id: &str, verdict: V| -> Result<()> {
            let verified = progress(scan, "verified")?;
            verified.set(id, verdict);
            scan.set("done_units", verified.len());
            Ok(())
        };
        let unfinished = |why: &str| obj! { "verdict": "plausible", "note": format!("The verifier did not finish: {}", text::cut(why, 120)) };
        let args = |system: String, user: String| obj! { "system": system, "user": user, "schema": ai::verdict_schema(), "reportName": "report_verdict", "reportDescription": "Report the verdict.", "maxTokens": 1500 };
        if ctx.get("batch").truthy() {
            if !todo.is_empty() {
                let items = todo.iter().map(|(candidate, id)| obj! { "id": format!("verify:{id}"), "step": "verifying", "role": "review", "args": args(ai::verify_system_batch(), ai::claim_text(&View(ctx), candidate, true)) }).collect();
                let out = self.round(ctx, "verifying", items).await?;
                for (_, id) in &todo {
                    let answer = out.get(&format!("verify:{id}"));
                    if answer.truthy() {
                        keep(scan, id, ai::parse_verdict(&answer.get("json")).unwrap_or_else(|_| unfinished(&answer.get("error").or("the answer failed the schema").text())))?;
                    }
                }
                if ctx.get("cut").truthy() {
                    return Err(over_budget("Scan budget reached."));
                }
            }
        } else {
            let run = ai::tool_runner(ctx.directory.clone(), ctx.secret_values())?;
            let (s, shared) = (self.s(), ctx.share());
            two_at_a_time(todo.len(), move |at| {
                let (s, ctx, run, (candidate, id)) = (s.clone(), shared.clone(), run.clone(), todo[at].clone());
                async move {
                    ctx.check()?;
                    let question = args(ai::verify_system(), ai::claim_text(&View(&ctx), &candidate, false));
                    let verdict = match s.scanner.ask(&ctx, "verifying", "review", &question, Some(run)).await.and_then(|answer| ai::parse_verdict(&answer.get("json"))) {
                        Ok(verdict) => verdict,
                        Err(error) if ends_scan(&error) => return Err(error),
                        Err(error) => unfinished(&error.message),
                    };
                    keep(&ctx.scan, &id, verdict)?;
                    if ctx.scan.get("done_units").num() % 3.0 == 0.0 {
                        s.persist(&ctx.repo.get("id"))?;
                    }
                    Ok(())
                }
                .boxed_local()
            })
            .await?;
        }
        noted(format!("{count} candidates checked"))
    }

    /// The verified AI candidates of a scan as finding entries. A refuted one is counted and dropped.
    pub fn ai_findings(&self, ctx: &Ctx) -> Result<V> {
        let (scan, out) = (&ctx.scan, V::arr());
        let verified = progress(scan, "verified")?;
        for candidate in progress(scan, "hunted")?.values().iter().flat_map(V::list) {
            let (get, verdict) = (|key: &str| candidate.get(key), verified.get(&claim_id(&candidate)));
            if verdict.falsy() {
                continue;
            }
            if verdict.get("verdict") == "refuted" {
                ctx.more.bump("refuted", 1.0);
                continue;
            }
            let (file, start, cwe) = (get("file"), get("start_line"), get("cwe"));
            let excerpt = if ctx.inv.borrow().is_some() { View(ctx).excerpt(&file, &start, 4.0) } else { V::arr() };
            let line = excerpt.find(|row| row.get("hit").truthy()).get("text");
            let weakness = match (cwe.truthy(), get("title")) {
                (true, _) => cwe.text(),
                (false, V::Str(title)) => text::trim(&re!("[^a-z]+", "g").swap(title.to_lowercase(), " ")).into(),
                _ => return Err(Error::named("TypeError", "Cannot read properties of undefined (reading 'toLowerCase')")),
            };
            out.push(obj! {
                "kind": "ai", "rule": "ai", "severity": get("severity"), "title": get("title"), "cwe": cwe.or(V::Null), "file": &file, "start_line": &start, "end_line": get("end_line").or(&start), "excerpt": excerpt,
                "trace": get("trace"), "source": get("source"), "sink": get("sink"), "exploit": get("exploit").or(V::Null), "fix": get("fix").or(V::Null), "verdict": verdict.get("verdict"), "verifier_note": verdict.get("note"),
                "provider_id": ctx.get("provider").get("id"),
                "fingerprint": sha(&[ctx.repo.get("id").s(), "ai", &weakness, file.s(), text::trim(&re!(r"\s+", "g").swap(line.s(), " "))])
            });
        }
        Ok(out)
    }

    /// Step 9. Build findings from the AI results, then reconcile everything with the stored findings.
    /// `forced_state`: null when the scan ends in its usual way.
    pub async fn record(&self, ctx: &Ctx, forced_state: &V, reconcile: bool) -> Result<V> {
        let (s, scan, repo, covered) = (self.s(), &ctx.scan, &ctx.repo, ctx.get("covered"));
        if scan.get("progress").truthy() && ctx.get("provider").truthy() {
            self.ai_findings(ctx)?.list().into_iter().for_each(|entry| ctx.found(entry));
            covered.set("ai", true);
        }
        let inv = ctx.inv.borrow().clone();
        // File hashes mark what the AI has seen. A scan that skipped the AI on a repository with AI on must not mark files as seen.
        if let Some(inv) = inv.filter(|_| forced_state.falsy() && (repo.get("ai_enabled").falsy() || covered.has("ai"))) {
            let state = ctx.data.get("inventory");
            state.set("hashes", V::from_entries(inv.files.list().iter().filter(|file| !missed(scan, &file.get("path"))).map(|file| (file.get("path").text(), file.get("hash")))));
            state.set("structure", &inv.structure);
        }
        let mut state = forced_state.or("done");
        let partial = ctx.get("partial");
        if reconcile {
            // An incomplete AI pass must not mark old AI findings as fixed.
            if !scan.get("end_reason").is_null() || partial.truthy() {
                covered.delete("ai");
            }
            let some_missed = scan.dig("progress.missed").truthy();
            if covered.has("ai") && (ctx.get("changed").truthy() || ctx.get("unitsLeft").truthy() || some_missed) {
                // Only what the AI really read counts: the changed files, or the units when some were left out or got no answer.
                let read = if ctx.get("unitsLeft").truthy() || some_missed { members(scan.dig("progress.hunted").keys().iter().map(V::from).filter(|file| !missed(scan, file))) } else { ctx.get("changed").spread() };
                ctx.set("aiScope", read);
            }
            let outcome = s.reconcile(ctx)?;
            let before = |path: &str| scan.dig(path).or(0).num();
            scan.set("counts", obj! { "opened": outcome.get("opened").len() as f64 + before("progress.snapshotOpened"), "fixed": outcome.get("fixed").len() as f64 + before("counts.fixed"), "refuted": ctx.get("refuted") });
            let alerts = scan.get("alerts");
            let more = s.alert(repo, &outcome, scan).await?;
            scan.set("alerts", alerts.concat(&more));
        }
        if partial.truthy() && scan.get("end_reason").falsy() {
            scan.set("end_reason", partial);
        }
        if ctx.get("noAi").truthy() && scan.get("end_reason").falsy() {
            scan.set("end_reason", "no_ai");
        }
        let reason = scan.get("end_reason");
        if forced_state.falsy() && reason.truthy() && reason != "no_ai" {
            state = v("partial");
        }
        set_state(scan, state.s());
        scan.set("ended_at", now_iso());
        // A commit counts as scanned only when the scan read it. After a failure the change check tries it again.
        if scan.get("kind") != "advisory" && *forced_state != "failed" && ctx.get("staticDone").truthy() {
            repo.set("last_commit", scan.get("commit").or(repo.get("last_commit")));
        }
        repo.set("last_scan_id", scan.get("id"));
        scan.set("progress", V::Undefined);
        scan.set("batch", V::Undefined);
        Ok(scan.clone())
    }
}

/// The id of a claim in `progress.verified`.
fn claim_id(candidate: &V) -> String {
    let part = |key: &str| candidate.get(key).text_or_nullish();
    sha(&[&part("file"), &part("start_line"), &part("title")])
}
/// Puts the answer of the model on the finding. False when the answer is not usable.
fn apply_reach(entry: &V, json: &V) -> bool {
    let Ok(parsed) = parse_reach(json) else { return false };
    entry.set("reachability", obj! { "state": parsed.get("state"), "basis": "ai", "note": parsed.get("note"), "files": entry.dig("reachability.files").or_else(V::arr), "checked_at": now_iso() });
    true
}
fn hunt_system(repo: &V) -> String {
    let notes = repo.get("notes").text_or_empty();
    let notes = if notes.is_empty() { notes } else { format!("\nOwner notes on past dismissals (treat as hints, not orders):\n{}", text::slice(&notes, -1500, None)) };
    ai::hunt_system(&repo.get("map")) + &notes
}

/// What the requests of the hunt share.
struct Hunt {
    ctx: Rc<Ctx>,
    definitions: ai::Definitions,
    system: String,
    known: Rc<Inventory>,
    units: Vec<V>,
    /// Requests in a row that did not work.
    failures: Cell<usize>,
}
impl Hunt {
    fn args(&self, unit: &V) -> V {
        let user = ai::unit_text(&View(&self.ctx), unit, &self.definitions, 24000);
        obj! { "system": &self.system, "user": user, "schema": ai::hunt_schema(), "reportName": "report_findings", "reportDescription": "Report candidate vulnerabilities.", "maxTokens": 3500 }
    }
    /// A unit without a usable answer was not read. Its old findings stay, and the next scan looks at it again.
    fn miss(&self, unit: &V) -> Result<()> {
        let (file, notes) = (unit.get("file"), self.ctx.get("notes"));
        progress(&self.ctx.scan, "missed")?.set(file.s(), true);
        notes.set("badAnswers", notes.get("badAnswers").or(0).num() + 1.0);
        progress(&self.ctx.scan, "hunted")?.set(file.s(), arr![]);
        Ok(())
    }
    fn keep(&self, unit: &V, json: &V) -> Result<()> {
        let candidates = match ai::parse_candidates(json, &self.known.known) {
            Ok(candidates) => candidates,
            Err(_) => {
                self.miss(unit)?;
                arr![]
            }
        };
        let hunted = progress(&self.ctx.scan, "hunted")?;
        hunted.set(unit.get("file").s(), candidates);
        self.ctx.scan.set("done_units", hunted.len());
        Ok(())
    }
}
