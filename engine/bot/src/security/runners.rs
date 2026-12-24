//! A runner is a program on a Mac or a server of the owner. It asks for work; MonitorBot never connects to it.
//! What a runner may do is in its own file. The lists here only say what it offered.
use std::rc::Weak;

use crate::{
    prelude::*,
    security::{service::SecurityService, store::SecurityStore, util::new_id},
};

/// A runner that says nothing for this long is offline, and its job is taken away.
pub const LEASE: f64 = 90_000.0;
/// Short names: of an agent, a command, a parameter.
pub(super) fn is_word(value: &V) -> bool {
    re!(r"^[a-z0-9][a-z0-9_.-]{0,60}$", "i").test(value.text())
}
/// `['a', 'b'].includes(value)`
pub(super) fn one_of(value: &V, of: &[&str]) -> bool {
    value.as_str().is_some_and(|text| of.contains(&text))
}
/// One line of text from a runner. "" for everything that is no text.
fn line(value: &V, max: usize) -> String {
    text::cut(text::trim(&re!(r"[\u0000-\u001f\u007f]", "g").swap(value.s(), " ")), max).to_string()
}
/// The same, and null when nothing is left.
fn line_or_null(value: &V, max: usize) -> V {
    v(line(value, max)).or(V::Null)
}
/// At most `max` objects from a list of a runner.
fn rows(value: &V, max: usize) -> V {
    value.list().into_iter().take(max).filter(V::is_object).collect()
}

/// `github.com/acme/api` for every way to write that address.
pub fn address(url: &V) -> String {
    let value = text::trim(&url.text_or_empty()).to_string();
    let web = re!(r"^https?:\/\/(?:[^@/]*@)?([\w.-]+)(?::\d+)?\/(.+)$", "i").exec(&value);
    let found = web.or_else(|| if value.starts_with('/') { None } else { re!(r"^(?:ssh:\/\/)?(?:[\w.-]+@)?([\w.-]+\.[a-z]{2,})(?::\d+)?[:/](.+)$", "i").exec(&value) });
    let short = found.map_or(value, |found| format!("{}/{}", found.s(1), found.s(2)));
    re!(r"\.git$").swap(re!(r"\/+$").swap(short, ""), "").to_lowercase()
}
/// `new URL(target).hostname`
fn host_name(target: &V) -> String {
    url::Url::parse(&target.text()).ok().and_then(|url| url.host_str().map(Into::into)).unwrap_or_default()
}

/// One held request for work.
struct Waiter {
    runner: V,
    job: RefCell<V>,
    signal: Option<Signal>,
    end: Signal,
}

pub struct Runners {
    service: Weak<SecurityService>,
    store: Rc<SecurityStore>,
    waiting: RefCell<Vec<Rc<Waiter>>>,
}
impl Runners {
    pub fn new(service: &Weak<SecurityService>, store: Rc<SecurityStore>) -> Result<Runners> {
        Ok(Runners { service: service.clone(), store, waiting: RefCell::default() })
    }
    fn s(&self) -> Rc<SecurityService> {
        self.service.upgrade().expect("the service lives as long as its parts")
    }
    pub fn data(&self) -> V {
        self.store.main.get("runners")
    }
    pub fn jobs(&self) -> V {
        self.store.main.get("jobs")
    }
    pub fn count(&self) -> usize {
        self.data().len()
    }
    pub fn online(&self, runner: &V) -> bool {
        runner.get("last_seen_at").truthy() && js::now() - date::time_of(&runner.get("last_seen_at")) < LEASE
    }

    pub fn summary(&self, runner: &V) -> V {
        let job = self.jobs().values().into_iter().find(|entry| entry.get("runner_id") == runner.get("id") && entry.get("state") == "running");
        obj! { ..runner.without(&["token"]), "online": self.online(runner), "job": job.map(|job| obj! { "id": job.get("id"), "title": job.get("title") }) }
    }
    pub fn list(&self) -> V {
        obj! { "runners": self.data().values().iter().map(|runner| self.summary(runner)).collect::<V>() }
    }
    pub fn find(&self, id: &V) -> Result<V> {
        let runner = self.data().by(id);
        need!(runner.truthy(), "Runner not found.", 404);
        Ok(runner)
    }

    pub fn create(&self, input: &V, principal: &V) -> Result<V> {
        let s = self.s();
        s.assert_writable()?;
        let name = line(&input.get("name"), 60);
        need!(!name.is_empty(), "Name the runner, for example \"Studio Mac\".");
        need!(self.count() < 50, "There are 50 runners already.");
        let token = format!("csr_{}", crypto::random_hex(32));
        let runner = obj! {
            "id": new_id("run"), "name": &name, "token": crypto::sha256_hex(&token), "last_seen_at": V::Null, "paused": false, "platform": V::Null, "host": V::Null, "version": V::Null,
            "agents": arr![], "repos": arr![], "commands": arr![], "servers": arr![], "live_tests": arr![], "sandbox": V::Null, "created_at": now_iso()
        };
        self.data().set(runner.get("id").s(), &runner);
        s.begin_learning();
        s.log("runner added", &v(name), principal, &V::Undefined);
        self.store.save()?;
        Ok(obj! { "runner": self.summary(&runner), "token": token })
    }
    pub fn update(&self, id: &V, input: &V, principal: &V) -> Result<V> {
        let (s, runner) = (self.s(), self.find(id)?);
        if input.has("name") {
            let name = line(&input.get("name"), 60);
            need!(!name.is_empty(), "Name the runner.");
            runner.set("name", name);
        }
        if input.has("paused") {
            need!(input.get("paused").is_bool(), "paused must be true or false.");
            runner.set("paused", input.get("paused"));
        }
        s.log(if runner.get("paused").truthy() { "runner paused" } else { "runner changed" }, &runner.get("name"), principal, &V::Undefined);
        self.store.save()?;
        if runner.get("paused").falsy() {
            s.responses.unblock()?;
        }
        Ok(self.summary(&runner))
    }
    pub fn remove(&self, id: &V, principal: &V) -> Result<V> {
        let (s, runner) = (self.s(), self.find(id)?);
        self.data().delete(&id.text());
        for job in self.jobs().values() {
            if job.get("runner_id") == *id && job.get("state") == "running" {
                s.responses.finish(&job, &v("failed"), &obj! { "summary": "The runner was removed." })?;
            }
        }
        s.log("runner removed", &runner.get("name"), principal, &V::Undefined);
        self.store.save()?;
        Ok(obj! { "deleted": true })
    }
    /// The runner, or null.
    pub fn authenticate(&self, authorization: &str) -> V {
        let Some(found) = re!("^Bearer (csr_[0-9a-f]{64})$").exec(authorization) else { return V::Null };
        let digest = crypto::sha256_hex(found.s(1));
        self.data().values().into_iter().find(|runner| crypto::same(runner.get("token").s(), &digest)).unwrap_or(V::Null)
    }

    // ---------- what the runner says ----------
    pub fn hello(&self, runner: &V, input: &V) -> Result<V> {
        let (s, first) = (self.s(), !self.online(runner));
        for (field, max) in [("platform", 20), ("host", 120), ("version", 30), ("sandbox", 30)] {
            runner.set(field, line_or_null(&input.get(field), max));
        }
        let agent = |item: &V| {
            let (id, get) = (item.get("id"), |field: &str| item.get(field));
            obj! { "id": &id, "name": v(line(&get("name"), 60)).or(&id), "version": line_or_null(&get("version"), 40), "model": line_or_null(&get("model"), 120), "local": get("local") == true }
        };
        runner.set("agents", rows(&input.get("agents"), 20).filter(|item| is_word(&item.get("id"))).map(agent));
        let repo = |item: &V| {
            let checks: V = item.get("checks").list().iter().take(20).map(|value| line(value, 60)).collect();
            obj! { "name": line(&item.get("name"), 100), "address": address(&v(line(&item.get("address"), 400))), "deliver": item.get("deliver").list().into_iter().filter(|way| one_of(way, &["patch", "pr", "push"])).collect::<V>(), "checks": checks }
        };
        runner.set("repos", rows(&input.get("repos"), 200).map(repo).filter(|item| item.get("name").truthy()));
        let command = |item: &V| {
            let (name, phase) = (item.get("name"), item.get("phase"));
            obj! {
                "name": &name, "title": v(line(&item.get("title"), 120)).or(&name), "phase": if one_of(&phase, &["contain", "fix", "ship", "undo"]) { phase } else { v("fix") },
                "params": item.get("params").list().into_iter().filter(is_word).take(10).collect::<V>(), "undo": item.get("undo") == true, "server": line_or_null(&item.get("server"), 60)
            }
        };
        runner.set("commands", rows(&input.get("commands"), 100).filter(|item| is_word(&item.get("name"))).map(command));
        runner.set("servers", input.get("servers").list().iter().take(200).map(|value| v(line(value, 60))).filter(is_word).collect::<V>());
        runner.set("live_tests", input.get("live_tests").list().iter().take(100).map(|value| line(value, 253).to_lowercase()).filter(|value| !value.is_empty()).collect::<V>());
        self.seen(runner);
        if first {
            s.log("runner connected", &runner.get("name"), &obj! { "id": runner.get("name") }, &V::Undefined);
        }
        s.responses.unblock()?;
        self.store.save()?;
        Ok(obj! { "runner": obj! { "id": runner.get("id"), "name": runner.get("name") }, "paused": runner.get("paused") })
    }
    fn seen(&self, runner: &V) {
        runner.set("last_seen_at", now_iso());
    }

    /// Can this runner do the job? Answers "" or the reason in plain words.
    pub fn why(&self, runner: &V, job: &V) -> V {
        self.reason(runner, job).into()
    }
    fn reason(&self, runner: &V, job: &V) -> String {
        let (name, kind, agent, want, server) = (runner.get("name"), job.get("kind"), job.get("agent"), job.get("want_runner"), job.get("server"));
        if runner.get("paused").truthy() {
            return format!("{name} is paused.");
        }
        if want.truthy() && want != "any" && want != runner.get("id") {
            return "The step names another runner.".into();
        }
        let agent_ok = agent.falsy() || if agent == "any" { !runner.get("agents").is_empty() } else { runner.get("agents").some(|item| item.get("id") == agent) };
        if kind == "command" || kind == "undo" && job.get("command").truthy() {
            let offers = |item: &V| item.get("name") == job.get("command") && (server.falsy() || item.get("server").falsy() || item.get("server") == server);
            return if runner.get("commands").some(offers) {
                String::new()
            } else {
                format!("No runner offers the command \"{}\"{}. Add it to a runner file.", job.get("command"), if server.truthy() { format!(" for {server}") } else { String::new() })
            };
        }
        if kind == "open" {
            return if runner.get("platform") != "darwin" {
                "Opening an agent needs a runner on a Mac.".into()
            } else if agent_ok {
                String::new()
            } else {
                format!("{agent} is not installed on {name}.")
            };
        }
        if kind == "pentest" && job.dig("test.level") == "live" {
            let hosts: Vec<String> = job.dig("test.targets").list().iter().map(host_name).collect();
            return if !hosts.iter().all(|host| runner.get("live_tests").includes(host)) {
                format!("The runner file has no permission for live tests of {}.", hosts.join(", "))
            } else if agent_ok {
                String::new()
            } else {
                "The runner has no agent.".into()
            };
        }
        let repo = runner.get("repos").find(|item| item.get("address") == job.dig("repo.address"));
        if repo.falsy() {
            return format!("No runner has {}. Add it to a runner file.", job.dig("repo.name").or("this repository"));
        }
        if job.get("deliver").truthy() && !repo.get("deliver").includes(job.get("deliver")) {
            return format!("The runner file does not allow \"{}\" for {}.", job.get("deliver"), job.dig("repo.name"));
        }
        if !agent_ok && kind != "update" && kind != "undo" {
            return if agent == "any" { "The runner has no agent. Install opencode, Claude Code or Codex.".into() } else { format!("{agent} is not installed on {name}.") };
        }
        String::new()
    }
    /// The reason that nobody can take a job, or "". Offline runners count: the job waits for them.
    pub fn blocked(&self, job: &V) -> V {
        let runners = self.data().values();
        if runners.is_empty() {
            return "There is no runner yet. Add one under Setup.".into();
        }
        let reasons: Vec<String> = runners.iter().map(|runner| self.reason(runner, job)).collect();
        if reasons.iter().any(String::is_empty) {
            return "".into();
        }
        reasons.iter().find(|reason| !reason.contains("another runner")).unwrap_or(&reasons[0]).into()
    }

    // ---------- jobs ----------
    pub fn add(&self, job: &V) -> V {
        let full = obj! { "id": new_id("job"), "state": "queued", "attempts": 0, "created_at": now_iso(), "minutes": 30, "want_runner": "any", ..job };
        self.jobs().set(full.get("id").s(), &full);
        self.wake();
        full
    }
    /// Every held request looks for work at once. A job is taken before this answers.
    pub fn wake(&self) {
        let waiting = self.waiting.borrow().clone();
        for waiter in waiting {
            if let Err(error) = self.look(&waiter) {
                log_error!("A runner could not take a job: {error}");
            }
        }
    }
    fn look(&self, waiter: &Rc<Waiter>) -> Result<()> {
        if waiter.job.borrow().truthy() {
            return Ok(());
        }
        // A caller that left gets no work.
        let job = if waiter.signal.as_ref().is_some_and(Signal::aborted) { V::Null } else { self.take(&waiter.runner)? };
        let found = job.truthy();
        waiter.job.replace(job);
        if found {
            self.leave(waiter);
        }
        Ok(())
    }
    /// Ends a held request.
    fn leave(&self, waiter: &Rc<Waiter>) {
        self.waiting.borrow_mut().retain(|other| !Rc::ptr_eq(other, waiter));
        waiter.end.abort();
    }
    /// Shutdown answers every held request.
    pub fn stop(&self) {
        let waiting = self.waiting.borrow().clone();
        waiting.iter().for_each(|waiter| self.leave(waiter));
    }
    pub fn take(&self, runner: &V) -> Result<V> {
        let s = self.s();
        self.expire()?;
        // It can be removed while it waits.
        if runner.get("paused").truthy() || self.store.main.get("runners").by(&runner.get("id")).falsy() {
            return Ok(V::Null);
        }
        // A stopped plan starts nothing new. It may still take back what is in place.
        let stopped = s.plan_state() == "stopped";
        // One long job and one short job run side by side, so an agent at work never holds up a containment command or an undo.
        let short = |job: &V| one_of(&job.get("kind"), &["command", "undo", "open"]);
        let busy: Vec<bool> = self.jobs().values().iter().filter(|job| job.get("runner_id") == runner.get("id") && job.get("state") == "running").map(short).collect();
        if busy.contains(&true) && busy.contains(&false) {
            return Ok(V::Null);
        }
        let rank = |job: &V| match job.get("kind").s() {
            "command" | "undo" => 0,
            "pentest" => 2,
            _ => 1,
        };
        let fits = |job: &V| job.get("state") == "queued" && (!stopped || job.get("undoing").truthy()) && !busy.contains(&short(job)) && self.reason(runner, job).is_empty();
        let mut queue: Vec<V> = self.jobs().values().into_iter().filter(fits).collect();
        queue.sort_by(|a, b| rank(a).cmp(&rank(b)).then_with(|| a.get("created_at").s().cmp(b.get("created_at").s())));
        let Some(job) = queue.into_iter().next() else { return Ok(V::Null) };
        job.assign(&obj! { "state": "running", "runner_id": runner.get("id"), "attempts": job.get("attempts").num() + 1.0, "started_at": now_iso(), "lease_until": js::now() + LEASE });
        s.responses.started(&job, runner);
        self.store.save()?;
        let shown = obj! { "id": job.get("id"), "kind": job.get("kind"), "title": job.get("title"), "minutes": job.get("minutes") };
        for field in ["repo", "agent", "deliver", "task", "message", "packages", "command", "params", "undo_minutes", "revert", "of", "test", "server", "recent"] {
            shown.set(field, job.get(field).or_null());
        }
        Ok(shown)
    }
    /// `wait` in seconds, 55 at most. It ends early when a job arrives, when the caller leaves and when the program stops.
    pub async fn next(&self, runner: &V, wait: f64, signal: Option<&Signal>) -> Result<V> {
        self.seen(runner);
        let answer = |job: V| obj! { "job": job, "paused": runner.get("paused") };
        let job = self.take(runner)?;
        if job.truthy() || !(wait > 0.0) {
            return Ok(answer(job));
        }
        let waiter = Rc::new(Waiter { runner: runner.clone(), job: RefCell::new(V::Null), signal: signal.cloned(), end: Signal::new() });
        self.waiting.borrow_mut().push(waiter.clone());
        // Also when the server drops this request, or the next job would go to nobody.
        let _left = OnDrop(|| self.leave(&waiter));
        if !self.s().stopping.get() && !signal.is_some_and(Signal::aborted) {
            let gone = async {
                match signal {
                    Some(signal) => signal.wait().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = waiter.end.wait() => {}
                () = gone => {}
                () = js::sleep(wait.min(55.0) * 1000.0) => {}
            }
        }
        self.seen(runner);
        let job = waiter.job.borrow().clone();
        Ok(answer(job))
    }
    pub fn report(&self, runner: &V, id: &V, input: &V) -> Result<V> {
        let (s, job, state) = (self.s(), self.jobs().by(id), input.get("state"));
        self.seen(runner);
        // A job that was taken away, stopped or deleted: tell the runner to stop.
        if job.falsy() || job.get("runner_id") != runner.get("id") || job.get("state") != "running" {
            return Ok(obj! { "cancel": true });
        }
        need!(one_of(&state, &["running", "done", "failed"]), "state must be running, done or failed.");
        if state == "running" {
            job.set("lease_until", js::now() + LEASE);
            s.responses.progress(&job, input);
        } else {
            s.responses.finish(&job, &state, input)?;
        }
        self.store.save()?;
        Ok(obj! { "cancel": false })
    }
    /// The runner ended a timed command by itself, at its time, also when MonitorBot was away.
    pub fn undone(&self, runner: &V, input: &V) -> Result<V> {
        self.seen(runner);
        let job = self.jobs().by(&input.get("of"));
        if job.truthy() && job.get("runner_id") == runner.get("id") && job.get("kind") == "command" {
            self.s().responses.timed_out(&job, runner, input)?;
            self.store.save()?;
        }
        Ok(obj! { "ok": true })
    }
    /// A silent runner loses its job. Work in a fresh copy can start again; a command never runs twice.
    pub fn expire(&self) -> Result<()> {
        let (s, now, jobs) = (self.s(), js::now(), self.jobs());
        for job in jobs.values() {
            let state = job.get("state");
            if state == "running" && job.get("lease_until").num() < now {
                if one_of(&job.get("kind"), &["agent", "update", "pentest"]) && job.get("attempts").num() < 2.0 {
                    job.assign(&obj! { "state": "queued", "runner_id": V::Null });
                    s.responses.requeued(&job);
                } else {
                    s.responses.finish(&job, &v("failed"), &obj! { "summary": "The runner went silent. It is not known if this finished." })?;
                }
            } else if one_of(&state, &["done", "failed", "stopped"]) && now - date::time_of(&job.get("ended_at")) > 7.0 * 86_400_000.0 {
                jobs.delete(job.get("id").s());
            }
        }
        Ok(())
    }
}
