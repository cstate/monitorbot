//! What cState does by itself when it finds a problem: rules choose the steps, people answer what needs a person, runners and
//! connections do the work, and every step that can be taken back has an undo.
//!
//! What may run without a question: nothing in the modes "learning" and "ask", except a page. In "auto" every step that does not say "ask".
//! What a person started or approved goes on in every mode.
use std::{collections::HashSet, rc::Weak};

use crate::{
    prelude::*,
    security::{
        connections::{SHIELDS, read},
        runners::{address, is_word, one_of},
        secrets::mask_secrets,
        service::SecurityService,
        store::SecurityStore,
        tasks::{fix_task, look_task, repair_task},
        util::{new_id, severity_rank},
    },
};

const MINUTE: f64 = 60_000.0;
const DAY: f64 = 86_400_000.0;
const SIGNALS: [&str; 7] = ["package", "server", "surface", "finding", "secret", "supplier", "update"];
const PHASES: [&str; 5] = ["contain", "fix", "ship", "tell", "undo"];
const ACTIONS: [&str; 8] = ["agent", "update", "command", "open", "cloud_agent", "shield", "webhook", "page"];

/// Whether a response has ended.
fn ended(response: &V) -> bool {
    one_of(&response.get("state"), &["done", "failed", "stopped", "undone"])
}
/// Whether a step needs no more work.
fn settled(step: &V) -> bool {
    one_of(&step.get("state"), &["done", "skipped", "failed", "blocked", "undone"])
}
/// A job that waits for a runner or runs on one.
fn active(job: &V) -> bool {
    one_of(&job.get("state"), &["queued", "running"])
}
/// A shield that is up, or that may be up.
fn is_up(step: &V) -> bool {
    step.get("undo").truthy() && step.get("lowered").falsy()
}
fn clip(value: &V, max: usize) -> String {
    text::cut(&value.text_or_nullish(), max).to_string()
}
/// A text from outside, at most `max` long, without colors, control characters and known secrets.
pub(super) fn clean(value: &V, max: usize) -> String {
    let plain = re!(r"\u001b\[[0-9;?]*[A-Za-z]", "g").swap(clip(value, max), "");
    mask_secrets(&re!(r"[\u0000-\u0008\u000b-\u001f\u007f]", "g").swap(plain, ""), &[])
}
fn clean_or_null(value: &V, max: usize) -> V {
    v(clean(value, max)).or(V::Null)
}
/// The last part of a log.
fn log_tail(log: &V) -> String {
    text::slice(&clean(log, 60_000), -20_000, None).to_string()
}
fn by_created(a: &V, b: &V) -> std::cmp::Ordering {
    a.get("created_at").s().cmp(b.get("created_at").s())
}

fn rule(builtin: &str, name: &str, when: V, steps: V) -> V {
    obj! { "builtin": builtin, "name": name, "enabled": true, "when": obj! { "signal": V::Null, "exploited": V::Null, "min_severity": V::Null, "repo": V::Null, "server": V::Null, "supplier": V::Null, ..when }, "steps": steps }
}
/// The rules MonitorBot starts with. The first rule that fits a signal wins.
pub fn templates() -> V {
    let agent_pr = || obj! { "phase": "fix", "action": "agent", "approval": "auto", "agent": "any", "runner": "any", "deliver": "pr" };
    let update = || obj! { "phase": "fix", "action": "update", "approval": "auto", "agent": "any", "runner": "any", "deliver": "push" };
    let page = || obj! { "phase": "tell", "action": "page" };
    let open = || obj! { "phase": "contain", "action": "open", "approval": "ask", "agent": "any", "runner": "any" };
    let packages = || obj! { "phase": "fix", "action": "command", "approval": "auto", "command": "update-packages", "runner": "any", "params": obj! {} };
    arr![
        rule("exploited-package", "Exploited package", obj! { "signal": "package", "exploited": true }, arr![update()]),
        rule("critical-package", "Critical package", obj! { "signal": "package", "min_severity": "critical" }, arr![update()]),
        rule("ready-updates", "Ordinary updates", obj! { "signal": "update" }, arr![update()]),
        rule("intrusion", "Signs of a break-in on a server", obj! { "signal": "server", "min_severity": "critical", "topic": "intrusion" }, arr![page(), open()]),
        rule("exploited-server", "Exploited server software", obj! { "signal": "server", "exploited": true, "topic": "software" }, arr![packages()]),
        rule("critical-server", "Critical server software", obj! { "signal": "server", "min_severity": "critical", "topic": "software" }, arr![packages()]),
        rule("exposed-host", "Exposed host", obj! { "signal": "surface", "min_severity": "high" }, arr![open()]),
        rule("supplier-breach", "Supplier breach", obj! { "signal": "supplier" }, arr![page()]),
        rule("leaked-secret", "Leaked secret", obj! { "signal": "secret" }, arr![page()]),
        rule("confirmed-finding", "Confirmed finding", obj! { "signal": "finding", "min_severity": "high" }, arr![agent_pr()]),
    ]
}
/// The part of a rule that says which signals it takes.
fn parse_when(input: &V) -> Result<V> {
    let signal = if input.is_undefined() { V::Undefined } else { read(input, "signal")? };
    need!(one_of(&signal, &SIGNALS), format!("signal must be {}.", SIGNALS.join(", ")));
    need!(input.get("exploited").is_nullish() || input.get("exploited").is_bool(), "exploited must be true, false or null.");
    need!(input.get("min_severity").is_nullish() || !severity_rank(&input.get("min_severity")).is_nan(), "min_severity must be critical, high, medium, low or info.");
    let id = |name: &str| {
        let value = input.get(name);
        need!(value.is_nullish() || re!(r"^[\w.-]{1,100}$").test(value.text()), "Use an id from the lists.");
        Ok(value.or(V::Null))
    };
    let when = obj! {
        "signal": input.get("signal"), "exploited": input.get("exploited").or(V::Null), "min_severity": input.get("min_severity").or(V::Null), "repo": id("repo")?, "server": id("server")?, "supplier": id("supplier")?
    };
    if input.get("topic").truthy() {
        when.set("topic", id("topic")?);
    }
    Ok(when)
}

pub struct Responses {
    service: Weak<SecurityService>,
    pub(super) store: Rc<SecurityStore>,
    last_tick: Cell<f64>,
    polled: Cell<f64>,
    /// The steps whose cloud agent is asked right now, and the steps whose shield comes down right now.
    pub(super) busy: RefCell<HashSet<String>>,
    lowering: RefCell<HashSet<String>>,
}
impl Responses {
    pub fn new(service: &Weak<SecurityService>, store: Rc<SecurityStore>) -> Result<Responses> {
        let made = Responses { service: service.clone(), store, last_tick: Cell::new(0.0), polled: Cell::new(0.0), busy: RefCell::default(), lowering: RefCell::default() };
        if made.rules().falsy() {
            let rules = V::arr();
            for entry in templates().list() {
                let id = new_id("rule");
                let steps = made.parse_steps(&entry.get("steps"), &obj! { "trusted": true })?;
                rules.push(obj! { "id": id, ..entry, "steps": steps, "fired": 0, "last_fired_at": V::Null });
            }
            made.store.main.set("rules", rules);
        }
        Ok(made)
    }
    pub(super) fn s(&self) -> Rc<SecurityService> {
        self.service.upgrade().expect("the service lives as long as its parts")
    }
    pub fn rules(&self) -> V {
        self.store.main.get("rules")
    }
    fn all(&self) -> Vec<V> {
        self.store.responses.all()
    }
    /// One entry of `runners`, `connections`, `repos` or `jobs`, or undefined.
    fn entry(&self, of: &str, id: &V) -> V {
        self.store.main.get(of).by(id)
    }
    pub(super) fn touch(&self, response: &V) {
        self.store.responses.touch(response.get("id").s());
    }
    pub fn open(&self) -> V {
        self.all().into_iter().filter(|response| !ended(response)).collect()
    }
    pub fn find(&self, id: &V) -> Result<V> {
        let response = self.store.responses.get(&id.text().into());
        need!(response.truthy(), "Response not found.", 404);
        Ok(response)
    }
    fn event(&self, response: &V, text: &str, by: &V) {
        let events = response.get("events");
        events.push(obj! { "at": now_iso(), "by": by, "text": text::cut(text, 300) });
        if events.len() > 200 {
            events.splice(0, 50, Vec::new());
        }
        self.touch(response);
    }
    /// An event of cState itself.
    pub(super) fn own_event(&self, response: &V, text: &str) {
        self.event(response, text, &"cState".into());
    }
    fn log(&self, action: &str, response: &V, principal: &V, note: &V) {
        self.s().log(action, &response.get("title"), &if principal.truthy() { principal.clone() } else { obj! { "id": "cState" } }, note);
    }

    // ---------- shapes ----------
    /// Keys: `{ detail = false }`
    pub fn summary(&self, response: &V, options: &V) -> V {
        let detail = options.get("detail").truthy();
        let named = |of: &str, id: V, removed: &str| if id.truthy() { obj! { "id": &id, "name": self.entry(of, &id).get("name").or(removed) } } else { V::Null };
        let step = |entry: &V| {
            let result = entry.get("result");
            let shown = if result.truthy() {
                obj! { ..result.without(&["diff"]), "has_diff": result.get("diff").truthy(), ..detail.then(|| obj! { "diff": result.get("diff").or(V::Null) }) }
            } else {
                V::Null
            };
            obj! {
                ..entry.without(&["log", "result", "runner_id", "connection", "job_id", "undo", "approved"]), "runner": named("runners", entry.get("runner_id"), "Removed runner"),
                "connection": named("connections", entry.get("connection"), "Removed connection"), "result": shown, ..detail.then(|| obj! { "log": entry.get("log").or("") })
            }
        };
        obj! {
            ..response.without(&["handled", "baseline", "approved", "steps", "undo_ask"]), "needs_you": self.needs_you(response), "can_undo": self.can_undo(response),
            "steps": response.get("steps").map(step), "events": if detail { response.get("events") } else { response.get("events").slice(-5, None) }
        }
    }
    fn needs_you(&self, response: &V) -> bool {
        one_of(&response.get("state"), &["asking", "blocked", "failed"]) && response.get("seen").falsy()
    }
    /// Keys: `{ state, needs_you, repo, limit = 50 }`
    pub fn list(&self, input: &V) -> V {
        let (state, repo, limit) = (input.get("state"), input.get("repo"), input.get("limit").nullish(50).num());
        let states: Option<Vec<String>> = state.truthy().then(|| state.text().split(',').map(Into::into).collect());
        let fits = |entry: &V| {
            states.as_ref().is_none_or(|states| states.iter().any(|state| entry.get("state") == *state)) && (input.get("needs_you") != "true" || self.needs_you(entry)) && (repo.falsy() || entry.dig("signal.repo_id") == repo)
        };
        let mut found: Vec<V> = self.all().into_iter().filter(fits).collect();
        found.sort_by(|a, b| by_created(b, a));
        found.truncate(if limit.is_nan() || limit == 0.0 { 50.0 } else { limit.clamp(1.0, 200.0) } as usize);
        obj! { "responses": found.iter().map(|entry| self.summary(entry, &V::Undefined)).collect::<V>() }
    }
    pub fn get(&self, id: &V) -> Result<V> {
        Ok(self.summary(&self.find(id)?, &obj! { "detail": true }))
    }
    pub fn counts(&self) -> V {
        let out = obj! { "asking": 0, "running": 0, "watching": 0, "blocked": 0, "failed": 0, "done_30d": 0, "median_reaction_ms": V::Null };
        let (mut reactions, since) = (Vec::new(), js::now() - 30.0 * DAY);
        for entry in self.all() {
            let (state, recent) = (entry.get("state"), date::time_of(&entry.get("created_at")) > since);
            if state == "done" {
                if recent {
                    out.bump("done_30d", 1.0);
                }
            } else if out.has(state.s()) && !(one_of(&state, &["failed", "blocked"]) && entry.get("seen").truthy()) {
                out.bump(state.s(), 1.0);
            }
            if recent && !entry.get("reaction_ms").is_null() {
                reactions.push(entry.get("reaction_ms").num());
            }
        }
        reactions.sort_by(f64::total_cmp);
        if !reactions.is_empty() {
            out.set("median_reaction_ms", reactions[reactions.len() / 2]);
        }
        out
    }

    // ---------- rules ----------
    fn parse_steps(&self, steps: &V, options: &V) -> Result<V> {
        steps.list().iter().map(|step| self.parse_step(step, options)).collect::<Result<Vec<V>>>().map(V::from)
    }
    /// `options`: `trusted` and `endless`. endless: a person may start a gate without an end. A rule may not.
    pub fn parse_step(&self, input: &V, options: &V) -> Result<V> {
        let given = |name: &str| input.get(name);
        need!(input.is_obj(), "A step must be an object.");
        let action = given("action");
        need!(one_of(&action, &ACTIONS), format!("action must be {}.", ACTIONS.join(", ")));
        let is = |of: &[&str]| one_of(&action, of);
        let phase = given("phase").or(if is(&["shield"]) { "contain" } else if is(&["page", "webhook"]) { "tell" } else { "fix" });
        let step = obj! { "phase": phase, "action": &action, "approval": given("approval").or("auto") };
        need!(one_of(&step.get("phase"), &PHASES), format!("phase must be {}.", PHASES.join(", ")));
        need!(one_of(&step.get("approval"), &["auto", "ask"]), "approval must be auto or ask.");
        if is(&["agent", "update", "open"]) {
            step.set("agent", given("agent").or("any"));
            need!(is_word(&step.get("agent")), "agent is a short name, for example opencode.");
        }
        if is(&["agent", "update", "open", "command"]) {
            let runner = given("runner").or("any");
            need!(options.get("trusted").truthy() || runner == "any" || self.entry("runners", &runner).truthy(), "That runner does not exist.");
            step.set("runner", runner);
        }
        if is(&["agent", "update"]) {
            step.set("deliver", given("deliver").or("pr"));
            need!(one_of(&step.get("deliver"), &["patch", "pr", "push"]), "deliver must be patch, pr or push.");
        }
        if is(&["command"]) {
            need!(is_word(&given("command").or("")), "Name the command as it is in the runner file.");
            step.set("command", given("command"));
            let (params, wanted) = (V::obj(), given("params"));
            // `Object.entries` of a text gives its characters.
            let wanted = if wanted.is_str() { wanted.s().chars().map(|one| v(one.to_string())).collect() } else { wanted };
            for (key, value) in wanted.entries() {
                let plain = value.as_str().is_some_and(|text| re!(r"^[\w.@:/+=, -]{0,200}$").test(text) && !text.starts_with('-'));
                need!(is_word(&v(&key)) && plain, "A command parameter has letters, digits and . _ : / @ + = , - only.");
                params.set(key, value);
            }
            step.set("params", params);
        }
        let minutes = given("minutes");
        if is(&["command"]) && !minutes.is_nullish() || is(&["shield"]) {
            let endless = options.get("endless").truthy() && minutes.is_null() && given("shield") == "ip_gate";
            step.set("minutes", if endless { V::Null } else { minutes.nullish(60) });
            need!(endless || step.get("minutes").is_integer() && (5.0..=1440.0).contains(&step.get("minutes").num()), "minutes is 5 to 1440.");
        }
        if is(&["cloud_agent", "shield", "webhook"]) {
            let connection = self.entry("connections", &given("connection"));
            need!(connection.truthy(), "Choose a connection for this step.");
            step.set("connection", connection.get("id"));
            let kinds: &[&str] = if is(&["cloud_agent"]) { &["copilot", "cursor", "github_workflow"] } else if is(&["shield"]) { &["cloudflare"] } else { &["webhook"] };
            need!(one_of(&connection.get("kind"), kinds), "That connection cannot do this step.");
        }
        if is(&["shield"]) {
            let shield = given("shield");
            need!(SHIELDS.iter().any(|(name, _)| shield == *name), format!("shield must be {}.", SHIELDS.map(|(name, _)| name).join(", ")));
            step.set("shield", &shield);
            if shield == "block_path" {
                need!(re!(r"^\/[\w./-]{0,200}$").test(given("path").text_or_empty()), "path starts with / and has letters, digits, dots, dashes and slashes.");
                step.set("path", given("path"));
            }
        }
        if given("instructions").truthy() {
            need!(given("instructions").is_str() && given("instructions").len() <= 2000, "instructions are up to 2000 characters.");
            step.set("instructions", given("instructions"));
        }
        Ok(step)
    }
    pub fn list_rules(&self) -> V {
        obj! { "rules": self.rules(), "templates": templates() }
    }
    fn rule_name(name: &V) -> Result<String> {
        need!(name.is_str() && !text::trim(name.s()).is_empty() && name.len() <= 80, "Name the rule in up to 80 characters.");
        Ok(text::trim(name.s()).to_string())
    }
    fn need_steps(steps: &V, what: &str) -> Result<()> {
        need!(steps.is_arr() && (1..=8).contains(&steps.len()), format!("A {what} has 1 to 8 steps."));
        Ok(())
    }
    pub fn create_rule(&self, input: &V, principal: &V) -> Result<V> {
        let s = self.s();
        s.assert_writable()?;
        need!(self.rules().len() < 100, "There are 100 rules already.");
        let name = Responses::rule_name(&input.get("name"))?;
        Responses::need_steps(&input.get("steps"), "rule")?;
        let entry = obj! {
            "id": new_id("rule"), "builtin": V::Null, "name": &name, "enabled": input.get("enabled") != false, "when": parse_when(&input.get("when"))?, "steps": self.parse_steps(&input.get("steps"), &V::Undefined)?,
            "fired": 0, "last_fired_at": V::Null
        };
        self.rules().unshift(&entry);
        s.log("rule added", &v(name), principal, &V::Undefined);
        self.store.save()?;
        Ok(entry)
    }
    pub fn update_rule(&self, id: &V, input: &V, principal: &V) -> Result<V> {
        let entry = self.rules().find(|item| item.get("id") == *id);
        need!(entry.truthy(), "Rule not found.", 404);
        if input.has("name") {
            entry.set("name", Responses::rule_name(&input.get("name"))?);
        }
        if input.has("enabled") {
            need!(input.get("enabled").is_bool(), "enabled must be true or false.");
            entry.set("enabled", input.get("enabled"));
        }
        if input.has("when") {
            entry.set("when", parse_when(&entry.get("when").with(&input.get("when")))?);
        }
        if input.has("steps") {
            Responses::need_steps(&input.get("steps"), "rule")?;
            entry.set("steps", self.parse_steps(&input.get("steps"), &V::Undefined)?);
        }
        self.s().log("rule changed", &entry.get("name"), principal, &V::Undefined);
        self.store.save()?;
        Ok(entry)
    }
    pub fn delete_rule(&self, id: &V, principal: &V) -> Result<V> {
        let Some(at) = self.rules().find_index(|item| item.get("id") == *id) else { return Err(Error::api(404, "Rule not found.")) };
        for entry in self.rules().splice(at, 1, Vec::new()) {
            self.s().log("rule removed", &entry.get("name"), principal, &V::Undefined);
        }
        self.store.save()?;
        Ok(obj! { "deleted": true })
    }
    pub fn order_rules(&self, ids: &V, principal: &V) -> Result<V> {
        let rules = self.rules();
        let of = |id: &V| rules.find(|item| item.get("id") == *id);
        need!(ids.is_arr() && ids.len() == rules.len() && ids.every(|id| of(id).truthy()) && ids.unique().len() == ids.len(), "ids must list every rule once.");
        self.store.main.set("rules", ids.map(of));
        self.s().log("rules reordered", &"".into(), principal, &V::Undefined);
        self.store.save()?;
        Ok(self.list_rules())
    }
    /// The first rule that takes this signal, or undefined.
    fn match_rule(&self, signal: &V) -> V {
        self.rules().find(|rule| {
            let when = rule.get("when");
            let same = |name: &str, field: &str| when.get(name).falsy() || when.get(name) == signal.get(field);
            rule.get("enabled").truthy()
                && when.get("signal") == signal.get("kind")
                && (when.get("exploited") != true || signal.get("exploited").truthy())
                && (when.get("min_severity").falsy() || severity_rank(&signal.get("severity")) <= severity_rank(&when.get("min_severity")) || signal.get("exploited").truthy())
                && same("repo", "repo_id")
                && same("server", "server_id")
                && same("supplier", "supplier")
                && same("topic", "topic")
        })
    }

    // ---------- from a signal to a response ----------
    /// The response, or null when nothing acts on this signal.
    pub fn signal(&self, input: &V) -> Result<V> {
        let given = |name: &str| input.get(name).or(V::Null);
        let signal = obj! {
            "kind": input.get("kind"), "severity": input.get("severity").or("info"), "exploited": input.get("exploited").truthy(), "title": clip(&input.get("title"), 200),
            "detail": if input.get("detail").truthy() { v(clean(&input.get("detail"), 4000)) } else { V::Null }, "repo_id": given("repo_id"), "server_id": given("server_id"),
            "host": given("host"), "supplier": given("supplier"), "finding_ids": input.get("finding_ids").or_else(V::arr)
        };
        for name in ["packages", "topic"] {
            if input.get(name).truthy() {
                signal.set(name, input.get(name));
            }
        }
        let (s, key, handled) = (self.s(), input.get("key"), self.store.main.get("handled"));
        if s.plan_state() != "active" || self.mode() == "off" {
            return Ok(V::Null);
        }
        // With no runner and no connection nobody can act, so the ordinary alert does its work alone.
        if s.runners.count() == 0 && s.connections.count() == 0 {
            return Ok(V::Null);
        }
        let current = self.open().find(|entry| entry.get("key") == key);
        if current.truthy() {
            let held = current.get("signal");
            held.set("finding_ids", held.get("finding_ids").concat(&signal.get("finding_ids")).unique());
            self.touch(&current);
            return Ok(current);
        }
        let before = handled.by(&key);
        if before.truthy() && js::now() - before.get("at").num() < DAY && !(signal.get("exploited").truthy() && before.get("exploited").falsy()) {
            return Ok(V::Null);
        }
        let found = self.match_rule(&signal);
        if found.falsy() {
            return Ok(V::Null);
        }
        found.bump("fired", 1.0);
        found.set("last_fired_at", now_iso());
        handled.set(key.text(), obj! { "at": js::now(), "exploited": signal.get("exploited") });
        // A repository says how its updates arrive. That wins over the rule.
        let way = input.get("deliver");
        let steps = if way.truthy() { found.get("steps").map(|step| if step.get("action") == "update" { obj! { ..step, "deliver": &way } } else { step.clone() }) } else { found.get("steps") };
        self.begin(&obj! { "key": key, "title": input.get("action").or(signal.get("title")), "signal": signal, "steps": steps, "rule": obj! { "id": found.get("id"), "name": found.get("name") }, "by": "rule" })
    }
    /// A person starts a response. That is the approval.
    pub fn start(&self, input: &V, principal: &V) -> Result<V> {
        let s = self.s();
        s.assert_writable()?;
        let given = |name: &str| input.get(name).or(V::Null);
        let mut title = if input.get("title").truthy() { v(clean(&input.get("title"), 200)) } else { V::Null };
        let signal = if input.get("finding_id").truthy() {
            let found = s.find_finding(&input.get("finding_id"))?;
            let signal = s.signal_of(&found.get("finding"), &found.get("repo"))?;
            title = title.or(signal.get("action")).or_else(|| format!("Fix: {}", found.dig("finding.title")).into());
            signal
        } else {
            need!(title.truthy(), "Give the response a title, or name a finding.");
            if input.get("repo_id").truthy() {
                s.repo(&input.get("repo_id"))?;
            }
            if input.get("server_id").truthy() {
                need!(self.store.servers.get(&input.get("server_id")).truthy(), "Server not found.", 404);
            }
            let kind = if input.get("server_id").truthy() { "server" } else if input.get("host").truthy() { "surface" } else { "finding" };
            obj! {
                "kind": kind, "severity": "info", "exploited": false, "title": &title, "detail": if input.get("detail").truthy() { v(clean(&input.get("detail"), 4000)) } else { V::Null },
                "repo_id": given("repo_id"), "server_id": given("server_id"), "host": if input.get("host").truthy() { v(clip(&input.get("host"), 253)) } else { V::Null }, "supplier": V::Null, "finding_ids": arr![]
            }
        };
        Responses::need_steps(&input.get("steps"), "response")?;
        let key = signal.get("key").or_else(|| format!("manual:{}", new_id("m")).into());
        let steps = self.parse_steps(&input.get("steps"), &obj! { "endless": true })?;
        let response = self.begin(&obj! { "key": key, "title": title, "signal": signal.without(&["key", "action"]), "steps": steps, "rule": V::Null, "by": s.who(principal), "principal": principal })?;
        Ok(self.summary(&response, &V::Undefined))
    }
    /// Keys: `{ key, title, signal, steps, rule: source, by, principal }`
    pub fn begin(&self, input: &V) -> Result<V> {
        let (signal, source, by) = (input.get("signal"), input.get("rule"), input.get("by"));
        let from_rule = by == "rule";
        let id = new_id("rsp");
        let steps: V = input.get("steps").list().iter().enumerate().map(|(at, step)| obj! {
            "id": format!("s{}", at + 1), ..step.deep(), "title": self.step_title(step, &signal), "state": "waiting", "note": V::Null, "runner_id": V::Null, "ask_id": V::Null,
            "started_at": V::Null, "ended_at": V::Null, "undo_at": V::Null, "result": V::Null
        }).collect();
        let response = obj! {
            "id": &id, "key": input.get("key"), "title": re!(r"\s+", "g").swap(clip(&input.get("title"), 200), " "), "signal": signal, "rule": &source, "by": &by, "state": "running", "approved": !from_rule,
            "created_at": now_iso(), "started_at": V::Null, "ended_at": V::Null, "reaction_ms": V::Null, "watch": V::Null, "events": arr![], "steps": steps
        };
        self.store.responses.put(&id, &response)?;
        let started = if source.truthy() { format!("Started by the rule \"{}\"", source.get("name")) } else { "Started by hand".into() };
        self.event(&response, &started, &if from_rule { "cState".into() } else { by });
        self.log("response started", &response, &input.get("principal"), &V::Undefined);
        self.trim()?;
        self.advance(&response);
        self.store.save()?;
        Ok(response)
    }
    /// A response whose shield is still up stays, because only it can end the shield.
    fn trim(&self) -> Result<()> {
        let mut old: Vec<V> = self.all().into_iter().filter(|entry| ended(entry) && !entry.get("steps").some(is_up)).collect();
        old.sort_by(by_created);
        for entry in &old[..old.len().saturating_sub(500)] {
            self.store.responses.delete(entry.get("id").s())?;
        }
        let handled = self.store.main.get("handled");
        for (key, value) in handled.entries() {
            if js::now() - value.get("at").num() > 2.0 * DAY {
                handled.delete(&key);
            }
        }
        Ok(())
    }
    fn step_title(&self, step: &V, signal: &V) -> String {
        let place = signal.get("server_id").or(signal.get("host")).or(signal.get("repo_id")).or("");
        let way = match step.get("deliver").s() {
            "push" => "push it",
            "pr" => "open a pull request",
            _ => "show the diff",
        };
        let who = if step.get("agent").truthy() && step.get("agent") != "any" { step.get("agent") } else { v("an agent") };
        let connection = |other: &str| self.entry("connections", &step.get("connection")).get("name").or(other);
        match step.get("action").s() {
            "agent" if signal.get("monitor_id").truthy() => format!("Let {who} find the cause and write a fix"),
            "apply" => format!("Apply the fix, run the checks and {way}"),
            "agent" => format!("Let {who} fix it, run the checks and {way}"),
            "update" => {
                let packages = signal.get("packages");
                let what = if packages.len() == 1 { packages.idx(0).get("name").text() } else if packages.truthy() { format!("{} packages", packages.len()) } else { "the package".into() };
                format!("Update {what}, run the checks and {way}")
            }
            "command" => format!("Run \"{}\"{}", step.get("command"), if place.truthy() { format!(" for {place}") } else { String::new() }),
            "open" => format!("Open {who} on your Mac"),
            "cloud_agent" => format!("Start {}", connection("a cloud agent")),
            "shield" => {
                let title = SHIELDS.iter().find(|(name, _)| step.get("shield") == *name).map_or_else(|| step.get("shield").text(), |(_, title)| title.to_string());
                if step.get("minutes").is_null() { title } else { format!("{title} for {} minutes", step.get("minutes")) }
            }
            "webhook" => format!("Call {}", connection("a webhook")),
            _ => "Page the person on call".into(),
        }
    }

    // ---------- the engine ----------
    fn mode(&self) -> V {
        self.store.main.dig("settings.autonomy.mode")
    }
    fn needs_ask(&self, response: &V, step: &V) -> bool {
        // A gate always asks: this person has not seen what comes out of the steps before it.
        if step.get("gate").truthy() {
            return step.get("approved").falsy();
        }
        response.get("approved").falsy() && step.get("approved").falsy() && step.get("action") != "page" && (self.mode() != "auto" || step.get("approval") == "ask")
    }
    /// Starts everything that may start now: steps that contain or tell at once, the others one after the other.
    fn advance(&self, response: &V) {
        if ended(response) || response.get("state") == "watching" {
            return;
        }
        let steps = response.get("steps").filter(|step| step.get("phase") != "undo").list();
        let early = |step: &V| one_of(&step.get("phase"), &["tell", "contain"]);
        let waiting = |step: &V| step.get("state") == "waiting";
        for step in &steps {
            if early(step) && waiting(step) && !self.needs_ask(response, step) {
                self.dispatch(response, step);
            }
        }
        // One ask covers every step that needs a person.
        let before_gate = steps.iter().take_while(|step| step.get("gate").falsy()).all(|step| one_of(&step.get("state"), &["done", "skipped"]));
        let asking: V = steps.iter().filter(|step| waiting(step) && self.needs_ask(response, step) && (before_gate || step.get("gate").falsy())).collect();
        if !asking.is_empty() {
            self.ask(response, &asking);
        }
        if steps.iter().filter(|step| step.get("phase") == "contain").all(settled) {
            for step in steps.iter().filter(|step| !early(step)) {
                if waiting(step) && !self.needs_ask(response, step) {
                    self.dispatch(response, step);
                }
                if !one_of(&step.get("state"), &["done", "skipped"]) {
                    break;
                }
            }
        }
        self.settle(response);
    }
    /// The state of a response follows from its steps.
    fn settle(&self, response: &V) {
        if ended(response) || response.get("state") == "undoing" {
            return;
        }
        let (steps, was) = (response.get("steps").filter(|step| step.get("phase") != "undo"), response.get("state"));
        let has = |state: &str| steps.some(|step| step.get("state") == state);
        self.touch(response);
        if has("asking") {
            response.set("state", "asking");
        } else if has("running") || has("queued") {
            response.set("state", "running");
        } else if has("blocked") {
            response.set("state", "blocked");
        } else if has("failed") {
            let note = steps.find(|step| step.get("state") == "failed").get("note").or("A step failed.");
            return self.end(response, "failed", &note, &V::Undefined);
        } else if has("waiting") {
            response.set("state", "running");
        } else if steps.every(|step| step.get("state") == "skipped") {
            return self.end(response, "stopped", &"Nobody approved it.".into(), &V::Undefined);
        } else {
            return self.watch(response);
        }
        if response.get("state") == "blocked" && was != "blocked" {
            self.tell(response, &format!("Blocked: {}", response.get("title")), &V::Undefined);
        }
    }
    fn ask(&self, response: &V, steps: &V) {
        for step in steps.list() {
            step.set("state", "asking");
        }
        response.set("state", "asking");
        self.touch(response);
        let (one, name) = (steps.len() == 1, response.get("title"));
        let title = if one { format!("{name}?") } else { format!("{name}: {} steps?", steps.len()) };
        let detail = if one && steps.idx(0).get("action") != "command" { V::Null } else { steps.list().iter().enumerate().map(|(at, step)| format!("{}. {}", at + 1, step.get("title"))).collect::<Vec<_>>().join("\n").into() };
        let (title, detail) = if steps.some(|step| step.get("gate").truthy()) { self.gate_question(response, steps) } else { (title, detail) };
        let input = obj! { "title": text::cut(&title, 200), "detail": detail, "agent": "cState Security", "kind": "approval", "expiresIn": 86_400 };
        let (s, response, steps) = (self.s(), response.clone(), steps.clone());
        spawn(async move {
            let asked = async {
                let ask = s.asks.create(&input, &obj! { "id": "cstate-security", "scopes": arr!["agent"] }).await?;
                for step in steps.list() {
                    step.set("ask_id", ask.get("id"));
                }
                // The response was stopped while the ask was on its way.
                if !steps.some(|step| step.get("state") == "asking") {
                    s.asks.withdraw(&arr![ask.get("id")]).await?;
                    return Ok(());
                }
                s.responses.own_event(&response, "Asked for approval");
                s.store.save()
            };
            if let Err(error) = asked.await {
                log_error!("Ask for a response failed: {error}");
            }
        });
    }
    /// The ask was answered on a phone, in the console, in Slack or in the CLI.
    pub fn answered(&self, ask: &V) -> Result<()> {
        let (id, approved) = (ask.get("id"), ask.get("state") == "approved");
        for response in self.open().list() {
            if response.get("undo_ask") == id {
                response.set("undo_ask", V::Null);
                if approved {
                    self.undo(&response.get("id"), &obj! { "id": ask.get("answeredBy") })?;
                }
                return self.store.save();
            }
            if response.get("steps").some(|step| step.get("ask_id") == id && step.get("state") == "asking") {
                self.decide(&response, approved, &ask.get("answeredBy").or("nobody"), &ask.get("note"), &ask.get("state"));
                return self.store.save();
            }
        }
        Ok(())
    }
    fn decide(&self, response: &V, yes: bool, by: &V, note: &V, how: &V) {
        let text = if yes { "Approved" } else if how == "expired" { "Nobody answered in 24 hours" } else { "Denied" };
        self.event(response, &if note.truthy() { format!("{text}: {note}") } else { text.into() }, by);
        self.log(&text.to_lowercase(), response, &obj! { "id": by }, note);
        // The answer counts for the steps that were in the question, and for no other.
        for step in response.get("steps").list() {
            if step.get("state") == "asking" {
                step.set("state", if yes { "waiting" } else { "skipped" });
                if yes {
                    step.set("approved", true);
                }
            }
        }
        response.set("state", "running");
        self.advance(response);
    }
    /// Who may approve an ask of cState Security (`settings.approvals`), "admin" or "respond".
    /// "smart": an admin for a step that nobody can take back or review first, a responder for the rest. "admin" or "responder": always that.
    pub fn approver(&self, ask: &V) -> V {
        let (mode, id) = (self.store.main.dig("settings.approvals").or("smart"), ask.get("id"));
        if mode != "smart" {
            return if mode == "admin" { "admin" } else { "respond" }.into();
        }
        for response in self.open().list() {
            if response.get("undo_ask") == id {
                return "respond".into();
            }
            let steps = response.get("steps").filter(|step| step.get("ask_id") == id && step.get("state") == "asking");
            if !steps.is_empty() {
                return if steps.some(|step| self.is_final(step, &response.get("signal"))) { "admin" } else { "respond" }.into();
            }
        }
        if self.s().guide.data().get("breaks").some(|entry| entry.get("ask_id") == id) { "respond" } else { "admin" }.into()
    }
    /// A push lands without a review, a shield without an end stays up, and a command without an undo cannot be taken back.
    fn is_final(&self, step: &V, signal: &V) -> bool {
        if step.get("action") == "shield" {
            return step.get("minutes").is_null();
        }
        if step.get("action") != "command" {
            return step.get("deliver") == "push";
        }
        let server = signal.get("server_id");
        let fits = |item: &V| item.get("name") == step.get("command") && (server.falsy() || item.get("server").falsy() || item.get("server") == server);
        let offers: Vec<V> = self.store.main.get("runners").values().iter().flat_map(|runner| runner.get("commands").filter(fits).list()).collect();
        offers.is_empty() || offers.iter().any(|item| item.get("undo").falsy())
    }
    /// Keys: `{ note }`
    pub async fn answer(&self, id: &V, yes: &V, options: &V, principal: &V) -> Result<V> {
        let (s, response, yes, note) = (self.s(), self.find(id)?, yes.truthy(), options.get("note"));
        let asking = |step: &V| step.get("state") == "asking";
        let pending = response.get("steps").find(asking);
        need!(pending.truthy(), "This response is not waiting for an answer.", 409);
        if yes {
            s.assert_writable()?;
        }
        // Close the ask as well, so it leaves the phone.
        if pending.get("ask_id").truthy() {
            let input = obj! { "decision": if yes { "approve" } else { "deny" }, ..note.truthy().then(|| obj! { "note": clip(&note, 1000) }) };
            match s.asks.answer(&pending.get("ask_id"), &input, principal).await {
                Err(error) if !matches!(error.status, 404 | 409) => return Err(error),
                _ => {}
            }
            // The work that the answer started has its first turn before the save.
            js::yield_now().await;
        }
        if response.get("steps").some(asking) {
            self.decide(&response, yes, &s.who(principal).into(), &if note.truthy() { v(clean(&note, 300)) } else { V::Null }, &V::Undefined);
        }
        self.store.save()?;
        self.get(id)
    }

    fn target(repo: &V) -> V {
        obj! { "id": repo.get("id"), "name": repo.get("name"), "address": address(&repo.get("url")), "branch": repo.get("default_branch") }
    }
    /// The repository of a response, or undefined.
    fn repo_of(&self, response: &V) -> V {
        let id = response.dig("signal.repo_id");
        if id.truthy() { self.entry("repos", &id) } else { V::Undefined }
    }
    fn job_for(&self, response: &V, step: &V) -> Result<V> {
        let (s, signal, repo) = (self.s(), response.get("signal"), self.repo_of(response));
        let (findings, instructions, agent) = (s.findings_of(&signal.get("finding_ids"))?, step.get("instructions"), step.get("agent"));
        let base = obj! { "response_id": response.get("id"), "step_id": step.get("id"), "title": response.get("title"), "want_runner": step.get("runner").or("any") };
        let target = if repo.truthy() { Responses::target(&repo) } else { V::Null };
        if step.get("action") == "command" {
            let params = V::obj();
            for (name, field) in [("server", "server_id"), ("host", "host")] {
                if signal.get(field).truthy() {
                    params.set(name, signal.get(field));
                }
            }
            params.assign(&step.get("params"));
            return Ok(obj! { ..base, "kind": "command", "command": step.get("command"), "params": params, "server": signal.get("server_id"), "undo_minutes": step.get("minutes").or(V::Null), "minutes": 30 });
        }
        if step.get("action") == "open" {
            return Ok(obj! { ..base, "kind": "open", "agent": agent, "repo": target, "task": look_task(&obj! { "signal": signal, "findings": findings, "instructions": instructions }), "minutes": 5 });
        }
        need!(target.truthy(), "This step needs a repository.");
        if signal.get("monitor_id").truthy() {
            return self.check_job(response, step, &base, &target, &repo.get("notes"));
        }
        let packages = signal.get("packages").or_else(|| s.packages_of(&findings));
        let message = if packages.is_empty() {
            format!("Fix: {}", signal.get("title"))
        } else {
            let first = packages.slice(0, Some(3)).map(|item| format!("{} to {}", item.get("name"), item.get("to")).into()).join(", ");
            format!("Update {first}{}", if packages.len() > 3 { format!(" and {} more", packages.len() - 3) } else { String::new() })
        };
        let message = text::cut(&message, 100);
        if step.get("action") == "update" {
            need!(!packages.is_empty(), "No fixed version is known for this package yet.");
            let task = repair_task(&obj! { "packages": &packages, "instructions": instructions });
            return Ok(obj! { ..base, "kind": "update", "agent": agent, "repo": target, "deliver": step.get("deliver"), "packages": packages, "message": message, "task": task, "minutes": 45 });
        }
        let task = fix_task(&obj! { "signal": signal, "findings": findings, "notes": repo.get("notes"), "instructions": instructions });
        Ok(obj! { ..base, "kind": "agent", "agent": agent, "repo": target, "deliver": step.get("deliver"), "message": message, "task": task, "minutes": 45 })
    }
    fn block(step: &V, note: impl Into<V>) {
        step.set("state", "blocked");
        step.set("note", note);
    }
    fn dispatch(&self, response: &V, step: &V) {
        let (s, is) = (self.s(), |of: &[&str]| one_of(&step.get("action"), of));
        step.set("state", "queued");
        step.set("note", V::Null);
        self.touch(response);
        if is(&["agent", "update", "apply", "command", "open"]) {
            let job = match self.job_for(response, step) {
                Ok(job) => job,
                Err(error) => return Responses::block(step, error.message),
            };
            let mut reason = s.runners.blocked(&job);
            // A runner that may not push may still open a pull request or show the diff.
            let ways: &[&str] = match job.get("deliver").s() {
                "push" if is(&["apply"]) => &["pr"],
                "push" => &["pr", "patch"],
                "pr" => &["patch"],
                _ => &[],
            };
            for way in ways {
                if reason.truthy() && s.runners.blocked(&obj! { ..&job, "deliver": *way }).falsy() {
                    job.set("deliver", *way);
                    step.set("deliver", *way);
                    step.set("title", self.step_title(step, &response.get("signal")));
                    reason = "".into();
                }
            }
            // An agent step that no runner can take goes to a cloud agent, when there is one.
            let cloud = if reason.truthy() && is(&["agent"]) && step.get("runner") == "any" && step.get("agent") == "any" { s.connections.cloud_agent_for(&job.get("repo")) } else { V::Null };
            if cloud.truthy() {
                step.set("connection", cloud.get("id"));
                return self.remote(response, step, move |s| async move { s.connections.start_agent(&cloud, &job).await });
            }
            if reason.truthy() {
                return Responses::block(step, reason);
            }
            step.set("job_id", s.runners.add(&job).get("id"));
            if step.get("state") == "queued" && !self.store.main.get("runners").values().iter().any(|runner| s.runners.online(runner)) {
                step.set("note", "Waits for a runner to come online");
            }
            return;
        }
        let (about, own) = (response.clone(), step.clone());
        if is(&["page"]) {
            return self.remote(response, step, |s| async move {
                s.responses.tell(&about, &about.get("title").text(), &V::Undefined);
                // A question of the same round goes out before the page.
                js::yield_now().await;
                let input = obj! { "title": clip(&about.get("title"), 200), "detail": about.dig("signal.detail").or(V::Undefined), "agent": "cState Security" };
                let note = match s.oncall.page_on_call(&input, &V::Undefined).await {
                    Ok(_) => "Paged".into(),
                    Err(error) => format!("Sent as a push. {}", text::cut(&error.message, 160)),
                };
                Ok(obj! { "state": "done", "note": note })
            });
        }
        let connection = self.entry("connections", &step.get("connection"));
        if connection.falsy() {
            return Responses::block(step, "The connection was removed. Choose another one in the rule.");
        }
        if is(&["shield"]) {
            return self.remote(response, step, |s| async move {
                let keep = |saved: &V| {
                    own.assign(saved);
                    own.set("lowered", false);
                    s.responses.touch(&about);
                    s.store.save()
                };
                let answer = s.connections.raise(&connection, &own, &about.get("signal"), &keep).await?;
                s.responses.retest(&about, &own);
                Ok(answer)
            });
        }
        if is(&["webhook"]) {
            return self.remote(response, step, |s| async move { s.connections.call(&connection, &s.responses.summary(&about, &V::Undefined)).await });
        }
        self.remote(response, step, |s| async move {
            let job = s.responses.job_for(&about, &obj! { ..&own, "action": "agent", "deliver": "pr" })?;
            s.connections.start_agent(&connection, &job).await
        });
    }
    /// Work that MonitorBot does itself through an API. The result is `{ state, note, result?, undo?, handle? }`.
    fn remote<F: Future<Output = Result<V>> + 'static>(&self, response: &V, step: &V, work: impl FnOnce(Rc<SecurityService>) -> F + 'static) {
        step.set("state", "running");
        self.stamp(response, step);
        let (s, response, step) = (self.s(), response.clone(), step.clone());
        spawn(async move {
            let me = &s.responses;
            match work(s.clone()).await {
                Ok(answer) => {
                    step.assign(&answer);
                    if settled(&step) {
                        step.set("ended_at", now_iso());
                    }
                }
                Err(error) => {
                    step.assign(&obj! { "state": "failed", "note": clean(&error.message.into(), 300), "ended_at": now_iso() });
                    // Nobody knows if the shield went up. The next tick takes it down.
                    if is_up(&step) {
                        step.set("undo_at", now_iso());
                    }
                }
            }
            // Steps that end together are all marked before the first of them moves the response on.
            js::yield_now().await;
            me.own_event(&response, &format!("{}: {}", step.get("title"), step.get("note").or(step.get("state"))));
            me.advance(&response);
            if let Err(error) = s.store.save() {
                log_error!("Response step failed: {error}");
            }
        });
    }
    fn stamp(&self, response: &V, step: &V) {
        step.or_set("started_at", || now_iso().into());
        response.or_set("started_at", || now_iso().into());
        if response.get("reaction_ms").is_null() && step.get("action") != "page" {
            response.set("reaction_ms", js::now() - date::time_of(&response.get("created_at")));
        }
    }

    // ---------- what the runner reports ----------
    /// The response and the step of a job. The step is undefined when one of them is gone.
    fn of(&self, job: &V) -> (V, V) {
        let response = self.store.responses.get(&job.get("response_id"));
        let step = response.get("steps").find(|entry| entry.get("id") == job.get("step_id"));
        (response, step)
    }
    /// The name of the runner of a job, for the log.
    fn runner_of(&self, job: &V) -> V {
        obj! { "id": self.entry("runners", &job.get("runner_id")).get("name").or("runner") }
    }
    pub fn started(&self, job: &V, runner: &V) -> V {
        if job.get("test_id").truthy() {
            return self.s().tests.started(job, runner);
        }
        let ((response, step), undoing) = (self.of(job), job.get("undoing").truthy());
        if step.truthy() {
            step.set("runner_id", runner.get("id"));
            step.set("note", "Started");
            if !undoing {
                step.set("state", "running");
            }
            self.stamp(&response, &step);
            self.own_event(&response, &format!("{} started: {}", runner.get("name"), if undoing { v("undo") } else { step.get("title") }));
            self.settle(&response);
        }
        V::Undefined
    }
    pub fn requeued(&self, job: &V) -> V {
        let (response, step) = self.of(job);
        if job.get("test_id").falsy() && step.truthy() {
            step.set("state", "queued");
            step.set("note", "The runner went silent. It starts again.");
            self.touch(&response);
        }
        V::Undefined
    }
    pub fn progress(&self, job: &V, input: &V) -> V {
        if job.get("test_id").truthy() {
            return self.s().tests.progress(job, input);
        }
        let (response, step) = self.of(job);
        if step.truthy() {
            if input.get("note").truthy() {
                step.set("note", clean(&input.get("note"), 200));
            }
            if input.get("log").truthy() {
                step.set("log", log_tail(&input.get("log")));
            }
            self.touch(&response);
        }
        V::Undefined
    }
    pub fn finish(&self, job: &V, state: &V, input: &V) -> Result<V> {
        let (s, done) = (self.s(), state == "done");
        job.assign(&obj! { "state": state, "ended_at": now_iso() });
        job.delete("task");
        if job.get("test_id").truthy() {
            return s.tests.finish(job, state, input);
        }
        let (response, step) = self.of(job);
        if step.falsy() {
            return Ok(V::Undefined);
        }
        let (raw, title) = (input.get("result").or_else(V::obj), step.get("title"));
        let checks = V::arr();
        for check in raw.get("checks").list().iter().filter(|check| check.truthy()).take(20) {
            let (name, ms) = (read(check, "name")?, check.get("ms").num());
            checks.push(obj! { "name": clean(&name, 60), "ok": check.get("ok") == true, "ms": if ms.is_nan() { 0.0 } else { ms }, "tail": clean(&check.get("tail"), 2000) });
        }
        if input.get("log").truthy() {
            step.set("log", log_tail(&input.get("log")));
        }
        if job.get("undoing").truthy() {
            let failed = format!("Undo failed: {}", clean(&input.get("summary"), 200));
            if done {
                self.own_event(&response, &format!("Undone: {title}"));
                step.set("state", "undone");
            } else {
                self.own_event(&response, &failed);
                step.set("note", failed);
            }
            s.log(if done { "step undone" } else { "undo failed" }, &title, &self.runner_of(job), &V::Undefined);
            let more = |other: &V| other.get("undoing").truthy() && other.get("response_id") == response.get("id") && active(other);
            if response.get("state") == "undoing" && !self.store.main.get("jobs").values().iter().any(more) {
                self.end_undo(&response);
            }
            self.touch(&response);
            return Ok(V::Undefined);
        }
        let fits = |name: &str, pattern: &Re| if pattern.test(raw.get(name).text_or_empty()) { raw.get(name) } else { V::Null };
        step.set("result", obj! {
            "agent": clean_or_null(&raw.get("agent"), 40), "model": clean_or_null(&raw.get("model"), 100), "summary": clean_or_null(&input.get("summary").or(raw.get("summary")), 2000),
            "commit": fits("commit", re!("^[0-9a-f]{40}$")), "branch": clean_or_null(&raw.get("branch"), 120), "pr_url": fits("pr_url", re!(r#"^https:\/\/[\w.-]+\/[^\s"'<>]{1,300}$"#)),
            "files": raw.get("files").list().iter().take(200).map(|file| clean(file, 300)).collect::<V>(), "checks": checks,
            "cost_cents": if raw.get("cost_cents").is_finite() { raw.get("cost_cents") } else { V::Null }, "diff": if raw.get("diff").truthy() { v(clean(&raw.get("diff"), 200_000)) } else { V::Null }
        });
        if done && step.get("action") == "agent" && response.dig("signal.monitor_id").truthy() {
            self.found_cause(&response, &raw.get("said"));
        }
        let undo_at = raw.get("undo_at");
        if undo_at.truthy() && date::parse(&undo_at.text()).is_finite() {
            step.set("undo_at", iso(date::time_of(&undo_at)));
        }
        // The runner may choose a more careful way than it was asked for, never a bolder one.
        if one_of(&raw.get("deliver"), &["patch", "pr"]) && step.get("deliver").truthy() && step.get("deliver") != "patch" {
            step.set("deliver", raw.get("deliver"));
        }
        step.assign(&obj! { "can_undo": raw.get("can_undo") == true, "state": state, "ended_at": now_iso(), "note": clean_or_null(&input.get("summary"), 300).or(if done { "Done" } else { "Failed" }) });
        self.own_event(&response, &format!("{title}: {}", step.get("note")));
        s.log(&format!("step {state}"), &title, &self.runner_of(job), &step.get("note"));
        self.advance(&response);
        Ok(V::Undefined)
    }

    /// The runner ended a timed command at its time, or could not.
    pub fn timed_out(&self, job: &V, runner: &V, input: &V) -> Result<V> {
        let ((response, step), ok) = (self.of(job), input.get("ok") == true);
        if step.falsy() || step.get("state") == "undone" {
            return Ok(V::Undefined);
        }
        if ok {
            step.set("state", "undone");
        }
        let (note, title) = (if ok { "Ended at its time".into() } else { format!("Could not end: {}", clean(&input.get("note"), 200)) }, step.get("title"));
        step.set("note", &note);
        self.event(&response, &format!("{note}: {title}"), &runner.get("name"));
        self.s().log(if ok { "step undone" } else { "undo failed" }, &title, &obj! { "id": runner.get("name") }, &note.into());
        if !ok {
            self.tell(&response, &format!("Could not end: {title}"), &"high".into());
        }
        Ok(V::Undefined)
    }

    // ---------- proof, watch and undo ----------
    /// The step that pushed a commit, or undefined.
    fn pushed(steps: &V) -> V {
        steps.find(|step| step.dig("result.commit").truthy() && step.get("deliver") == "push")
    }
    /// All steps are through. A change is done only when a later check confirms it.
    fn watch(&self, response: &V) {
        let (s, signal, steps) = (self.s(), response.get("signal"), response.get("steps"));
        if signal.get("monitor_id").truthy() {
            return self.watch_check(response);
        }
        let (pushed, pr) = (Responses::pushed(&steps), steps.find(|step| step.dig("result.pr_url").truthy()));
        let (commanded, found) = (steps.some(|step| step.get("action") == "command" && step.get("state") == "done"), !signal.get("finding_ids").is_empty());
        let proof = found || signal.get("packages").truthy();
        if !(pushed.truthy() || pr.truthy() || commanded && found) || !proof && pushed.falsy() {
            let note = steps.map(|step| step.get("note")).filter(V::truthy).at(-1).or("Done");
            return self.end(response, "done", &note, &V::Undefined);
        }
        response.set("state", "watching");
        response.set("baseline", s.monitors_down().map(|monitor| monitor.get("id")));
        let (until, what, note) = if pr.truthy() && pushed.falsy() {
            (7.0 * DAY, "merge", "Waiting for the pull request to be merged")
        } else {
            (60.0 * MINUTE, "proof", if signal.get("server_id").truthy() { "Waiting for the next report from the server" } else { "Waiting for the next scan" })
        };
        response.set("watch", obj! { "until": iso(js::now() + until), "for": what, "note": note });
        self.own_event(response, note);
        if pushed.truthy() && signal.get("repo_id").truthy() {
            spawn(async move {
                if let Err(error) = s.start(&signal.get("repo_id"), "incremental", &V::Undefined, &obj! { "ai": false }).await {
                    log_error!("Scan after a fix failed: {error}");
                }
            });
        }
    }
    fn check(&self, response: &V) -> Result<()> {
        if response.dig("signal.monitor_id").truthy() {
            self.prove(response);
            return Ok(());
        }
        let (s, signal, watch, repo) = (self.s(), response.get("signal"), response.get("watch"), self.repo_of(response));
        let (findings, merge) = (s.findings_of(&signal.get("finding_ids"))?, watch.get("for") == "merge");
        if watch.get("for") == "proof" && response.get("undo_ask").falsy() {
            let (named, before) = (repo.dig("autopilot.monitors"), response.get("baseline"));
            let down = s.monitors_down().find(|monitor| !before.includes(monitor.get("id")) && (named.is_empty() || named.includes(monitor.get("id"))));
            if down.truthy() && self.can_undo(response).truthy() {
                self.own_event(response, &format!("{} went down after this change", down.get("name")));
                if !named.is_empty() && self.mode() == "auto" {
                    self.undo(&response.get("id"), &obj! { "id": "cState" })?;
                    return Ok(());
                }
                response.set("undo_ask", "none");
                self.touch(response);
                let title = format!("{} went down after \"{}\". Undo it?", down.get("name"), response.get("title"));
                let (input, response) = (obj! { "title": text::cut(&title, 200), "agent": "cState Security", "expiresIn": 3600 }, response.clone());
                spawn(async move {
                    if let Ok(ask) = s.asks.create(&input, &obj! { "id": "cstate-security", "scopes": arr!["agent"] }).await {
                        response.set("undo_ask", ask.get("id"));
                        s.responses.touch(&response);
                        let _ = s.store.save();
                    }
                });
                return Ok(());
            }
        }
        let pushed = Responses::pushed(&response.get("steps"));
        let since = pushed.get("ended_at");
        let after = |scan: &V| scan.get("kind") != "pr" && scan.get("ended_at").truthy() && scan.get("ended_at").s() > since.s() && scan.get("state") != "failed";
        let scanned = repo.falsy() || pushed.falsy() || self.store.repo(repo.get("id").s()).get("scans").some(after);
        let fixed = if findings.is_empty() { scanned && s.packages_gone(&signal) } else { findings.every(|finding| finding.get("state") == "fixed") };
        // Monitors get at least ten minutes to notice a problem.
        let calm = merge || pushed.falsy() || js::now() - date::time_of(&since) > 10.0 * MINUTE;
        let end = |state: &str, text: &str| self.end(response, state, &text.into(), &V::Undefined);
        if fixed && scanned && calm {
            end("done", if findings.is_empty() { "The new versions are in place" } else { "The next scan does not find it any more" });
        } else if js::now() > date::time_of(&watch.get("until")) {
            if merge {
                end("stopped", "The pull request was not merged in 7 days");
            } else if scanned && !fixed {
                end("failed", "The change is in, but the next check still finds the problem");
            } else {
                end("done", "Shipped. No later check confirmed it.");
            }
        }
        Ok(())
    }
    pub fn can_undo(&self, response: &V) -> V {
        let can = |step: &V| step.get("state") == "done" && self.undoable(step, response);
        (!one_of(&response.get("state"), &["asking", "undoing", "undone"]) && response.get("steps").some(can)).into()
    }
    /// A pushed commit is taken back in its repository, so that must still be here.
    fn undoable(&self, step: &V, response: &V) -> bool {
        let in_time = || step.get("undo_at").falsy() || date::time_of(&step.get("undo_at")) > js::now();
        is_up(step)
            || step.get("deliver") == "push" && step.dig("result.commit").truthy() && self.entry("repos", &response.dig("signal.repo_id")).truthy()
            || step.get("action") == "command" && step.get("can_undo").truthy() && in_time()
    }
    pub fn undo(&self, id: &V, principal: &V) -> Result<V> {
        let (s, response) = (self.s(), self.find(id)?);
        need!(self.can_undo(&response).truthy(), "There is nothing to undo.", 409);
        self.event(&response, "Undo started", &s.who(principal).into());
        s.log("undo started", &response.get("title"), principal, &V::Undefined);
        response.assign(&obj! { "state": "undoing", "ended_at": V::Null, "watch": V::Null });
        // A step that still waits must not run after the undo.
        self.end_work(&response);
        let (repo, title, mut jobs) = (self.repo_of(&response), response.get("title"), 0);
        // The last step comes back first.
        for step in response.get("steps").filter(|step| step.get("state") == "done" && self.undoable(step, &response)).list().iter().rev() {
            if step.get("undo").truthy() {
                self.lower(&response, step);
                continue;
            }
            let base = obj! {
                "response_id": response.get("id"), "step_id": step.get("id"), "undoing": true, "kind": "undo", "title": format!("Undo: {title}"), "want_runner": step.get("runner_id").or("any"), "of": step.get("job_id"), "minutes": 15
            };
            s.runners.add(&if step.get("action") == "command" {
                obj! { ..base, "command": step.get("command"), "params": self.entry("jobs", &step.get("job_id")).get("params").or(step.get("params")), "server": response.dig("signal.server_id") }
            } else {
                obj! { ..base, "want_runner": "any", "repo": Responses::target(&repo), "deliver": "push", "revert": step.dig("result.commit"), "message": format!("Revert \"{title}\"") }
            });
            jobs += 1;
        }
        if jobs == 0 {
            self.end_undo(&response);
        }
        self.touch(&response);
        self.store.save()?;
        self.get(id)
    }
    /// Take a shield down: at its end, or when a person presses Undo.
    fn lower(&self, response: &V, step: &V) {
        let (connection, key) = (self.entry("connections", &step.get("connection")), format!("{}:{}", response.get("id"), step.get("id")));
        if !self.lowering.borrow_mut().insert(key.clone()) {
            return;
        }
        let (s, response, step) = (self.s(), response.clone(), step.clone());
        spawn(async move {
            let (me, title) = (&s.responses, step.get("title"));
            let down = async {
                need!(connection.truthy(), "The connection was removed. Take the shield down at the provider.");
                s.connections.lower(&connection, &step.get("undo")).await
            };
            // Saved as lowered only when the provider said so. A restart in between tries again.
            match down.await {
                Ok(_) => {
                    step.set("lowered", true);
                    me.retest(&response, &step);
                    let failed = step.get("state") == "failed";
                    if !failed {
                        step.set("state", "undone");
                        step.set("note", "Ended");
                    }
                    me.own_event(&response, &format!("{}: {title}", if failed { "Not up any more" } else { "Ended" }));
                }
                Err(error) => {
                    step.set("tries", step.get("tries").or(0).num() + 1.0);
                    step.set("undo_at", iso(js::now() + 2.0 * MINUTE));
                    step.set("note", format!("Could not end: {}", clean(&error.message.into(), 200)));
                    if step.get("tries") == 3 {
                        me.tell(&response, &format!("Could not end: {title}"), &"high".into());
                    }
                }
            }
            me.lowering.borrow_mut().remove(&key);
            me.touch(&response);
            let _ = s.store.save();
        });
    }
    /// A gate counts only after cState tried the page from outside. Cloudflare needs a few seconds for a new rule.
    fn retest(&self, response: &V, step: &V) {
        let (s, host) = (self.s(), response.dig("signal.host"));
        if step.get("shield") == "ip_gate" && host.truthy() {
            spawn(async move {
                js::sleep(8000.0).await;
                let _ = s.surface.visit(&host).await;
            });
        }
    }
    pub fn stop(&self, id: &V, principal: &V) -> Result<V> {
        let response = self.find(id)?;
        need!(!ended(&response), "This response has ended.", 409);
        self.cancel(&response, "Stopped by a person", principal);
        self.store.save()?;
        self.get(id)
    }
    fn cancel(&self, response: &V, text: &str, principal: &V) {
        self.end_work(response);
        self.end(response, "stopped", &text.into(), principal);
    }
    /// Nothing of this response starts any more: no job, no question, no waiting step.
    fn end_work(&self, response: &V) {
        for job in self.store.main.get("jobs").values() {
            if job.get("response_id") == response.get("id") && active(&job) {
                Responses::stop_job(&job);
            }
        }
        let mut asks = Responses::open_asks(&response.get("steps"));
        if response.get("undo_ask").truthy() {
            asks.push(response.get("undo_ask"));
            response.set("undo_ask", V::Null);
        }
        self.withdraw(asks);
        for step in response.get("steps").list() {
            if !settled(&step) {
                step.set("state", "skipped");
                step.set("ended_at", now_iso());
            }
        }
    }
    /// The runner hears it at its next report, and stops.
    fn stop_job(job: &V) {
        job.set("state", "stopped");
        job.set("ended_at", now_iso());
        job.delete("task");
    }
    /// The questions of these steps that nobody answered yet.
    fn open_asks(steps: &V) -> Vec<V> {
        steps.list().iter().filter(|step| step.get("state") == "asking" && step.get("ask_id").truthy()).map(|step| step.get("ask_id")).collect()
    }
    /// Take open questions off the phones.
    fn withdraw(&self, ids: Vec<V>) {
        if ids.is_empty() {
            return;
        }
        let s = self.s();
        spawn(async move {
            if let Err(error) = s.asks.withdraw(&ids.into()).await {
                log_error!("An ask was not closed: {error}");
            }
        });
    }
    /// Autonomy went off. Work that cState started by itself ends, except a command that runs on a server now and a call that is on its way.
    /// What a person started or approved goes on.
    pub fn halt(&self) -> Result<()> {
        for response in self.open().list() {
            if response.get("approved").truthy() || one_of(&response.get("state"), &["watching", "undoing"]) {
                continue;
            }
            let steps = response.get("steps");
            let ends = |step: &V| {
                let job = self.entry("jobs", &step.get("job_id"));
                let own = step.get("approved").falsy() && !settled(step) && step.get("action") != "page";
                own && if active(&job) { job.get("state") == "queued" || job.get("kind") != "command" } else { step.get("state") != "running" }
            };
            let open = steps.filter(ends);
            if open.is_empty() {
                continue;
            }
            self.withdraw(Responses::open_asks(&open));
            for step in open.list() {
                let job = self.entry("jobs", &step.get("job_id"));
                if active(&job) {
                    Responses::stop_job(&job);
                }
                step.assign(&obj! { "state": "skipped", "note": "Autonomy was turned off", "ended_at": now_iso() });
            }
            if steps.every(settled) && !steps.some(|step| step.get("state") == "done" && step.get("action") != "page") {
                self.end(&response, "stopped", &"Autonomy was turned off".into(), &V::Undefined);
            } else {
                self.settle(&response);
            }
        }
        Ok(())
    }
    /// cState has to ask first again. Work that no runner has taken yet goes back and asks.
    pub fn hold(&self) -> Result<()> {
        for response in self.open().list() {
            if response.get("approved").truthy() {
                continue;
            }
            let job = |step: &V| self.entry("jobs", &step.get("job_id"));
            let back = response.get("steps").filter(|step| step.get("approved").falsy() && step.get("state") == "queued" && job(step).get("state") == "queued");
            for step in back.list() {
                Responses::stop_job(&job(&step));
                step.assign(&obj! { "state": "waiting", "note": V::Null, "job_id": V::Null });
            }
            if !back.is_empty() {
                self.advance(&response);
            }
        }
        Ok(())
    }
    /// The repository was removed, so nothing may work on it any more.
    pub fn drop_repo(&self, id: &V, principal: &V) -> Result<V> {
        for response in self.open().list() {
            if response.dig("signal.repo_id") == *id {
                self.cancel(&response, "The repository was removed", principal);
            }
        }
        for job in self.store.main.get("jobs").values() {
            if job.dig("repo.id") == *id && active(&job) {
                Responses::stop_job(&job);
            }
        }
        Ok(V::Undefined)
    }
    /// After a restart. Calls that MonitorBot made itself were cut off, and their steps would stay open for good.
    pub fn resume(&self) -> Result<()> {
        let asks = self.s().asks.data();
        for response in self.all() {
            let mut cut = false;
            if response.get("undo_ask") == "none" {
                response.set("undo_ask", V::Null);
                self.touch(&response);
            }
            for step in response.get("steps").list() {
                // An older version marked a shield as lowered before the provider agreed.
                if step.get("undo").truthy() && step.get("lowered").truthy() && step.get("state") == "done" {
                    step.set("lowered", false);
                    step.set("undo_at", now_iso());
                    self.touch(&response);
                }
                if step.get("state") == "asking" && !asks.some(|ask| ask.get("id") == step.get("ask_id")) {
                    step.set("state", "waiting");
                    step.set("ask_id", V::Null);
                    cut = true;
                    continue;
                }
                if step.get("state") != "running" || step.get("handle").truthy() || self.entry("jobs", &step.get("job_id")).get("state") == "running" {
                    continue;
                }
                cut = true;
                // A second page is better than none.
                if step.get("action") == "page" {
                    step.set("state", "waiting");
                    continue;
                }
                let shield = step.get("action") == "shield";
                let note = if shield { "MonitorBot restarted before the shield was confirmed. cState takes it down." } else { "MonitorBot restarted. It is not known if this finished." };
                step.assign(&obj! { "state": "failed", "ended_at": now_iso(), "note": note });
                if step.get("undo").truthy() {
                    step.set("undo_at", now_iso());
                }
                self.own_event(&response, &format!("{}: {note}", step.get("title")));
            }
            if cut && !ended(&response) {
                self.touch(&response);
                self.advance(&response);
            }
        }
        Ok(())
    }
    pub fn retry(&self, id: &V, principal: &V) -> Result<V> {
        let s = self.s();
        s.assert_writable()?;
        let response = self.find(id)?;
        need!(one_of(&response.get("state"), &["failed", "blocked", "stopped"]), "Only a failed, blocked or stopped response can start again.", 409);
        let again = response.get("steps").filter(|step| one_of(&step.get("state"), &["failed", "blocked", "skipped"]));
        need!(!again.some(is_up), "cState is still taking a shield down. Try again in a minute.", 409);
        for step in again.list() {
            step.assign(&obj! {
                "state": "waiting", "note": V::Null, "ended_at": V::Null, "started_at": V::Null, "result": V::Null, "undo": V::Undefined, "undo_at": V::Null, "lowered": V::Undefined, "tries": V::Undefined
            });
            // A new try can bring another change, so a person has to read it again.
            if step.get("gate").truthy() {
                step.set("approved", false);
            }
        }
        response.assign(&obj! { "state": "running", "approved": true, "ended_at": V::Null, "watch": V::Null, "seen": false });
        self.event(&response, "Started again", &s.who(principal).into());
        s.log("response retried", &response.get("title"), principal, &V::Undefined);
        self.advance(&response);
        self.store.save()?;
        self.get(id)
    }
    pub fn seen(&self, id: &V) -> Result<V> {
        let response = self.find(id)?;
        response.set("seen", true);
        self.touch(&response);
        self.store.save()?;
        self.get(id)
    }
    /// A runner or a connection is new or changed, so what was blocked tries again.
    pub fn unblock(&self) -> Result<()> {
        for response in self.open().list() {
            for step in response.get("steps").list() {
                if step.get("state") == "blocked" {
                    step.set("state", "waiting");
                    step.set("note", V::Null);
                    response.set("state", "running");
                    self.advance(&response);
                }
            }
        }
        Ok(())
    }
    /// A step that could not be taken back is still in place, so the response is not undone.
    fn end_undo(&self, response: &V) {
        let left = response.get("steps").list().iter().any(|step| step.get("state") == "done" && step.get("note").s().starts_with("Undo failed: "));
        let (state, text) = if left { ("failed", "The undo failed") } else { ("undone", "Undone") };
        self.end(response, state, &text.into(), &V::Undefined);
    }
    pub(super) fn end(&self, response: &V, state: &str, text: &V, principal: &V) {
        let title = response.get("title");
        response.assign(&obj! { "state": state, "ended_at": now_iso(), "watch": V::Null });
        self.event(response, &text.text(), &if principal.truthy() { self.s().who(principal).into() } else { "cState".into() });
        self.log(&format!("response {state}"), response, principal, text);
        self.store.main.get("handled").set(response.get("key").text(), obj! { "at": js::now(), "exploited": response.dig("signal.exploited") });
        if state == "done" && response.get("by") == "rule" {
            self.tell(response, &format!("Done: {title}"), &V::Undefined);
        }
        if state == "failed" {
            self.tell(response, &format!("Needs you: {title}"), &response.dig("signal.severity"));
        }
    }
    /// A push and a message to the channels. Both are best effort.
    fn tell(&self, response: &V, title: &str, severity: &V) {
        let event = obj! { "responseId": response.get("id"), "state": response.get("state"), "title": text::cut(title, 200), "severity": severity.or("info"), "repo": response.dig("signal.repo_id").or(V::Undefined) };
        let id = format!("{}:{}:{}", response.get("id"), response.get("state"), response.get("events").len());
        self.send(&id, event);
    }
    fn send(&self, id: &str, event: V) {
        let (s, news) = (self.s(), event.clone());
        spawn(async move {
            let _ = s.events.enqueue("security.response", &news).await;
        });
        (self.s().notify)("security.response", &obj! { "id": id, ..event }, &V::Undefined);
    }

    /// Runs every five seconds.
    pub async fn tick(&self, now: f64) -> Result<()> {
        if now - self.last_tick.get() < 5000.0 {
            return Ok(());
        }
        self.last_tick.set(now);
        let s = self.s();
        s.runners.expire()?;
        let autonomy = self.store.main.dig("settings.autonomy");
        if autonomy.get("mode") == "learning" && autonomy.get("acts_from").truthy() && date::time_of(&autonomy.get("acts_from")) <= now {
            autonomy.set("mode", "auto");
            s.log("autonomy changed", &"auto".into(), &obj! { "id": "cState" }, &"The learning week is over".into());
            self.send(&format!("autonomy:{}", autonomy.get("acts_from")), obj! { "title": "cState now acts on its own. Change this under Setup.", "severity": "info" });
            self.store.save()?;
        }
        let poll = now - self.polled.get() >= 30_000.0;
        if poll {
            self.polled.set(now);
        }
        for response in self.all() {
            for step in response.get("steps").list() {
                if is_up(&step) && step.get("undo_at").truthy() && date::time_of(&step.get("undo_at")) <= now {
                    self.lower(&response, &step);
                }
                if poll && step.get("state") == "running" && step.get("handle").truthy() {
                    self.poll(&response, &step);
                }
            }
            if response.get("state") == "watching" {
                self.check(&response)?;
            }
        }
        Ok(())
    }
    /// Asks a cloud agent how far it is.
    fn poll(&self, response: &V, step: &V) {
        let key = format!("{}:{}", response.get("id"), step.get("id"));
        if !self.busy.borrow_mut().insert(key.clone()) {
            return;
        }
        let (s, connection, response, step) = (self.s(), self.entry("connections", &step.get("connection")), response.clone(), step.clone());
        spawn(async move {
            let me = &s.responses;
            let polled = async {
                let answer = if connection.truthy() { s.connections.poll_agent(&connection, &step.get("handle")).await? } else { obj! { "state": "failed", "note": "The connection was removed." } };
                if answer.falsy() {
                    return Ok(());
                }
                step.assign(&answer);
                if settled(&step) {
                    step.set("ended_at", now_iso());
                    me.own_event(&response, &format!("{}: {}", step.get("title"), step.get("note")));
                    me.advance(&response);
                }
                me.touch(&response);
                s.store.save()
            };
            if let Err(error) = polled.await {
                log_error!("Cloud agent check failed: {error}");
            }
            me.busy.borrow_mut().remove(&key);
        });
    }
}
