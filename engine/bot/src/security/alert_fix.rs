//! From alert to fix. A check fails, an agent finds the cause and writes a change, a person approves it, a runner sends it, and the
//! same check runs again. Only a passed check ends the work.
//! The monitors are in this program, or in the engine on the same Mac (`MONITORBOT_ENGINE_FILE`).
use std::path::PathBuf;

use super::{responses::clean, service::SecurityService, tasks::check_task};
use crate::prelude::*;

const MINUTE: f64 = 60_000.0;
/// How long the same check may take to pass again after the fix is in. A deploy needs its time.
const PROOF: f64 = 30.0 * MINUTE;

/// Asks the engine on this computer.
async fn engine(file: PathBuf, method: &str, path: &str, body: &V, revision: &V) -> Result<V> {
    let settings = V::parse_bytes(&std::fs::read(&file).map_err(Error::from)?)?;
    let init = if method == "GET" { Init::get() } else { Init::json(body).method(method) };
    let init = init.header("Authorization", format!("Bearer {}", settings.get("token").text())).header("If-Match", revision.text_or_empty()).timeout(60_000.0);
    let answer = fetch(&format!("http://127.0.0.1:{}/v1/{path}", settings.get("port").num() as u16), init).await?;
    let (ok, status, body) = (answer.ok(), answer.status, answer.json().await.unwrap_or(V::Null));
    need!(ok, body.dig("error.message").or(body.get("error")).or(format!("The monitor on this computer answered with status {status}.")).text(), 502);
    Ok(body)
}
fn engine_file() -> Option<PathBuf> {
    Some(env::text("MONITORBOT_ENGINE_FILE")).filter(|file| !file.is_empty()).map(PathBuf::from)
}
fn is_id(id: &V) -> bool {
    re!(r"^[\w.:-]{1,200}$").test(id.text_or_empty())
}
/// What one monitor says now: `{ id, name, type, target, ok, reason, at }`. `ok` is null when nobody knows.
async fn look(s: &SecurityService, id: &V) -> Result<V> {
    need!(is_id(id), "Monitor not found.", 404);
    let (state, last, target) = match engine_file() {
        Some(file) => {
            let state = engine(file, "GET", &format!("monitors/{id}"), &V::Null, &V::Null).await?.get("state");
            (state.clone(), state.get("last"), state.get("target"))
        }
        None => {
            let site = s.runtime.definition(id, false)?;
            let state = s.runtime.list().find(|monitor| monitor.get("id") == *id);
            (state.clone(), state.get("last"), site.get("url").or(site.get("host")))
        }
    };
    let known = last.truthy() && state.get("unknown").falsy() && state.get("paused").falsy();
    Ok(obj! {
        "id": id, "name": clean(&state.get("name").or(id), 100), "type": state.get("type"), "target": clean(&target, 300), "ok": if known { last.get("ok") } else { V::Null },
        "reason": clean(&last.get("reason").or(last.get("message")).or(last.get("error")), 500), "at": last.get("at").or(V::Null)
    })
}
/// Runs the check once. Null when it could not run, for example without internet.
async fn run_again(s: &SecurityService, id: &V) -> Result<V> {
    if let Some(file) = engine_file() {
        let sample = engine(file, "POST", &format!("monitors/{id}/run"), &V::obj(), &V::Null).await?.get("sample");
        return Ok(if sample.truthy() { sample } else { V::Null });
    }
    // A scheduled run can be busy. This check waits for it, up to a minute.
    for _ in 0..600 {
        if !s.runtime.running.get() {
            break;
        }
        crate::js::sleep(100.0).await;
    }
    let run = s.runtime.run(id, None, false).await?;
    Ok(if run.get("skipped").is_empty() { look(s, id).await? } else { V::Null })
}
/// Writes the cause and the fix into the incident. A server with a public page keeps them here only: a person publishes the words.
async fn keep(signal: &V, words: V) -> Result<()> {
    let Some(file) = engine_file() else { return Ok(()) };
    let id = signal.get("monitor_id");
    let records = engine(file.clone(), "GET", "records", &V::Null, &V::Null).await?.get("records");
    let mine = records.filter(|record| record.get("monitorId") == id && record.get("automated") == true);
    let latest = mine.list().into_iter().max_by(|a, b| a.get("date").s().cmp(b.get("date").s()));
    let Some(record) = latest else { return Ok(()) };
    engine(file, "PATCH", &format!("records/{}", record.get("id")), &words, &record.get("revision")).await.map(|_| ())
}
/// The three lines that the agent ends with. `said` is the last message of the agent.
fn parse_words(said: &str) -> V {
    let line = |name: &str| {
        let found = said.lines().rev().find_map(|line| line.trim().trim_start_matches(['*', '#', '-', ' ']).strip_prefix(name).map(|rest| rest.trim_start_matches(['*', ':', ' ']).trim_end_matches('*').trim().to_string()));
        found.filter(|text| !text.is_empty())
    };
    obj! {
        "cause": line("CAUSE").map_or(V::Null, |text| v(clean(&v(text), 500))), "fix": line("FIX").map_or(V::Null, |text| v(clean(&v(text), 500))),
        "page": line("PAGE").map_or(V::Null, |text| v(clean(&v(text), 600)))
    }
}

impl super::responses::Responses {
    /// A person lets an agent look at a failed check. Keys: `{ monitor_id, repo_id, agent, runner, command, instructions }`.
    /// The repository and the command that ships it are remembered for each monitor.
    pub async fn start_check(&self, input: &V, principal: &V) -> Result<V> {
        let s = self.s();
        s.assert_writable()?;
        let (id, main) = (input.get("monitor_id"), self.store.main.clone());
        // One fault has one owner, so two agents never undo each other.
        let mine = |response: &V| response.dig("signal.monitor_id") == id;
        if let Some(open) = self.open().list().into_iter().find(|response| mine(response)) {
            return Ok(self.summary(&open, &V::Undefined));
        }
        let check = look(&s, &id).await?;
        need!(check.get("ok") == false, if check.get("ok") == true { "This check passes now. There is nothing to fix." } else { "This check has no answer now, so nobody knows if something is broken." }, 409);
        main.or_set("monitor_repos", V::obj);
        let known = main.get("monitor_repos").by(&id);
        let repo_id = input.get("repo_id").or(known.get("repo_id"));
        need!(repo_id.truthy(), "Choose the repository of this monitor.", 422);
        s.repo(&repo_id)?;
        let command = if input.has("command") { input.get("command") } else { known.get("command") };
        let agent = self.parse_step(&obj! { "action": "agent", "deliver": "patch", "agent": input.get("agent"), "runner": input.get("runner"), "instructions": input.get("instructions") }, &V::Undefined)?;
        // A gate asks when everything before it is done, also in work that a person started.
        let steps = arr![agent, obj! { "phase": "fix", "action": "apply", "approval": "ask", "deliver": "push", "gate": true }];
        if command.truthy() {
            let ship = self.parse_step(&obj! { "action": "command", "command": &command, "phase": "ship", "approval": "ask" }, &V::Undefined)?;
            ship.set("gate", true);
            steps.push(ship);
        }
        // Another person can press the button while the check answers.
        if let Some(open) = self.open().list().into_iter().find(|response| mine(response)) {
            return Ok(self.summary(&open, &V::Undefined));
        }
        main.get("monitor_repos").set(id.text(), obj! { "repo_id": &repo_id, "command": command.or(V::Null) });
        let title = format!("{} is down", check.get("name"));
        let signal = obj! {
            "kind": "monitor", "severity": "high", "exploited": false, "title": &title, "detail": check.get("reason").or(V::Null), "repo_id": repo_id, "server_id": V::Null, "host": V::Null, "supplier": V::Null,
            "finding_ids": arr![], "monitor_id": &id, "check": check
        };
        let response = self.begin(&obj! { "key": format!("monitor:{id}"), "title": title, "signal": signal, "steps": steps, "rule": V::Null, "by": s.who(principal), "principal": principal })?;
        Ok(self.summary(&response, &V::Undefined))
    }
    /// What the runner needs for a step of this kind of work.
    pub(super) fn check_job(&self, response: &V, step: &V, base: &V, target: &V, notes: &V) -> Result<V> {
        let (signal, name) = (response.get("signal"), response.dig("signal.check.name"));
        if step.get("action") == "agent" {
            let task = check_task(&obj! { "check": signal.get("check"), "notes": notes, "instructions": step.get("instructions") });
            return Ok(obj! { ..base, "kind": "agent", "agent": step.get("agent"), "repo": target, "deliver": "patch", "message": format!("Fix: {name} is down"), "task": task, "recent": true, "minutes": 45 });
        }
        let steps = response.get("steps");
        let made = steps.find(|other| other.get("action") == "agent" && other.get("state") == "done");
        need!(made.get("job_id").truthy(), "There is no change to apply.");
        need!(made.dig("result.diff").text_or_empty().len() < 195_000, "The change is too long to read here, so nobody can approve it here.");
        // The computer that made the change has it. What a person approved never travels through this server and back.
        let message = response.get("fix").or(format!("Fix: {name} is down"));
        Ok(obj! { ..base, "kind": "apply", "repo": target, "deliver": step.get("deliver"), "of": made.get("job_id"), "want_runner": made.get("runner_id"), "message": text::cut(&message.text(), 100), "minutes": 30 })
    }
    /// The question that a person reads before a change goes out.
    pub(super) fn gate_question(&self, response: &V, steps: &V) -> (String, V) {
        let result = response.get("steps").find(|step| step.get("action") == "agent").get("result");
        let part = |label: &str, value: V| if value.truthy() { format!("{label}: {value}") } else { String::new() };
        let files = result.get("files").slice(0, Some(5)).join(", ");
        let failed: V = result.get("checks").filter(|check| check.get("ok") != true).map(|check| check.get("name"));
        let lines = [part("Cause", response.get("cause")), part("Fix", response.get("fix")), part("Files", v(files)), part("Failed checks", v(failed.join(", "))),
            // One yes is for all of these steps, so each one is named.
            if steps.len() > 1 { format!("A yes does this:\n{}", steps.list().iter().enumerate().map(|(at, step)| format!("{}. {}", at + 1, step.get("title"))).collect::<Vec<_>>().join("\n")) } else { String::new() }];
        (format!("Apply the fix for {}?", response.dig("signal.check.name")), v(lines.into_iter().filter(|line| !line.is_empty()).collect::<Vec<_>>().join("\n")))
    }
    /// The agent is done: what broke, what it changed, and the words for the page.
    pub(super) fn found_cause(&self, response: &V, said: &V) {
        let words = parse_words(&said.text_or_empty());
        let name = response.dig("signal.check.name");
        response.assign(&obj! { "cause": words.get("cause"), "fix": words.get("fix") });
        response.set("draft", obj! {
            "title": format!("{name} is down"), "body": words.get("page").or(format!("{name} does not work now. We found the cause and are fixing it.")), "affected": arr![&name], "severity": "down",
            "started_at": response.get("created_at"), "resolved_at": V::Null
        });
        let (signal, kept) = (response.get("signal"), obj! { "cause": words.get("cause"), "fix": words.get("fix") });
        spawn(async move {
            if let Err(error) = keep(&signal, kept).await {
                log_error!("The cause was not saved in the incident: {error}");
            }
        });
    }
    /// All steps are through. Now the check that failed has the last word.
    pub(super) fn watch_check(&self, response: &V) {
        let steps = response.get("steps");
        let apply = steps.find(|step| step.get("action") == "apply");
        if apply.get("state") != "done" {
            return self.end(response, "stopped", &"Nobody approved the fix. Nothing was changed.".into(), &V::Undefined);
        }
        let merge = apply.dig("result.pr_url").truthy() && apply.get("deliver") != "push";
        let (until, note) = if merge { (7.0 * 1440.0 * MINUTE, "Waiting for the pull request to be merged and the check to pass") } else { (PROOF, "Waiting for the same check to pass") };
        response.set("state", "watching");
        response.set("watch", obj! { "until": iso(js::now() + until), "for": if merge { "merge" } else { "check" }, "note": note });
        self.own_event(response, note);
    }
    /// Runs the check that failed again. It asks at most every 20 seconds, and once a minute while a pull request waits.
    pub(super) fn prove(&self, response: &V) {
        let (watch, key) = (response.get("watch"), format!("prove:{}", response.get("id")));
        let pause = if watch.get("for") == "merge" { MINUTE } else { 20_000.0 };
        if js::now() - watch.get("tried").or(0).num() < pause || !self.busy.borrow_mut().insert(key.clone()) {
            return;
        }
        watch.set("tried", js::now());
        let (s, response) = (self.s(), response.clone());
        spawn(async move {
            let me = &s.responses;
            let sample = run_again(&s, &response.dig("signal.monitor_id")).await;
            me.busy.borrow_mut().remove(&key);
            // Somebody stopped it or took it back while the check ran.
            if response.get("state") != "watching" {
                return;
            }
            match sample {
                Ok(sample) if sample.get("ok") == true => {
                    response.set("proof", obj! { "at": now_iso(), "ok": true });
                    if response.get("draft").truthy() {
                        let body = format!("{}\n\nIt works again.", response.dig("draft.body"));
                        response.get("draft").assign(&obj! { "body": body, "resolved_at": now_iso() });
                    }
                    me.end(&response, "done", &format!("{} passes the same check again", response.dig("signal.check.name")).into(), &V::Undefined);
                }
                _ if js::now() > date::time_of(&watch.get("until")) => {
                    let reason = sample.as_ref().map_or_else(|error| error.message.clone(), |sample| sample.get("reason").text_or_empty());
                    let text = format!("The fix is in, but the same check still fails. {}", clean(&v(reason), 300));
                    me.end(&response, "failed", &v(text.trim()), &V::Undefined);
                }
                Ok(_) => return,
                Err(error) => return log_error!("The check after a fix did not run: {error}"),
            }
            me.touch(&response);
            if let Err(error) = s.store.save() {
                log_error!("The result of a fix was not saved: {error}");
            }
        });
    }
}
