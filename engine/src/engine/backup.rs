//! Backups. Another computer runs the checks while the one that should do it sleeps or does not answer.
//!
//! A monitor names its backups in order. Each backup asks the main computer every 20 seconds and keeps a copy of the monitor.
//! After three questions without an answer the first backup that is awake takes over. When the main computer is back it gets
//! the checks that it missed, and an incident that is still open goes on there. Nobody hears the same thing twice.

use super::api::{Caller, KIND, OWNER};
use super::definition::{need, watched};
use super::store::{Sample, Table};
use super::{Engine, Refusal, State};
use crate::net::Request;
use crate::time::now_ms;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

const EVERY: i64 = 20_000;
const PATIENCE: i64 = 40_000;
const WAIT: Duration = Duration::from_secs(10);
/// A check of this code does not have to wait a minute for each step.
static HURRY: std::sync::LazyLock<i64> = std::sync::LazyLock::new(|| if cfg!(debug_assertions) && std::env::var_os("CSTATE_MONITOR_HURRY").is_some() { 10 } else { 1 });
/// The role of a computer that only stands by. It gets the monitors that name it, and nothing else.
pub const ROLE: &str = "backup";

/// A computer that this one stands by for.
#[derive(Serialize, Deserialize, Clone, Default, PartialEq)]
pub struct Follow { pub name: String, #[serde(default)] kind: String, #[serde(default)] copy: Vec<Copy>, #[serde(default)] channels: Vec<Value>, #[serde(default)] tests: HashMap<String, Test> }
#[derive(Serialize, Deserialize, Clone, PartialEq)]
struct Copy { site: Value, paused: bool, down: bool }
/// Whether this computer reaches the target of a copy. One that never could must not say that the target is down.
#[derive(Serialize, Deserialize, Clone, Default, PartialEq)]
struct Test { print: String, at: i64, ok: Option<bool>, reason: Option<String> }

#[derive(Default)]
pub struct Memory { watches: HashMap<String, Watch>, reports: HashMap<(String, String), Report> }
#[derive(Clone)]
struct Watch { next: i64, seen: i64, fails: u32, busy: bool }
/// What a backup said the last time that it asked.
struct Report { at: i64, ok: Option<bool>, reason: Option<String> }

fn key(id: &str) -> String { format!("follow:{id}") }
/// The id of the copy here. Two computers can have monitors with the same id.
fn copy_id(main: &str, monitor: &str) -> String { let id: String = format!("{}-{monitor}", main.chars().take(10).collect::<String>()).chars().take(80).collect(); id.trim_end_matches('-').to_owned() }
fn original(site: &Value) -> &str { site["id"].as_str().unwrap_or("") }
/// The backups that come before `me`. Nothing when `me` is not one of them.
fn before(site: &Value, me: &str) -> Option<Vec<String>> {
    let list: Vec<String> = site["backups"].as_array()?.iter().filter_map(|b| b["id"].as_str().map(str::to_owned)).collect();
    list.iter().position(|id| id == me).map(|i| list[..i].to_vec())
}

impl Engine {
    fn memory(&self) -> std::sync::MutexGuard<'_, Memory> { self.memory.lock().unwrap_or_else(|e| e.into_inner()) }
    fn follow(&self, id: &str) -> Option<Follow> { self.store.meta(&key(id)).ok().flatten().and_then(|f| serde_json::from_str(&f).ok()) }
    fn save_follow(&self, id: &str, f: &Follow) -> Result<(), Refusal> { Ok(self.store.set_meta(&key(id), &serde_json::to_string(f).unwrap_or_default())?) }
    pub fn follows(&self) -> Result<Vec<String>, Refusal> { Ok(self.store.keys("follow:")?) }

    /// Starts to stand by for another computer.
    pub fn start_to_follow(&self, id: &str, name: &str, kind: &str) -> Result<(), Refusal> {
        need!(self.node()?.id() != id, "A computer cannot be its own backup.");
        let mut f = self.follow(id).unwrap_or_default();
        f.name = name.into(); f.kind = kind.into();
        self.save_follow(id, &f)?;
        // Asks at once, because the person looks at the result now.
        if let Some(w) = self.memory().watches.get_mut(id) { w.next = 0; }
        Ok(())
    }
    pub fn unfollow(&self, id: &str) -> Result<(), Refusal> {
        self.hand_back(id)?;
        for c in self.follow(id).unwrap_or_default().copy { self.forget_run(&copy_id(id, original(&c.site)), now_ms(), true)?; }
        self.store.delete_meta(&key(id))?;
        self.memory().watches.remove(id);
        Ok(())
    }
    pub fn follow_list(&self) -> Result<Vec<Value>, Refusal> {
        Ok(self.follows()?.iter().filter_map(|id| {
            let f = self.follow(id)?;
            let active = self.states().values().filter(|s| s.site["standbyOf"]["id"] == id.as_str()).count();
            let seen = self.memory().watches.get(id).map(|w| w.seen);
            Some(json!({ "id": id, "name": f.name, "kind": f.kind, "monitors": f.copy.len(), "active": active, "seen": seen }))
        }).collect())
    }

    // MARK: the main computer

    /// A backup asks. It says what it can reach and which checks it ran, and it gets the monitors that name it.
    pub fn answer_backup(&self, who: &Caller, v: &Value) -> Result<Value, Refusal> {
        need!(who.space.is_none() && who.person == OWNER, "Only a computer of the same person can be a backup.");
        let mut list = vec![];
        for (site, paused) in self.store.monitors()?.into_iter().filter(|(site, _)| before(site, &who.id).is_some()) {
            let id = original(&site).to_owned();
            let test = &v["ready"][&id];
            self.memory().reports.insert((id.clone(), who.id.clone()), Report { at: now_ms(), ok: test["ok"].as_bool(), reason: test["reason"].as_str().map(str::to_owned) });
            if let Some(run) = v["ran"].as_array().into_iter().flatten().find(|r| r["monitor"] == id.as_str()) { self.take_back(&site, run)?; }
            let down = self.states().get(&id).is_some_and(|s| s.down);
            list.push(Copy { site, paused, down });
        }
        let offline = self.states().values().any(|s| s.offline);
        let channels = if list.is_empty() { vec![] } else { self.store.all(Table::Channels)? };
        Ok(json!({ "name": self.options.name, "kind": KIND, "offline": offline, "follows": self.follows()?, "monitors": list, "channels": channels }))
    }
    /// Adds the checks of a backup to the history, where this computer has none of its own.
    fn take_back(&self, site: &Value, run: &Value) -> Result<(), Refusal> {
        let id = original(site);
        for s in run["samples"].as_array().into_iter().flatten() {
            let Some(at) = s[0].as_i64().filter(|at| *at <= now_ms()) else { continue };
            if self.store.has_sample_near(id, at, super::interval(site) / 2)? { continue; }
            self.store.add_sample(id, &Sample { at, ok: s[1] == true, latency_ms: s[2].as_i64(), reason: s[3].as_str().map(str::to_owned) }, watched(site))?;
        }
        if run["down"].is_object() {
            let known = { let mut states = self.states(); states.get_mut(id).is_none_or(|s| { let known = s.down; s.down = true; s.next = now_ms(); known }) };
            // The backup told people already. This computer tells them when it is over.
            if !known { self.went_down(site, &Sample { at: run["down"]["at"].as_i64().unwrap_or_else(now_ms), ok: false, latency_ms: None, reason: run["down"]["reason"].as_str().map(str::to_owned) }, false)?; }
        }
        Ok(())
    }
    /// Right after a start or a sleep a backup can know about a problem already, and people too. It reports within seconds.
    pub(super) fn waits_for_backups(&self, site: &Value) -> bool {
        let Some(list) = site["backups"].as_array().filter(|l| !l.is_empty()) else { return false };
        let awake = self.awake_since.load(std::sync::atomic::Ordering::Relaxed);
        if now_ms() - awake > 45_000 { return false; }
        let memory = self.memory();
        list.iter().any(|b| memory.reports.get(&(original(site).to_owned(), b["id"].as_str().unwrap_or("").to_owned())).is_none_or(|r| r.at < awake))
    }
    /// How each backup of a monitor does now, for the apps.
    pub(super) fn with_backups(&self, mut monitor: Value, site: &Value) -> Value {
        if let Some(list) = site["backups"].as_array().filter(|l| !l.is_empty()) {
            let memory = self.memory();
            monitor["backups"] = list.iter().map(|b| {
                let report = memory.reports.get(&(original(site).to_owned(), b["id"].as_str().unwrap_or("").to_owned())).filter(|r| now_ms() - r.at < 90_000);
                let state = match report { None => "away", Some(Report { ok: Some(true), .. }) => "ready", Some(Report { ok: Some(false), .. }) => "unreachable", Some(_) => "new" };
                json!({ "id": b["id"], "name": b["name"], "state": state, "reason": report.and_then(|r| r.reason.clone()) })
            }).collect();
        }
        if site["standbyOf"].is_object() { monitor["standbyOf"] = site["standbyOf"].clone(); }
        monitor
    }

    // MARK: the backup

    pub async fn stand_by(self: Arc<Self>) {
        let mut last = now_ms();
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let now = now_ms();
            // This computer slept. The silence says nothing about the others.
            if now - last > 10_000 { for w in self.memory().watches.values_mut() { w.fails = 0; w.seen = now; w.next = now + 8_000; } }
            last = now;
            for id in self.follows().unwrap_or_default() {
                let due = { let mut m = self.memory(); let w = m.watches.entry(id.clone()).or_insert(Watch { next: now, seen: now, fails: 0, busy: false }); let due = !w.busy && w.next <= now; w.busy |= due; due };
                if !due { continue; }
                let engine = self.clone();
                tokio::spawn(async move {
                    let next = match engine.ask_main(&id).await { Ok(wait) => wait, Err(Refusal(_, e)) => { eprintln!("Backup of {id}: {e}"); EVERY } };
                    if let Some(w) = engine.memory().watches.get_mut(&id) { w.busy = false; w.next = now_ms() + next / *HURRY; }
                });
            }
        }
    }
    /// Asks the main computer one time. Returns the wait until the next question.
    async fn ask_main(&self, id: &str) -> Result<i64, Refusal> {
        let Some(mut f) = self.follow(id) else { return Ok(EVERY) };
        let ran = self.runs(id, &f)?;
        let ready: serde_json::Map<String, Value> = f.copy.iter().filter_map(|c| f.tests.get(original(&c.site)).map(|t| (original(&c.site).to_owned(), json!({ "ok": t.ok, "reason": t.reason })))).collect();
        let answer = self.question(id, json!({ "ready": ready, "ran": ran })).await;
        match answer {
            // The person took the access away.
            Some((401 | 403, _)) => { self.unfollow(id)?; return Ok(EVERY); }
            Some((status, v)) if status != 200 || v["offline"] != true => {
                if let Some(w) = self.memory().watches.get_mut(id) { w.fails = 0; w.seen = now_ms(); }
                let returned = self.hand_back(id)?;
                if status != 200 { return Ok(EVERY); }
                for r in &ran { self.forget_run(&copy_id(id, r["monitor"].as_str().unwrap_or("")), r["samples"].as_array().and_then(|s| s.last()).and_then(|s| s[0].as_i64()).unwrap_or(0), r["down"].is_object())?; }
                let old = f.clone();
                f.name = v["name"].as_str().unwrap_or(&f.name).into();
                f.kind = v["kind"].as_str().unwrap_or(&f.kind).into();
                f.copy = serde_json::from_value(v["monitors"].clone()).unwrap_or_default();
                f.channels = v["channels"].as_array().cloned().unwrap_or_default();
                f.tests.retain(|m, _| f.copy.iter().any(|c| original(&c.site) == m));
                self.rehearse(&mut f).await;
                // The person can have stopped it while the tests ran.
                if self.follow(id).is_none() { return Ok(EVERY); }
                if f != old { self.save_follow(id, &f)?; }
                // The checks that ran here go back at once.
                let more = returned > 0 || !self.runs(id, &f)?.is_empty();
                return Ok(if more { 500 } else if f.tests != old.tests { 1_000 } else if f.copy.is_empty() { 60_000 } else { EVERY });
            }
            _ => {}
        }
        let (fails, seen) = { let mut m = self.memory(); match m.watches.get_mut(id) { Some(w) => { w.fails += 1; (w.fails, w.seen) } None => return Ok(EVERY) } };
        if fails < 3 || now_ms() - seen < PATIENCE / *HURRY { return Ok(5_000); }
        // Without internet this computer cannot say who is at fault.
        if !super::checks::online().await { return Ok(10_000); }
        self.take_over(id, &f).await?;
        Ok(10_000)
    }
    async fn question(&self, id: &str, body: Value) -> Option<(u16, Value)> {
        let ask = Request { method: "POST".into(), path: "/v1/backup".into(), body: body.to_string(), ..Default::default() };
        let r = tokio::time::timeout(WAIT, self.node().ok()?.request(id, &ask, WAIT)).await.ok()?.ok()?;
        // It stops at this moment.
        if r.status == 503 { return None; }
        Some((r.status, serde_json::from_str(&r.body).unwrap_or_default()))
    }

    /// Runs the monitors that no earlier backup runs.
    async fn take_over(&self, id: &str, f: &Follow) -> Result<(), Refusal> {
        let me = self.node()?.id();
        let mut awake: HashMap<String, bool> = HashMap::new();
        let mut count = 0;
        let mut spaces = vec![];
        for c in &f.copy {
            let mut mine = !c.paused && f.tests.get(original(&c.site)).is_none_or(|t| t.ok != Some(false));
            for other in before(&c.site, &me).unwrap_or_default() {
                if !mine { break; }
                let up = match awake.get(&other) { Some(up) => *up, None => {
                    let up = self.question(&other, json!({})).await.is_some_and(|(status, v)| status == 200 && v["offline"] != true && v["follows"].as_array().is_some_and(|l| l.iter().any(|x| x == id)));
                    awake.insert(other.clone(), up); up } };
                if up { mine = false; }
            }
            let own = copy_id(id, original(&c.site));
            if !mine { self.states().remove(&own); continue; }
            count += 1;
            if !spaces.contains(&c.site["space"]) { spaces.push(c.site["space"].clone()); }
            if self.states().contains_key(&own) { continue; }
            let mut site = c.site.clone();
            site["id"] = json!(own);
            site["standbyOf"] = json!({ "id": id, "name": f.name, "monitor": original(&c.site) });
            site.as_object_mut().unwrap().remove("backups");
            let known = c.down || self.store.all(Table::Records)?.iter().any(|r| r["monitorId"] == own.as_str() && r["state"] == "active");
            let last = self.store.last_sample(&own)?;
            self.states().insert(own, State { site, paused: false, next: now_ms(), running: false, fails: 0, last, offline: false, down: known, beat: None });
        }
        // A Mac that sleeps is normal. A server that does not answer is not.
        if count > 0 && f.kind == "server" {
            let space = if spaces.len() == 1 { spaces.remove(0) } else { Value::Null };
            self.raise(json!({ "key": format!("away:{id}"), "title": format!("{} does not answer", f.name), "message": format!("{} runs its {} now.", self.options.name, if count == 1 { "monitor".into() } else { format!("{count} monitors") }),
                "level": "time-sensitive", "page": true, "space": space, "source": self.options.name, "via": id }))?;
        }
        Ok(())
    }
    /// The main computer answers again. Returns how many monitors stopped here.
    fn hand_back(&self, id: &str) -> Result<usize, Refusal> {
        let count = { let mut states = self.states(); let all = states.len(); states.retain(|_, s| s.site["standbyOf"]["id"] != id); all - states.len() };
        self.resolve_key(&format!("away:{id}"))?;
        Ok(count)
    }
    /// The checks that ran here and that the main computer does not have yet.
    fn runs(&self, id: &str, f: &Follow) -> Result<Vec<Value>, Refusal> {
        let records = self.store.all(Table::Records)?;
        let mut list = vec![];
        for c in &f.copy {
            let own = copy_id(id, original(&c.site));
            let samples = self.store.first_samples(&own, 1500)?;
            let open = records.iter().find(|r| r["monitorId"] == own.as_str() && r["state"] == "active");
            if samples.is_empty() && open.is_none() { continue; }
            let down = open.map(|r| json!({ "at": r["date"].as_str().and_then(|d| chrono::DateTime::parse_from_rfc3339(d).ok()).map(|d| d.timestamp_millis()), "reason": r["summary"] }));
            list.push(json!({ "monitor": original(&c.site), "down": down, "samples": samples.iter().map(|s| json!([s.at, s.ok, s.latency_ms, s.reason])).collect::<Vec<_>>() }));
            if list.len() >= 40 { break; }
        }
        Ok(list)
    }
    /// The main computer has these checks now. An open incident goes on there, so it closes here without a word.
    /// `down`: it knows about the incident. One that opened after the question goes with the next one.
    fn forget_run(&self, own: &str, until: i64, down: bool) -> Result<(), Refusal> {
        self.store.delete_samples(own, until)?;
        if !down { return Ok(()); }
        for r in self.store.all(Table::Records)?.into_iter().filter(|r| r["monitorId"] == own && r["state"] == "active") { self.store.delete(Table::Records, r["id"].as_str().unwrap_or(""))?; }
        self.close_quietly(&format!("monitor:{own}"))
    }
    /// Tries each target one time while all is well.
    async fn rehearse(&self, f: &mut Follow) {
        let start = Instant::now();
        for c in f.copy.iter().filter(|c| !c.paused) {
            if start.elapsed() > Duration::from_secs(10) { return; }
            let id = original(&c.site);
            let print = super::store::hash(&super::definition::target(&c.site));
            let now = now_ms();
            if let Some(t) = f.tests.get(id) && t.print == print && now - t.at < if t.ok == Some(true) { 6 * 3_600_000 } else { 600_000 } { continue; }
            // When it is down for the main computer too, a failure here says nothing.
            if c.down { continue; }
            let (ok, reason) = if self.checker.is_loopback(&c.site).await { (Some(false), Some(format!("The address is on {} itself", f.name))) } else {
                let _slot = self.slots.acquire().await;
                let mut site = c.site.clone();
                site["timeout"] = json!(super::timeout(&site).min(8_000));
                let o = self.checker.run(&site).await;
                if o.offline { return; }
                (Some(o.result.is_ok()), o.result.err())
            };
            f.tests.insert(id.to_owned(), Test { print, at: now, ok, reason });
        }
    }
    /// The channels of the main computer, so its people hear about a problem from the backup.
    pub(super) fn channels_of(&self, main: &str) -> Vec<Value> { self.follow(main).map(|f| f.channels).unwrap_or_default() }
}
