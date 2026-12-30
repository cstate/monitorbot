//! Runs monitors on one computer: a Mac, a server or a container. It keeps the history, opens and closes incidents and tells people.

pub mod agents;
pub mod alerts;
pub mod api;
pub mod backup;
pub mod browser;
pub mod care;
mod quiet;
pub mod checks;
pub mod control;
pub mod definition;
pub mod feeds;
pub mod files;
pub mod mesh;
pub mod remote;
pub mod store;
pub mod terminal;
pub mod trust;

use crate::net::{self, Node};
use crate::time::{iso, now_ms};
use checks::Checker;
use definition::{interval, timeout, watched};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::str::FromStr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use store::{Sample, Store, Table};
use tokio::sync::{Notify, OnceCell, Semaphore};

/// A change that is not possible, with a sentence for the person.
#[derive(Debug)]
pub struct Refusal(pub u16, pub String);
impl From<rusqlite::Error> for Refusal { fn from(e: rusqlite::Error) -> Self { eprintln!("Storage: {e}"); Self(500, "The history file could not be read or written.".into()) } }
impl From<anyhow::Error> for Refusal { fn from(e: anyhow::Error) -> Self { Self(502, e.to_string()) } }

pub struct Options {
    pub name: String,
    /// Refuses targets inside of private networks. For a location that runs monitors of people who do not trust each other.
    pub public_only: bool,
    /// The address that other computers use for heartbeats.
    pub public_url: Option<String>,
    pub net: net::Options,
    pub direct: bool,
}

struct State {
    site: Value,
    paused: bool,
    /// When the next check starts, in milliseconds since 1970.
    next: i64,
    running: bool,
    fails: i64,
    last: Option<Sample>,
    /// This computer had no internet at the last check.
    offline: bool,
    /// It is down, and people know.
    down: bool,
    beat: Option<Beat>,
    /// The first check of this failure.
    since: Option<i64>,
    /// The name of the monitor that is the reason. This one waits, and the time does not count.
    held: Option<String>,
    /// The other monitors were asked to look again for this failure.
    asked: bool,
}
#[derive(serde::Serialize, serde::Deserialize, Clone)]
struct Beat { at: i64, failed: bool, started: Option<i64>,
    /// What the job said about its last result, and the last result that was good.
    #[serde(default)] result: trust::Yield, #[serde(default)] good: trust::Yield,
    /// Why the last result is not good. The job runs, but gives nothing.
    #[serde(default)] problem: Option<String> }

/// The incident that a failed monitor opens. The same outage always gets the same id.
fn incident(site: &Value, sample: &Sample, title: &str) -> Value {
    let (id, name) = (site["id"].as_str().unwrap_or(""), site["name"].as_str().unwrap_or(""));
    let reason = sample.reason.clone().unwrap_or_default();
    let stamp: String = iso(sample.at).chars().filter(char::is_ascii_digit).collect();
    json!({ "id": format!("{}-{stamp}", id.chars().take(60).collect::<String>().trim_end_matches('-')), "recordType": "incident", "kind": "incident", "title": title, "date": iso(sample.at),
        "state": "active", "severity": "down", "affected": [name], "summary": reason, "body": format!("{reason}."), "pin": false, "revision": 1, "updatedAt": iso(sample.at), "resolvedAt": null, "monitorId": id, "space": site["space"], "automated": true })
}
fn end(record: &mut Value, at: i64) {
    record["body"] = json!(format!("{}\n\nIt works again.", record["body"].as_str().unwrap_or("")));
    record["state"] = json!("completed");
    record["resolvedAt"] = json!(iso(at));
    record["updatedAt"] = record["resolvedAt"].clone();
    record["revision"] = json!(record["revision"].as_i64().unwrap_or(1) + 1);
}

pub struct Engine {
    pub store: Store,
    pub options: Options,
    pub token: String,
    checker: Checker,
    states: Mutex<HashMap<String, State>>,
    node: OnceCell<Arc<Node>>,
    http: reqwest::Client,
    slots: Arc<Semaphore>,
    /// The computer slept or the engine started at this time.
    awake_since: std::sync::atomic::AtomicI64,
    /// A message waits to be sent.
    post: std::sync::atomic::AtomicBool,
    memory: Mutex<backup::Memory>,
    port: std::sync::atomic::AtomicU16,
    pub stop: Notify,
    /// What the app on this Mac and the iPhone of its owner say to each other.
    pub control: control::Control,
    /// The open terminals, screens and local sites of the phone.
    pub remote: remote::Remote,
    /// An item came that the other computers do not have yet.
    mesh_news: Notify,
}

impl Engine {
    pub fn new(store: Store, options: Options) -> anyhow::Result<Arc<Self>> {
        let checker = Checker::new(options.public_only)?;
        let token = match store.meta("token")? { Some(t) => t, None => { let t = crate::random_token(32); store.set_meta("token", &t)?; t } };
        let http = reqwest::Client::builder().timeout(Duration::from_secs(15)).redirect(reqwest::redirect::Policy::none()).user_agent("cState-Monitor").build()?;
        let mut states = HashMap::new();
        let open: Vec<Value> = store.all(Table::Records)?.into_iter().filter(|r| r["state"] == "active").collect();
        for (i, (site, paused)) in store.monitors()?.into_iter().enumerate() {
            let id = site["id"].as_str().unwrap_or("").to_owned();
            let beat = store.meta(&format!("beat:{id}"))?.and_then(|b| serde_json::from_str(&b).ok());
            let last = store.last_sample(&id)?;
            // An incident that was open before the restart goes on. Another one would say the same thing twice.
            // The alert counts too: a person can close the incident early, and an alert that nobody closes hides the next outage.
            let down = last.as_ref().is_some_and(|s| !s.ok) && open.iter().any(|r| r["monitorId"] == id.as_str()) || store.open_alert(&format!("monitor:{id}"))?.is_some();
            states.insert(id, State { site, paused, next: now_ms() + 300 * i as i64, running: false, fails: 0, last, offline: false, down, beat, since: None, held: None, asked: false });
        }
        Ok(Arc::new(Self { store, options, token, checker, states: Mutex::new(states), node: OnceCell::new(), http, slots: Arc::new(Semaphore::new(48)), awake_since: now_ms().into(), post: true.into(), memory: Default::default(), port: 0.into(), stop: Notify::new(), control: Default::default(), remote: Default::default(), mesh_news: Notify::new() }))
    }

    /// Starts the direct connection. The engine also works without it, for this computer only.
    pub async fn go_direct(self: &Arc<Self>) -> anyhow::Result<()> {
        let key: [u8; 32] = match self.store.meta("key")? {
            Some(hex) => data_encoding::HEXLOWER.decode(hex.as_bytes())?.try_into().map_err(|_| anyhow::anyhow!("The key of this location is damaged."))?,
            None => { let mut raw = [0u8; 32]; getrandom::fill(&mut raw)?; self.store.set_meta("key", &data_encoding::HEXLOWER.encode(&raw))?; raw }
        };
        let engine = Arc::downgrade(self);
        let handler: net::Handler = Arc::new(move |peer, request| {
            let engine = engine.clone();
            Box::pin(async move { match engine.upgrade() { Some(engine) => api::from_peer(&engine, peer, request).await, None => net::Response::error(503, "This location stops now.") } })
        });
        let engine = Arc::downgrade(self);
        let knows: net::Knows = Arc::new(move |peer| engine.upgrade().is_some_and(|e| e.store.peers().is_ok_and(|list| list.iter().any(|p| p.id == peer)) || e.store.browsers().is_ok_and(|list| list.iter().any(|p| p.id == peer))));
        remote::tidy(self);
        let engine = Arc::downgrade(self);
        let live: net::Live = Arc::new(move |connection| { let engine = engine.clone(); Box::pin(async move { if let Some(engine) = engine.upgrade() { remote::serve(engine, connection).await; } }) });
        let port = self.store.meta("udp")?.and_then(|p| p.parse().ok()).unwrap_or(0);
        let node = Node::start(key, net::Options { port, ..self.options.net.clone() }, Some(handler), Some(knows), Some(live)).await?;
        self.store.set_meta("udp", &node.port().to_string())?;
        for id in self.store.locations()?.into_iter().map(|l| l.0).chain(self.follows().unwrap_or_default()) { if let Some(list) = self.store.meta(&format!("at:{id}"))? { node.hint(&id, &serde_json::from_str::<Vec<std::net::SocketAddr>>(&list).unwrap_or_default()).await; } }
        let _ = self.node.set(node);
        let _ = self.take_relays(None).await;
        Ok(())
    }
    /// The relays of the account, `{"urls":[…],"devices":[…]}`. The relay lets in only devices of the account. When another device
    /// has access here, or can get it with a code now, this computer stays on the public relays, where everyone reaches it.
    pub async fn take_relays(&self, new: Option<serde_json::Value>) -> anyhow::Result<bool> {
        // An own choice at the start counts more.
        if !self.options.net.relays.is_empty() || self.options.net.local_only { return Ok(false); }
        if let Some(new) = &new { self.store.set_meta("relays", &new.to_string())?; }
        let kept = match new { Some(new) => new, None => self.store.meta("relays")?.and_then(|r| serde_json::from_str(&r).ok()).unwrap_or_default() };
        let list = |key: &str| -> Vec<String> { kept[key].as_array().into_iter().flatten().filter_map(|v| v.as_str().map(str::to_owned)).collect() };
        let devices = list("devices");
        let ours = !self.store.has_invites()? && self.store.peers()?.iter().chain(&self.store.browsers()?).all(|p| devices.contains(&p.id));
        let urls = if ours { list("urls") } else { vec![] };
        if let Some(node) = self.node.get() { node.use_relays(&urls).await?; }
        Ok(!urls.is_empty())
    }
    /// Writes down where a location is in this network, for a start without the internet.
    pub async fn keep_address(&self, id: &str) {
        let Some(node) = self.node.get() else { return };
        let now = serde_json::to_string(&node.seen_at(id).await).unwrap_or_default();
        let key = format!("at:{id}");
        if now.len() > 2 && self.store.meta(&key).ok().flatten().as_deref() != Some(&now) { let _ = self.store.set_meta(&key, &now); }
    }
    pub fn node(&self) -> Result<&Arc<Node>, Refusal> { self.node.get().ok_or_else(|| Refusal(503, "The direct connection is off on this location.".into())) }
    pub fn port(&self) -> u16 { self.port.load(std::sync::atomic::Ordering::Relaxed) }
    pub fn set_port(&self, port: u16) { self.port.store(port, std::sync::atomic::Ordering::Relaxed); }
    pub fn url(&self) -> String { self.options.public_url.clone().unwrap_or_else(|| format!("http://127.0.0.1:{}", self.port.load(std::sync::atomic::Ordering::Relaxed))) }
    fn states(&self) -> MutexGuard<'_, HashMap<String, State>> { self.states.lock().unwrap_or_else(|e| e.into_inner()) }

    // MARK: running

    pub async fn run(self: Arc<Self>) {
        tokio::spawn(self.clone().stand_by());
        tokio::spawn(self.clone().keep_passing());
        tokio::spawn(self.clone().keep_feeding());
        let mut before = now_ms();
        let (mut tidied, mut sent, mut minute, mut climbed) = (0, 0, 0, 0);
        loop {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let now = now_ms();
            // The computer slept. The network needs a moment, and the time until now is not watched.
            if now - before > 10_000 {
                self.awake_since.store(now, std::sync::atomic::Ordering::Relaxed);
                for s in self.states().values_mut() { s.next = s.next.max(now + 5_000); }
                if let Some(node) = self.node.get() { node.network_changed().await; }
            }
            // The clock was ahead and went back. The times that were set before it lie in the future now.
            if now < before - 1_000 {
                self.awake_since.store(now, std::sync::atomic::Ordering::Relaxed);
                for s in self.states().values_mut() {
                    s.next = now;
                    if let Some(b) = &mut s.beat { b.at = b.at.min(now); b.started = b.started.map(|t| t.min(now)); }
                }
                (tidied, sent) = (now, 0);
            }
            before = now;
            if self.post.swap(false, std::sync::atomic::Ordering::Relaxed) || now - sent > 1_000 { sent = now; if let Err(e) = self.send_due() { eprintln!("Storage: {e}"); } }
            if now - minute > 60_000 || now < minute { self.each_minute(now, minute); minute = now; }
            if now - climbed > 1_000 || now < climbed { climbed = now; if let Err(Refusal(_, e)) = self.climb(now).and_then(|_| self.expire_asks()) { eprintln!("Alerts: {e}"); } }
            if now - tidied > 3_600_000 { tidied = now; if let Err(e) = self.store.tidy() { eprintln!("Storage: {e}"); } }
            let due: Vec<String> = self.states().iter_mut().filter(|(_, s)| !s.paused && !s.running && s.next <= now).map(|(id, s)| { s.running = true; id.clone() }).collect();
            for id in due {
                let (engine, slots) = (self.clone(), self.slots.clone());
                tokio::spawn(async move { let _slot = slots.acquire_owned().await; engine.check(&id).await; });
            }
        }
    }

    /// Runs one check now and writes down what it found. `None` when the monitor is gone or has nothing to say yet.
    pub async fn check(&self, id: &str) -> Option<Sample> {
        let (site, beat) = { let states = self.states(); let s = states.get(id)?; (s.site.clone(), s.beat.clone()) };
        let at = now_ms();
        let (result, latency, offline) = if site["type"] == "heartbeat" {
            match self.missed(&site, beat.as_ref(), at) { None => { self.finish(id, at, interval(&site)); return None; } Some(result) => (result, None, false) }
        } else {
            let o = self.checker.run(&site).await;
            if let Some(tools) = &o.tools && let Err(Refusal(_, text)) = self.watch_tools(&site, tools) { eprintln!("{id}: {text}"); }
            (o.result, o.latency, o.offline)
        };
        if offline {
            if let Some(s) = self.states().get_mut(id) { s.offline = true; }
            self.finish(id, at, interval(&site).min(20_000));
            return None;
        }
        if result.is_err() && let Some(work) = self.work_on(id) {
            let mut states = self.states();
            if let Some(s) = states.get_mut(id).filter(|s| !s.down) { s.held = Some(work); s.fails = 0; s.since = None; s.asked = false; drop(states); self.finish(id, at, interval(&site)); return None; }
        }
        if result.is_err() && self.hold(id, at) { self.finish(id, at, interval(&site).min(20_000)); return None; }
        let sample = Sample { at, ok: result.is_ok(), latency_ms: latency, reason: result.err() };
        let limit = if site["type"] == "heartbeat" { 1 } else { site["failAfter"].as_i64().unwrap_or(2) };
        let waits = !sample.ok && self.waits_for_backups(&site);
        let (change, next) = {
            let mut states = self.states();
            // Deleted while the check ran.
            let s = states.get_mut(id)?;
            s.offline = false;
            s.last = Some(sample.clone());
            s.held = None;
            s.fails = if sample.ok { 0 } else { s.fails + 1 };
            if sample.ok { s.since = None; s.asked = false; }
            let ready = !sample.ok && !s.down && s.fails >= limit && !waits;
            let since = s.since.unwrap_or(at);
            let ready = ready && (site["type"] == "heartbeat" && !site["dependsOn"].is_string() || matches!(Self::verdict(&mut states, id, since, true), trust::Verdict::Counts));
            let s = states.get_mut(id)?;
            let change = if sample.ok && s.down { s.down = false; Some(false) } else if ready { s.down = true; Some(true) } else { None };
            // A first failure is checked again soon, so a real problem is known fast and a single lost packet wakes nobody.
            (change, if !sample.ok && !s.down { interval(&s.site).min(if s.fails >= limit { 3_000 } else { 10_000 }) } else { interval(&s.site) })
        };
        if let Err(e) = self.store.add_sample(id, &sample, watched(&site)) { eprintln!("Storage: {e}"); }
        self.finish(id, at, next);
        let told = match change { Some(true) => self.went_down(&site, &sample, true), Some(false) => self.came_back(&site, &sample), None => Ok(()) };
        if let Err(Refusal(_, text)) = told { eprintln!("{id}: {text}"); }
        Some(sample)
    }
    /// An MCP server that suddenly gives other tools can be an attack. It still works, so people get an alert and it does not count as down.
    fn watch_tools(&self, site: &Value, tools: &monitorbot::mcp_tools::Tools) -> Result<(), Refusal> {
        let id = site["id"].as_str().unwrap_or("");
        let key = format!("mcp-tools:{id}");
        let known: Option<Value> = self.store.meta(&key)?.and_then(|text| serde_json::from_str(&text).ok()).filter(|k: &Value| k["url"] == site["url"]);
        // Without a stored list there is nothing to compare: the first list counts as good.
        if let Some(old) = known {
            let old = serde_json::from_value(old["tools"].clone()).unwrap_or_default();
            let Some(changes) = monitorbot::mcp_tools::changes(&old, tools) else { return Ok(()) };
            let name: String = site["name"].as_str().unwrap_or("").chars().take(150).collect();
            self.raise(json!({ "title": format!("{name}: the tools changed"), "message": changes, "level": "normal", "source": "cState Monitor", "monitorId": id, "space": site["space"] }))?;
        }
        self.store.set_meta(&key, &json!({ "url": site["url"], "tools": tools }).to_string())?;
        Ok(())
    }
    /// A monitor that this one depends on fails. Then this one says nothing: one cause gives one alert.
    fn hold(&self, id: &str, at: i64) -> bool {
        let mut states = self.states();
        let Some(s) = states.get_mut(id) else { return false };
        if s.down { return false; }
        let since = *s.since.get_or_insert(at);
        let trust::Verdict::Held(name) = Self::verdict(&mut states, id, since, false) else { return false };
        let Some(s) = states.get_mut(id) else { return false };
        s.held = Some(name); s.fails = 0; s.since = None; s.asked = false;
        true
    }
    fn finish(&self, id: &str, at: i64, wait: i64) { if let Some(s) = self.states().get_mut(id) { let now = now_ms(); s.running = false; s.next = (at + wait).clamp(now + 250, now + wait.max(250)); } }

    /// Whether a job missed its signal. `None` until the first signal.
    fn missed(&self, site: &Value, beat: Option<&Beat>, now: i64) -> Option<Result<(), String>> {
        let beat = beat?;
        if beat.failed { return Some(Err("The job said that it failed".into())); }
        // It stays wrong until a run ends well. A new start proves nothing yet.
        if let Some(problem) = beat.problem.clone() { return Some(Err(problem)); }
        let period = (site["period"].as_f64().unwrap_or(60.0) * 1000.0) as i64;
        // A job does not take the same time each day, so it gets some time more.
        let grace = site["grace"].as_f64().map(|g| (g * 1000.0) as i64).unwrap_or_else(|| (period / 10).clamp(60_000, 3_600_000));
        let next = match site["schedule"].as_str().and_then(|s| croner::Cron::from_str(s).ok()) {
            Some(plan) => {
                let zone: chrono_tz::Tz = site["timezone"].as_str().and_then(|z| z.parse().ok()).unwrap_or(chrono_tz::UTC);
                let after = |ms: i64| plan.find_next_occurrence(&chrono::DateTime::from_timestamp_millis(ms)?.with_timezone(&zone), false).ok().map(|t| t.timestamp_millis());
                let (next, second) = { let next = after(beat.at)?; (next, after(next)?) };
                // The clock of the job can be a little ahead. Its signal is then for the run that comes, not for the one before.
                if beat.started.is_none() && next - beat.at <= 60_000.min(grace).min((second - next) / 4) { second } else { next }
            }
            None => beat.at + period,
        };
        let most = site["maxRuntime"].as_f64().map(|m| (m * 1000.0) as i64);
        if let (Some(from), Some(most)) = (beat.started, most) && now - from > most { return Some(Err("The job runs longer than it may".into())); }
        // While the job runs, its end is due and not its start. A job that starts again and again but never ends still gets late.
        let due = match beat.started { Some(from) => { let run = most.unwrap_or(period); (from + run).min(next + run) } None => next } + grace;
        // Signals that came while this computer slept are lost. So a job gets one more period after that.
        let awake = self.awake_since.load(std::sync::atomic::Ordering::Relaxed);
        Some(if now > due.max(awake + period.min(3_600_000) + grace) { Err(match site["event"].as_str() { Some(event) => format!("No {event} for {}. Normal is {}", trust::long((now - beat.at) as f64 / 1000.0), trust::long(period as f64 / 1000.0)), None => format!("No signal since {}", iso(beat.at)) }) } else { Ok(()) })
    }
    /// A signal from a job. False when the id or the secret is wrong; the answer does not say which.
    pub fn beat(self: &Arc<Self>, id: &str, secret: &str, kind: &str, result: trust::Yield) -> Result<bool, Refusal> {
        let now = now_ms();
        let beat = {
            let mut states = self.states();
            let Some(s) = states.get_mut(id).filter(|s| s.site["type"] == "heartbeat" && crate::same_secret(s.site["secret"].as_str().unwrap_or(""), secret)) else { return Ok(false) };
            let old = s.beat.clone();
            let beat = match kind {
                "start" => Beat { started: Some(now), ..old.unwrap_or(Beat { at: now, failed: false, started: None, result: Default::default(), good: Default::default(), problem: None }) },
                kind => {
                    let (good, from) = old.map(|b| (b.good, b.started)).unwrap_or_default();
                    let mut result = result;
                    // The job sent its start, so its time is known.
                    if result.seconds.is_none() { result.seconds = from.map(|f| (now - f) as f64 / 1000.0); }
                    let problem = if kind == "fail" || s.site["event"].is_string() { None } else { result.problem(&s.site["expect"], Some(&good)) };
                    let good = if kind == "fail" || problem.is_some() { good } else { trust::Yield { log: None, ..result.clone() } };
                    Beat { at: now, failed: kind == "fail", started: None, result, good, problem }
                }
            };
            s.beat = Some(beat.clone());
            s.next = 0;
            beat
        };
        self.store.set_meta(&format!("beat:{id}"), &serde_json::to_string(&beat).unwrap_or_default())?;
        Ok(true)
    }

    // MARK: incidents

    /// `tells` is false when a backup already told people.
    fn went_down(&self, site: &Value, sample: &Sample, tells: bool) -> Result<(), Refusal> {
        let title = self.title_of(site);
        if site["incidents"] != false { self.store.save(Table::Records, &incident(site, sample, &title))?; }
        // Most monitors failed in the same minute. One alert says so.
        let since = site["id"].as_str().and_then(|id| self.states().get(id).and_then(|s| s.since)).unwrap_or(sample.at);
        if tells && self.view_is_broken(site, since)? { return Ok(()); }
        self.alert_for(site, sample, tells)
    }
    fn title_of(&self, site: &Value) -> String { trust::title(site, site["id"].as_str().and_then(|id| self.states().get(id).and_then(|s| s.beat.clone())).as_ref()) }
    fn alert_for(&self, site: &Value, sample: &Sample, tells: bool) -> Result<(), Refusal> {
        let id = site["id"].as_str().unwrap_or("");
        self.feed_down(site, sample)?;
        let reason = self.story(site, sample.reason.as_deref().unwrap_or(""));
        let ring = site["ringAfter"].as_i64().or_else(|| self.alerting()["ringAfter"].as_i64());
        let level = site["alertLevel"].as_str().unwrap_or(if site["pagesOnCall"] == false { "normal" } else { "time-sensitive" });
        self.open(json!({ "key": format!("monitor:{id}"), "title": self.title_of(site), "message": reason, "ringAfter": ring, "level": level, "monitorId": id, "space": site["space"], "page": site["pagesOnCall"] != false, "source": self.options.name, "via": site["standbyOf"]["id"] }), tells)?;
        Ok(())
    }
    fn came_back(&self, site: &Value, sample: &Sample) -> Result<(), Refusal> {
        let id = site["id"].as_str().unwrap_or("");
        for mut record in self.store.all(Table::Records)?.into_iter().filter(|r| r["monitorId"] == id && r["state"] == "active") {
            end(&mut record, sample.at);
            self.store.save(Table::Records, &record)?;
        }
        self.feed_up(site, sample.at)?;
        // What waited for this one can be looked at again now.
        for s in self.states().values_mut().filter(|s| s.held.is_some()) { s.next = s.next.min(now_ms()); }
        self.resolve_key(&format!("monitor:{id}"))?;
        self.view_works()
    }

    // MARK: monitors

    pub fn list(&self) -> Result<Vec<Value>, Refusal> {
        let monitors = self.store.monitors()?;
        let states = self.states();
        // The copies that run here for another computer come last.
        let copies = states.values().filter(|s| s.site["standbyOf"].is_object()).map(|s| (&s.site, false, s));
        Ok(monitors.iter().filter_map(|(site, paused)| states.get(site["id"].as_str()?).map(|s| (site, *paused, s))).chain(copies).map(|(site, paused, s)| self.with_backups(Self::public(site, paused, s), site)).collect())
    }
    pub fn find(&self, id: &str) -> Result<Value, Refusal> {
        self.states().get(id).map(|s| s.site.clone()).ok_or_else(|| Refusal(404, "This monitor does not exist.".into()))
    }
    pub fn describe(&self, id: &str) -> Result<Value, Refusal> {
        self.states().get(id).map(|s| self.with_backups(Self::public(&s.site, s.paused, s), &s.site)).ok_or_else(|| Refusal(404, "This monitor does not exist.".into()))
    }
    fn public(site: &Value, paused: bool, s: &State) -> Value {
        let beat = site["type"] == "heartbeat";
        let old = |s: &State| s.last.as_ref().is_some_and(|l| now_ms() - l.at > watched(site));
        json!({ "id": site["id"], "name": site["name"], "type": site["type"], "space": site["space"], "target": definition::target(site), "paused": paused, "unknown": !paused && (s.offline || s.held.is_some() || old(s)), "offline": s.offline,
            "interval": if beat { json!(site["period"].as_f64().unwrap_or(60.0) * 1000.0) } else { json!(interval(site)) }, "failAfter": site["failAfter"].as_i64().unwrap_or(2),
            "pagesOnCall": site["pagesOnCall"] != false, "showOnPage": site["showOnPage"] != false, "pages": site["pages"], "down": s.down, "last": s.last, "lastBeat": s.beat.as_ref().map(|b| b.at),
            "project": site["project"], "dependsOn": site["dependsOn"], "heldBy": s.held, "since": s.since.map(iso), "ringAfter": site["ringAfter"], "event": site["event"], "expect": site["expect"],
            "result": s.beat.as_ref().filter(|b| !b.result.is_empty()).map(|b| &b.result), "givesNothing": s.beat.as_ref().and_then(|b| b.problem.as_ref()) })
    }
    pub fn add(&self, site: Value) -> Result<Value, Refusal> {
        let site = definition::validate(site)?;
        self.check_parent(&site)?;
        self.check_pages(&site)?;
        let id = site["id"].as_str().unwrap_or("").to_owned();
        if self.store.has_monitor(&id)? { return Err(Refusal(409, format!("A monitor with the id \"{id}\" already exists."))); }
        if self.states().len() >= 1000 { return Err(Refusal(422, "One location runs up to 1000 monitors.".into())); }
        self.store.save_monitor(&site)?;
        self.states().insert(id.clone(), State { site, paused: false, next: now_ms(), running: false, fails: 0, last: None, offline: false, down: false, beat: None, since: None, held: None, asked: false });
        self.describe(&id)
    }
    /// A copy that runs here for another computer changes there.
    fn own(&self, id: &str) -> Result<Value, Refusal> {
        let site = self.find(id)?;
        if site["standbyOf"].is_object() { return Err(Refusal(409, format!("This monitor belongs to {}. Change it when that computer answers again.", site["standbyOf"]["name"].as_str().unwrap_or("another computer")))); }
        Ok(site)
    }
    pub fn change(&self, id: &str, patch: Value) -> Result<Value, Refusal> {
        let old = self.own(id)?;
        let mut site = old.clone();
        let Some(fields) = patch.as_object() else { return Err(Refusal(400, "Expected a JSON object.".into())) };
        for (key, value) in fields {
            if key == "id" && value != &site["id"] { return Err(Refusal(400, "The id of a monitor cannot change.".into())); }
            if value.is_null() { site.as_object_mut().unwrap().remove(key); } else { site[key] = value.clone(); }
        }
        let site = definition::validate(site)?;
        self.check_parent(&site)?;
        self.check_pages(&site)?;
        self.store.save_monitor(&site)?;
        let down = self.states().get(id).filter(|s| s.down).and_then(|s| s.last.clone());
        self.feed_change(&old, &site, down.as_ref())?;
        if let Some(s) = self.states().get_mut(id) { s.site = site; s.next = now_ms(); s.fails = 0; s.since = None; s.held = None; s.asked = false; }
        self.describe(id)
    }
    pub fn pause(&self, id: &str, on: bool) -> Result<Value, Refusal> {
        self.own(id)?;
        self.store.pause_monitor(id, on)?;
        if let Some(s) = self.states().get_mut(id) { s.paused = on; s.offline = false; s.next = now_ms(); s.fails = 0; s.since = None; s.held = None; s.asked = false; }
        self.describe(id)
    }
    /// The history stays. An open incident of this monitor is closed, because nobody watches it any more.
    pub fn archive(&self, id: &str) -> Result<(), Refusal> {
        let site = self.own(id)?;
        self.store.archive_monitor(id)?;
        let state = self.states().remove(id);
        if state.is_some_and(|s| s.down) {
            for mut r in self.store.all(Table::Records)?.into_iter().filter(|r| r["monitorId"] == site["id"] && r["state"] == "active") {
                r["state"] = json!("completed"); r["resolvedAt"] = json!(iso(now_ms())); r["revision"] = json!(r["revision"].as_i64().unwrap_or(1) + 1);
                self.store.save(Table::Records, &r)?;
            }
            self.feed_up(&site, now_ms())?;
            self.resolve_key(&format!("monitor:{id}"))?;
        }
        Ok(())
    }
    pub fn restore(&self, id: &str) -> Result<Value, Refusal> {
        let (site, paused) = self.store.restore_monitor(id)?.ok_or_else(|| Refusal(404, "This monitor is not in the archive.".into()))?;
        let last = self.store.last_sample(id)?;
        self.states().insert(id.into(), State { site, paused, next: now_ms(), running: false, fails: 0, last, offline: false, down: false, beat: None, since: None, held: None, asked: false });
        self.describe(id)
    }
    /// One check without a monitor, so a person sees the result before saving.
    pub async fn try_out(&self, site: Value) -> Result<Value, Refusal> {
        let mut site = site;
        if site["id"].is_null() { site["id"] = json!("try"); }
        if site["name"].is_null() { site["name"] = json!("Try"); }
        let mut site = definition::validate(site)?;
        site["timeout"] = json!(timeout(&site).min(15_000));
        let _slot = self.slots.acquire().await;
        let o = self.checker.run(&site).await;
        Ok(json!({ "ok": o.result.is_ok(), "latencyMs": o.latency, "reason": if o.offline { Some("This computer has no internet now".to_owned()) } else { o.result.err() }, "offline": o.offline }))
    }
    pub fn metrics(&self, id: &str, from: Option<i64>) -> Result<Value, Refusal> {
        let site = self.find(id)?;
        let to = now_ms();
        let from = from.unwrap_or(to - 7 * 86_400_000).clamp(to - 400 * 86_400_000, to);
        let samples = self.store.samples(id, from, to, 2000)?;
        let days = self.store.days(id, from)?;
        let total = |key: &str| days.iter().map(|d| d[key].as_i64().unwrap_or(0)).sum::<i64>();
        let (observed, up) = (total("observedMs"), total("upMs"));
        Ok(json!({ "id": id, "name": site["name"], "from": iso(from), "to": iso(to), "availability": if observed > 0 { Some(up as f64 / observed as f64 * 100.0) } else { None }, "observedMs": observed, "days": days, "last": samples.last(), "samples": samples }))
    }
}
