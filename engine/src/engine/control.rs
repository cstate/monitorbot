//! Device control without a cloud. The cState app on a Mac hands its status to this program, and the owner's iPhone asks
//! for it over the direct connection, which is encrypted from end to end. Commands and files go the other way.
//! Everything here stays in memory: nothing of it is written to disk or sent to a server.

use super::api::{Caller, OWNER};
use super::definition::need;
use super::Refusal;
use crate::net::{Request, Response};
use crate::time::now_ms;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::{Instant, timeout_at};

/// The app counts as open while it asked for work this recently.
const LISTENS: i64 = 40_000;
/// A status older than this is asked for again.
const FRESH: i64 = 4_000;
/// A command or a file that nobody finished.
const WORK_LIFE: i64 = 120_000;
/// Requests that wait for an answer of the app.
const OPEN_MAX: usize = 32;
/// Answers that stay, for a phone that asks a second time.
const DONE_MAX: usize = 24;
/// A file that waits for the iPhone.
const OFFER_LIFE: i64 = 24 * 60 * 60_000;
/// The largest file, as the apps allow it.
const FILE_MAX: usize = 25 * 1024 * 1024;
/// All files together, so this program stays small.
const HELD_MAX: usize = 80 * 1024 * 1024;
/// The largest answer of Security, so it fits into one message of the direct connection.
const ANSWER_MAX: usize = 6 * 1024 * 1024;
/// A part of a file. In base64 it fits into one message of the direct connection.
const PART: usize = 3 * 1024 * 1024;

#[derive(Default)]
pub struct Control {
    inner: Mutex<Inner>,
    for_app: Notify,
    for_phone: Notify,
}
#[derive(Default)]
struct Inner {
    status: Option<(Value, i64)>,
    /// The key of the sealed items. It lives in the app, and here only while the app runs.
    key: Option<Value>,
    history: Option<Value>,
    offers: Vec<(Value, i64)>,
    work: Vec<Work>,
    files: HashMap<String, (Vec<u8>, i64)>,
    /// A phone waits for a newer status.
    wanted: bool,
    listened: i64,
}
struct Work { id: String, kind: String, data: Value, made: i64, taken: bool, result: Option<Value> }

impl Inner {
    fn clean(&mut self) {
        let now = now_ms();
        let mut extra = self.work.iter().filter(|w| w.result.is_some()).count().saturating_sub(DONE_MAX);
        self.work.retain(|w| { let old = w.result.is_some() && extra > 0; if old { extra -= 1; } !old && now - w.made < WORK_LIFE });
        self.offers.retain(|o| now - o.1 < OFFER_LIFE);
        let offered: Vec<String> = self.offers.iter().filter_map(|o| o.0["file"].as_str().map(str::to_owned)).collect();
        self.files.retain(|id, f| offered.contains(id) || now - f.1 < WORK_LIFE);
    }
    fn app_is_open(&self) -> bool { now_ms() - self.listened < LISTENS }
}

fn gone() -> Refusal { Refusal(404, "This does not exist.".into()) }
fn ok(body: Value) -> Result<Response, Refusal> { Ok(Response { status: 200, body: body.to_string() }) }
fn is_name(id: &str) -> bool { !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') }

/// `/v1/mac/...`. The app on this Mac reports and takes work. The own devices of the owner read and ask.
pub async fn route(control: &Control, who: &Caller, kind: Option<&str>, actions: bool, method: &str, parts: &[&str], query: &BTreeMap<String, String>, body: &str) -> Result<Response, Refusal> {
    // A teammate, a backup and a viewer see monitors. They never see or control the Mac. Nor does a server, which only keeps sealed items.
    if who.space.is_some() || who.person != OWNER || who.role != "admin" || kind == Some("server") { return Err(Refusal(403, "This Mac can only be controlled from the devices of its owner.".into())); }
    let app = || -> Result<(), Refusal> { if who.local { Ok(()) } else { Err(gone()) } };
    let json_body = || serde_json::from_str::<Value>(body).map_err(|_| Refusal(400, "The request is not valid JSON.".into()));
    let number = |k: &str| query.get(k).and_then(|v| v.parse::<i64>().ok());
    let wait = |most: i64| Instant::now() + Duration::from_secs(number("wait").unwrap_or(0).clamp(0, most) as u64);
    match (method, parts) {
        // MARK: the app on this Mac
        ("GET", ["work"]) => {
            app()?;
            let end = wait(25);
            loop {
                let woken = control.for_app.notified();
                tokio::pin!(woken);
                woken.as_mut().enable();
                {
                    let mut inner = control.lock();
                    inner.clean();
                    inner.listened = now_ms();
                    let work: Vec<Value> = inner.work.iter_mut().filter(|w| !w.taken).map(|w| { w.taken = true; json!({ "id": w.id, "kind": w.kind, "data": w.data }) }).collect();
                    let fresh = std::mem::take(&mut inner.wanted);
                    if fresh || !work.is_empty() || Instant::now() >= end { return ok(json!({ "fresh": fresh, "work": work })); }
                }
                let _ = timeout_at(end, woken).await;
            }
        }
        ("PUT", ["status"]) => { app()?; let status = json_body()?; control.lock().status = Some((status, now_ms())); control.for_phone.notify_waiters(); ok(json!({})) }
        ("PUT", ["history"]) => { app()?; let history = json_body()?; control.lock().history = Some(history); ok(json!({})) }
        ("PUT", ["work", id]) => {
            app()?;
            let result = json_body()?;
            if let Some(work) = control.lock().work.iter_mut().find(|w| w.id == *id) { work.result = Some(result); }
            control.for_phone.notify_waiters();
            ok(json!({}))
        }
        ("POST", ["offers"]) => {
            app()?;
            let offer = json_body()?;
            need!(offer["file"].as_str().is_some_and(is_name), "An offer names its file.");
            let mut inner = control.lock();
            inner.offers.push((offer, now_ms()));
            if inner.offers.len() > 8 { inner.offers.remove(0); }
            inner.clean();
            ok(json!({}))
        }
        // The person turned direct control off, or the app quits.
        ("DELETE", []) => { app()?; *control.lock() = Inner::default(); ok(json!({})) }

        // MARK: the devices of the owner
        ("GET", ["status"]) => {
            let (since, end) = (number("since").unwrap_or(0), wait(4));
            loop {
                let answered = control.for_phone.notified();
                tokio::pin!(answered);
                answered.as_mut().enable();
                {
                    let mut inner = control.lock();
                    let open = inner.app_is_open();
                    let at = inner.status.as_ref().map_or(0, |s| s.1);
                    let old = now_ms() - at > FRESH;
                    if old && open { inner.wanted = true; control.for_app.notify_waiters(); }
                    if !open || (at > since && !old) || Instant::now() >= end {
                        return ok(json!({ "app": open, "at": at, "status": inner.status.as_ref().filter(|_| open && at > since).map(|s| &s.0) }));
                    }
                }
                let _ = timeout_at(end, answered).await;
            }
        }
        ("GET", ["history"]) => ok(json!({ "history": control.lock().history })),
        // The app and the own phones and Macs agree on the key of the mesh: the newest rotation wins, and in one rotation the oldest key.
        // Only a phone or a Mac of the owner gets it. A server never does, also when it was added as a device.
        ("PUT", ["key"]) => {
            need!(who.local || matches!(kind, Some("phone" | "mac")), "Only a phone or a Mac of the owner gets this key.");
            let key = json_body()?;
            let new = key["text"].as_str().and_then(MeshKey::read).ok_or_else(|| Refusal(400, "This key is not readable.".into()))?;
            let mut inner = control.lock();
            if inner.key.as_ref().and_then(|k| MeshKey::read(k["text"].as_str()?)).is_none_or(|old| new.beats(&old)) { inner.key = Some(json!({ "text": key["text"] })); }
            ok(json!({}))
        }
        ("GET", ["key"]) => { need!(who.local || matches!(kind, Some("phone" | "mac")), "Only a phone or a Mac of the owner gets this key."); ok(json!({ "key": control.lock().key })) }
        ("GET", ["offers"]) => { let mut inner = control.lock(); inner.clean(); ok(json!({ "offers": inner.offers.iter().map(|o| &o.0).collect::<Vec<_>>() })) }
        ("POST", ["work"]) => {
            let v = json_body()?;
            let (id, kind) = (v["id"].as_str().unwrap_or(""), v["kind"].as_str().unwrap_or(""));
            need!(is_name(id) && ["command", "file", "action"].contains(&kind), "This request is not complete.");
            // Shortcuts and apps can do anything, so the person allows them for each device on the Mac.
            if kind == "action" && !(who.local || actions) { return Err(Refusal(403, "Actions are off for your device. Turn them on in cState on the Mac: Settings, Remote control.".into())); }
            let mut inner = control.lock();
            inner.clean();
            // The connection can send a question twice. The Mac runs it once.
            if !inner.work.iter().any(|w| w.id == id) {
                if !inner.app_is_open() { return Err(Refusal(503, "cState is not open on this Mac.".into())); }
                // Only what has no answer yet counts. A volume that moves is many small requests, one after the other.
                if inner.work.iter().filter(|w| w.result.is_none()).count() >= OPEN_MAX { return Err(Refusal(429, "This Mac is busy. Try again in a moment.".into())); }
                inner.work.push(Work { id: id.into(), kind: kind.into(), data: v["data"].clone(), made: now_ms(), taken: false, result: None });
                control.for_app.notify_waiters();
            }
            ok(json!({ "id": id }))
        }
        ("GET", ["work", id]) => {
            let end = wait(4);
            loop {
                let answered = control.for_phone.notified();
                tokio::pin!(answered);
                answered.as_mut().enable();
                {
                    let inner = control.lock();
                    let Some(work) = inner.work.iter().find(|w| w.id == *id) else { return ok(json!({ "state": "gone" })) };
                    if let Some(result) = &work.result { return ok(json!({ "state": "done", "result": result })); }
                    if Instant::now() >= end { return ok(json!({ "state": if work.taken { "taken" } else { "waiting" } })); }
                }
                let _ = timeout_at(end, answered).await;
            }
        }

        // MARK: files, in parts
        ("PUT", ["files", id]) => {
            need!(is_name(id), "This file name is not valid.");
            let v = json_body()?;
            let part = data_encoding::BASE64.decode(v["data"].as_str().unwrap_or("").as_bytes()).map_err(|_| Refusal(400, "This part of the file is not readable.".into()))?;
            let offset = number("offset").unwrap_or(0).max(0) as usize;
            let mut inner = control.lock();
            inner.clean();
            let held: usize = inner.files.values().map(|f| f.0.len()).sum();
            need!(offset + part.len() <= FILE_MAX && held + part.len() <= HELD_MAX, "This file is too large.");
            let file = inner.files.entry((*id).to_owned()).or_insert_with(|| (Vec::new(), now_ms()));
            // A part that came twice replaces itself.
            need!(offset <= file.0.len(), "A part of the file is missing.");
            file.0.truncate(offset);
            file.0.extend(part);
            ok(json!({ "size": file.0.len() }))
        }
        ("GET", ["files", id]) => {
            let inner = control.lock();
            let file = inner.files.get(*id).ok_or_else(gone)?;
            let start = (number("offset").unwrap_or(0).max(0) as usize).min(file.0.len());
            let end = (start + PART).min(file.0.len());
            ok(json!({ "size": file.0.len(), "data": data_encoding::BASE64.encode(&file.0[start..end]) }))
        }
        ("DELETE", ["files", id]) => { control.lock().files.remove(*id); ok(json!({})) }
        _ => Err(gone()),
    }
}

/// Security and the pages in repositories run on this Mac in programs of their own (`cstate-monitor desk`), which answer this Mac only.
/// The own devices of the owner reach them through this program, over the same encrypted connection.
/// `/v1/desk/v1/security/…` is Security. `/v1/desk/<page>/v1/…` is the program of one page.
pub async fn desk(http: &reqwest::Client, data: &Path, who: &Caller, kind: Option<&str>, request: &Request) -> Result<Response, Refusal> {
    // They show the code and the servers of the owner, and post in their name. A teammate, a backup and a server never reach them.
    if who.space.is_some() || who.person != OWNER || who.role != "admin" || kind == Some("server") { return Err(Refusal(403, "This is only for the devices of the owner of this Mac.".into())); }
    let path = request.path.strip_prefix("/v1/desk").ok_or_else(gone)?;
    let mut parts = path.split('?').next().unwrap_or("").split('/').skip(1);
    // A part such as `..` must not lead out of it.
    if parts.clone().any(|p| { let p = p.to_ascii_lowercase(); p == "." || p == ".." || p.contains("%2e") || p.contains("%2f") || p.contains('\\') }) { return Err(gone()); }
    #[derive(serde::Deserialize)]
    struct Server { port: u16, token: String }
    let (server, path, what) = match parts.next() {
        Some("v1") if parts.next() == Some("security") => {
            let file = data.parent().map(|p| p.join("Desk/security/desk.json"));
            let server: Server = file.and_then(|f| std::fs::read(f).ok()).and_then(|b| serde_json::from_slice(&b).ok())
                .ok_or_else(|| Refusal(404, "Security is off on this Mac. Turn it on in cState on the Mac.".into()))?;
            (server, path, "Security")
        }
        Some(id) if parts.next() == Some("v1") => {
            let page = super::feeds::desk(data, id).ok_or_else(|| Refusal(404, "This page is not on this Mac.".into()))?;
            (Server { port: page.port, token: page.token }, &path[id.len() + 1..], "This status page")
        }
        _ => return Err(gone()),
    };
    let method = reqwest::Method::from_bytes(request.method.as_bytes()).map_err(|_| gone())?;
    let mut ask = http.request(method, format!("http://127.0.0.1:{}{path}", server.port)).bearer_auth(&server.token).body(request.body.clone());
    for (name, value) in &request.headers {
        if ["content-type", "idempotency-key", "if-match"].iter().any(|n| name.eq_ignore_ascii_case(n)) { ask = ask.header(name, value); }
    }
    let quiet = |_| Refusal(503, format!("{what} does not answer on this Mac now."));
    let answer = ask.send().await.map_err(quiet)?;
    let status = answer.status().as_u16();
    let body = answer.text().await.map_err(quiet)?;
    if body.len() > ANSWER_MAX { return Err(Refusal(413, "This answer is too large for the connection. Open it on the Mac.".into())); }
    Ok(Response { status, body })
}

impl Control {
    pub fn is_open(&self) -> bool { self.lock().app_is_open() }
    fn lock(&self) -> MutexGuard<'_, Inner> { self.inner.lock().unwrap_or_else(|e| e.into_inner()) }
}

/// The key of the sealed items, as the apps write it: `<made, in ms>.<key>`, or `r<rotation>:<made>.<key>` after a device was removed.
/// The apps read it the same way (CSMeshKey in CSDirectLink.swift).
#[derive(Debug, PartialEq)]
pub struct MeshKey { pub rotation: u32, pub made: i64 }
impl MeshKey {
    /// No key is older than this feature (2026-01-01), and none comes from more than a day ahead.
    const FIRST: i64 = 1_767_225_600_000;
    const MOST_ROTATIONS: u32 = 1_000_000;
    pub fn read(text: &str) -> Option<Self> {
        let (rotation, rest) = match text.strip_prefix('r') { Some(r) => { let (n, rest) = r.split_once(':')?; (n.parse::<u32>().ok().filter(|n| (1..=Self::MOST_ROTATIONS).contains(n))?, rest) } None => (0, text) };
        let (made, key) = rest.split_once('.')?;
        let made = made.parse::<i64>().ok().filter(|m| (Self::FIRST..=now_ms() + 86_400_000).contains(m) && !made.starts_with('+'))?;
        (data_encoding::BASE64.decode(key.as_bytes()).ok()?.len() == 32).then_some(Self { rotation, made })
    }
    /// A newer rotation wins. In the same rotation the oldest key wins, so all devices come to the same one.
    pub fn beats(&self, old: &Self) -> bool { self.rotation > old.rotation || self.rotation == old.rotation && self.made < old.made }
}
