//! Remote control of this computer from the phone of its owner: rights, signatures, terminals, local sites and the screen.
//! ../../../docs/live.md is the contract. The screen belongs to `cState Remote.app`, which checks its rights again by itself.

use super::api::{Caller, KIND, OWNER};
use super::definition::need;
use super::store::Peer;
use super::{Engine, Refusal};
use crate::live::{self, FIRST, LAST, MAX_FRAME};
use crate::net::{Response, way};
use crate::time::{iso, now_ms};
use iroh::endpoint::{Connection, RecvStream, SendStream};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::{TcpStream, UnixStream};
use tokio::sync::watch;

/// What a device can get here. The Mac keeps the last two itself, in cState Remote.
const HERE: [&str; 3] = ["actions", "terminal", "ports"];
const SCREEN: [&str; 2] = ["look", "control"];
const KEEP_DAYS: i64 = 90;
const PROOF: Duration = Duration::from_secs(60);

pub const TABLES: &str = "
    CREATE TABLE IF NOT EXISTS remote_keys(device TEXT PRIMARY KEY, key TEXT NOT NULL, made INTEGER NOT NULL) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS grants(device TEXT NOT NULL, level TEXT NOT NULL, made INTEGER NOT NULL, used INTEGER, PRIMARY KEY(device, level)) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS live_sessions(id TEXT PRIMARY KEY, device TEXT NOT NULL, name TEXT NOT NULL, level TEXT NOT NULL, started INTEGER NOT NULL, ended INTEGER, path TEXT, reason TEXT) WITHOUT ROWID;";

/// The open sessions. Dropping the sender ends one.
#[derive(Default)]
pub struct Remote {
    open: Mutex<HashMap<String, (String, String, watch::Sender<bool>)>>,
    /// Grows when somebody ends sessions here. A signature from before does not count any more.
    round: AtomicU64,
    /// What macOS allowed cState Remote the last time that it did not run, and when this program asked.
    rights: tokio::sync::Mutex<Option<(Instant, Value)>>,
    /// When a phone opened a page on this Mac the last time.
    shown: Mutex<Option<Instant>>,
}

/// Why a channel ends, for the phone.
struct No(&'static str, String);
fn no(code: &'static str, text: &str) -> No { No(code, text.into()) }
impl From<anyhow::Error> for No { fn from(e: anyhow::Error) -> Self { No("failed", e.to_string()) } }
impl From<Refusal> for No { fn from(e: Refusal) -> Self { No(if e.0 == 404 { "gone" } else if e.0 == 409 { "busy" } else if e.0 == 429 { "limit" } else { "failed" }, e.1) } }
impl From<rusqlite::Error> for No { fn from(e: rusqlite::Error) -> Self { Refusal::from(e).into() } }

/// Only an own device of the owner. Never a teammate, a viewer, a backup or a server.
fn is_own(peer: &Peer) -> bool { peer.person == OWNER && peer.role == "admin" && peer.space.is_none() && peer.kind != "server" }

/// A session in the list. It ends in the list when this goes away.
struct Session { engine: Arc<Engine>, id: String, stop: watch::Receiver<bool>, connection: Option<Connection>, reason: &'static str }
impl Session {
    fn open(engine: &Arc<Engine>, peer: &Peer, level: &str, connection: &Connection) -> Result<Self, No> {
        let id = crate::random_token(10);
        let (send, stop) = watch::channel(false);
        engine.remote.open.lock().unwrap().insert(id.clone(), (peer.id.clone(), level.into(), send));
        Ok(Self { engine: engine.clone(), id, stop, connection: Some(connection.clone()), reason: "closed" })
    }
    /// Writes the session in the list. A try without the right or the signature never gets there.
    fn note(engine: &Engine, id: &str, peer: &Peer, level: &str, connection: &Connection) -> Result<(), No> {
        engine.store.db().execute("INSERT INTO live_sessions(id, device, name, level, started, path) VALUES(?1,?2,?3,?4,?5,?6)", params![id, peer.id, peer.name, level, now_ms(), way(connection)])?;
        engine.store.db().execute("UPDATE grants SET used=?3 WHERE device=?1 AND level=?2", params![peer.id, level, now_ms()])?;
        Ok(())
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        self.engine.remote.open.lock().unwrap().remove(&self.id);
        let path = self.connection.take().and_then(|c| way(&c));
        let _ = self.engine.store.db().execute("UPDATE live_sessions SET ended=?2, reason=?3, path=coalesce(?4, path) WHERE id=?1", params![self.id, now_ms(), self.reason, path]);
    }
}

/// What one connection has proven, and in which round. A signature counts for one level, until the connection ends.
struct Visit { engine: Arc<Engine>, connection: Connection, device: String, proven: Mutex<HashMap<String, u64>>, ports: tokio::sync::Mutex<Option<Session>> }

/// A live connection of a known device.
pub async fn serve(engine: Arc<Engine>, connection: Connection) {
    let visit = Arc::new(Visit { engine, device: connection.remote_id().to_z32(), connection: connection.clone(), proven: Default::default(), ports: Default::default() });
    while let Ok((send, recv)) = connection.accept_bi().await {
        let visit = visit.clone();
        tokio::spawn(async move { visit.channel(send, recv).await; });
    }
}

impl Visit {
    async fn channel(&self, mut send: SendStream, mut recv: RecvStream) {
        let _ = send.set_priority(FIRST);
        if let Err(No(code, error)) = self.answer(&mut send, &mut recv).await { let _ = live::write_json(&mut send, b'E', &json!({ "code": code, "error": error })).await; }
        let _ = send.finish();
        // The last frame must arrive before the stream goes away.
        let _ = tokio::time::timeout(Duration::from_secs(5), send.stopped()).await;
    }
    fn peer(&self) -> Result<Peer, No> { self.engine.store.peers()?.into_iter().find(|p| p.id == self.device && is_own(p)).ok_or_else(|| no("grant", "This computer can only be controlled from the devices of its owner.")) }

    async fn answer(&self, send: &mut SendStream, recv: &mut RecvStream) -> Result<(), No> {
        let hello = tokio::time::timeout(Duration::from_secs(10), live::read(recv, 64 * 1024)).await.map_err(|_| no("failed", "The question did not arrive."))??;
        let Some((b'H', hello)) = hello else { return Err(no("failed", "This question is not readable.")) };
        let hello: Value = serde_json::from_slice(&hello).map_err(|_| no("failed", "This question is not readable."))?;
        let peer = self.peer()?;
        match hello["kind"].as_str().unwrap_or("") {
            "prove" => {
                for level in hello["levels"].as_array().into_iter().flatten().filter_map(Value::as_str) { self.allow(&peer, level, send, recv).await?; }
                Ok(live::write_json(send, b'R', &json!({})).await?)
            }
            "terminal" => {
                self.allow(&peer, "terminal", send, recv).await?;
                if !super::terminal::is_possible() { return Err(no("failed", "The user of cState Monitor on this server has no shell.")); }
                let (holder, about) = super::terminal::attach(&self.engine.store.folder, &hello, &peer.id, &peer.name).await?;
                let mut session = Session::open(&self.engine, &peer, "terminal", &self.connection)?;
                Session::note(&self.engine, &session.id, &peer, "terminal", &self.connection)?;
                live::write_json(send, b'R', &about).await?;
                let (mut from, mut to) = holder.into_split();
                // Both sides use the same frames, so the bytes go through as they are.
                tokio::select! {
                    _ = tokio::io::copy(&mut from, send) => {}
                    _ = tokio::io::copy(recv, &mut to) => {}
                    _ = session.stop.wait_for(|s| *s) => { session.reason = "stopped"; return Err(stopped()); }
                }
                Ok(())
            }
            "port" => {
                self.allow(&peer, "ports", send, recv).await?;
                let port = hello["port"].as_u64().filter(|p| (1..=65535).contains(p)).ok_or_else(|| no("failed", "This port is not valid."))? as u16;
                // The token of this program would open more than a site.
                if port == self.engine.port() { return Err(no("grant", "This port belongs to cState.")); }
                let mut stop = {
                    let mut ports = self.ports.lock().await;
                    if ports.as_ref().is_none_or(|s| *s.stop.borrow() || s.stop.has_changed().is_err()) {
                        let session = Session::open(&self.engine, &peer, "ports", &self.connection)?;
                        Session::note(&self.engine, &session.id, &peer, "ports", &self.connection)?;
                        *ports = Some(session);
                    }
                    ports.as_ref().unwrap().stop.clone()
                };
                let near = async { match TcpStream::connect(("127.0.0.1", port)).await { Ok(s) => Ok(s), Err(_) => TcpStream::connect(("::1", port)).await } };
                let socket = tokio::time::timeout(Duration::from_secs(5), near).await.ok().and_then(Result::ok).ok_or_else(|| no("gone", "Nothing answers on this port."))?;
                let _ = send.set_priority(0);
                live::write_json(send, b'R', &json!({})).await?;
                tokio::select! {
                    done = live::tunnel(socket, send, recv) => Ok(done?),
                    _ = stop.wait_for(|s| *s) => Err(stopped()),
                }
            }
            "screen" => self.screen(&peer, hello, send, recv).await,
            _ => Err(no("update", "This computer needs a newer cState.")),
        }
    }

    /// The device has the level, and a person just proved it on the phone.
    async fn allow(&self, peer: &Peer, level: &str, send: &mut SendStream, recv: &mut RecvStream) -> Result<(), No> {
        if !HERE.contains(&level) || !levels(&self.engine, &peer.id)?.iter().any(|l| l == level) { return Err(no("grant", "This is off for your device. Turn it on in cState on the computer: Settings, Remote control.")); }
        let round = self.engine.remote.round.load(Ordering::Relaxed);
        if self.proven.lock().unwrap().get(level) == Some(&round) { return Ok(()); }
        let key = key(&self.engine, &peer.id)?.ok_or_else(|| no("key", "This computer does not know the key of your device."))?;
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).map_err(|e| No("failed", e.to_string()))?;
        let text = live::challenge(level, &self.engine.node()?.id(), &peer.id, &data_encoding::HEXLOWER.encode(&raw));
        live::write_json(send, b'C', &json!({ "level": level, "text": text })).await?;
        let late = |_| no("proof", "The confirmation on your device took too long.");
        let signed = tokio::time::timeout(PROOF, async { loop { match live::read(recv, 64 * 1024).await? { Some((b'S', bytes)) => return Ok::<_, No>(bytes), Some(_) => {} None => return Err(no("proof", "Your device did not confirm.")) } } }).await.map_err(late)??;
        if !is_signed(&key, &text, &signed) { return Err(no("proof", "The confirmation of your device is not valid.")); }
        self.proven.lock().unwrap().insert(level.into(), round);
        Ok(())
    }

    /// cState Remote answers the phone. This program passes the frames on, and puts the pictures on a stream of their own.
    async fn screen(&self, peer: &Peer, mut hello: Value, send: &mut SendStream, recv: &mut RecvStream) -> Result<(), No> {
        let want = if hello["want"] == "control" { "control" } else { "look" };
        let mut app = helper(&self.engine, true).await.ok_or_else(|| no("app", if app_path().is_some() { "cState Remote does not start on this Mac." } else { "This cState has no screen sharing. Install the version from cstate.app on the Mac." }))?;
        let mut session = Session::open(&self.engine, peer, want, &self.connection)?;
        // Only these come from this program. A phone cannot name itself.
        hello["phone"] = json!({ "id": peer.id, "name": peer.name });
        hello["mac"] = json!(self.engine.node()?.id());
        hello["channel"] = json!(session.id);
        live::write_json(&mut app, b'H', &hello).await?;
        let (mut from, mut to) = app.into_split();
        let video = hello["video"].as_u64().unwrap_or(0) as u32;
        let connection = self.connection.clone();
        let id = session.id.clone();
        let taken = std::sync::atomic::AtomicBool::new(false);
        let down = async {
            let mut pictures: Option<SendStream> = None;
            while let Some((kind, bytes)) = live::read(&mut from, MAX_FRAME).await? {
                if kind == b'G' || kind == b'V' {
                    if pictures.is_none() {
                        let mut stream = connection.open_uni().await.map_err(anyhow::Error::from)?;
                        let _ = stream.set_priority(LAST);
                        stream.write_all(&video.to_be_bytes()).await.map_err(anyhow::Error::from)?;
                        pictures = Some(stream);
                    }
                    live::write(pictures.as_mut().unwrap(), kind, &bytes).await?;
                } else {
                    // cState Remote accepted the signature.
                    if kind == b'R' { Session::note(&self.engine, &id, peer, want, &self.connection)?; }
                    // Somebody pressed Stop on the Mac, or took the right away there.
                    if kind == b'E' && serde_json::from_slice::<Value>(&bytes).is_ok_and(|e| e["code"] == "stopped" || e["code"] == "grant") { taken.store(true, Ordering::Relaxed); }
                    live::write(send, kind, &bytes).await?;
                }
            }
            Ok::<(), No>(())
        };
        let done = tokio::select! {
            done = down => done,
            _ = tokio::io::copy(recv, &mut to) => Ok(()),
            _ = session.stop.wait_for(|s| *s) => { taken.store(true, Ordering::Relaxed); Err(stopped()) }
        };
        if taken.load(Ordering::Relaxed) { session.reason = "stopped"; }
        done
    }
}
fn stopped() -> No { no("stopped", "Somebody ended this on the computer.") }

/// ECDSA over P-256, as the Secure Enclave of the phone signs.
fn is_signed(key: &str, text: &str, signature: &[u8]) -> bool {
    let Ok(key) = data_encoding::BASE64.decode(key.as_bytes()) else { return false };
    ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_ASN1, key).verify(text.as_bytes(), signature).is_ok()
}
fn key(engine: &Engine, device: &str) -> rusqlite::Result<Option<String>> { engine.store.db().query_row("SELECT key FROM remote_keys WHERE device=?1", [device], |r| r.get(0)).optional() }
/// The levels of a device that this program keeps.
pub fn levels(engine: &Engine, device: &str) -> rusqlite::Result<Vec<String>> {
    let db = engine.store.db();
    let mut q = db.prepare_cached("SELECT level FROM grants WHERE device=?1 ORDER BY level")?;
    q.query_map([device], |r| r.get(0))?.collect()
}
/// Ends the open sessions that match.
pub fn end(engine: &Engine, which: impl Fn(&str, &str) -> bool) {
    engine.remote.round.fetch_add(1, Ordering::Relaxed);
    for (device, level, stop) in engine.remote.open.lock().unwrap().values() { if which(device, level) { let _ = stop.send(true); } }
}
/// A device lost its access to this computer. When it comes back, somebody must allow everything again.
pub async fn leave(engine: &Engine, device: &str) -> Result<(), Refusal> {
    forget(engine, device)?;
    if !remembered(engine, device)?.is_empty() { let _ = grant_screen(engine, device, "", "", &[]).await; }
    Ok(())
}
fn forget(engine: &Engine, device: &str) -> rusqlite::Result<()> {
    end(engine, |d, _| d == device);
    let db = engine.store.db();
    db.execute("DELETE FROM grants WHERE device=?1", [device])?;
    db.execute("DELETE FROM remote_keys WHERE device=?1", [device]).map(|_| ())
}
/// Closes the sessions of an engine that stopped without a word, and forgets old ones.
pub fn tidy(engine: &Engine) {
    let db = engine.store.db();
    let _ = db.execute("UPDATE live_sessions SET ended=started, reason='lost' WHERE ended IS NULL", []);
    let _ = db.execute("DELETE FROM live_sessions WHERE started<?1", [now_ms() - KEEP_DAYS * 86_400_000]);
}

// MARK: cState Remote

fn app_path() -> Option<PathBuf> {
    if !cfg!(target_os = "macos") { return None; }
    if let Some(path) = std::env::var_os("CSTATE_REMOTE_APP") { return Some(path.into()).filter(|p: &PathBuf| p.is_dir()); }
    // cState.app/Contents/Resources/cstate-monitor
    let path = std::env::current_exe().ok()?.canonicalize().ok()?.parent()?.parent()?.join("Helpers/cState Remote.app");
    path.is_dir().then_some(path)
}
/// The socket of cState Remote. It starts when somebody needs it, and ends by itself later.
async fn helper(engine: &Engine, start: bool) -> Option<UnixStream> {
    let socket = engine.store.folder.join("remote.sock");
    if let Ok(stream) = UnixStream::connect(&socket).await { return Some(stream); }
    if !start { return None; }
    let path = app_path()?;
    // The first start after an update is slow, because macOS checks the program. A copy that just ends can also swallow a start.
    for _ in 0..2 {
        let _ = tokio::process::Command::new("/usr/bin/open").args(["-g", "-j", "-a"]).arg(&path).args(["--args", "--socket"]).arg(&socket).output().await;
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if let Ok(stream) = UnixStream::connect(&socket).await { return Some(stream); }
        }
    }
    None
}
/// One question to cState Remote. A person can need a while for Touch ID.
async fn ask(engine: &Engine, start: bool, hello: Value) -> Result<Option<Value>, Refusal> {
    let Some(mut app) = helper(engine, start).await else { return Ok(None) };
    live::write_json(&mut app, b'H', &hello).await?;
    let quiet = || Refusal(503, "cState Remote does not answer.".into());
    match tokio::time::timeout(Duration::from_secs(if start { 90 } else { 3 }), live::read(&mut app, MAX_FRAME)).await.map_err(|_| quiet())?? {
        Some((b'R', bytes)) => Ok(Some(serde_json::from_slice(&bytes).map_err(anyhow::Error::from)?)),
        Some((b'E', bytes)) => { let v: Value = serde_json::from_slice(&bytes).unwrap_or_default(); Err(Refusal(409, v["error"].as_str().unwrap_or("cState Remote refused this.").into())) }
        _ => Err(quiet()),
    }
}

/// What macOS allows cState Remote. It mostly does not run, and a missing right must show also then. So a second copy says it
/// and ends at once. `open` has to start the copy, because macOS gives a child of this program the rights of cState.
async fn rights(engine: &Engine, screen: Option<&Value>) -> Option<Value> {
    if let Some(now) = screen { return Some(now["permissions"].clone()); }
    let path = app_path()?;
    let mut kept = engine.remote.rights.lock().await;
    if let Some((at, rights)) = &*kept && at.elapsed() < Duration::from_secs(15) { return Some(rights.clone()); }
    let file = engine.store.folder.join("remote-rights.json");
    let _ = std::fs::remove_file(&file);
    let run = tokio::process::Command::new("/usr/bin/open").args(["-W", "-n", "-g", "-j", "-a"]).arg(&path).arg("--stdout").arg(&file).args(["--args", "--permissions"]).kill_on_drop(true).output();
    let _ = tokio::time::timeout(Duration::from_secs(8), run).await;
    let answer = std::fs::read(&file).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok());
    let _ = std::fs::remove_file(&file);
    // Without an answer the last one stays, and the next question tries again.
    let Some(answer) = answer else { return kept.as_ref().map(|k| k.1.clone()) };
    *kept = Some((Instant::now(), answer.clone()));
    Some(answer)
}
/// Opens Settings, Remote control in the app around this program.
async fn open_settings() -> bool {
    let Some(app) = app_path().and_then(|p| p.ancestors().nth(3).map(PathBuf::from)).filter(|p| p.extension().is_some_and(|e| e == "app")) else { return false };
    tokio::process::Command::new("/usr/bin/open").arg("-a").arg(app).arg("cstate-companion://settings/remote").output().await.is_ok_and(|o| o.status.success())
}

// MARK: routes

fn ok(v: Value) -> Result<Response, Refusal> { Ok(Response { status: 200, body: v.to_string() }) }

/// `/v1/remote/...`
pub async fn route(engine: &Arc<Engine>, who: &Caller, method: &str, parts: &[&str], body: &str) -> Result<Response, Refusal> {
    let peers = engine.store.peers()?;
    let me = peers.iter().find(|p| p.id == who.id);
    if !who.local && !me.is_some_and(is_own) || who.person != OWNER || who.role != "admin" { return Err(Refusal(403, "This computer can only be controlled from the devices of its owner.".into())); }
    let v: Value = if body.trim().is_empty() { json!({}) } else { serde_json::from_str(body).map_err(|_| Refusal(400, "The request is not valid JSON.".into()))? };
    let gone = || Refusal(404, "This does not exist.".into());
    let may = |level: &str| -> Result<(), Refusal> { if who.local || levels(engine, &who.id)?.iter().any(|l| l == level) { Ok(()) } else { Err(Refusal(403, "This is off for your device. Turn it on in cState on the computer: Settings, Remote control.".into())) } };
    let local = || if who.local { Ok(()) } else { Err(gone()) };
    match (method, parts) {
        ("GET", []) => {
            // cState Remote starts only when a device may use the screen, so asking does not start it for nothing.
            let screen = ask(engine, false, json!({ "kind": "status" })).await.ok().flatten();
            let granted = |id: &str| -> Result<Vec<String>, Refusal> {
                let mut list = levels(engine, id)?;
                match &screen {
                    Some(s) => list.extend(s["devices"].as_array().into_iter().flatten().filter(|d| d["id"] == id).flat_map(|d| d["levels"].as_array().cloned().unwrap_or_default()).filter_map(|l| l.as_str().map(str::to_owned))),
                    None => list.extend(remembered(engine, id)?),
                }
                Ok(list)
            };
            let mut missing = serde_json::Map::new();
            let mut offers: Vec<&str> = vec![];
            if KIND == "mac" { offers.push("actions"); if !engine.control.is_open() { missing.insert("actions".into(), json!("app")); } }
            offers.extend(["terminal", "ports"]);
            if !super::terminal::is_possible() { missing.insert("terminal".into(), json!("system")); }
            if app_path().is_some() || screen.is_some() {
                offers.extend(SCREEN);
                if let Some(rights) = rights(engine, screen.as_ref()).await { for level in SCREEN { if rights[level] == false { missing.insert(level.into(), json!("permission")); } } }
            }
            if !who.local { return ok(json!({ "levels": granted(&who.id)?, "key": key(engine, &who.id)?.is_some(), "offers": offers, "missing": missing })); }
            let mut devices = vec![];
            for p in peers.iter().filter(|p| is_own(p)) {
                let used: Option<i64> = engine.store.db().query_row("SELECT max(started) FROM live_sessions WHERE device=?1", [&p.id], |r| r.get(0))?;
                devices.push(json!({ "id": p.id, "name": p.name, "kind": p.kind, "levels": granted(&p.id)?, "key": key(engine, &p.id)?.is_some(), "lastUsed": used.map(iso) }));
            }
            ok(json!({ "devices": devices, "offers": offers, "missing": missing, "unlock": screen.as_ref().map_or(json!(engine.store.meta("remote-unlock")?.as_deref() == Some("1")), |s| s["unlock"].clone()), "sessions": sessions(engine, true)? }))
        }
        ("PUT", ["key"]) if !who.local => {
            let new = v["key"].as_str().unwrap_or("");
            need!(data_encoding::BASE64.decode(new.as_bytes()).is_ok_and(|k| k.len() == 65 && k[0] == 4), "This key is not readable.");
            if key(engine, &who.id)?.as_deref() != Some(new) {
                // Another key is another person until somebody says so on this computer.
                leave(engine, &who.id).await?;
                engine.store.db().execute("INSERT INTO remote_keys VALUES(?1,?2,?3)", params![who.id, new, now_ms()])?;
            }
            ok(json!({}))
        }
        ("PUT", ["devices", id]) => {
            local()?;
            let device = peers.iter().find(|p| p.id == *id && is_own(p)).ok_or_else(gone)?;
            let wanted: Vec<&str> = v["levels"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
            need!(wanted.iter().all(|l| HERE.contains(l) || SCREEN.contains(l)), "This level does not exist.");
            let key = key(engine, id)?;
            // Actions need no signature, all others do.
            need!(key.is_some() || wanted.iter().all(|l| *l == "actions"), "Open this computer in cState on the device first, so that it sends its key.");
            let screen: Vec<&str> = wanted.iter().copied().filter(|l| SCREEN.contains(l)).collect();
            if screen != remembered(engine, id)?.iter().map(String::as_str).collect::<Vec<_>>() { grant_screen(engine, id, &device.name, key.as_deref().unwrap_or(""), &screen).await?; }
            for level in HERE {
                if wanted.contains(&level) { engine.store.db().execute("INSERT OR IGNORE INTO grants(device, level, made) VALUES(?1,?2,?3)", params![id, level, now_ms()])?; }
                else { engine.store.db().execute("DELETE FROM grants WHERE device=?1 AND level=?2", params![id, level])?; }
            }
            // A level that went away also ends what runs with it.
            end(engine, |d, level| d == *id && !wanted.contains(&level) && !(level == "look" && wanted.contains(&"control")));
            ok(json!({}))
        }
        ("PUT", ["unlock"]) => {
            local()?;
            let on = v["on"] == true;
            ask(engine, true, json!({ "kind": "unlock", "on": on })).await?.ok_or_else(|| Refusal(503, "cState Remote does not start on this Mac.".into()))?;
            engine.store.set_meta("remote-unlock", if on { "1" } else { "0" })?;
            ok(json!({}))
        }
        ("POST", ["permission"]) => { local()?; ok(ask(engine, true, json!({ "kind": "permission", "level": v["level"] })).await?.ok_or_else(|| Refusal(503, "cState Remote does not start on this Mac.".into()))?) }
        // The person holds the phone and has to do something at the Mac. This opens the right page there, and changes nothing.
        ("POST", ["show"]) => {
            let level = v["level"].as_str().unwrap_or("");
            need!(HERE.contains(&level) || SCREEN.contains(&level), "This level does not exist.");
            if KIND != "mac" { return Err(gone()); }
            {
                let mut shown = engine.remote.shown.lock().unwrap();
                if shown.is_some_and(|at| at.elapsed() < Duration::from_secs(3)) { return ok(json!({})); }
                *shown = Some(Instant::now());
            }
            // After a failure the next try must not wait.
            let fail = |why: &str| { *engine.remote.shown.lock().unwrap() = None; Err(Refusal(503, why.into())) };
            let screen = ask(engine, false, json!({ "kind": "status" })).await.ok().flatten();
            // Only a device that has the level already gets the question of macOS on the screen of the Mac.
            let has = who.local || remembered(engine, &who.id)?.iter().any(|l| l == level || level == "look" && l == "control");
            if SCREEN.contains(&level) && has && rights(engine, screen.as_ref()).await.is_some_and(|r| r[level] == false) {
                if !matches!(ask(engine, true, json!({ "kind": "permission", "level": level })).await, Ok(Some(_))) { return fail("cState Remote does not start on this Mac. Try again."); }
            } else if !open_settings().await { return fail("cState does not open on this Mac."); }
            ok(json!({}))
        }
        ("GET", ["sessions"]) => { local()?; ok(json!({ "sessions": sessions(engine, false)? })) }
        ("DELETE", ["sessions"]) => { local()?; end(engine, |_, _| true); let _ = ask(engine, false, json!({ "kind": "stop" })).await; ok(json!({})) }
        ("GET", ["terminals"]) => { may("terminal")?; ok(json!({ "terminals": super::terminal::list(&engine.store.folder).await })) }
        ("DELETE", ["terminals", id]) => { may("terminal")?; super::terminal::end(&engine.store.folder, id).await?; ok(json!({})) }
        // The person goes on in a window of this Mac. The phone then gets the word that the terminal is open there.
        ("POST", ["terminals", id, "open"]) => { may("terminal")?; super::terminal::open(&engine.store.folder, id).await?; ok(json!({})) }
        ("GET", ["ports"]) => { may("ports")?; let own = engine.port(); ok(json!({ "ports": ports().await.into_iter().filter(|p| p.0 != own).map(|(port, program)| json!({ "port": port, "program": program })).collect::<Vec<_>>() })) }
        _ => Err(gone()),
    }
}
/// cState Remote asks for Touch ID and keeps the right itself. The copy here is only for the list.
async fn grant_screen(engine: &Engine, id: &str, name: &str, key: &str, levels: &[&str]) -> Result<(), Refusal> {
    let start = !levels.is_empty() || app_path().is_some();
    let answer = ask(engine, start, json!({ "kind": "grant", "device": { "id": id, "name": name, "key": key }, "levels": levels })).await?;
    if answer.is_none() && !levels.is_empty() { return Err(Refusal(503, "cState Remote does not start on this Mac.".into())); }
    engine.store.set_meta(&format!("remote-screen:{id}"), &levels.join(" "))?;
    Ok(())
}
fn remembered(engine: &Engine, id: &str) -> Result<Vec<String>, Refusal> { Ok(engine.store.meta(&format!("remote-screen:{id}"))?.unwrap_or_default().split_whitespace().map(str::to_owned).collect()) }

fn sessions(engine: &Engine, open: bool) -> Result<Vec<Value>, Refusal> {
    let db = engine.store.db();
    let mut q = db.prepare_cached("SELECT id, device, name, level, started, ended, path, reason FROM live_sessions WHERE started>?1 AND (?2=0 OR ended IS NULL) ORDER BY started DESC LIMIT 500")?;
    let rows = q.query_map(params![now_ms() - KEEP_DAYS * 86_400_000, open], |r| Ok(json!({ "id": r.get::<_, String>(0)?, "device": r.get::<_, String>(1)?, "name": r.get::<_, String>(2)?, "level": r.get::<_, String>(3)?, "started": iso(r.get(4)?), "ended": r.get::<_, Option<i64>>(5)?.map(iso), "path": r.get::<_, Option<String>>(6)?, "reason": r.get::<_, Option<String>>(7)? })))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// The ports on which a program of this computer listens, with its name when this user may see it.
async fn ports() -> Vec<(u16, String)> {
    let mut found: std::collections::BTreeMap<u16, String> = Default::default();
    let list = |program: &'static str, args: &'static [&'static str]| async move { tokio::time::timeout(Duration::from_secs(8), tokio::process::Command::new(program).args(args).output()).await.ok()?.ok().map(|o| String::from_utf8_lossy(&o.stdout).into_owned()) };
    if cfg!(target_os = "macos") {
        let text = list("/usr/sbin/lsof", &["-nP", "-iTCP", "-sTCP:LISTEN", "-Fcn"]).await.unwrap_or_default();
        let mut program = "";
        for line in text.lines() {
            if let Some(name) = line.strip_prefix('c') { program = name; }
            if let Some(port) = line.strip_prefix('n').and_then(|n| n.rsplit(':').next()).and_then(|p| p.parse().ok()) { found.entry(port).or_insert_with(|| program.replace("\\x20", " ")); }
        }
    } else {
        for table in ["/proc/net/tcp", "/proc/net/tcp6"] {
            for line in std::fs::read_to_string(table).unwrap_or_default().lines().skip(1) {
                let row: Vec<&str> = line.split_whitespace().collect();
                if row.get(3) == Some(&"0A") && let Some(port) = row[1].rsplit(':').next().and_then(|p| u16::from_str_radix(p, 16).ok()) { found.entry(port).or_default(); }
            }
        }
        for line in list("ss", &["-Hltnp"]).await.unwrap_or_default().lines() {
            let port = line.split_whitespace().nth(3).and_then(|a| a.rsplit(':').next()).and_then(|p| p.parse().ok());
            if let (Some(port), Some(name)) = (port, line.split("((\"").nth(1).and_then(|n| n.split('"').next())) { found.insert(port, name.into()); }
        }
    }
    found.into_iter().collect()
}
