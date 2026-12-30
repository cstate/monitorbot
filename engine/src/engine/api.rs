//! The routes. The same function answers this computer over HTTP and other devices over the direct connection.

use super::definition::{self, is_slug, need, slug};
use super::store::{Invite, Peer, Table};
use super::{Engine, Refusal};
use crate::net::{Request, Response, Ticket};
use crate::time::{iso, normal, now_ms};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

/// Who asks. `person` groups the devices of one human.
#[derive(Clone)]
pub struct Caller { pub id: String, pub name: String, pub role: String, pub person: String, pub local: bool,
    /// The one workspace of this location that the person sees. `None` for the owner: everything.
    pub space: Option<String> }
pub const OWNER: &str = "owner";
const INVITE_MINUTES: i64 = 10;
/// The apps draw a laptop or a server for it.
pub const KIND: &str = if cfg!(target_os = "macos") { "mac" } else { "server" };

impl Caller {
    pub fn scopes(&self) -> &'static [&'static str] {
        match self.role.as_str() {
            "admin" => &["read", "write", "monitors", "control", "respond", "agent", "admin"],
            "editor" => &["read", "write", "monitors", "respond", "agent"],
            super::backup::ROLE => &[],
            super::browser::ROLE => &["read"],
            super::agents::ROLE => &["read", "agent"],
            super::agents::TRUSTED => &["read", "agent", "monitors", "write"],
            _ => &["read"],
        }
    }
    fn need(&self, scope: &str) -> Result<(), Refusal> { if self.scopes().contains(&scope) { Ok(()) } else { Err(Refusal(403, "Your access does not allow this.".into())) } }
    /// The owner, on this computer or on one of their own devices. Only the owner decides who gets in, and only the owner sees the secrets of monitors.
    /// A teammate with the role admin manages alerts, not access.
    fn owns(&self) -> Result<(), Refusal> { if self.is_owner() { Ok(()) } else { Err(Refusal(403, "Only the owner of this location can do this.".into())) } }
    pub fn is_owner(&self) -> bool { self.person == OWNER && self.space.is_none() && self.scopes().contains(&"admin") }
}

/// A question that came through the direct connection. The key of the device proves who it is.
pub async fn from_peer(engine: &Arc<Engine>, peer: String, request: Request) -> Response {
    let known = match engine.store.peers().and_then(|mut list| { list.extend(engine.store.browsers()?); Ok(list) }) { Ok(list) => list.into_iter().find(|p| p.id == peer), Err(e) => return refuse(e.into()) };
    if request.method == "POST" && request.path == "/v1/join" { return match claimed(engine, &peer, &request) { Ok(v) => reply(200, v), Err(e) => refuse(e) }; }
    let Some(known) = known else { return refuse(Refusal(401, "This device has no access to this location.".into())) };
    if known.seen.is_none_or(|s| now_ms() - s > 60_000) { let _ = if known.role == super::browser::ROLE { engine.store.browser_seen(&peer) } else { engine.store.seen(&peer) }; }
    handle(engine, Caller { id: known.id, name: known.name, role: known.role, person: known.person, local: false, space: known.space }, request).await
}

pub async fn handle(engine: &Arc<Engine>, caller: Caller, request: Request) -> Response {
    let key = request.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("idempotency-key")).map(|(_, v)| format!("{} {v}", caller.id)).filter(|_| request.method != "GET" && !request.path.starts_with("/v1/at/"));
    let print = super::store::hash(&format!("{} {}\n{}", request.method, request.path, request.body));
    if let Some(key) = &key {
        match engine.store.answered(key, &print) { Ok(Some((status, body))) => return Response { status, body }, Err(e) => return refuse(e), Ok(None) => {} }
    }
    let response = match route(engine, &caller, &request).await { Ok(r) => r, Err(e) => refuse(e) };
    if let Some(key) = key && response.status < 300 { let _ = engine.store.save_answer(&key, &print, response.status, &response.body); }
    response
}
fn reply(status: u16, body: Value) -> Response { Response { status, body: body.to_string() } }
fn refuse(e: Refusal) -> Response { Response::error(e.0, &e.1) }
fn gone() -> Refusal { Refusal(404, "This does not exist.".into()) }

async fn route(engine: &Arc<Engine>, who: &Caller, request: &Request) -> Result<Response, Refusal> {
    let (path, query) = request.path.split_once('?').unwrap_or((&request.path, ""));
    let query: BTreeMap<String, String> = url::form_urlencoded::parse(query.as_bytes()).into_owned().collect();
    let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
    let Some((&"v1", parts)) = parts.split_first() else { return Err(gone()) };
    let body = || -> Result<Value, Refusal> { if request.body.trim().is_empty() { return Ok(json!({})); } serde_json::from_str(&request.body).map_err(|_| Refusal(400, "The request is not valid JSON.".into())) };
    let ok = |v: Value| Ok(reply(200, v));
    let done = || Ok(reply(200, json!({ "accepted": true, "dryRun": false })));
    if who.role == super::browser::ROLE && !super::browser::may(&request.method, parts) { return Err(Refusal(403, "A browser can only look.".into())); }
    // Another computer of the same person asks for the monitors that it stands by for. It may do nothing else.
    if let ("POST", ["backup"]) = (request.method.as_str(), parts) { if ![super::backup::ROLE, "admin"].contains(&who.role.as_str()) || who.local { return Err(gone()); } return ok(engine.answer_backup(who, &body()?)?); }
    if let ("POST", ["status-pages", id, "checks"]) = (request.method.as_str(), parts) { let status = engine.take_check(who, id, &body()?).await?; return Ok(reply(status, json!({ "accepted": status < 300 }))); }
    who.need("read")?;
    if who.role.starts_with(super::agents::ROLE) && !super::agents::may(&request.method, parts) { return Err(Refusal(403, "An agent cannot do this.".into())); }
    // `?space=7` asks for one workspace, and `?space=` for what is in none. A person with access to one workspace always gets that one.
    let scope: Option<Option<String>> = who.space.clone().map(Some).or_else(|| query.get("space").map(|s| Some(s.clone()).filter(|s| !s.is_empty())));
    let space = scope.clone().flatten();
    let sees = |v: &Value| scope.as_ref().is_none_or(|s| v["space"].as_str() == s.as_deref());
    if scope.is_some() {
        // A thing of another workspace looks as if it does not exist.
        let own = |t: Table, id: &str| -> Result<bool, Refusal> { Ok(engine.store.one(t, id)?.is_some_and(|v| sees(&v))) };
        let seen = match parts {
            ["monitors", _, "restore"] => who.space.is_none(),
            ["monitors", id, ..] => engine.find(id).is_ok_and(|s| sees(&s)),
            ["records", id, ..] | ["incidents", id, ..] => own(Table::Records, id)?,
            ["alerts", "resolve"] => true,
            ["devices", ..] => who.space.is_none(),
            ["alerts", id, ..] | ["oncall", "pages", id, ..] => own(Table::Alerts, id)?,
            _ => true,
        };
        if !seen { return Err(gone()); }
    }
    match (request.method.as_str(), parts) {
        ("GET", ["node"]) => ok(json!({ "id": engine.node().ok().map(|n| n.id()), "name": engine.options.name, "version": crate::VERSION, "engine": true, "kind": KIND, "at": engine.node().ok().filter(|_| who.role == "admin").map(|n| n.addresses()) })),
        ("GET", ["status"]) => ok(json!({ "apiVersion": "1.1", "engine": crate::VERSION, "name": engine.options.name, "kind": KIND, "id": engine.node().ok().map(|n| n.id()), "running": true, "dryRun": false, "scopes": who.scopes(),
            "principal": { "id": who.id, "name": who.name, "role": who.role, "memberId": who.person }, "recordTypes": ["incident"],
            "capabilities": { "deviceAlerts": true, "direct": engine.node().is_ok(), "control": cfg!(target_os = "macos"), "remote": true, "mesh": true, "library": true, "tryOut": true, "failAfter": true, "trust": true, "care": true, "quiet": true, "statusPages": true, "agents": true, "browsers": true, "heldActions": true, "backups": engine.node().is_ok(), "locations": who.local, "security": false } })),
        ("GET", ["limits"]) => ok(json!({ "monitors": { "used": engine.list()?.len(), "limit": 1000 } })),

        // MARK: monitors
        ("GET", ["monitors"]) => ok(json!({ "monitors": engine.list()?.into_iter().filter(|m| sees(m)).collect::<Vec<_>>() })),
        ("POST", ["monitors"]) => {
            who.need("monitors")?;
            let mut site = body()?;
            need!(site.is_object(), "Expected a JSON object.");
            if site["id"].is_null() {
                let base = slug(site["name"].as_str().unwrap_or(""));
                let mut id = base.clone(); let mut n = 2;
                while engine.store.has_monitor(&id)? { id = format!("{base}-{n}"); n += 1; }
                site["id"] = json!(id);
            }
            if let Some(space) = &space { site["space"] = json!(space); }
            if site["type"] == "heartbeat" && site["secret"].is_null() { site["secret"] = json!(crate::random_token(32)); }
            if !who.is_owner() { definition::guard_secrets(None, &mut site)?; }
            Ok(reply(201, json!({ "monitor": engine.add(site)?, "dryRun": false })))
        }
        ("POST", ["check"]) => { who.need("monitors")?; let mut site = body()?; if !who.is_owner() { definition::guard_secrets(None, &mut site)?; } ok(engine.try_out(site).await?) }
        // Only the owner sees the secrets of a monitor. Others see "[redacted]", which keeps the secret when it comes back unchanged.
        ("GET", ["monitors", id]) => { who.need("monitors")?; let mut site = engine.find(id)?; if let Some(o) = site.as_object_mut() { o.remove("secret"); } if !who.is_owner() { definition::hide_secrets(&mut site); } ok(json!({ "monitor": site, "state": engine.describe(id)? })) }
        ("PATCH", ["monitors", id]) => {
            who.need("monitors")?;
            let mut patch = body()?;
            if !who.is_owner() { definition::guard_secrets(Some(&engine.find(id)?), &mut patch)?; }
            if let Some(space) = &space && patch.is_object() { patch["space"] = json!(space); }
            ok(json!({ "monitor": engine.change(id, patch)?, "dryRun": false }))
        }
        ("DELETE", ["monitors", id]) => { who.need("monitors")?; engine.archive(id)?; done() }
        ("GET", ["monitors", id, "metrics"]) => ok(engine.metrics(id, query.get("from").and_then(|f| normal(f)).and_then(|f| chrono::DateTime::parse_from_rfc3339(&f).ok()).map(|d| d.timestamp_millis()))?),
        ("GET", ["monitors", id, "heartbeat"]) => {
            who.need("monitors")?;
            let site = engine.find(id)?;
            need!(site["type"] == "heartbeat", "This monitor does not wait for a signal.");
            ok(json!({ "url": format!("{}/v1/heartbeats/{id}/{}", engine.url(), site["secret"].as_str().unwrap_or("")) }))
        }
        ("POST", ["monitors", id, action]) => {
            // One more check changes nothing, so an agent may ask for it.
            who.need(if *action == "run" { "agent" } else { "monitors" })?;
            match *action {
                "run" => { engine.find(id)?; let sample = engine.check(id).await; ok(json!({ "accepted": true, "dryRun": false, "sample": sample, "monitor": engine.describe(id)? })) }
                "pause" | "disable" => ok(json!({ "monitor": engine.pause(id, true)?, "dryRun": false })),
                "resume" | "enable" => ok(json!({ "monitor": engine.pause(id, false)?, "dryRun": false })),
                "archive" => { engine.archive(id)?; done() }
                "restore" => ok(json!({ "monitor": engine.restore(id)?, "dryRun": false })),
                "clone" => {
                    let mut site = engine.find(id)?;
                    let base = format!("{id}-copy"); let mut new = base.clone(); let mut n = 2;
                    while engine.store.has_monitor(&new)? { new = format!("{base}-{n}"); n += 1; }
                    site["name"] = json!(format!("{} copy", site["name"].as_str().unwrap_or(""))); site["id"] = json!(new);
                    if site["type"] == "heartbeat" { site["secret"] = json!(crate::random_token(32)); }
                    // A copy still has the address of the first one, so it waits until somebody has changed it. MonitorBot does the same.
                    engine.add(site)?;
                    Ok(reply(201, json!({ "monitor": engine.pause(&new, true)?, "dryRun": false })))
                }
                _ => Err(gone()),
            }
        }

        // MARK: incidents
        ("GET", ["records"]) => ok(json!({ "records": engine.store.all(Table::Records)?.into_iter().filter(|r| sees(r)).collect::<Vec<_>>() })),
        ("GET", ["records", id]) => ok(json!({ "record": engine.store.one(Table::Records, id)?.ok_or_else(gone)? })),
        ("POST", ["records" | "incidents"]) => { who.need("write")?; let mut record = record(body()?, None)?; if let Some(space) = &space { record["space"] = json!(space); } let id = record["id"].as_str().unwrap_or(""); if engine.store.one(Table::Records, id)?.is_some() { return Err(Refusal(409, "This incident already exists.".into())); } engine.store.save(Table::Records, &record)?; Ok(reply(201, json!({ "record": record, "dryRun": false }))) }
        ("PATCH", ["records", id]) => { who.need("write")?; let mut patch = body()?; if let Some(space) = &space && patch.is_object() { patch["space"] = json!(space); } update(engine, request, id, patch) }
        ("POST", ["incidents", id, "resolve"]) => { who.need("write")?; let mut patch = body()?; need!(patch.is_object(), "Expected a JSON object."); patch["state"] = json!("completed"); if let Some(space) = &space { patch["space"] = json!(space); } update(engine, request, id, patch) }
        ("GET", ["components"]) => ok(json!({ "systems": engine.list()?.iter().filter(|m| sees(m) && m["showOnPage"] == true).map(|m| json!({ "name": m["name"], "category": null })).collect::<Vec<_>>() })),

        // MARK: people who react
        ("GET", ["oncall"]) => {
            let mut members = serde_json::Map::from_iter([(OWNER.to_owned(), json!({ "id": OWNER, "name": owner(engine)? }))]);
            for p in engine.store.peers()?.into_iter().filter(|p| who.space.is_none() || p.space == who.space) { members.entry(p.person.clone()).or_insert(json!({ "id": p.person, "name": p.name })); }
            ok(json!({ "members": members, "schedules": {}, "covers": {}, "pages": engine.pages(|a| sees(a))? }))
        }
        ("GET", ["oncall", "calendar"]) => ok(json!({ "events": [] })),
        ("POST", ["oncall", "pages", id, action @ ("acknowledge" | "resolve")]) => { who.need("respond")?; engine.act_on_alert(id, action, &who.name)?; done() }
        ("GET", ["alerts"]) => ok(json!({ "alerts": engine.alerts(query.get("state").is_none_or(|s| s != "all"), |a| sees(a))?, "ended": engine.ended(|a| sees(a))? })),
        ("POST", ["alerts"]) if who.role.starts_with(super::agents::ROLE) => {
            let v = body()?;
            let level = v["level"].as_str().unwrap_or("normal");
            need!(["quiet", "normal", "time-sensitive"].contains(&level), "The level is quiet, normal or time-sensitive.");
            let key = v["key"].as_str().map(|k| format!("{}:{k}", who.id));
            let (alert, new) = engine.raise(json!({ "title": v["title"], "message": v["message"], "level": level, "key": key, "source": who.name }))?;
            Ok(reply(if new { 201 } else { 200 }, json!({ "alert": alert })))
        }
        ("POST", ["alerts"]) => { who.need("respond")?; let mut input = body()?; need!(input.is_object(), "Expected a JSON object."); if let Some(space) = &space { input["space"] = json!(space); } if let Some(key) = input["key"].as_str() { input["key"] = json!(super::alerts::client_key(who.space.as_deref(), key)?); } input["via"] = Value::Null; let (alert, new) = engine.raise(input)?; Ok(reply(if new { 201 } else { 200 }, json!({ "alert": alert }))) }
        ("POST", ["alerts", "resolve"]) => { who.need("respond")?; engine.resolve_key(&super::alerts::client_key(who.space.as_deref(), body()?["key"].as_str().unwrap_or(""))?)?; done() }
        ("POST", ["alerts", id, action @ ("acknowledge" | "resolve")]) => { who.need("respond")?; ok(json!({ "alert": engine.act_on_alert(id, action, &who.name)? })) }
        ("POST", ["devices", "alerts"]) => {
            who.need("respond")?;
            let v = body()?;
            let key = format!("device:{}:{}", v["deviceId"].as_str().or(v["device"].as_str()).unwrap_or(""), v["kind"].as_str().unwrap_or(""));
            if v["state"] == "ok" || v["state"] == "resolved" { engine.resolve_key(&key)?; } else { engine.raise(json!({ "key": key, "title": v["title"], "message": v["detail"], "level": "normal", "source": v["device"] }))?; }
            Ok(reply(202, json!({ "accepted": true })))
        }
        // The list belongs to the owner of the location. A person with access to one workspace does not see the bills.
        ("GET", ["care"]) => { need!(space.is_none(), "The care list belongs to the owner of this location."); 
            let mut care = engine.care(query.get("days").and_then(|d| d.parse().ok()).unwrap_or(30))?;
            // The address of a number has its secret.
            if who.need("admin").is_err() { for n in care["numbers"].as_array_mut().into_iter().flatten() { n["url"] = json!(""); } }
            ok(json!({ "care": care })) }
        ("POST", ["care"]) => { who.need("admin")?; Ok(reply(201, json!({ "item": engine.add_care(body()?)? }))) }
        ("POST", ["care", "look"]) => { who.need("admin")?; engine.clone().look_after().await; ok(json!({ "care": engine.care(30)? })) }
        ("POST", ["care", id, "done"]) => { who.need("admin")?; engine.care_done(&id.replace("%3A", ":"))?; done() }
        ("POST", ["numbers"]) => { who.need("admin")?; Ok(reply(201, json!({ "number": engine.add_number(body()?)? }))) }
        ("DELETE", ["numbers", id]) => { who.need("admin")?; engine.remove_number(id)?; done() }
        ("GET", ["quiet"]) => ok(json!({ "quiet": engine.quiet_times().into_iter().filter(|q| engine.sees_quiet(q, &|s: &Value| sees(s))).collect::<Vec<_>>() })),
        ("POST", ["quiet"]) => { who.need("write")?; let quiet = engine.be_quiet(&body()?, &|s: &Value| sees(s))?; Ok(reply(201, json!({ "quiet": quiet }))) }
        ("DELETE", ["quiet", id]) => { who.need("write")?; need!(engine.quiet_times().iter().filter(|q| q["id"] == *id).all(|q| engine.sees_quiet(q, &|s: &Value| sees(s))), "This work belongs to another workspace."); ok(engine.end_quiet(id).await?) }
        ("GET", ["alerting"]) => ok(json!({ "alerting": engine.alerting() })),
        ("PATCH", ["alerting"]) => { who.need("admin")?; ok(json!({ "alerting": engine.set_alerting(body()?)? })) }
        ("GET", ["survive"]) => { need!(space.is_none(), "This belongs to the owner of this location."); ok(json!({ "survive": engine.survive(query.get("page").map(|p| p.as_str()).unwrap_or("")).await? })) }
        ("GET", ["connectors"]) => { who.need("admin")?; ok(engine.channels()?) }
        ("POST", ["connectors"]) => { who.need("admin")?; Ok(reply(201, json!({ "connector": engine.save_channel(None, body()?).await? }))) }
        ("PATCH", ["connectors", id]) => { who.need("admin")?; let saved = engine.save_channel(Some(id), body()?).await?; if saved["enabled"] == false { engine.resolve_key(&format!("channel:{id}"))?; } ok(json!({ "connector": saved })) }
        ("POST", ["connectors", id, "test"]) => { who.need("admin")?; ok(json!({ "connector": engine.test_channel(id).await? })) }
        ("DELETE", ["connectors", id]) => { who.need("admin")?; if engine.store.delete(Table::Channels, id)? { engine.resolve_key(&format!("channel:{id}"))?; ok(json!({ "removed": true })) } else { Err(gone()) } }

        // MARK: agents that ask
        ("GET", ["asks"]) => ok(json!({ "asks": asks(engine, who, query.get("state").is_some_and(|s| s == "all"))? })),
        ("POST", ["asks"]) => {
            who.need("agent")?;
            Ok(reply(201, json!({ "ask": engine.ask(who, &body()?)? })))
        }
        ("GET", ["asks", id]) => {
            // The agent waits here until a person answers.
            let end = now_ms() + query.get("wait").and_then(|w| w.parse::<i64>().ok()).unwrap_or(0).clamp(0, 55) * 1000;
            loop {
                let ask = asks(engine, who, true)?.into_iter().find(|a| a["id"] == *id).ok_or_else(gone)?;
                if ask["state"] != "pending" || now_ms() >= end { return ok(json!({ "ask": ask })); }
                tokio::time::sleep(Duration::from_millis(400)).await;
            }
        }
        ("POST", ["asks", id, "answer"]) => {
            who.need("respond")?;
            // The list hides the requests that this person does not see.
            let Some(ask) = asks(engine, who, true)?.into_iter().find(|a| a["id"] == *id) else { return Err(gone()) };
            let v = body()?;
            // A device does not approve what it asked for itself. It can still say no. This Mac asks and answers as one caller, so it is not counted.
            if !who.local && v["decision"] == "approve" && ask["createdBy"] == who.id.as_str() { return Err(Refusal(403, "This device asked for it, so another device approves it. You can still deny it.".into())); }
            ok(json!({ "ask": engine.answer(who, id, &v).await? }))
        }
        ("POST", ["pages"]) => {
            who.need("agent")?;
            let v = body()?;
            let by = if who.role.starts_with(super::agents::ROLE) { who.name.clone() } else { short(&v["agent"], "An agent") };
            let (alert, _) = engine.raise(json!({ "title": v["title"], "message": v["detail"], "level": "time-sensitive", "page": true, "source": by, "ringAfter": 0, "space": space }))?;
            Ok(reply(201, json!({ "page": { "id": alert["id"], "title": alert["title"], "status": "triggered", "recipients": [OWNER] } })))
        }

        // MARK: AI apps on this computer
        ("GET", ["agents"]) => { who.need("admin")?; ok(json!({ "agents": engine.agents()? })) }
        // The token stays on this computer, so only this computer gets one.
        ("POST", ["agents"]) if who.local => Ok(reply(201, engine.add_agent(&body()?)?)),
        ("PATCH", ["agents", id]) => { who.need("admin")?; ok(json!({ "agent": engine.change_agent(id, &body()?)? })) }
        ("DELETE", ["agents", id]) => { who.need("admin")?; engine.end_agent(id)?; done() }

        // MARK: status pages
        // The pages that monitors of this computer can show on, and the ones in repositories on this Mac.
        ("GET", ["status-pages"]) => {
            let own = who.is_owner();
            let here: Vec<Value> = if own { super::feeds::desks(&engine.store.folder).into_iter().map(|d| json!({ "id": d.id, "remote": d.remote, "title": d.title, "site": d.site })).collect() } else { vec![] };
            let pages: Vec<Value> = engine.status_pages()?.into_iter().filter(|p| sees(p)).map(|mut p| { if !own && let Some(o) = p.as_object_mut() { o.remove("url"); o.remove("node"); } p }).collect();
            ok(json!({ "pages": pages, "here": here }))
        }
        ("PUT", ["status-pages", id]) => { who.owns()?; ok(json!({ "page": engine.save_page(id, &body()?)? })) }
        ("DELETE", ["status-pages", id]) => { who.owns()?; engine.forget_page(id)?; done() }

        // MARK: the Mac of the owner, controlled from their iPhone
        (_, ["desk", ..]) => {
            let kind = engine.store.peers()?.into_iter().find(|p| p.id == who.id).map(|p| p.kind);
            super::control::desk(&engine.http, &engine.store.folder, who, kind.as_deref(), request).await
        }

        (method, ["mac", rest @ ..]) => {
            let kind = engine.store.peers()?.into_iter().find(|p| p.id == who.id).map(|p| p.kind);
            super::control::route(&engine.control, who, kind.as_deref(), super::remote::levels(engine, &who.id)?.iter().any(|l| l == "actions"), method, rest, &query, &request.body).await
        }

        ("PUT", ["relays"]) => {
            if !who.local { return Err(gone()); }
            let v: Value = serde_json::from_str(&request.body).map_err(|_| Refusal(400, "The request is not valid JSON.".into()))?;
            ok(json!({ "used": engine.take_relays(Some(v)).await? }))
        }

        // MARK: terminals, local sites and the screen, for the devices of the owner
        (method, ["remote", rest @ ..]) => super::remote::route(engine, who, method, rest, &request.body).await,

        // MARK: sealed items that the owner's computers keep and pass on
        (method, ["mesh", rest @ ..]) => engine.mesh(who, method, rest, &query, &request.body),

        // MARK: prompts of a person, the same on each of their devices
        ("GET", ["sync", "library"]) => ok(serde_json::from_str(&engine.store.library(&who.person)?.unwrap_or_else(|| "{}".into())).unwrap_or(json!({}))),
        ("PUT", ["sync", "library"]) => {
            let read = |t: &str| serde_json::from_str::<crate::merge::Library>(t).map_err(|_| Refusal(400, "This library is not readable.".into()));
            let stored = read(&engine.store.library(&who.person)?.unwrap_or_else(|| "{}".into()))?;
            let merged = crate::merge::merge(stored, read(&request.body)?, now_ms()).map_err(|e| Refusal(422, e.to_string()))?;
            let text = serde_json::to_string(&merged).map_err(|e| Refusal(500, e.to_string()))?;
            engine.store.save_library(&who.person, &text)?;
            Ok(Response { status: 200, body: text })
        }

        // The prompts of the owner, without the marks of the sync.
        ("GET", ["prompts"]) if who.person == OWNER || who.role.starts_with(super::agents::ROLE) => {
            let library: Value = serde_json::from_str(&engine.store.library(OWNER)?.unwrap_or_else(|| "{}".into())).unwrap_or_default();
            ok(json!({ "prompts": library["prompts"].as_array().into_iter().flatten().filter(|p| p["deleted"] != true).map(|p| json!({ "id": p["id"], "title": p["title"], "body": p["body"], "labels": p["labels"], "updatedAt": p["updated_at"] })).collect::<Vec<_>>() }))
        }
        ("POST", ["prompts"]) if who.person == OWNER => {
            who.need("admin")?;
            let v = body()?;
            let mut raw = [0u8; 16];
            getrandom::fill(&mut raw).map_err(|e| Refusal(500, e.to_string()))?;
            raw[6] = raw[6] & 0x0f | 0x40; raw[8] = raw[8] & 0x3f | 0x80;
            let hex = data_encoding::HEXUPPER.encode(&raw);
            let id = format!("{}-{}-{}-{}-{}", &hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..]);
            let new = json!({ "prompts": [{ "id": id, "title": v["title"], "body": v["body"], "labels": if v["labels"].is_array() { v["labels"].clone() } else { json!([]) }, "updated_at": iso(now_ms()) }] });
            let new = serde_json::from_value::<crate::merge::Library>(new).map_err(|_| Refusal(400, "A prompt needs a title and a text.".into()))?;
            let stored = serde_json::from_str(&engine.store.library(OWNER)?.unwrap_or_else(|| "{}".into())).map_err(|_| Refusal(500, "The library is not readable.".into()))?;
            let merged = crate::merge::merge(stored, new, now_ms()).map_err(|e| Refusal(422, e.to_string()))?;
            engine.store.save_library(OWNER, &serde_json::to_string(&merged).map_err(|e| Refusal(500, e.to_string()))?)?;
            Ok(reply(201, json!({ "id": id })))
        }

        // MARK: devices and places
        ("GET", ["peers"]) => { who.owns()?; let mut list = engine.store.peers()?; list.extend(engine.store.browsers()?); ok(json!({ "peers": list, "you": who.id })) }
        ("POST", ["peers"]) => {
            who.owns()?;
            let v = body()?;
            let id = crate::net::parse_id(v["id"].as_str().unwrap_or(""))?.to_z32();
            if v["role"] == super::browser::ROLE {
                // A device that has access in another way keeps that, and gets no second kind.
                if engine.store.peers()?.iter().any(|p| p.id == id) { return Err(Refusal(409, "This device has access already.".into())); }
                let asked = v["expires"].as_str().and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok()).map(|t| t.timestamp_millis()).ok_or_else(|| Refusal(400, "A browser needs an end time.".into()))?;
                need!(asked > now_ms(), "The end time is in the past.");
                let (name, new) = (short(&v["name"], "Browser"), !engine.store.browsers()?.iter().any(|b| b.id == id));
                engine.store.save_browser(&id, &name, asked.min(now_ms() + super::browser::LONGEST))?;
                // The account names the browsers, so this computer says it when there is a new one.
                if new { let _ = engine.raise(json!({ "key": format!("browser:{id}"), "title": format!("{name} can look at {}", engine.options.name), "message": "It sees the monitors and alerts here and can change nothing. Not you? Remove it in the settings.", "level": "quiet", "source": engine.options.name })); }
                return ok(json!({ "peer": { "id": id, "role": super::browser::ROLE } }));
            }
            let backup = v["role"] == super::backup::ROLE;
            // A device that can do more already keeps that.
            if backup && let Some(peer) = engine.store.peers()?.into_iter().find(|p| p.id == id) { if peer.person == OWNER && (peer.role == "admin" || peer.role == super::backup::ROLE) { return ok(json!({ "peer": peer })); } return Err(Refusal(409, "This device belongs to another person.".into())); }
            let peer = Peer { id, name: short(&v["name"], "Device"), role: if backup { super::backup::ROLE.into() } else { role(&v)? }, person: v["person"].as_str().filter(|p| is_slug(p)).unwrap_or(OWNER).into(), kind: short(&v["kind"], "device"), created: now_ms(), seen: None, space: workspace(&v)? }.limited();
            engine.store.save_peer(&peer)?;
            ok(json!({ "peer": peer }))
        }
        ("DELETE", ["peers", id]) => {
            who.owns()?;
            if engine.store.delete_browser(id)? { return done(); }
            if !engine.store.delete_peer(id)? { return Err(gone()); }
            super::remote::leave(engine, id).await?;
            // The device also loses the servers that it got through this location, also when the owner removes it from a phone.
            // A computer that has no such device any more stops there.
            everywhere(engine, "DELETE", format!("/v1/peers/{id}"), Value::Null);
            done()
        }
        // The computers that this one stands by for.
        ("GET", ["follows"]) => { who.owns()?; ok(json!({ "follows": engine.follow_list()? })) }
        ("POST", ["follows"]) => {
            who.owns()?;
            let v = body()?;
            let id = crate::net::parse_id(v["id"].as_str().unwrap_or(""))?.to_z32();
            // Where the main computer and the earlier backups are in this network.
            for near in v["near"].as_array().into_iter().flatten() {
                let at: Vec<std::net::SocketAddr> = serde_json::from_value(near["at"].clone()).unwrap_or_default();
                if let Some(other) = near["id"].as_str().and_then(|i| crate::net::parse_id(i).ok()).filter(|_| !at.is_empty()) { engine.node()?.hint(&other.to_z32(), &at).await; engine.store.set_meta(&format!("at:{}", other.to_z32()), &json!(at).to_string())?; }
            }
            engine.start_to_follow(&id, &short(&v["name"], "Location"), if v["kind"] == "mac" { "mac" } else { "server" })?;
            done()
        }
        ("DELETE", ["follows", id]) => { who.owns()?; engine.unfollow(id)?; done() }
        ("POST", ["invites"]) => {
            who.owns()?;
            let v = body()?;
            let purpose = v["purpose"].as_str().unwrap_or("device");
            need!(["device", "location"].contains(&purpose), "An invitation is for a device or for a location.");
            let mut raw = [0u8; 16];
            getrandom::fill(&mut raw).map_err(|e| Refusal(500, e.to_string()))?;
            let node = engine.node()?;
            let code = node.ticket(&raw);
            let expires = now_ms() + INVITE_MINUTES * 60_000;
            // Another person gets an own library. A device of the same person shares it.
            let teammate = v["person"] == "new";
            let person = if teammate { format!("person-{}", crate::random_token(5)) } else { who.person.clone() };
            // A teammate changes monitors unless the owner chose otherwise.
            let role = if teammate && v["role"].is_null() { "editor".into() } else { role(&v)? };
            engine.store.save_invite(&data_encoding::BASE32_NOPAD.encode(&raw), &Invite { purpose: purpose.into(), name: short(&v["name"], ""), role, person, expires, space: workspace(&v)? })?;
            // The new device can be outside of the account, so it must find this computer on the public relays.
            let _ = engine.take_relays(None).await;
            // Outside of this network the other device needs the relay.
            let reachable = node.online(Duration::from_secs(6)).await;
            Ok(reply(201, json!({ "code": code, "expiresAt": iso(expires), "reachable": reachable, "purpose": purpose })))
        }
        ("POST", ["join"]) if who.local => { let v = body()?; ok(join(engine, v["code"].as_str().unwrap_or(""), v["purpose"].as_str().unwrap_or("device")).await?) }
        ("GET", ["locations"]) => {
            who.owns()?;
            let mut list = vec![json!({ "id": engine.node().ok().map(|n| n.id()), "name": engine.options.name, "self": true, "kind": KIND })];
            for (id, name) in engine.store.locations()? { let path = match engine.node() { Ok(n) => n.path(&id).await, Err(_) => None }; 
                let about: Value = engine.store.meta(&format!("about:{id}"))?.and_then(|a| serde_json::from_str(&a).ok()).unwrap_or_default();
                list.push(json!({ "id": id, "name": name, "self": false, "path": path, "kind": about["kind"], "role": about["role"], "space": about["space"] })); }
            ok(json!({ "locations": list }))
        }
        // An iPhone of the owner added a server and tells this computer about it.
        ("POST", ["locations"]) => {
            who.owns()?;
            let v = body()?;
            let id = crate::net::parse_id(v["id"].as_str().unwrap_or(""))?.to_z32();
            engine.store.save_location(&id, &short(&v["name"], "Location"))?;
            about(engine, &id, &v)?;
            done()
        }
        ("PATCH", ["locations", id]) if who.local => { need!(engine.store.locations()?.iter().any(|l| l.0 == *id), "This location does not exist."); engine.store.save_location(id, &short(&body()?["name"], "Location"))?; done() }
        ("DELETE", ["locations", id]) if who.local => {
            if !engine.store.delete_location(id)? { return Err(gone()); }
            // This computer is no backup of a location that the person removed, and its alert goes with it.
            if engine.follows()?.iter().any(|f| f == id) { engine.unfollow(id)?; }
            done()
        }
        // Another location, through the direct connection of this one. Only this computer may do that.
        (_, ["at", id, ..]) if who.local => {
            need!(engine.store.locations()?.iter().any(|l| l.0 == *id), "This location does not exist.");
            let inner = request.path.splitn(5, '/').nth(4).unwrap_or("");
            let forward = Request { path: format!("/{inner}"), ..request.clone() };
            let answer = engine.node()?.request(id, &forward, Duration::from_secs(25)).await.map_err(|_| Refusal(504, "This location does not answer now.".into()))?;
            engine.keep_address(id).await;
            Ok(answer)
        }
        ("POST", ["stop"]) if who.local => { engine.stop.notify_one(); done() }
        _ => Err(gone()),
    }
}

fn owner(engine: &Engine) -> Result<String, Refusal> { Ok(engine.store.meta("owner")?.unwrap_or_else(|| "You".into())) }
fn short(v: &Value, other: &str) -> String { let t: String = v.as_str().unwrap_or("").chars().filter(|c| !c.is_control()).take(100).collect(); if t.trim().is_empty() { other.into() } else { t.trim().into() } }
fn role(v: &Value) -> Result<String, Refusal> { let r = v["role"].as_str().unwrap_or("admin"); need!(["admin", "editor", "viewer"].contains(&r), "The role is admin, editor or viewer."); Ok(r.into()) }

/// Another device used an invitation of this location.
fn claimed(engine: &Arc<Engine>, peer: &str, request: &Request) -> Result<Value, Refusal> {
    let v: Value = serde_json::from_str(&request.body).map_err(|_| Refusal(400, "The request is not valid JSON.".into()))?;
    // A code that gives access must not be used as a code that takes access, and the other way round.
    let invite = engine.store.take_invite(v["secret"].as_str().unwrap_or(""), v["purpose"].as_str().unwrap_or(""))?;
    let name = if invite.name.is_empty() { short(&v["name"], "Device") } else { invite.name.clone() };
    let me = json!({ "name": engine.options.name, "id": engine.node()?.id(), "purpose": invite.purpose, "person": invite.person, "role": invite.role, "space": invite.space, "kind": KIND });
    if invite.purpose == "location" {
        engine.store.save_location(peer, &name)?;
        about(engine, peer, &json!({ "kind": v["kind"] }))?;
        // The other devices of the owner get the new server too.
        for p in engine.store.peers()?.into_iter().filter(|p| p.person == OWNER && p.role == "admin") { let (engine, peer) = (engine.clone(), peer.to_owned()); tokio::spawn(async move { grant(&engine, &peer, &p).await; }); }
        return Ok(me);
    }
    // The device says what it is. Only a phone or a Mac of the owner gets the key of the sealed items.
    let kind = v["kind"].as_str().filter(|k| ["phone", "mac", "server", "watch"].contains(k)).unwrap_or("device");
    let new = Peer { id: peer.into(), name, role: invite.role, person: invite.person, kind: kind.into(), created: now_ms(), seen: Some(now_ms()), space: invite.space }.limited();
    engine.store.save_peer(&new)?;
    // A code that somebody else used must not go unnoticed.
    let what = if new.person == OWNER { "as one of your own devices".to_owned() } else if new.role == "viewer" { "as a teammate who can look".into() } else { format!("as a teammate who can change monitors{}", if new.space.is_some() { " of one workspace" } else { "" }) };
    let _ = engine.raise(json!({ "key": format!("joined:{}", new.id), "title": format!("{} has access to {}", new.name, engine.options.name), "message": format!("A code was used {}. If this was not you, remove the device in the settings of {}.", what, engine.options.name), "level": "normal", "source": engine.options.name }));
    let mut me = me;
    if new.person == OWNER && new.role == "admin" {
        let others = engine.store.locations()?;
        me["locations"] = others.iter().map(|(id, name)| json!({ "id": id, "name": name, "at": engine.store.meta(&format!("at:{id}")).ok().flatten().and_then(|a| serde_json::from_str::<Value>(&a).ok()).unwrap_or(json!([])) })).collect();
        let engine = engine.clone();
        tokio::spawn(async move { for (id, _) in others { grant(&engine, &id, &new).await; } });
    }
    Ok(me)
}
/// Writes down what a location is and what this computer may do there.
fn about(engine: &Engine, id: &str, v: &Value) -> Result<(), Refusal> { Ok(engine.store.set_meta(&format!("about:{id}"), &json!({ "kind": v["kind"], "role": v["role"], "space": v["space"] }).to_string())?) }
/// The workspace that a person gets access to.
fn workspace(v: &Value) -> Result<Option<String>, Refusal> {
    match &v["space"] { Value::Null => Ok(None), Value::String(s) if definition::is_space(s) => Ok(Some(s.clone())), _ => Err(Refusal(400, "The id of the workspace is not valid.".into())) }
}
/// Tells a server about a device of its owner. The first tries can come before the server saved this location.
async fn grant(engine: &Engine, location: &str, device: &Peer) {
    let body = json!({ "id": device.id, "name": device.name, "role": device.role, "space": device.space, "person": device.person, "kind": device.kind }).to_string();
    for wait in [1, 3, 10, 60] {
        tokio::time::sleep(Duration::from_secs(wait)).await;
        let Ok(node) = engine.node() else { return };
        if node.request(location, &Request { method: "POST".into(), path: "/v1/peers".into(), body: body.clone(), ..Default::default() }, Duration::from_secs(20)).await.is_ok_and(|r| r.status < 300) { return; }
    }
    eprintln!("{} could not be told about {}", location, device.name);
}
fn everywhere(engine: &Arc<Engine>, method: &'static str, path: String, body: Value) {
    let Ok(list) = engine.store.locations() else { return };
    for (id, _) in list {
        let (engine, path, body) = (engine.clone(), path.clone(), body.clone());
        tokio::spawn(async move { if let Ok(node) = engine.node() { let _ = node.request(&id, &Request { method: method.into(), path, body: if body.is_null() { String::new() } else { body.to_string() }, ..Default::default() }, Duration::from_secs(20)).await; } });
    }
}

/// Uses an invitation of another device. `location`: the other device will manage this one. `device`: this one gets access to the other.
pub async fn join(engine: &Arc<Engine>, code: &str, purpose: &str) -> Result<Value, Refusal> {
    let ticket: Ticket = code.parse().map_err(|e: anyhow::Error| Refusal(400, e.to_string()))?;
    let node = engine.node()?;
    node.remember(&ticket).await;
    let ask = Request { method: "POST".into(), path: "/v1/join".into(), body: json!({ "secret": ticket.secret_text(), "name": engine.options.name, "purpose": purpose, "kind": KIND }).to_string(), ..Default::default() };
    let answer = node.request(&ticket.device(), &ask, Duration::from_secs(30)).await.map_err(|_| Refusal(504, "The other device does not answer. Keep cState open there and make a new code.".into()))?;
    let v: Value = serde_json::from_str(&answer.body).unwrap_or_default();
    if answer.status != 200 { return Err(Refusal(if answer.status == 409 { 409 } else { 422 }, v["error"].as_str().unwrap_or("The other device refused this code.").into())); }
    let name = short(&v["name"], "Device");
    if purpose == "location" { engine.store.save_peer(&Peer { id: ticket.device(), name: name.clone(), role: "admin".into(), person: OWNER.into(), kind: if v["kind"] == "phone" { "phone" } else { "mac" }.into(), created: now_ms(), seen: Some(now_ms()), space: None })?; }
    else { engine.store.save_location(&ticket.device(), &name)?; about(engine, &ticket.device(), &v)?; }
    Ok(json!({ "id": ticket.device(), "name": name, "purpose": purpose, "kind": v["kind"], "role": v["role"], "space": v["space"] }))
}

fn asks(engine: &Engine, who: &Caller, all: bool) -> Result<Vec<Value>, Refusal> {
    let sees = who.scopes().contains(&"respond") && who.space.is_none();
    Ok(engine.store.all(Table::Asks)?.into_iter().map(|mut a| { if a["state"] == "pending" && a["expiresMs"].as_i64().unwrap_or(0) <= now_ms() { a["state"] = json!("expired"); } a["canApprove"] = json!(sees && a["state"] == "pending"); a["requires"] = Value::Null; a })
        .filter(|a| (all || a["state"] == "pending") && (sees || a["createdBy"] == who.id.as_str())).collect())
}

const FACTS: [&str; 11] = ["works", "broken", "workaround", "nextUpdate", "impactStart", "impacts", "seenAt", "confirmedAt", "unconfirmed", "falseAlarm", "places"];
const FIELDS: [&str; 17] = ["cause", "fix", "space", "id", "recordType", "kind", "title", "date", "state", "severity", "pin", "affected", "summary", "body", "scheduledStart", "scheduledEnd", "resolvedAt"];
pub(super) fn record(input: Value, old: Option<&Value>) -> Result<Value, Refusal> {
    let Some(fields) = input.as_object() else { return Err(Refusal(400, "Expected a JSON object.".into())) };
    if let Some(name) = fields.keys().find(|k| !FIELDS.contains(&k.as_str()) && !FACTS.contains(&k.as_str())) { return Err(Refusal(400, format!("\"{name}\" is not a field of an incident."))); }
    let mut r = old.cloned().unwrap_or_else(|| json!({ "id": crate::random_token(10), "recordType": "incident", "kind": "incident", "date": iso(now_ms()), "state": "active", "severity": "notice", "pin": false, "affected": [], "summary": "", "body": "", "revision": 0, "resolvedAt": null }));
    if old.is_some() { need!(["id", "date", "recordType"].iter().all(|k| fields.get(*k).is_none_or(|v| v == &r[*k])), "The id, the date and the type of an incident cannot change."); }
    for (k, v) in fields { r[k] = v.clone(); }
    need!(r["space"].is_null() || r["space"].as_str().is_some_and(definition::is_space), "The id of the workspace is not valid.");
    need!(r["recordType"] == "incident", "This location keeps incidents, maintenance and announcements.");
    need!(r["id"].as_str().is_some_and(is_slug), "The id must be a lowercase slug, up to 80 characters.");
    need!(r["title"].as_str().is_some_and(|t| !t.trim().is_empty() && t.chars().count() <= 300), "Add a title.");
    need!(["active", "completed", "archived"].contains(&r["state"].as_str().unwrap_or("")), "The state is active, completed or archived.");
    need!(["notice", "disrupted", "down"].contains(&r["severity"].as_str().unwrap_or("")), "The severity is notice, disrupted or down.");
    need!(r["affected"].as_array().is_some_and(|a| a.len() <= 100 && a.iter().all(|n| n.as_str().is_some_and(|n| n.len() <= 800))), "affected is a list of up to 100 names.");
    need!(r["body"].as_str().is_some_and(|b| b.len() <= 100_000) && r["summary"].as_str().is_some_and(|b| b.len() <= 8000) && r["pin"].is_boolean() && r["kind"].is_string(), "This incident is not valid.");
    need!(["cause", "fix"].iter().all(|k| r[*k].is_null() || r[*k].as_str().is_some_and(|t| t.len() <= 8000)), "The cause and the fix are texts.");
    let time = |k: &str| r[k].as_str().and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok());
    need!(time("date").is_some(), "The date must be a time with a time zone.");
    if !r["scheduledStart"].is_null() || !r["scheduledEnd"].is_null() { need!(matches!((time("scheduledStart"), time("scheduledEnd")), (Some(a), Some(b)) if b > a), "The maintenance must end after it starts."); }
    // The same facts as on the status page. An empty one goes away.
    need!(["works", "broken", "workaround"].iter().all(|k| r[*k].is_null() || r[*k].as_str().is_some_and(|t| t.chars().count() <= 1000)), "What works, what does not work and the workaround are texts of up to 1000 characters.");
    for k in ["nextUpdate", "impactStart", "seenAt", "confirmedAt"] { need!(matches!(r[k].as_str(), None | Some("")) && !r[k].is_number() || chrono::DateTime::parse_from_rfc3339(r[k].as_str().unwrap_or("")).is_ok(), "A time needs a time zone."); }
    need!(["unconfirmed", "falseAlarm"].iter().all(|k| r[*k].is_null() || r[*k].is_boolean()) && (r["places"].is_null() || r["places"].is_string()), "This incident is not valid.");
    if let Some(parts) = r["impacts"].as_object() {
        need!(parts.iter().all(|(name, how)| ["notice", "disrupted", "down"].contains(&how.as_str().unwrap_or("")) && r["affected"].as_array().is_some_and(|a| a.iter().any(|n| n == name))), "Give a severity only to the affected components.");
        if let Some(worst) = ["down", "disrupted", "notice"].into_iter().find(|w| parts.values().any(|v| v == w)) { r["severity"] = json!(worst); }
    } else { need!(r["impacts"].is_null(), "impacts gives a severity to each component."); }
    if r["falseAlarm"] == true && r["state"] == "active" { r["state"] = json!("completed"); }
    if let Some(all) = r.as_object_mut() { all.retain(|k, v| !FACTS.contains(&k.as_str()) || !(v.is_null() || *v == false || *v == "")); }
    r["revision"] = json!(r["revision"].as_i64().unwrap_or(0) + 1);
    r["updatedAt"] = json!(iso(now_ms()));
    r["resolvedAt"] = if r["state"] == "active" { Value::Null } else if r["resolvedAt"].is_null() { json!(iso(now_ms())) } else { r["resolvedAt"].clone() };
    Ok(r)
}
fn update(engine: &Engine, request: &Request, id: &str, patch: Value) -> Result<Response, Refusal> {
    let old = engine.store.one(Table::Records, id)?.ok_or_else(gone)?;
    let revision = request.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("if-match")).and_then(|(_, v)| v.trim_matches('"').parse::<i64>().ok());
    if revision != old["revision"].as_i64() { return Err(Refusal(412, "The incident changed in the meantime.".into())); }
    let new = record(patch, Some(&old))?;
    engine.store.save(Table::Records, &new)?;
    Ok(reply(200, json!({ "record": new, "dryRun": false })))
}

// MARK: HTTP on this computer

pub async fn serve(engine: Arc<Engine>, listener: tokio::net::TcpListener) -> anyhow::Result<()> {
    use axum::{Router, body::Body, extract::DefaultBodyLimit, http, response::IntoResponse};
    let state = engine.clone();
    let app = Router::new().fallback(move |request: http::Request<Body>| {
        let engine = state.clone();
        async move {
            let r = http_request(&engine, request).await;
            (http::StatusCode::from_u16(r.status).unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR), [("Content-Type", "application/json"), ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff")], r.body).into_response()
        }
    }).layer(DefaultBodyLimit::disable());
    // The wait for open requests has a limit, because an agent can wait for almost a minute.
    let end = async move { engine.stop.notified().await; tokio::spawn(async { tokio::time::sleep(Duration::from_secs(2)).await; std::process::exit(0); }); };
    axum::serve(listener, app).with_graceful_shutdown(end).await?;
    Ok(())
}
async fn http_request(engine: &Arc<Engine>, request: axum::http::Request<axum::body::Body>) -> Response {
    let (head, body) = request.into_parts();
    let path = head.uri.path_and_query().map(|p| p.as_str().to_owned()).unwrap_or_default();
    // A job on any computer sends its signal without a token. Its address holds a secret.
    let plain: Vec<&str> = head.uri.path().trim_matches('/').split('/').collect();
    if let ["v1", "heartbeats", id, secret, rest @ ..] = plain.as_slice() {
        let kind = match rest { [] => "success", [k @ ("start" | "success" | "fail")] => k, _ => return refuse(gone()) };
        let query = head.uri.query().unwrap_or("").to_owned();
        let body = axum::body::to_bytes(body, 64 * 1024).await.map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
        let result = super::trust::Yield::read(&query, &body);
        return match engine.beat(id, secret, kind, result) { Ok(true) => reply(200, json!({ "ok": true })), Ok(false) => refuse(gone()), Err(e) => refuse(e) };
    }
    if let ["v1", "numbers", id, secret] = plain.as_slice() {
        let query = head.uri.query().unwrap_or("").to_owned();
        let body = axum::body::to_bytes(body, 4 * 1024).await.map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
        return match engine.take_number(id, secret, &query, &body) { Ok(true) => reply(200, json!({ "ok": true })), Ok(false) => refuse(gone()), Err(e) => refuse(e) };
    }
    let token = head.headers.get("authorization").and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).unwrap_or("");
    let caller = if crate::same_secret(token, &engine.token) {
        Caller { id: "local".into(), name: owner(engine).unwrap_or_else(|_| "You".into()), role: "admin".into(), person: OWNER.into(), local: true, space: None }
    } else {
        match engine.agent(token) { Ok(Some(agent)) => agent, Ok(None) => return refuse(Refusal(401, "This needs the token of this location.".into())), Err(e) => return refuse(e) }
    };
    let Ok(body) = axum::body::to_bytes(body, 8 * 1024 * 1024).await else { return refuse(Refusal(413, "The request is too large.".into())) };
    let headers = head.headers.iter().filter(|(k, _)| ["if-match", "idempotency-key", "content-type"].contains(&k.as_str())).filter_map(|(k, v)| Some((k.to_string(), v.to_str().ok()?.to_owned()))).collect();
    handle(engine, caller, Request { method: head.method.to_string(), path, headers, body: String::from_utf8_lossy(&body).into_owned() }).await
}
