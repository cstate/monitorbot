//! The AI apps on this computer. Each one has its own token with few rights, so it does not work with the token of the owner.
//! A change that an agent may not make itself waits as a request. The engine makes it when a person approves it.

use super::api::Caller;
use super::definition::{self, need};
use super::store::{Agent, Table};
use super::{Engine, Refusal};
use crate::net::Request;
use crate::time::{iso, now_ms};
use serde_json::{Value, json};
use std::sync::Arc;

/// Sees monitors, asks people and pages them.
pub const ROLE: &str = "agent";
/// Also changes monitors without asking. A person gives this right.
pub const TRUSTED: &str = "agent+monitors";
/// So many requests of one agent can wait at the same time.
const WAITING: usize = 20;

/// Everything that an agent can call. A new route is closed to agents until it is in this list.
/// This engine has no vendors and no skills. They are here so that an agent reads "not found" and not "not allowed".
pub fn may(method: &str, parts: &[&str]) -> bool {
    matches!((method, parts),
        ("GET", ["node" | "status" | "limits" | "monitors" | "records" | "components" | "oncall" | "alerts" | "care" | "quiet" | "asks" | "prompts" | "vendors" | "skills"] | ["skills", _] | ["records" | "asks", _] | ["monitors", _, "metrics"])
        | ("POST", ["asks" | "pages" | "alerts" | "monitors" | "quiet"] | ["monitors", _, "run" | "pause" | "resume" | "enable" | "disable"])
        | ("PATCH", ["monitors", _]) | ("DELETE", ["quiet", _]))
}

fn public(a: &Agent) -> Value { json!({ "id": a.id, "name": a.name, "monitors": a.monitors, "createdAt": iso(a.created), "seenAt": a.seen.map(iso), "endedAt": a.ended.map(iso) }) }

impl Engine {
    /// The token follows from the token of the owner, so the file keeps no token of an agent.
    fn agent_token(&self, id: &str) -> String {
        use sha2::{Digest, Sha256};
        let inner = Sha256::digest(format!("{}\nagent\n{id}", self.token).as_bytes());
        format!("cse_{}", data_encoding::BASE32_NOPAD.encode(&Sha256::digest(inner)).to_lowercase())
    }
    pub fn agent(&self, token: &str) -> Result<Option<Caller>, Refusal> {
        if !token.starts_with("cse_") { return Ok(None); }
        let Some(a) = self.store.agents()?.into_iter().find(|a| a.ended.is_none() && crate::same_secret(token, &self.agent_token(&a.id))) else { return Ok(None) };
        if a.seen.is_none_or(|s| now_ms() - s > 60_000) { self.store.agent_seen(&a.id)?; }
        Ok(Some(Caller { id: format!("agent:{}", a.id), name: a.name, role: if a.monitors { TRUSTED } else { ROLE }.into(), person: ROLE.into(), local: false, space: None }))
    }
    pub fn agents(&self) -> Result<Vec<Value>, Refusal> { Ok(self.store.agents()?.iter().map(public).collect()) }
    /// The same name gives the same agent. When a person ended its access, only `again` brings it back.
    pub fn add_agent(&self, input: &Value) -> Result<Value, Refusal> {
        let name = input["name"].as_str().unwrap_or("").trim().to_owned();
        need!(!name.is_empty() && name.chars().count() <= 60 && !name.chars().any(char::is_control), "An agent needs a name of up to 60 characters.");
        let known = self.store.agents()?.into_iter().find(|a| a.name.to_lowercase() == name.to_lowercase());
        let agent = match known {
            Some(a) if a.ended.is_none() => a,
            Some(a) if input["again"] != true => return Err(Refusal(403, format!("The access of {} ended. Connect it again in cState, or with: cstate connect \"{}\"", a.name, a.name))),
            // A new id gives a new token, so the old one stays dead.
            old => {
                if let Some(old) = old { self.store.delete_agent(&old.id)?; }
                need!(self.store.agents()?.len() < 50, "One computer connects up to 50 agents.");
                let new = Agent { id: crate::random_token(8), name, monitors: input["monitors"] == true, created: now_ms(), seen: None, ended: None };
                self.store.save_agent(&new)?;
                new
            }
        };
        Ok(json!({ "agent": public(&agent), "token": self.agent_token(&agent.id) }))
    }
    pub fn change_agent(&self, id: &str, input: &Value) -> Result<Value, Refusal> {
        let mut agent = self.store.agents()?.into_iter().find(|a| a.id == id && a.ended.is_none()).ok_or_else(gone)?;
        need!(input["monitors"].is_boolean(), "Say whether this agent may change monitors.");
        agent.monitors = input["monitors"] == true;
        self.store.save_agent(&agent)?;
        Ok(public(&agent))
    }
    /// The next call of this agent gets 401. What it asked for is not waiting any more.
    pub fn end_agent(self: &Arc<Self>, id: &str) -> Result<(), Refusal> {
        let mut agent = self.store.agents()?.into_iter().find(|a| a.id == id).ok_or_else(gone)?;
        if agent.ended.is_none() { agent.ended = Some(now_ms()); self.store.save_agent(&agent)?; }
        let owner = format!("agent:{id}");
        for mut ask in self.store.all(Table::Asks)?.into_iter().filter(|a| a["state"] == "pending" && a["createdBy"] == owner.as_str()) {
            ask["state"] = json!("expired");
            if self.store.close_ask(&ask)? { self.tell_ask(&ask, true); }
        }
        Ok(())
    }

    // MARK: requests

    pub fn ask(self: &Arc<Self>, who: &Caller, v: &Value) -> Result<Value, Refusal> {
        let action = if v["action"].is_null() { None } else { Some(self.held(&v["action"])?) };
        let title = match &action { Some(a) => a.title.clone(), None => v["title"].as_str().unwrap_or("").trim().to_owned() };
        need!(!title.is_empty() && title.chars().count() <= 200, "A request needs a title of up to 200 characters.");
        let kind = v["kind"].as_str().unwrap_or("approval");
        need!(["approval", "question"].contains(&kind) && (action.is_none() || kind == "approval"), "The kind is approval or question.");
        let (now, life) = (now_ms(), v["expiresIn"].as_i64().unwrap_or(3600));
        need!((1..=86_400).contains(&life), "expiresIn is 1 to 86400 seconds.");
        let agent = who.role.starts_with(ROLE);
        need!(!agent || self.store.all(Table::Asks)?.iter().filter(|a| a["state"] == "pending" && a["createdBy"] == who.id.as_str() && a["expiresMs"].as_i64().unwrap_or(0) > now).count() < WAITING, "{WAITING} requests of this agent wait for an answer already.");
        // The person reads what the engine will do, in the words of the engine. The words of the agent come after it.
        let detail = match &action {
            Some(a) => {
                let why = v["detail"].as_str().map(str::trim).filter(|w| !w.is_empty()).map(|w| format!("\n\nWhy, in the words of the agent: {w}")).unwrap_or_default();
                let all = format!("{}{why}", a.detail);
                need!(all.chars().count() <= 4000, "This change is too long to show for an approval. Use up to 4000 characters.");
                json!(all)
            }
            None => v["detail"].clone(),
        };
        // An agent cannot ask in the name of another one.
        let by = if agent { json!(who.name) } else { v["agent"].clone() };
        let mut ask = json!({ "id": crate::random_token(12), "title": title, "detail": detail, "agent": by, "device": v["device"], "kind": kind, "state": "pending", "createdAt": iso(now), "expiresAt": iso(now + life * 1000), "expiresMs": now + life * 1000,
            "answeredAt": null, "answeredBy": null, "note": null, "createdBy": who.id });
        if let Some(a) = action { ask["action"] = a.action; }
        self.store.save(Table::Asks, &ask)?;
        self.tell_ask(&ask, false);
        Ok(ask)
    }
    /// `who` answers. A change that waits runs now, with the rights of this person.
    pub async fn answer(self: &Arc<Self>, who: &Caller, id: &str, v: &Value) -> Result<Value, Refusal> {
        let decision = v["decision"].as_str().unwrap_or("");
        need!(["approve", "deny"].contains(&decision), "The decision is approve or deny.");
        let mut ask = self.store.one(Table::Asks, id)?.ok_or_else(gone)?;
        if ask["state"] == "pending" && ask["expiresMs"].as_i64().unwrap_or(0) <= now_ms() { ask["state"] = json!("expired"); }
        if ask["state"] != "pending" { return Err(Refusal(409, format!("This request is already {}.", ask["state"].as_str().unwrap_or("closed")))); }
        let held = (decision == "approve" && ask["action"].is_object()).then(|| ask["action"].clone());
        if let Some(a) = &held { need!(who.scopes().contains(&a["needs"].as_str().unwrap_or("admin")), "Your access does not allow this change, so another person must answer."); }
        ask["state"] = json!(if decision == "approve" { "approved" } else { "denied" });
        ask["answeredAt"] = json!(iso(now_ms())); ask["answeredBy"] = json!(who.name); ask["note"] = v["note"].clone();
        // Two people can answer at the same time. Only the first answer counts, so the change runs once.
        if !self.store.close_ask(&ask)? { return Err(Refusal(409, "This request has an answer already.".into())); }
        self.tell_ask(&ask, true);
        if let Some(a) = held {
            let headers = a["revision"].as_i64().map(|r| [("if-match".to_owned(), r.to_string())].into()).unwrap_or_default();
            let request = Request { method: a["method"].as_str().unwrap_or("").into(), path: a["path"].as_str().unwrap_or("").into(), headers, body: a["body"].to_string() };
            // The caller has no idempotency key here, and the request is closed, so nothing can run it again.
            let done = Box::pin(super::api::handle(self, Caller { local: false, ..who.clone() }, request)).await;
            let data: Value = serde_json::from_str(&done.body).unwrap_or_default();
            let ok = done.status < 300;
            ask["result"] = json!({ "ok": ok, "error": if ok { Value::Null } else { data["error"].clone() }, "data": if ok { data } else { Value::Null } });
            self.store.save(Table::Asks, &ask)?;
        }
        ask["canApprove"] = json!(false);
        Ok(ask)
    }
    /// Nobody answered in time. The message on the phone goes away.
    pub(super) fn expire_asks(self: &Arc<Self>) -> Result<(), Refusal> {
        for mut ask in self.store.late_asks(now_ms())? { ask["state"] = json!("expired"); if self.store.close_ask(&ask)? { self.tell_ask(&ask, true); } }
        Ok(())
    }

    /// Checks a change that will wait, and writes down in plain words what it does.
    fn held(&self, input: &Value) -> Result<Held, Refusal> {
        let (method, path, body) = (input["method"].as_str().unwrap_or(""), input["path"].as_str().unwrap_or(""), if input["body"].is_null() { json!({}) } else { input["body"].clone() });
        need!(body.is_object() && !path.contains(['?', '%', '#']), "This change cannot wait for a person.");
        let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
        let name = |v: &Value| v["name"].as_str().or(v["title"].as_str()).unwrap_or("").to_owned();
        let mut revision = Value::Null;
        let (needs, title, detail) = match (method, parts.as_slice()) {
            ("POST", ["v1", "records"]) => {
                let new = super::api::record(body.clone(), None)?;
                ("write", format!("New {}: {}", kind(&new), name(&new)), lines(&body, &Value::Null, &["title", "kind", "id"]))
            }
            ("PATCH", ["v1", "records", id]) => {
                let old = self.store.one(Table::Records, id)?.ok_or_else(gone)?;
                super::api::record(body.clone(), Some(&old))?;
                // The person approves a change of the text that is there now.
                revision = if input["revision"].is_null() { old["revision"].clone() } else { input["revision"].clone() };
                need!(revision == old["revision"], "The incident changed in the meantime. Read it again.");
                let ends = body["state"].as_str().is_some_and(|s| s != "active") && old["state"] == "active";
                ("write", format!("{} {}: {}", if ends { "End" } else { "Update" }, kind(&old), name(&old)), lines(&body, &old, &[]))
            }
            ("POST", ["v1", "monitors"]) => {
                let mut whole = body.clone();
                if whole["id"].is_null() { whole["id"] = json!(definition::slug(&name(&body))); }
                // The engine makes the secret of a job when it adds the monitor.
                if whole["type"] == "heartbeat" && whole["secret"].is_null() { whole["secret"] = json!("0".repeat(32)); }
                definition::validate(whole)?;
                ("monitors", format!("New monitor: {}", name(&body)), lines(&body, &Value::Null, &["name"]))
            }
            ("PATCH", ["v1", "monitors", id]) => {
                let old = self.find(id)?;
                need!(body.as_object().is_some_and(|b| !b.is_empty()), "Nothing changes.");
                let mut whole = old.clone();
                for (k, v) in body.as_object().unwrap() { whole[k] = v.clone(); }
                definition::validate(whole)?;
                ("monitors", format!("Change monitor: {}", name(&old)), lines(&body, &old, &[]))
            }
            ("POST", ["v1", "monitors", id, action @ ("pause" | "resume")]) => {
                let site = self.find(id)?;
                ("monitors", format!("{} monitor: {}", if *action == "pause" { "Pause" } else { "Resume" }, name(&site)), if *action == "pause" { "While it is paused, cState does not check it and nobody hears about a failure.".into() } else { "cState checks it again.".to_owned() })
            }
            ("POST", ["v1", "quiet"]) => {
                let which = body["monitors"].as_array().map(|m| m.iter().filter_map(|m| m.as_str()).collect::<Vec<_>>().join(", ")).filter(|m| !m.is_empty()).unwrap_or_else(|| "all monitors".into());
                let minutes = if body["minutes"].is_null() { 30.0 } else { body["minutes"].as_f64().unwrap_or(0.0) };
                need!((1.0..=1440.0).contains(&minutes), "A quiet time is 1 to 1440 minutes.");
                ("write", format!("No alerts for {minutes} minutes"), format!("For: {which}\n{}", body["reason"].as_str().filter(|r| !r.is_empty()).map(|r| format!("Reason: {r}")).unwrap_or_default()).trim_end().to_owned())
            }
            ("DELETE", ["v1", "quiet", id]) => {
                let quiet = self.quiet_times().into_iter().find(|q| q["id"] == *id).ok_or_else(gone)?;
                ("write", "End the quiet time".into(), format!("Alerts come again.{}", quiet["reason"].as_str().filter(|r| !r.is_empty()).map(|r| format!("\nThe quiet time was for: {r}")).unwrap_or_default()))
            }
            ("POST", ["v1", "prompts"]) => {
                need!(body["title"].as_str().is_some_and(|t| !t.trim().is_empty() && t.chars().count() <= 200) && body["body"].as_str().is_some_and(|t| !t.trim().is_empty()), "A prompt needs a title and a text.");
                ("admin", format!("Save prompt: {}", name(&body)), lines(&body, &Value::Null, &["title"]))
            }
            _ => return Err(Refusal(400, "This change cannot wait for a person.".into())),
        };
        Ok(Held { title: title.chars().take(200).collect(), detail, action: json!({ "method": method, "path": path, "body": body, "needs": needs, "revision": revision }) })
    }
}
struct Held { title: String, detail: String, action: Value }

fn gone() -> Refusal { Refusal(404, "This does not exist.".into()) }
fn kind(record: &Value) -> &str { record["kind"].as_str().filter(|k| !k.is_empty()).unwrap_or("incident") }
/// The fields whose old value an agent may read. The list of monitors and the incidents show them too.
const OPEN: [&str; 30] = ["name", "url", "host", "type", "interval", "timeout", "period", "grace", "failAfter", "ringAfter", "project", "dependsOn", "showOnPage", "pages", "pagesOnCall", "title", "kind", "state", "severity", "affected", "summary", "body", "pin", "date", "works", "broken", "workaround", "nextUpdate", "scheduledStart", "scheduledEnd"];
/// One line for each field that changes, with the value of before.
fn lines(new: &Value, old: &Value, skip: &[&str]) -> String {
    let text = |v: &Value| match v { Value::String(s) => s.clone(), Value::Null => "nothing".into(), Value::Array(a) if a.iter().all(Value::is_string) => a.iter().filter_map(|i| i.as_str()).collect::<Vec<_>>().join(", "), v => v.to_string() };
    let mut out: Vec<String> = vec![];
    let mut long: Vec<String> = vec![];
    for (key, value) in new.as_object().into_iter().flatten().filter(|(k, v)| !skip.contains(&k.as_str()) && old[k.as_str()] != **v && !(old[k.as_str()].is_null() && text(v).is_empty())) {
        let label = key.chars().fold(String::new(), |mut s, c| { if c.is_uppercase() { s.push(' '); s.extend(c.to_lowercase()); } else { s.push(c); } s });
        // The agent reads this text too, and an old header or sign-in can hold a secret.
        let before = if OPEN.contains(&key.as_str()) { text(&old[key.as_str()]) } else { "(hidden)".into() };
        match (value.as_str(), old[key.as_str()].as_str()) {
            // An update usually adds to the story. The person reads what is new.
            (Some(now), Some(then)) if key == "body" && !then.is_empty() && now.starts_with(then) => long.push(format!("Adds to the text:\n{}", now[then.len()..].trim())),
            (Some(now), _) if now.contains('\n') || now.chars().count() > 80 => long.push(format!("{}{label}:\n{now}", if old.is_null() { "" } else { "New " })),
            _ if old.is_null() || old[key.as_str()].is_null() => out.push(format!("{label}: {}", text(value))),
            _ => out.push(format!("{label}: {before} → {}", text(value))),
        }
    }
    out.extend(long.into_iter().map(|l| format!("\n{l}")));
    let all = out.join("\n").trim().to_owned();
    if all.is_empty() { "Nothing changes.".into() } else { all }
}
