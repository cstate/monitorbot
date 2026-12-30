//! What people hear: one alert for each problem, sent to every channel when it starts and when it is over.

use super::store::{Send, Table};
use super::definition::{need, slug};
use super::{Engine, Refusal};
use crate::time::{iso, now_ms};
use serde_json::{Value, json};
use std::sync::Arc;

pub const LEVELS: [&str; 5] = ["quiet", "normal", "time-sensitive", "critical", "alarm"];
const KINDS: [&str; 9] = ["cstate", "slack", "discord", "teams", "google-chat", "mattermost", "telegram", "ntfy", "webhook"];
/// `CSTATE_CLOUD_URL` names another cState Cloud, for a company that runs its own.
fn cloud() -> String {
    let base = std::env::var("CSTATE_CLOUD_URL").ok().filter(|u| u.starts_with("https://") || u.starts_with("http://127.0.0.1")).unwrap_or_else(|| "https://cloud.cstate.app".into());
    format!("{}/api/v1/alerts", base.trim_end_matches('/'))
}

impl Engine {
    /// Opens an alert. The same key while it is open gives the open one, and nobody hears it twice.
    pub fn raise(&self, input: Value) -> Result<(Value, bool), Refusal> { self.open(input, true) }
    /// `tells` is false when people already know about it from a backup.
    pub(super) fn open(&self, input: Value, tells: bool) -> Result<(Value, bool), Refusal> {
        let title = input["title"].as_str().unwrap_or("").trim().to_owned();
        need!(!title.is_empty() && title.chars().count() <= 200, "An alert needs a title of up to 200 characters.");
        need!(LEVELS.contains(&input["level"].as_str().unwrap_or("normal")), "The level is quiet, normal, time-sensitive, critical or alarm.");
        if let Some(key) = input["key"].as_str() && let Some(open) = self.store.open_alert(key)? { return Ok((public(&open), false)); }
        let now = now_ms();
        let id = crate::random_token(10);
        let (level, steps) = self.ladder(&input, now);
        let alert = json!({ "id": id, "key": input["key"], "title": title, "message": input["message"], "level": level, "steps": steps, "state": "open", "source": input["source"], "monitorId": input["monitorId"], "space": input["space"], "via": input["via"],
            "page": input["page"], "createdMs": now, "createdAt": iso(now), "acknowledgedAt": null, "acknowledgedBy": null, "resolvedAt": null });
        self.store.save(Table::Alerts, &alert)?;
        if tells { self.tell(&alert, "alert.created"); }
        Ok((public(&alert), true))
    }
    pub fn resolve_key(&self, key: &str) -> Result<(), Refusal> {
        if let Some(open) = self.store.open_alert(key)? { self.close(open)?; }
        Ok(())
    }
    /// The problem goes on at another computer, which tells people when it is over.
    pub(super) fn close_quietly(&self, key: &str) -> Result<(), Refusal> {
        let Some(mut alert) = self.store.open_alert(key)? else { return Ok(()) };
        alert["state"] = json!("resolved"); alert["resolvedAt"] = json!(iso(now_ms())); alert["resolvedMs"] = json!(now_ms());
        Ok(self.store.save(Table::Alerts, &alert)?)
    }
    fn close(&self, mut alert: Value) -> Result<Value, Refusal> {
        if alert["state"] == "resolved" { return Ok(public(&alert)); }
        alert["state"] = json!("resolved");
        alert["resolvedAt"] = json!(iso(now_ms()));
        alert["resolvedMs"] = json!(now_ms());
        self.store.save(Table::Alerts, &alert)?;
        self.tell(&alert, "alert.resolved");
        Ok(public(&alert))
    }
    pub fn act_on_alert(&self, id: &str, action: &str, who: &str) -> Result<Value, Refusal> {
        let mut alert = self.store.one(Table::Alerts, id)?.ok_or_else(|| Refusal(404, "This alert does not exist.".into()))?;
        if action == "resolve" { alert["resolvedBy"] = json!(who); return self.close(alert); }
        if alert["state"] == "open" {
            alert["state"] = json!("acknowledged"); alert["acknowledgedAt"] = json!(iso(now_ms())); alert["acknowledgedBy"] = json!(who);
            self.store.save(Table::Alerts, &alert)?;
            self.tell(&alert, "alert.acknowledged");
        }
        Ok(public(&alert))
    }
    pub fn alerts(&self, open_only: bool, seen: impl Fn(&Value) -> bool) -> Result<Vec<Value>, Refusal> {
        Ok(self.store.all(Table::Alerts)?.iter().filter(|a| seen(a) && (!open_only || a["state"] != "resolved")).map(public).collect())
    }
    /// The outages and urgent alerts of the last week that ended by themselves, so a person who looks later still sees them.
    pub fn ended(&self, seen: impl Fn(&Value) -> bool) -> Result<Vec<Value>, Refusal> {
        let week = now_ms() - 7 * 86_400_000;
        let mut list: Vec<Value> = self.store.all(Table::Alerts)?.into_iter().filter(|a| {
            let level = a["level"].as_str().unwrap_or("normal");
            seen(a) && a["state"] == "resolved" && a["resolvedBy"].is_null() && a["resolvedMs"].as_i64().unwrap_or(0) > week && level != "quiet" && (!a["monitorId"].is_null() || level != "normal")
        }).collect();
        list.sort_by_key(|a| std::cmp::Reverse(a["resolvedMs"].as_i64()));
        Ok(list.iter().take(20).map(public).collect())
    }
    /// The alerts that need a person now, in the shape of on-call pages.
    pub fn pages(&self, seen: impl Fn(&Value) -> bool) -> Result<Value, Refusal> {
        let week = now_ms() - 7 * 86_400_000;
        let mut pages = serde_json::Map::new();
        for a in self.store.all(Table::Alerts)?.iter().filter(|a| seen(a) && a["page"] == true && (a["state"] != "resolved" || a["createdMs"].as_i64().unwrap_or(0) > week)) {
            let status = match a["state"].as_str() { Some("open") => "triggered", Some(s) => s, None => "triggered" };
            pages.insert(a["id"].as_str().unwrap_or("").into(), json!({ "id": a["id"], "title": a["title"], "status": status, "scheduleId": "", "createdAt": a["createdMs"], "monitorId": a["monitorId"], "space": a["space"] }));
        }
        Ok(Value::Object(pages))
    }

    // MARK: channels

    /// Everything the channel screen of the apps needs, with the form of each kind.
    pub fn channels(&self) -> Result<Value, Refusal> {
        Ok(json!({ "connectors": self.store.all(Table::Channels)?.iter().map(public_channel).collect::<Vec<_>>(), "fixed": [], "kinds": kinds(), "groups": ["checks"], "dryRun": false }))
    }
    /// Saves a channel. A new address gets a test message first, so a wrong one is never saved.
    pub async fn save_channel(&self, id: Option<&str>, input: Value) -> Result<Value, Refusal> {
        let old = match id { Some(id) => self.store.one(Table::Channels, id)?.ok_or_else(|| Refusal(404, "This channel does not exist.".into()))?, None => json!({}) };
        let kind = old["kind"].as_str().or(input["kind"].as_str()).unwrap_or("").to_owned();
        let forms = kinds();
        let form = forms.as_array().unwrap().iter().find(|k| k["kind"] == kind.as_str()).ok_or_else(|| Refusal(400, format!("Choose one of these channels: {}.", KINDS.join(", "))))?;
        let name = input["name"].as_str().filter(|n| !n.trim().is_empty()).or(old["name"].as_str()).or(form["name"].as_str()).unwrap_or("").trim().to_owned();
        need!(name.chars().count() <= 100, "The name of a channel has up to 100 characters.");
        let mut config = if old["config"].is_object() { old["config"].clone() } else { json!({}) };
        let mut fresh = false;
        for field in form["fields"].as_array().unwrap() {
            let key = field["name"].as_str().unwrap();
            // An empty field keeps what is saved, because the app never gets a secret back.
            if let Some(v) = input.get(key).map(|v| v.as_str().map(str::to_owned).unwrap_or_else(|| v.to_string())).filter(|v| !v.trim().is_empty() && v != "null") { fresh = fresh || config[key] != v.trim(); config[key] = json!(v.trim()); }
            need!(field["required"] == false || config[key].is_string(), "Fill in \"{}\".", field["label"].as_str().unwrap());
        }
        if config["url"].is_string() {
            let url = config["url"].as_str().and_then(|u| url::Url::parse(u).ok());
            need!(url.is_some_and(|u| u.has_host() && (u.scheme() == "https" || u.scheme() == "http" && ["webhook", "ntfy", "mattermost"].contains(&kind.as_str()))), "Use an address that starts with https://.");
        }
        let id = match id {
            Some(id) => id.to_owned(),
            None => { let base = slug(&name); let mut id = base.clone(); let mut n = 2; while self.store.one(Table::Channels, &id)?.is_some() { id = format!("{base}-{n}"); n += 1; } id }
        };
        let enabled = input["enabled"].as_bool().or(old["enabled"].as_bool()).unwrap_or(true);
        let mut channel = json!({ "id": id, "name": name, "kind": kind, "enabled": enabled, "config": config, "last": old["last"] });
        if fresh { channel["push"] = json!(self.test(&channel).await.map_err(|e| Refusal(422, format!("{e}. Nothing was saved.")))?); channel["last"] = json!({ "ok": true }); }
        else if !old["push"].is_null() { channel["push"] = old["push"].clone(); }
        self.store.save(Table::Channels, &channel)?;
        Ok(public_channel(&channel))
    }
    pub async fn test_channel(&self, id: &str) -> Result<Value, Refusal> {
        let mut channel = self.store.one(Table::Channels, id)?.ok_or_else(|| Refusal(404, "This channel does not exist.".into()))?;
        let result = self.test(&channel).await;
        channel["last"] = json!({ "ok": result.is_ok(), "detail": result.as_ref().err() });
        if let Ok(Some(push)) = result { channel["push"] = json!(push); }
        self.store.save(Table::Channels, &channel)?;
        result.map_err(|e| Refusal(422, format!("{e}.")))?;
        Ok(public_channel(&channel))
    }
    async fn test(&self, channel: &Value) -> Result<Option<bool>, String> {
        let now = now_ms();
        send(&self.http, channel, &json!({ "id": "test", "title": "This is a test", "message": format!("{} can reach this channel.", self.options.name), "level": "normal", "state": "open", "createdMs": now, "createdAt": iso(now), "test": true }), "alert.created").await.map_err(|m| m.text)
    }

    /// Writes down one message for every channel. They wait in the file, so a restart or an hour without internet loses none.
    pub(super) fn tell(&self, alert: &Value, event: &'static str) {
        let id = alert["id"].as_str().unwrap_or("");
        let main = alert["via"].as_str().unwrap_or("");
        let own = self.store.all(Table::Channels).unwrap_or_default();
        let theirs: Vec<Value> = if main.is_empty() { vec![] } else { self.channels_of(main).into_iter().filter(|c| !own.iter().any(|o| o["config"] == c["config"])).collect() };
        for (channel, via) in own.iter().map(|c| (c, "")).chain(theirs.iter().map(|c| (c, main))).filter(|(c, _)| c["enabled"] == true) {
            if let Err(e) = self.store.post(id, event, channel["id"].as_str().unwrap_or(""), via) { eprintln!("Storage: {e}"); }
        }
        self.post.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    /// An agent waits for an answer, so the phones of the person hear about it. Only the title leaves this computer, because the details can hold a command or a secret.
    /// `over`: somebody answered, or it is too late.
    pub(super) fn tell_ask(self: &Arc<Self>, ask: &Value, over: bool) {
        let by = ask["agent"].as_str().filter(|a| !a.is_empty()).unwrap_or("An agent");
        let title: String = format!("{by} {}: {}", if ask["kind"] == "question" { "has a question" } else { "asks" }, ask["title"].as_str().unwrap_or("")).chars().take(200).collect();
        let message = json!({ "key": format!("ask:{}", ask["id"].as_str().unwrap_or("")), "title": title, "message": "Open cState to read it and answer.", "level": "time-sensitive", "createdMs": now_ms(), "resolvedMs": now_ms() });
        for channel in self.store.all(Table::Channels).unwrap_or_default().into_iter().filter(|c| c["enabled"] == true && c["kind"] == "cstate") {
            let (engine, message, id) = (self.clone(), message.clone(), ask["id"].as_str().unwrap_or("").to_owned());
            tokio::spawn(async move {
                for wait in [0, 5, 30] {
                    tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
                    // An answer can come between two tries.
                    if !over && !engine.store.one(Table::Asks, &id).ok().flatten().is_some_and(|a| a["state"] == "pending") { return; }
                    match send(&engine.http, &channel, &message, if over { "alert.resolved" } else { "alert.created" }).await { Err(Miss { again: true, .. }) => {} _ => return }
                }
            });
        }
    }
    /// Sends what waits. Each message goes on its own, so a slow channel does not hold the others.
    pub(super) fn send_due(self: &Arc<Self>) -> rusqlite::Result<()> {
        for s in self.store.due(now_ms(), 60_000)? {
            let engine = self.clone();
            tokio::spawn(async move { if let Err(e) = engine.deliver(&s).await { eprintln!("Storage: {e}"); } });
        }
        Ok(())
    }
    async fn deliver(&self, s: &Send) -> rusqlite::Result<()> {
        let channel = if s.via.is_empty() { self.store.one(Table::Channels, &s.channel)? } else { self.channels_of(&s.via).into_iter().find(|c| c["id"] == s.channel.as_str()) };
        // The channel or the alert is gone, or the channel is off now.
        let (Some(channel), Some(alert)) = (channel.filter(|c| c["enabled"] == true), self.store.one(Table::Alerts, &s.alert)?) else { return self.store.sent(s) };
        // It is over, and that message says so. The older one would come too late.
        if s.event == "alert.louder" && alert["state"] != "open" { return self.store.sent(s); }
        if s.event != "alert.resolved" && s.tries > 1 && alert["state"] == "resolved" { return self.store.sent(s); }
        match send(&self.http, &channel, &alert, &s.event).await {
            Ok(push) => {
                if s.via.is_empty() && channel["kind"] != "cstate" { self.reached(&s.channel)?; }
                if s.via.is_empty() && let Some(push) = push { self.pushes(&s.channel, push)?; }
                self.store.sent(s)
            }
            Err(Miss { text, again }) => {
                eprintln!("Channel {}: {text}", s.channel);
                // A channel that says no three times does not change its mind. One that cannot be reached gets the message later.
                let wait = match s.tries { 1 => 5_000, 2 => 30_000, _ if !again || s.event == "alert.acknowledged" => return self.store.sent(s), 3..=6 => 60_000, _ => 600_000 };
                self.store.later(s, now_ms() + wait)
            }
        }
    }
}
impl Engine {
    /// A real message arrived. That is the best proof, so the weekly test waits.
    fn reached(&self, id: &str) -> rusqlite::Result<()> {
        let Some(mut channel) = self.store.one(Table::Channels, id)? else { return Ok(()) };
        channel["provenMs"] = json!(now_ms()); channel["last"] = json!({ "ok": true });
        self.store.save(Table::Channels, &channel)
    }
}
impl Engine {
    /// cState Cloud took the alert and said whether a phone gets a notification of it. The Mac app uses another way when none does.
    fn pushes(&self, id: &str, push: bool) -> rusqlite::Result<()> {
        let Some(mut channel) = self.store.one(Table::Channels, id)? else { return Ok(()) };
        if channel["push"] == push { return Ok(()); }
        channel["push"] = json!(push);
        self.store.save(Table::Channels, &channel)
    }
}
/// The weekly test. It makes no sound where the channel can do that. An error says whether another try can help.
pub(super) async fn quiet_test(http: &reqwest::Client, channel: &Value, name: &str) -> Result<(), (String, bool)> {
    let alert = json!({ "id": "test", "title": "Weekly test", "message": format!("Alerts from {name} arrive here."), "level": "quiet", "state": "open", "createdMs": now_ms(), "createdAt": iso(now_ms()) });
    send(http, channel, &alert, "test.quiet").await.map(|_| ()).map_err(|m| (m.text, !m.again))
}
/// Who cState Cloud reached through this key, and when. The second value says whether it can notify a phone now; an older Cloud does not say.
/// An error holds the status of the answer.
pub(super) async fn reach(http: &reqwest::Client, channel: &Value) -> Result<(Vec<Value>, Option<bool>), Option<u16>> {
    let answer = http.get(format!("{}/reach", cloud())).bearer_auth(channel["config"]["key"].as_str().unwrap_or("")).header("Accept", "application/json").send().await.map_err(|_| None)?;
    let status = answer.status().as_u16();
    if status != 200 { return Err(Some(status)); }
    let v: Value = serde_json::from_str(&answer.text().await.map_err(|_| None)?).map_err(|_| None)?;
    let ms = |t: &Value| t.as_str().and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok()).map(|t| t.timestamp_millis());
    Ok((v["people"].as_array().into_iter().flatten().map(|p| json!({ "name": p["name"], "signedOut": p["signed_out"], "reachedMs": ms(&p["reached_at"]) })).collect(), v["push"].as_bool()))
}
pub(super) async fn alive(http: &reqwest::Client, channel: &Value, name: &str) -> Result<(), String> {
    let answer = http.post(format!("{}/alive", cloud())).bearer_auth(channel["config"]["key"].as_str().unwrap_or("")).header("Accept", "application/json").header("Content-Type", "application/json")
        .body(json!({ "name": name, "every": 300 }).to_string()).send().await.map_err(|_| "cState Cloud cannot be reached".to_owned())?;
    if answer.status().is_success() { Ok(()) } else { Err(format!("cState Cloud answered with status {}", answer.status().as_u16())) }
}
/// Why a message did not arrive. `again`: a later try can work.
struct Miss { text: String, again: bool }
impl From<&str> for Miss { fn from(text: &str) -> Self { Self { text: text.into(), again: true } } }

fn public(alert: &Value) -> Value {
    let mut a = alert.clone();
    if let Some(key) = a["space"].as_str().and_then(|s| a["key"].as_str()?.strip_prefix(&space_key(s, ""))).map(str::to_owned) { a["key"] = json!(key); }
    if let Some(o) = a.as_object_mut() { o.remove("page"); o.remove("via");
        // When it gets louder, for the apps.
        let next = o.remove("steps").and_then(|s| Some(json!({ "at": iso(s[0]["at"].as_i64()?), "level": s[0]["level"] })));
        o.insert("louder".into(), if o["state"] == "open" { next.unwrap_or(Value::Null) } else { Value::Null });
    }
    a
}
/// The key of an alert that a person with access to one workspace opened. It never meets a key of another workspace.
fn space_key(space: &str, key: &str) -> String { format!("space:{space}:{key}") }
/// The key that a client sent, for one workspace or for all of the location.
pub fn client_key(space: Option<&str>, key: &str) -> Result<String, Refusal> {
    need!(!["monitor:", "away:", "device:", "space:", "view:", "channel:", "care:"].iter().any(|own| key.starts_with(own)), "A key cannot start with monitor:, away:, device:, space:, view:, channel: or care:. The location uses these itself.");
    Ok(match space { Some(space) => space_key(space, key), None => key.into() })
}
/// A channel without its secrets. The host of the address is enough to know which one it is.
fn public_channel(channel: &Value) -> Value {
    let config = &channel["config"];
    let hint = config["url"].as_str().and_then(|u| url::Url::parse(u).ok()).and_then(|u| u.host_str().map(str::to_owned)).or_else(|| config["chat"].as_str().map(str::to_owned));
    let mut c = json!({ "id": channel["id"], "kind": channel["kind"], "name": channel["name"], "enabled": channel["enabled"], "events": ["checks"], "hint": hint });
    if channel["last"].is_object() { c["last"] = channel["last"].clone(); }
    c["reachedAt"] = channel["provenMs"].as_i64().map(iso).into();
    // Whether cState Cloud can notify a phone now. Null: it did not say.
    if channel["kind"] == "cstate" { c["push"] = channel["push"].clone(); }
    if let Some(people) = channel["people"].as_array() { c["people"] = people.iter().map(|p| json!({ "name": p["name"], "signedOut": p["signedOut"], "reachedAt": p["reachedMs"].as_i64().map(iso) })).collect(); }
    c
}
/// The form of each kind of channel.
fn kinds() -> Value {
    let hook = |kind: &str, name: &str, example: &str, help: &str, link: Option<&str>| json!({ "kind": kind, "name": name, "help": help, "link": link, "fields": [{ "name": "url", "label": "Webhook URL", "example": example, "secret": true, "required": true }] });
    json!([
        { "kind": "cstate", "name": "cState Cloud", "help": "Notifies the iPhones of your team. Make an alert key in cState Cloud and paste it here.", "link": "https://cloud.cstate.app", "fields": [{ "name": "key", "label": "Alert key", "example": "", "secret": true, "required": true }] },
        hook("slack", "Slack", "https://hooks.slack.com/services/…", "In Slack, add an incoming webhook to a channel and paste its URL.", Some("https://api.slack.com/messaging/webhooks")),
        hook("discord", "Discord", "https://discord.com/api/webhooks/…", "In the settings of a Discord channel, open Integrations and make a webhook.", None),
        hook("teams", "Microsoft Teams", "https://…", "In Teams, add the workflow \"Post to a channel when a webhook request is received\".", None),
        hook("google-chat", "Google Chat", "https://chat.googleapis.com/v1/spaces/…", "In the settings of a space, open Apps & integrations and add a webhook.", None),
        hook("mattermost", "Mattermost", "https://chat.example.com/hooks/…", "In Mattermost, add an incoming webhook.", None),
        { "kind": "telegram", "name": "Telegram", "help": "Make a bot with @BotFather, add it to the chat and paste its token and the chat id.", "link": "https://core.telegram.org/bots#how-do-i-create-a-bot",
          "fields": [{ "name": "token", "label": "Bot token", "example": "123456789:AA…", "secret": true, "required": true }, { "name": "chat", "label": "Chat id", "example": "-1001234567890", "secret": false, "required": true }] },
        { "kind": "ntfy", "name": "ntfy", "help": "Choose a topic name that is hard to guess.", "link": "https://ntfy.sh", "fields": [{ "name": "url", "label": "Topic address", "example": "https://ntfy.sh/my-topic", "secret": true, "required": true }, { "name": "token", "label": "Access token", "example": "", "secret": true, "required": false }] },
        hook("webhook", "Webhook", "https://example.com/hooks/cstate", "Gets each alert as JSON.", None)
    ])
}
fn ago(ms: i64) -> String {
    let minutes = ms / 60_000;
    match minutes { 0 => "less than a minute".into(), 1 => "1 minute".into(), 2..=119 => format!("{minutes} minutes"), 120..=2879 => format!("{} hours", minutes / 60), _ => format!("{} days", minutes / 1440) }
}

/// `Some(false)`: cState Cloud keeps the alert in the Inbox, but no phone gets a notification.
async fn send(http: &reqwest::Client, channel: &Value, alert: &Value, event: &str) -> Result<Option<bool>, Miss> {
    let kind = channel["kind"].as_str().unwrap_or("");
    let config = &channel["config"];
    let title = alert["title"].as_str().unwrap_or("");
    let (head, body) = match event {
        "alert.resolved" => (title.strip_suffix(" is down").map(|n| format!("✅ {n} is up again")).unwrap_or_else(|| format!("✅ Over: {title}")), format!("It took {}.", ago(alert["resolvedMs"].as_i64().unwrap_or(0) - alert["createdMs"].as_i64().unwrap_or(0)))),
        "test.quiet" => (title.into(), alert["message"].as_str().unwrap_or("").into()),
        "alert.acknowledged" => (format!("👀 {title}"), format!("{} looks at it.", alert["acknowledgedBy"].as_str().unwrap_or("Someone"))),
        _ => {
            let (message, age) = (alert["message"].as_str().unwrap_or("").to_owned(), now_ms() - alert["createdMs"].as_i64().unwrap_or_else(now_ms));
            // It could not be sent at once, so it says how old it is.
            (format!("🔴 {title}"), if age < 120_000 { message } else { format!("{}{}It started {} ago.", message.trim_end_matches('.'), if message.is_empty() { "" } else { ". " }, ago(age)) })
        }
    };
    let text = |bold: &str| if body.is_empty() { format!("{bold}{head}{bold}") } else { format!("{bold}{head}{bold}\n{body}") };
    let url = config["url"].as_str().unwrap_or("").to_owned();
    let request = match kind {
        // The person already reacted, so the phones stay quiet.
        "cstate" if event == "alert.acknowledged" => return Ok(None),
        // A chat got the message at the start. Only what can ring hears it again.
        kind if event == "alert.louder" && !["cstate", "ntfy", "webhook"].contains(&kind) => return Ok(None),
        "cstate" => {
            let base = cloud();
            let message: Option<String> = Some(body.chars().take(2000).collect()).filter(|m: &String| !m.is_empty());
            let key = alert["key"].as_str().or(alert["id"].as_str()).unwrap_or("");
            let request = if event == "alert.resolved" { http.post(format!("{base}/resolve")).body(json!({ "key": key }).to_string()) }
                else { http.post(base).body(json!({ "title": title.chars().take(200).collect::<String>(), "message": message, "level": alert["level"], "key": key }).to_string()) };
            request.bearer_auth(config["key"].as_str().unwrap_or("")).header("Accept", "application/json")
        }
        "slack" | "mattermost" => http.post(url).body(json!({ "text": text(if kind == "slack" { "*" } else { "**" }) }).to_string()),
        "discord" => http.post(url).body(json!({ "content": text("**"), "allowed_mentions": { "parse": [] }, "flags": if event == "test.quiet" { 4096 } else { 0 } }).to_string()),
        "google-chat" => http.post(url).body(json!({ "text": text("*") }).to_string()),
        "teams" => http.post(url).body(json!({ "type": "message", "attachments": [{ "contentType": "application/vnd.microsoft.card.adaptive", "content": { "type": "AdaptiveCard", "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "version": "1.4",
            "body": [{ "type": "TextBlock", "text": head, "weight": "Bolder", "wrap": true }, { "type": "TextBlock", "text": body, "wrap": true }] } }] }).to_string()),
        "telegram" => http.post(format!("https://api.telegram.org/bot{}/sendMessage", config["token"].as_str().unwrap_or(""))).body(json!({ "chat_id": config["chat"], "text": text(""), "disable_notification": event == "test.quiet" }).to_string()),
        "ntfy" => {
            let address = url::Url::parse(&url).map_err(|e| Miss { text: e.to_string(), again: false })?;
            let topic = address.path().trim_matches('/').to_owned();
            let mut base = address.clone();
            base.set_path("/");
            let request = http.post(base).body(json!({ "topic": topic, "title": head, "message": if body.is_empty() { head.clone() } else { body.clone() }, "priority": if event == "test.quiet" { 1 } else if alert["level"] == "normal" || alert["level"] == "quiet" || !["alert.created", "alert.louder"].contains(&event) { 3 } else { 5 } }).to_string());
            match config["token"].as_str() { Some(token) => request.bearer_auth(token), None => request }
        }
        _ => {
            let mut clean = public(alert);
            if let Some(o) = clean.as_object_mut() { o.remove("createdMs"); o.remove("resolvedMs"); }
            http.post(url).body(json!({ "event": event, "alert": clean }).to_string())
        }
    };
    let answer = request.header("Content-Type", "application/json").send().await.map_err(|e| Miss::from(if e.is_timeout() { "The channel did not answer in time" } else { "The channel cannot be reached" }))?;
    let status = answer.status().as_u16();
    if answer.status().is_success() {
        if kind != "cstate" { return Ok(None); }
        return Ok(answer.text().await.ok().and_then(|t| serde_json::from_str::<Value>(&t).ok()).and_then(|v| v["push"].as_bool()));
    }
    Err(Miss { text: format!("The channel answered with status {status}"), again: status >= 500 || [408, 425, 429].contains(&status) })
}
