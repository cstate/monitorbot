//! What people hear: one alert for each problem, sent to every channel when it starts and when it is over.

use super::store::Table;
use super::definition::{need, slug};
use super::{Engine, Refusal};
use crate::time::{iso, now_ms};
use serde_json::{Value, json};
use std::time::Duration;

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
        let level = input["level"].as_str().unwrap_or("normal");
        need!(LEVELS.contains(&level), "The level is quiet, normal, time-sensitive, critical or alarm.");
        if let Some(key) = input["key"].as_str() && let Some(open) = self.store.open_alert(key)? { return Ok((public(&open), false)); }
        let now = now_ms();
        let id = crate::random_token(10);
        let alert = json!({ "id": id, "key": input["key"], "title": title, "message": input["message"], "level": level, "state": "open", "source": input["source"], "monitorId": input["monitorId"], "space": input["space"], "via": input["via"],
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
        if action == "resolve" { return self.close(alert); }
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
        if fresh { self.test(&channel).await.map_err(|e| Refusal(422, format!("{e}. Nothing was saved.")))?; channel["last"] = json!({ "ok": true }); }
        self.store.save(Table::Channels, &channel)?;
        Ok(public_channel(&channel))
    }
    pub async fn test_channel(&self, id: &str) -> Result<Value, Refusal> {
        let mut channel = self.store.one(Table::Channels, id)?.ok_or_else(|| Refusal(404, "This channel does not exist.".into()))?;
        let result = self.test(&channel).await;
        channel["last"] = json!({ "ok": result.is_ok(), "detail": result.as_ref().err() });
        self.store.save(Table::Channels, &channel)?;
        result.map_err(|e| Refusal(422, format!("{e}.")))?;
        Ok(public_channel(&channel))
    }
    async fn test(&self, channel: &Value) -> Result<(), String> {
        let now = now_ms();
        send(&self.http, channel, &json!({ "id": "test", "title": "This is a test", "message": format!("{} can reach this channel.", self.options.name), "level": "normal", "state": "open", "createdMs": now, "createdAt": iso(now), "test": true }), "alert.created").await
    }

    /// Sends to every channel. Each one tries three times on its own, so a slow channel does not hold the others.
    fn tell(&self, alert: &Value, event: &'static str) {
        let Ok(mut channels) = self.store.all(Table::Channels) else { return };
        if let Some(main) = alert["via"].as_str() { for c in self.channels_of(main) { if !channels.iter().any(|own| own["config"] == c["config"]) { channels.push(c); } } }
        for channel in channels.into_iter().filter(|c| c["enabled"] == true) {
            let (http, alert) = (self.http.clone(), alert.clone());
            tokio::spawn(async move {
                for wait in [0, 5, 30] {
                    tokio::time::sleep(Duration::from_secs(wait)).await;
                    match send(&http, &channel, &alert, event).await { Ok(()) => return, Err(e) => eprintln!("Channel {}: {e}", channel["id"].as_str().unwrap_or("")) }
                }
            });
        }
    }
}

fn public(alert: &Value) -> Value { let mut a = alert.clone(); if let Some(o) = a.as_object_mut() { o.remove("page"); o.remove("via"); } a }
/// A channel without its secrets. The host of the address is enough to know which one it is.
fn public_channel(channel: &Value) -> Value {
    let config = &channel["config"];
    let hint = config["url"].as_str().and_then(|u| url::Url::parse(u).ok()).and_then(|u| u.host_str().map(str::to_owned)).or_else(|| config["chat"].as_str().map(str::to_owned));
    let mut c = json!({ "id": channel["id"], "kind": channel["kind"], "name": channel["name"], "enabled": channel["enabled"], "events": ["checks"], "hint": hint });
    if channel["last"].is_object() { c["last"] = channel["last"].clone(); }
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

async fn send(http: &reqwest::Client, channel: &Value, alert: &Value, event: &str) -> Result<(), String> {
    let kind = channel["kind"].as_str().unwrap_or("");
    let config = &channel["config"];
    let title = alert["title"].as_str().unwrap_or("");
    let (head, body) = match event {
        "alert.resolved" => (title.strip_suffix(" is down").map(|n| format!("✅ {n} is up again")).unwrap_or_else(|| format!("✅ Over: {title}")), format!("It took {}.", ago(alert["resolvedMs"].as_i64().unwrap_or(0) - alert["createdMs"].as_i64().unwrap_or(0)))),
        "alert.acknowledged" => (format!("👀 {title}"), format!("{} looks at it.", alert["acknowledgedBy"].as_str().unwrap_or("Someone"))),
        _ => (format!("🔴 {title}"), alert["message"].as_str().unwrap_or("").to_owned()),
    };
    let text = |bold: &str| if body.is_empty() { format!("{bold}{head}{bold}") } else { format!("{bold}{head}{bold}\n{body}") };
    let url = config["url"].as_str().unwrap_or("").to_owned();
    let request = match kind {
        // The person already reacted, so the phones stay quiet.
        "cstate" if event == "alert.acknowledged" => return Ok(()),
        "cstate" => {
            let base = cloud();
            let message: Option<String> = alert["message"].as_str().map(|m| m.chars().take(2000).collect());
            let key = alert["key"].as_str().or(alert["id"].as_str()).unwrap_or("");
            let request = if event == "alert.resolved" { http.post(format!("{base}/resolve")).body(json!({ "key": key }).to_string()) }
                else { http.post(base).body(json!({ "title": title.chars().take(200).collect::<String>(), "message": message, "level": alert["level"], "key": key }).to_string()) };
            request.bearer_auth(config["key"].as_str().unwrap_or("")).header("Accept", "application/json")
        }
        "slack" | "mattermost" => http.post(url).body(json!({ "text": text(if kind == "slack" { "*" } else { "**" }) }).to_string()),
        "discord" => http.post(url).body(json!({ "content": text("**"), "allowed_mentions": { "parse": [] } }).to_string()),
        "google-chat" => http.post(url).body(json!({ "text": text("*") }).to_string()),
        "teams" => http.post(url).body(json!({ "type": "message", "attachments": [{ "contentType": "application/vnd.microsoft.card.adaptive", "content": { "type": "AdaptiveCard", "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "version": "1.4",
            "body": [{ "type": "TextBlock", "text": head, "weight": "Bolder", "wrap": true }, { "type": "TextBlock", "text": body, "wrap": true }] } }] }).to_string()),
        "telegram" => http.post(format!("https://api.telegram.org/bot{}/sendMessage", config["token"].as_str().unwrap_or(""))).body(json!({ "chat_id": config["chat"], "text": text("") }).to_string()),
        "ntfy" => {
            let address = url::Url::parse(&url).map_err(|e| e.to_string())?;
            let topic = address.path().trim_matches('/').to_owned();
            let mut base = address.clone();
            base.set_path("/");
            let request = http.post(base).body(json!({ "topic": topic, "title": head, "message": if body.is_empty() { head.clone() } else { body.clone() }, "priority": if alert["level"] == "normal" || event != "alert.created" { 3 } else { 5 } }).to_string());
            match config["token"].as_str() { Some(token) => request.bearer_auth(token), None => request }
        }
        _ => {
            let mut clean = public(alert);
            if let Some(o) = clean.as_object_mut() { o.remove("createdMs"); o.remove("resolvedMs"); }
            http.post(url).body(json!({ "event": event, "alert": clean }).to_string())
        }
    };
    let answer = request.header("Content-Type", "application/json").send().await.map_err(|e| if e.is_timeout() { "The channel did not answer in time".to_owned() } else { "The channel cannot be reached".to_owned() })?;
    if answer.status().is_success() { Ok(()) } else { Err(format!("The channel answered with status {}", answer.status().as_u16())) }
}
