//! Alerts that people can trust: one cause gives one alert, a phone rings only when a fault lasts, each way to a person is tested,
//! and a job that runs but gives nothing is not green.

use super::store::Table;
use super::definition::need;
use super::{Beat, Engine, Refusal, State};
use crate::time::{iso, now_ms};
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;

const DAY: i64 = 86_400_000;
/// A phone rings after this many seconds of the same fault. Chats hear it at once.
pub const RING_AFTER: i64 = 120;
/// The alert for "most monitors failed at the same time".
const VIEW: &str = "view:";
/// A way to a person needs a proof that is not older than this.
const PROOF: i64 = 14 * DAY;
const LOUD: [&str; 3] = ["time-sensitive", "critical", "alarm"];

/// What a job said about its result.
#[derive(serde::Serialize, serde::Deserialize, Clone, Default)]
pub struct Yield {
    #[serde(skip_serializing_if = "Option::is_none")] pub count: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")] pub size: Option<f64>,
    /// The age of the newest item, in seconds.
    #[serde(skip_serializing_if = "Option::is_none")] pub age: Option<f64>,
    /// How long the job ran, in seconds.
    #[serde(skip_serializing_if = "Option::is_none")] pub seconds: Option<f64>,
    /// The last lines of its log.
    #[serde(skip_serializing_if = "Option::is_none")] pub log: Option<String>,
}
impl Yield {
    /// Reads the signal: JSON, a form, or the query of the address. Anything else is ignored, because an old job sends nothing.
    pub fn read(query: &str, body: &str) -> Yield {
        let mut fields: HashMap<String, Value> = url::form_urlencoded::parse(query.as_bytes()).map(|(k, v)| (k.into_owned(), json!(v))).collect();
        match serde_json::from_str::<Value>(body) {
            Ok(Value::Object(o)) => fields.extend(o),
            _ if body.contains('=') && !body.contains('\n') => fields.extend(url::form_urlencoded::parse(body.as_bytes()).map(|(k, v)| (k.into_owned(), json!(v)))),
            _ => {}
        }
        let number = |k: &str| fields.get(k).and_then(|v| v.as_f64().or_else(|| v.as_str()?.trim().parse().ok())).filter(|n| n.is_finite() && *n >= 0.0);
        let log = fields.get("log").and_then(|v| v.as_str()).map(|t| { let all: Vec<char> = t.trim().chars().collect(); all[all.len().saturating_sub(2_000)..].iter().collect::<String>() }).filter(|t| !t.is_empty());
        Yield { count: number("count"), size: number("size"), age: number("age"), seconds: number("seconds"), log }
    }
    pub fn is_empty(&self) -> bool { self.count.is_none() && self.size.is_none() && self.age.is_none() && self.seconds.is_none() && self.log.is_none() }
    /// Why this result is not good, against the rules of the monitor and the last good result.
    pub fn problem(&self, rules: &Value, last: Option<&Yield>) -> Option<String> {
        let low = |k: &str| rules[k].as_f64();
        let zero = rules["allowZero"] != true;
        if zero && self.count == Some(0.0) { return Some("The result has 0 items".into()); }
        if zero && self.size == Some(0.0) { return Some("The result has 0 bytes".into()); }
        if let (Some(n), Some(least)) = (self.count, low("count")) && n < least { return Some(format!("The result has {} items. The least is {}", plain(n), plain(least))); }
        if let (Some(n), Some(least)) = (self.size, low("size")) && n < least { return Some(format!("The result is {}. The least is {}", bytes(n), bytes(least))); }
        if let (Some(n), Some(most)) = (self.age, low("age")) && n > most { return Some(format!("The newest item is {} old. The most is {}", long(n), long(most))); }
        if let (Some(n), Some(least)) = (self.seconds, low("seconds")) && n < least { return Some(format!("The job ended after {}. That is too fast: the least is {}", long(n), long(least))); }
        // A rule about something that the job no longer says is a problem too. Silence must not look green.
        for (k, name) in [("count", "a count"), ("size", "a size"), ("age", "the age of its newest item")] {
            let said = match k { "count" => self.count, "size" => self.size, _ => self.age };
            if low(k).is_some() && said.is_none() { return Some(format!("The job did not send {name}")); }
        }
        let shrink = low("shrink")?;
        for (now, before, name) in [(self.count, last.and_then(|l| l.count), "items"), (self.size, last.and_then(|l| l.size), "bytes")] {
            if let (Some(now), Some(before)) = (now, before) && before > 0.0 && now < before * (1.0 - shrink / 100.0) { return Some(format!("The result has {} {name}. The last good one had {}", plain(now), plain(before))); }
        }
        None
    }
}
fn plain(n: f64) -> String { if n.fract() == 0.0 { format!("{n:.0}") } else { format!("{n}") } }
fn bytes(n: f64) -> String { match n { n if n >= 1e9 => format!("{:.1} GB", n / 1e9), n if n >= 1e6 => format!("{:.1} MB", n / 1e6), n if n >= 1e3 => format!("{:.1} KB", n / 1e3), n => format!("{n:.0} bytes") } }
/// A time for people: "9 hours", "1 hour 30 minutes", "45 seconds".
pub fn long(seconds: f64) -> String {
    let (s, word) = (seconds.max(0.0).round() as i64, |n: i64, w: &str| format!("{n} {w}{}", if n == 1 { "" } else { "s" }));
    let two = |big: i64, b: &str, small: i64, w: &str| if small == 0 || big >= 10 { word(big, b) } else { format!("{} {}", word(big, b), word(small, w)) };
    match s { 0..=59 => word(s, "second"), 60..=3599 => word(s / 60, "minute"), 3600..=86_399 => two(s / 3600, "hour", s % 3600 / 60, "minute"), _ => two(s / 86_400, "day", s % 86_400 / 3600, "hour") }
}

/// The rules about results and alerts in a monitor.
pub fn validate(site: &Value) -> Result<(), Refusal> {
    let set = |k: &str| !site[k].is_null();
    need!(!set("dependsOn") || site["dependsOn"].as_str().is_some_and(|d| super::definition::is_slug(d) && site["id"] != d), "A monitor can depend on one other monitor.");
    need!(!set("ringAfter") || site["ringAfter"].as_f64().is_some_and(|n| (0.0..=86_400.0).contains(&n)), "ringAfter is in seconds, up to one day.");
    need!(!set("event") || site["type"] == "heartbeat" && site["event"].as_str().is_some_and(|e| !e.trim().is_empty() && e.chars().count() <= 40), "event is one word for what this monitor waits for, such as \"sale\".");
    if set("expect") {
        need!(site["type"] == "heartbeat" && site["expect"].is_object(), "Only a job that sends signals has rules for its result.");
        for (k, v) in site["expect"].as_object().unwrap() {
            let ok = match k.as_str() { "count" | "size" | "age" | "seconds" => v.as_f64().is_some_and(|n| n >= 0.0), "shrink" => v.as_f64().is_some_and(|n| (0.0..100.0).contains(&n)), "allowZero" => v.is_boolean(), _ => false };
            need!(ok, "\"{k}\" is not a rule for a result, or its value is not valid. The rules are count, size, age, seconds, shrink and allowZero.");
        }
    }
    need!(!set("project") || site["project"].as_str().is_some_and(|p| p.chars().count() <= 100), "The name of a project has up to 100 characters.");
    Ok(())
}

/// The title of an alert and of an incident.
pub(super) fn title(site: &Value, beat: Option<&Beat>) -> String {
    let name = site["name"].as_str().unwrap_or("");
    if site["event"].is_string() && beat.is_none_or(|b| !b.failed) { return format!("{name} is quiet"); }
    if beat.is_some_and(|b| b.problem.is_some()) { return format!("{name} runs, but gives nothing"); }
    format!("{name} is down")
}

/// Whether a failure counts now.
pub(super) enum Verdict { Counts, /** Another monitor is the reason. */ Held(String), /** The others are checked first. */ Later }

impl Engine {
    /// The monitor that this one depends on. A copy for another computer looks at the copies of the same computer.
    fn parent_of(states: &HashMap<String, State>, site: &Value) -> Option<String> {
        let want = site["dependsOn"].as_str()?;
        if site["standbyOf"].is_object() { return states.iter().find(|(_, s)| s.site["standbyOf"]["id"] == site["standbyOf"]["id"] && s.site["standbyOf"]["monitor"] == want).map(|(id, _)| id.clone()); }
        states.contains_key(want).then(|| want.to_owned())
    }
    /// A circle of monitors that wait for each other would hide every outage.
    pub(super) fn check_parent(&self, site: &Value) -> Result<(), Refusal> {
        let states = self.states();
        let Some(mut next) = site["dependsOn"].as_str().map(str::to_owned) else { return Ok(()) };
        need!(states.contains_key(&next), "The monitor \"{next}\" does not exist here.");
        for _ in 0..20 {
            need!(site["id"] != next.as_str(), "These monitors would wait for each other.");
            match states.get(&next).and_then(|s| s.site["dependsOn"].as_str()) { Some(p) => next = p.to_owned(), None => return Ok(()) }
        }
        Err(Refusal(400, "This chain of monitors is too long.".into()))
    }
    /// Looks at the monitors around a failed one. It asks for a fresh look at them first, because the parent can be down without being checked yet.
    pub(super) fn verdict(states: &mut HashMap<String, State>, id: &str, since: i64, deciding: bool) -> Verdict {
        let Some(site) = states.get(id).map(|s| s.site.clone()) else { return Verdict::Counts };
        let mut at = site;
        for _ in 0..20 {
            let Some(parent) = Self::parent_of(states, &at) else { break };
            let p = states.get_mut(&parent).unwrap();
            if p.paused { break; }
            if p.down || p.fails > 0 || p.offline || p.held.is_some() { return Verdict::Held(p.site["name"].as_str().unwrap_or(&parent).to_owned()); }
            if p.site["type"] != "heartbeat" && p.last.as_ref().is_none_or(|l| l.at < since) { p.next = p.next.min(now_ms()); return Verdict::Later; }
            at = p.site.clone();
        }
        // One more look at everything before people hear about it. So "most of them failed" is known at the first alert.
        if deciding && !states[id].asked {
            let old: Vec<String> = states.iter().filter(|(k, s)| *k != id && watches(s) && s.last.as_ref().is_none_or(|l| l.at < since)).map(|(k, _)| k.clone()).collect();
            states.get_mut(id).unwrap().asked = true;
            if (2..=20).contains(&old.len()) { for k in old { let s = states.get_mut(&k).unwrap(); s.next = s.next.min(now_ms()); } return Verdict::Later; }
        }
        Verdict::Counts
    }

    /// How many monitors look at something, and the names of those that started to fail in the same minute.
    fn failing(&self, at: i64) -> (usize, Vec<String>) {
        let states = self.states();
        let all: Vec<&State> = states.values().filter(|s| watches(s)).collect();
        let mut names: Vec<String> = all.iter().filter(|s| s.since.is_some_and(|t| (t - at).abs() <= 60_000)).map(|s| s.site["name"].as_str().unwrap_or("").to_owned()).collect();
        names.sort();
        (all.len(), names)
    }
    /// One alert for "most monitors failed in the same minute". True when it speaks for this monitor too.
    pub(super) fn view_is_broken(&self, site: &Value, since: i64) -> Result<bool, Refusal> {
        if site["type"] == "heartbeat" { return Ok(false); }
        let (all, names) = self.failing(since);
        if self.store.open_alert(VIEW)?.is_some() { return Ok(names.len() >= 2); }
        if names.len() < 3 || names.len() * 2 <= all { return Ok(false); }
        self.open(json!({ "key": VIEW, "title": "Our view may be broken", "level": "time-sensitive", "page": true, "source": self.options.name, "ringAfter": self.alerting()["ringAfter"],
            "message": format!("{} of {all} monitors failed in the same minute: {}. The reason can be {}, its network, or one part that they share.", names.len(), list(&names, 6), self.options.name) }), true)?;
        Ok(true)
    }
    /// After a recovery: the one alert ends, and each monitor that is still down gets its own.
    pub(super) fn view_works(&self) -> Result<(), Refusal> {
        if self.store.open_alert(VIEW)?.is_none() { return Ok(()); }
        let still: Vec<(Value, Option<super::Sample>)> = { let states = self.states(); states.values().filter(|s| watches(s) && s.down).map(|s| (s.site.clone(), s.last.clone())).collect() };
        let all = self.states().values().filter(|s| watches(s)).count();
        if still.len() * 2 > all { return Ok(()); }
        self.resolve_key(VIEW)?;
        for (site, last) in still { if let Some(last) = last.filter(|l| !l.ok) { self.alert_for(&site, &last, true)?; } }
        Ok(())
    }
    /// The words of an alert: why, for how long, and what else is down.
    pub(super) fn story(&self, site: &Value, reason: &str) -> String {
        let (since, mut others, beat) = {
            let states = self.states();
            let s = site["id"].as_str().and_then(|id| states.get(id));
            (s.and_then(|s| s.since), states.values().filter(|o| o.down && o.site["id"] != site["id"] && o.site["space"] == site["space"]).map(|o| o.site["name"].as_str().unwrap_or("").to_owned()).collect::<Vec<_>>(), s.and_then(|s| s.beat.clone()))
        };
        others.sort();
        let mut text = vec![reason.trim_end_matches('.').to_owned()];
        if let Some(s) = since.map(|t| (now_ms() - t) / 1000).filter(|s| *s >= 5 && site["type"] != "heartbeat") { text.push(format!("It fails for {}", long(s as f64))); }
        if !others.is_empty() { text.push(format!("Also down: {}", list(&others, 4))); }
        let mut text = text.into_iter().filter(|t| !t.is_empty()).map(|t| format!("{t}.")).collect::<Vec<_>>().join(" ");
        // The reason that the job gave is worth more than ours.
        if let Some(line) = beat.filter(|b| b.failed || b.problem.is_some()).and_then(|b| b.result.log).and_then(|l| l.lines().rev().find(|l| !l.trim().is_empty()).map(|l| l.trim().chars().take(300).collect::<String>())) { text.push_str(&format!("\nLast line: {line}")); }
        text
    }

    // MARK: how loud

    /// How this location tells people. The defaults are here and nowhere else.
    pub fn alerting(&self) -> Value {
        let saved: Value = self.store.meta("alerting").ok().flatten().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or(json!({}));
        json!({ "ringAfter": saved["ringAfter"].as_i64().unwrap_or(RING_AFTER), "alarmAfter": saved["alarmAfter"], "night": saved["night"], "weeklyTest": saved["weeklyTest"] != false, "watched": saved["watched"] == true })
    }
    pub fn set_alerting(&self, patch: Value) -> Result<Value, Refusal> {
        let mut next = self.alerting();
        for (k, v) in patch.as_object().ok_or_else(|| Refusal(400, "Expected a JSON object.".into()))? {
            let ok = match k.as_str() {
                "ringAfter" => v.as_i64().is_some_and(|n| (0..=86_400).contains(&n)),
                "alarmAfter" => v.is_null() || v.as_i64().is_some_and(|n| (60..=86_400).contains(&n)),
                "weeklyTest" | "watched" => v.is_boolean(),
                "night" => v.is_null() || ["from", "to"].iter().all(|f| v[*f].as_str().is_some_and(|t| minute_of_day(t).is_some())) && v["zone"].as_str().is_some_and(|z| z.parse::<chrono_tz::Tz>().is_ok()) && v["level"].as_str().is_some_and(|l| super::alerts::LEVELS.contains(&l)),
                _ => false,
            };
            need!(ok, "\"{k}\" is not a setting for alerts, or its value is not valid.");
            next[k.as_str()] = v.clone();
        }
        self.store.set_meta("alerting", &next.to_string())?;
        Ok(next)
    }
    /// The ladder of a new alert: a soft message now, a loud one when the fault lasts, an alarm when nobody reacts.
    pub(super) fn ladder(&self, input: &Value, now: i64) -> (String, Value) {
        let want = input["level"].as_str().unwrap_or("normal").to_owned();
        let Some(ring) = input["ringAfter"].as_i64() else { return (want, Value::Null) };
        let set = self.alerting();
        let night = set["night"]["level"].as_str().filter(|_| LOUD.contains(&want.as_str()) && is_night(&set["night"], now));
        let level = night.unwrap_or(&want).to_owned();
        if !LOUD.contains(&level.as_str()) { return (level, Value::Null); }
        let mut steps = vec![];
        if ring > 0 { steps.push(json!({ "at": now + ring * 1000, "level": level })); }
        if let Some(after) = set["alarmAfter"].as_i64() && level != "alarm" { steps.push(json!({ "at": now + ring.max(0) * 1000 + after * 1000, "level": "alarm" })); }
        (if ring > 0 { "normal".into() } else { level }, if steps.is_empty() { Value::Null } else { json!(steps) })
    }
    /// Takes the steps that are due. An alert that somebody has, or that is over, stays as it is.
    pub(super) fn climb(&self, now: i64) -> Result<(), Refusal> {
        for mut a in self.store.all(Table::Alerts)?.into_iter().filter(|a| a["state"] == "open" && a["steps"].is_array()) {
            let steps = a["steps"].as_array().cloned().unwrap_or_default();
            let (due, rest): (Vec<Value>, Vec<Value>) = steps.into_iter().partition(|s| s["at"].as_i64().unwrap_or(0) <= now);
            let Some(step) = due.last() else { continue };
            // Somebody works on it. The step waits until the work is over.
            if a["monitorId"].as_str().is_some_and(|id| self.work_on(id).is_some()) { continue; }
            a["level"] = step["level"].clone();
            a["steps"] = if rest.is_empty() { Value::Null } else { json!(rest) };
            // The words are about now, with the time and the others that failed since.
            if let Some(site) = a["monitorId"].as_str().and_then(|id| self.find(id).ok()) {
                let reason = self.states().get(a["monitorId"].as_str().unwrap_or("")).and_then(|s| s.last.as_ref()?.reason.clone());
                if let Some(reason) = reason { a["message"] = json!(self.story(&site, &reason)); }
            }
            // Somebody can take or end the alert in this moment. Then their word stays.
            if self.store.save_open(&a)? { self.tell(&a, "alert.louder"); }
        }
        Ok(())
    }

    // MARK: does it reach people

    /// Once an hour: tests the ways to people that nobody used for a week, and says which ones fail.
    pub(super) async fn prove_channels(self: Arc<Self>) {
        let now = now_ms();
        let set = self.alerting();
        for mut channel in self.store.all(Table::Channels).unwrap_or_default().into_iter().filter(|c| c["enabled"] == true) {
            let id = channel["id"].as_str().unwrap_or("").to_owned();
            let cloud = channel["kind"] == "cstate";
            let proven = channel["provenMs"].as_i64();
            let mut problem = None;
            if cloud {
                // cState Cloud asks the phones without a sound, all day. It says who answered.
                match super::alerts::reach(&self.http, &channel).await {
                    Ok((people, push)) => {
                        let lost: Vec<String> = people.iter().filter(|p| p["reachedMs"].as_i64().is_none_or(|t| now - t > PROOF)).map(|p| format!("{} ({})", p["name"].as_str().unwrap_or("Someone"), if p["signedOut"] == true { "no phone is signed in" } else { "no answer for 14 days" })).collect();
                        let best = people.iter().filter_map(|p| p["reachedMs"].as_i64()).max();
                        channel["people"] = json!(people);
                        if let Some(best) = best { channel["provenMs"] = json!(best); }
                        channel["push"] = json!(push);
                        if push == Some(false) { problem = Some("cState Cloud cannot notify a phone now. The alerts are in the Inbox only.".into()); }
                        else if !lost.is_empty() { problem = Some(format!("An alert does not reach {}.", list(&lost, 4))); }
                    }
                    // An older cState Cloud does not know this question. That is not a fault of the channel.
                    Err(Some(404 | 405)) => {}
                    Err(code) => { if proven.is_none_or(|t| now - t > PROOF) || matches!(code, Some(401 | 403)) { problem = Some("cState Cloud does not take alerts from here. Make a new alert key.".into()); } }
                }
            } else if set["weeklyTest"] == true && proven.is_none_or(|t| now - t > 7 * DAY) {
                match super::alerts::quiet_test(&self.http, &channel, &self.options.name).await {
                    Ok(()) => channel["provenMs"] = json!(now_ms()),
                    Err((text, final_)) => { channel["last"] = json!({ "ok": false, "detail": text }); if final_ || proven.is_some_and(|t| now - t > PROOF) { problem = Some(format!("The weekly test failed. {text}.")); } }
                }
            }
            // It can be changed or deleted while the test ran.
            if let Ok(Some(mut saved)) = self.store.one(Table::Channels, &id) && saved["config"] == channel["config"] {
                for k in ["provenMs", "people", "last", "push"] { if !channel[k].is_null() { saved[k] = channel[k].clone(); } }
                let _ = self.store.save(Table::Channels, &saved);
            }
            let key = format!("channel:{id}");
            let done = match problem {
                Some(text) => self.raise(json!({ "key": key, "title": format!("Alerts through {} may not arrive", channel["name"].as_str().unwrap_or(&id)), "message": text, "level": "normal", "source": self.options.name })).map(|_| ()),
                None => self.resolve_key(&key),
            };
            if let Err(Refusal(_, e)) = done { eprintln!("Channel {id}: {e}"); }
        }
    }
    /// A sign of life for the watcher outside. When it stops, cState Cloud tells people. Off by default, because a Mac sleeps.
    pub(super) async fn live(self: Arc<Self>) {
        if self.alerting()["watched"] != true { return; }
        for channel in self.store.all(Table::Channels).unwrap_or_default().iter().filter(|c| c["enabled"] == true && c["kind"] == "cstate") {
            if let Err(e) = super::alerts::alive(&self.http, channel, &self.options.name).await { eprintln!("Sign of life: {e}"); }
        }
    }

    // MARK: would your page survive

    /// Compares the status page with the products that this location watches: domain, name servers and addresses.
    pub async fn survive(&self, page: &str) -> Result<Value, Refusal> {
        let host = |u: &str| url::Url::parse(u).ok().and_then(|u| u.host_str().map(str::to_lowercase));
        let page_host = host(page).ok_or_else(|| Refusal(400, "Add the address of the status page, with https://.".into()))?;
        let hosts: BTreeSet<String> = { let states = self.states(); states.values().filter(|s| ["http", "api", "mcp"].contains(&s.site["type"].as_str().unwrap_or(""))).filter_map(|s| host(s.site["url"].as_str()?)).filter(|h| *h != page_host && h.contains('.') && h.parse::<std::net::IpAddr>().is_err()).take(20).collect() };
        let look = async |h: String| {
            let domain = domain_of(&h);
            let (names, places) = tokio::join!(self.checker.records(&domain, "NS"), self.checker.records(&h, "A"));
            (h, domain, names, places)
        };
        let mine = look(page_host.clone()).await;
        let mut shared = vec![];
        for (h, domain, names, places) in futures_util::future::join_all(hosts.iter().cloned().map(look)).await {
            let mut same = vec![];
            if domain == mine.1 { same.push("domain"); }
            if names.iter().any(|n| mine.2.contains(n)) || domain == mine.1 { same.push("dns"); }
            if places.iter().any(|n| mine.3.contains(n)) { same.push("host"); }
            if !same.is_empty() { shared.push(json!({ "host": h, "same": same })); }
        }
        let has = |k: &str| shared.iter().any(|s| s["same"].as_array().is_some_and(|l| l.iter().any(|x| x == k)));
        let mut parts = vec![];
        if has("host") { parts.push("the same server"); }
        if has("dns") { parts.push("the same DNS provider"); }
        if has("domain") { parts.push("the same domain"); }
        let text = if hosts.is_empty() { "Add a website monitor for your product first.".to_owned() } else if parts.is_empty() { "The page shares no server, DNS or domain with your products.".to_owned() }
            else { format!("The page uses {} as a product. When that part fails, the page fails too.", and(&parts)) };
        Ok(json!({ "page": page_host, "checked": hosts, "survives": if hosts.is_empty() { Value::Null } else { json!(parts.is_empty()) }, "shared": shared, "text": text, "at": iso(now_ms()) }))
    }
    pub(super) fn each_minute(self: &Arc<Self>, now: i64, before: i64) {
        if now / 3_600_000 != before / 3_600_000 || before == 0 { tokio::spawn(self.clone().prove_channels()); tokio::spawn(self.clone().look_after()); }
        if now / 300_000 != before / 300_000 || before == 0 { tokio::spawn(self.clone().live()); }
        self.post.store(true, Relaxed);
    }
}

/// Looks at a target itself. A job sends its own signals, and a copy speaks for another computer.
fn watches(s: &State) -> bool { !s.paused && s.site["type"] != "heartbeat" && !s.site["standbyOf"].is_object() && !s.site["dependsOn"].is_string() }
/// "A, B and 3 more"
fn list(names: &[String], most: usize) -> String {
    if names.len() <= most { return and(&names.iter().map(String::as_str).collect::<Vec<_>>()); }
    format!("{} and {} more", names[..most].join(", "), names.len() - most)
}
fn and(parts: &[&str]) -> String { match parts { [] => String::new(), [one] => (*one).into(), [head @ .., last] => format!("{} and {last}", head.join(", ")) } }
/// The part of a name that a person registers. Two short last parts, such as co.uk, count as one.
pub(super) fn domain_of(host: &str) -> String {
    let parts: Vec<&str> = host.split('.').collect();
    let keep = if parts.len() >= 3 && parts[parts.len() - 1].len() == 2 && ["co", "com", "net", "org", "ac", "gov", "edu"].contains(&parts[parts.len() - 2]) { 3 } else { 2 };
    parts[parts.len().saturating_sub(keep)..].join(".")
}
fn minute_of_day(t: &str) -> Option<u32> { let (h, m) = t.split_once(':')?; let (h, m): (u32, u32) = (h.parse().ok()?, m.parse().ok()?); (h < 24 && m < 60).then_some(h * 60 + m) }
fn is_night(night: &Value, now: i64) -> bool {
    use chrono::Timelike;
    let (Some(from), Some(to), Some(zone)) = (night["from"].as_str().and_then(minute_of_day), night["to"].as_str().and_then(minute_of_day), night["zone"].as_str().and_then(|z| z.parse::<chrono_tz::Tz>().ok())) else { return false };
    let Some(t) = chrono::DateTime::from_timestamp_millis(now).map(|t| t.with_timezone(&zone)) else { return false };
    let at = t.hour() * 60 + t.minute();
    if from <= to { at >= from && at < to } else { at >= from || at < to }
}
