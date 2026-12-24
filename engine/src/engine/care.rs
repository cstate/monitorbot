//! The care list: what the software of a person needs from them, sorted by date. Certificates, domains, bills that grew, disks,
//! backups that nobody tested, and what the person or a tool wrote down. When nothing needs them, it says so.

use super::definition::{need, slug};
use super::trust::{domain_of, long};
use super::{Engine, Refusal};
use crate::time::{iso, now_ms};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

const DAY: i64 = 86_400_000;
const KINDS: [&str; 9] = ["certificate", "domain", "bill", "credit", "disk", "backup", "login", "contract", "other"];
/// One writer at a time. The list is one small text in the file of this location.
static WRITES: Mutex<()> = Mutex::new(());

#[derive(Clone)]
struct Item { id: String, project: String, kind: &'static str, title: String, note: String, due: i64, own: bool }

/// Whether a certificate should be new by now. Automatic renewal happens when a third of its life is left.
fn late_since(from: i64, to: i64) -> i64 { to - (to - from) / 3 }
fn date(ms: i64) -> String { chrono::DateTime::from_timestamp_millis(ms).map(|t| t.format("%-d %B %Y").to_string()).unwrap_or_default() }
fn days(ms: i64) -> String { let d = ms.div_euclid(DAY); match d { ..=0 => "today".into(), 1 => "tomorrow".into(), d => format!("in {d} days") } }
fn amount(v: f64, unit: &str) -> String { let n = if v.fract() == 0.0 { format!("{v:.0}") } else { format!("{v:.2}") }; if unit.is_empty() { n } else { format!("{unit} {n}") } }

impl Engine {
    fn care_data(&self) -> Value { self.store.meta("care").ok().flatten().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or(json!({ "hosts": {}, "domains": {}, "items": [], "numbers": [], "done": {}, "disk": [] })) }
    fn edit_care<T>(&self, change: impl FnOnce(&mut Value) -> Result<T, Refusal>) -> Result<T, Refusal> {
        let _one = WRITES.lock().unwrap_or_else(|e| e.into_inner());
        let mut data = self.care_data();
        let answer = change(&mut data)?;
        self.store.set_meta("care", &data.to_string())?;
        Ok(answer)
    }
    /// The websites that this location watches: the host, the project, and the space. A name in a private network has no registry.
    fn care_hosts(&self) -> BTreeMap<String, (String, u16)> {
        let mut found = BTreeMap::new();
        for s in self.states().values().filter(|s| !s.paused && !s.site["standbyOf"].is_object()) {
            let web = s.site["url"].as_str().and_then(|u| url::Url::parse(u).ok()).filter(|u| u.scheme() == "https").and_then(|u| Some((u.host_str()?.to_lowercase(), u.port().unwrap_or(443))));
            let ssl = (s.site["type"] == "ssl").then(|| s.site["host"].as_str().map(|h| (h.split(':').next().unwrap_or(h).to_lowercase(), 443))).flatten();
            if let Some((host, port)) = web.or(ssl) && host.contains('.') && host.parse::<IpAddr>().is_err() { let project = project_of(&s.site, &host); found.entry(host).or_insert((project, port)); }
        }
        found
    }
    /// Once a day: reads the certificates of every address and the registry of every domain.
    pub(super) async fn look_after(self: Arc<Self>) {
        let hosts = self.care_hosts();
        let now = now_ms();
        let old = self.care_data();
        let stale = |v: &Value| v["at"].as_i64().is_none_or(|t| now - t > DAY - 600_000 || t > now);
        for (host, (_, port)) in &hosts {
            if !stale(&old["hosts"][host]) { continue; }
            let mut certs = vec![];
            for ip in self.checker.places(host).await.into_iter().take(8) { certs.push(self.checker.certificate(host, ip, *port).await); }
            // Without internet there is nothing to write down.
            if certs.iter().any(|c| c["to"].is_i64()) { let _ = self.edit_care(|d| { d["hosts"][host] = json!({ "at": now, "certs": certs }); Ok(()) }); }
        }
        let domains: BTreeSet<String> = hosts.keys().map(|h| domain_of(h)).collect();
        for domain in &domains {
            let before = &old["domains"][domain];
            if !stale(before) { continue; }
            let mut names = self.checker.records(domain, "NS").await;
            names.sort();
            let Some((ends, status)) = registry(domain).await.or_else(|| before["ends"].as_i64().map(|e| (Some(e), vec![]))).or_else(|| (!names.is_empty()).then_some((None, vec![]))) else { continue };
            let known: Vec<String> = before["names"].as_array().into_iter().flatten().filter_map(|n| n.as_str().map(str::to_owned)).collect();
            let changed = !known.is_empty() && !names.is_empty() && known != names;
            let _ = self.edit_care(|d| {
                let was = if changed { json!({ "at": now, "from": known }) } else { before["changed"].clone() };
                d["domains"][domain] = json!({ "at": now, "ends": ends, "status": status, "names": if names.is_empty() { json!(known) } else { json!(names) }, "changed": was });
                Ok(())
            });
        }
        if let Some(free) = free_space(&self.options_folder()) {
            let _ = self.edit_care(|d| {
                let mut list = d["disk"].as_array().cloned().unwrap_or_default();
                if list.last().is_none_or(|l| now - l[0].as_i64().unwrap_or(0) > DAY - 3_600_000) { list.push(json!([now, free.0, free.1])); }
                let from = list.len().saturating_sub(30); d["disk"] = json!(list[from..]); Ok(())
            });
        }
        // What ends within a week, or should have happened, is said once.
        let Ok(items) = self.care_items(now) else { return };
        let near: Vec<String> = items.iter().filter(|i| i.due - now < 7 * DAY).map(|i| i.id.clone()).collect();
        let told: Vec<String> = self.care_data()["told"].as_array().into_iter().flatten().filter_map(|t| t.as_str().map(str::to_owned)).collect();
        if near != told { let _ = self.edit_care(|d| { d["told"] = json!(near); Ok(()) }); }
        // An alert that a person ended does not come back while its reason is the same.
        for i in items.iter().filter(|i| near.contains(&i.id) && !told.contains(&i.id)) { let _ = self.raise(json!({ "key": format!("care:{}", i.id), "title": i.title, "message": i.note, "level": "normal", "source": self.options.name })); }
        let keep: BTreeSet<String> = items.iter().map(|i| format!("care:{}", i.id)).collect();
        for a in self.store.all(super::store::Table::Alerts).unwrap_or_default() { if a["state"] != "resolved" && let Some(key) = a["key"].as_str().filter(|k| k.starts_with("care:") && !keep.contains(*k)) { let _ = self.resolve_key(key); } }
    }
    fn options_folder(&self) -> String { if cfg!(target_os = "macos") { "/System/Volumes/Data".into() } else { "/".into() } }

    fn care_items(&self, now: i64) -> Result<Vec<Item>, Refusal> {
        let data = self.care_data();
        let hosts = self.care_hosts();
        let mut items = vec![];
        let mut add = |id: String, project: &str, kind: &'static str, title: String, note: String, due: i64| items.push(Item { id, project: project.into(), kind, title, note, due, own: false });
        for (host, (project, _)) in &hosts {
            let certs = data["hosts"][host]["certs"].as_array().cloned().unwrap_or_default();
            let ended: Vec<&Value> = certs.iter().filter(|c| c["to"].as_i64().is_some_and(|t| t <= now)).collect();
            let late: Vec<&Value> = certs.iter().filter(|c| c["from"].as_i64().zip(c["to"].as_i64()).is_some_and(|(f, t)| t > now && now - late_since(f, t) > DAY)).collect();
            let at = |list: &[&Value]| if list.len() < certs.len() { format!(" at {} of its {} addresses: {}", list.len(), certs.len(), list.iter().filter_map(|c| c["ip"].as_str()).collect::<Vec<_>>().join(", ")) } else { String::new() };
            if !ended.is_empty() { add(format!("certificate:{host}"), project, "certificate", format!("The certificate of {host} has ended"), format!("Browsers refuse the site{}.", at(&ended)), now); continue; }
            if let Some(first) = late.iter().min_by_key(|c| c["to"].as_i64()) {
                let (from, to) = (first["from"].as_i64().unwrap_or(0), first["to"].as_i64().unwrap_or(0));
                add(format!("certificate:{host}"), project, "certificate", format!("The certificate of {host} ends on {}", date(to)), format!("It should have renewed {} ago{}.", long(((now - late_since(from, to)) / 1000 / 86_400 * 86_400) as f64), at(&late)), to);
            }
            for c in certs.iter().filter(|c| c["problem"].is_string() && !c["to"].is_i64()) {
                add(format!("address:{host}:{}", c["ip"].as_str().unwrap_or("")), project, "certificate", format!("One address of {host} does not answer safely"), format!("{}: {}.", c["ip"].as_str().unwrap_or(""), c["problem"].as_str().unwrap_or("")), now);
            }
        }
        let projects: BTreeMap<String, String> = hosts.iter().map(|(h, (p, _))| (domain_of(h), p.clone())).collect();
        for (domain, project) in &projects {
            let d = &data["domains"][domain];
            let status: Vec<String> = d["status"].as_array().into_iter().flatten().filter_map(|s| s.as_str().map(|s| s.to_lowercase().replace(' ', ""))).collect();
            if let Some(bad) = status.iter().find(|s| s.contains("hold") || s.contains("pendingdelete") || s.contains("redemption")) { add(format!("hold:{domain}"), project, "domain", format!("The domain {domain} is on hold"), format!("Its registry says \"{bad}\". The site can stop at any time. Talk to your registrar."), now); }
            if let Some(ends) = d["ends"].as_i64() && ends - now < 45 * DAY { add(format!("domain:{domain}"), project, "domain", format!("The domain {domain} ends on {}", date(ends)), "Renew it, or check that it renews by itself and that the card is good.".into(), ends); }
            if let Some(at) = d["changed"]["at"].as_i64() { add(format!("names:{domain}:{at}"), project, "domain", format!("The name servers of {domain} changed"), format!("They are {} now. When you did not do this, act today.", d["names"].as_array().into_iter().flatten().filter_map(|n| n.as_str()).collect::<Vec<_>>().join(", ")), at); }
        }
        for n in data["numbers"].as_array().into_iter().flatten() {
            let list = n["values"].as_array().cloned().unwrap_or_default();
            let (Some(last), id, name, unit) = (list.last(), n["id"].as_str().unwrap_or(""), n["name"].as_str().unwrap_or(""), n["unit"].as_str().unwrap_or("")) else { continue };
            let (at, value) = (last[0].as_i64().unwrap_or(0), last[1].as_f64().unwrap_or(0.0));
            // A bill comes once a month. Another tool sends it each day, so the value of about a month ago counts.
            let before = list.iter().rev().skip(1).find(|v| at - v[0].as_i64().unwrap_or(0) >= 20 * DAY).or_else(|| if list.len() >= 2 && at - list[0][0].as_i64().unwrap_or(0) < 20 * DAY { list.first() } else { None }).and_then(|v| v[1].as_f64());
            let project = n["project"].as_str().unwrap_or("Everything else");
            if let Some(least) = n["least"].as_f64() && value < least { add(format!("number:{id}"), project, "credit", format!("{name} is {}", amount(value, unit)), format!("You wanted at least {}.", amount(least, unit)), now); }
            else if let Some(most) = n["most"].as_f64() && value > most { add(format!("number:{id}"), project, "bill", format!("{name} is {}", amount(value, unit)), format!("You wanted at most {}.", amount(most, unit)), now); }
            else if let Some(b) = before.filter(|b| *b > 0.0 && value >= b * 1.5 && value - b >= 5.0) && n["least"].is_null() { add(format!("number:{id}"), project, "bill", format!("{name} is {}. It was {}", amount(value, unit), amount(b, unit)), format!("It grew by {:.0}%.", (value / b - 1.0) * 100.0), at); }
        }
        let disk = data["disk"].as_array().cloned().unwrap_or_default();
        if let (Some(a), Some(b)) = (disk.first(), disk.last()) {
            let (span, lost, free, all) = ((b[0].as_i64().unwrap_or(0) - a[0].as_i64().unwrap_or(0)) as f64 / DAY as f64, a[1].as_f64().unwrap_or(0.0) - b[1].as_f64().unwrap_or(0.0), b[1].as_f64().unwrap_or(0.0), b[2].as_f64().unwrap_or(1.0));
            let left = if span >= 3.0 && lost > 0.0 { free / (lost / span) } else { f64::MAX };
            if free < all * 0.05 || left < 21.0 { add("disk".into(), &self.options.name, "disk", format!("The disk of {} {}", self.options.name, if left < 21.0 { format!("is full {}", days((left * DAY as f64) as i64)) } else { "is nearly full".into() }), format!("{:.0} GB are free.", free / 1e9), if left < 21.0 { now + (left * DAY as f64) as i64 } else { now }); }
        }
        for s in self.states().values().filter(|s| s.site["type"] == "heartbeat" && !s.site["event"].is_string()) {
            let (id, name) = (s.site["id"].as_str().unwrap_or(""), s.site["name"].as_str().unwrap_or(""));
            if name.to_lowercase().contains("backup") && s.beat.is_some() { add(format!("backup:{id}"), &project_of(&s.site, "Everything else"), "backup", format!("Nobody has tested \"{name}\""), "Restore it to a new place one time, and open a few files. Then press Done. It comes back in 90 days.".into(), now); }
        }
        for i in data["items"].as_array().into_iter().flatten() {
            let due = i["due"].as_i64().unwrap_or(now);
            items.push(Item { id: i["id"].as_str().unwrap_or("").into(), project: i["project"].as_str().unwrap_or("Everything else").into(), kind: KINDS.iter().find(|k| i["kind"] == **k).unwrap_or(&"other"), title: i["title"].as_str().unwrap_or("").into(), note: i["note"].as_str().unwrap_or("").into(), due, own: true });
        }
        items.retain(|i| data["done"][&i.id].as_i64().is_none_or(|until| until <= now));
        items.sort_by(|a, b| a.due.cmp(&b.due).then(a.title.cmp(&b.title)));
        Ok(items)
    }
    /// The list. `days` is how far it looks: a person who goes away asks for the time until they are back.
    pub fn care(&self, days_ahead: i64) -> Result<Value, Refusal> {
        let now = now_ms();
        let end = now + days_ahead.clamp(1, 400) * DAY;
        let (all, data) = (self.care_items(now)?, self.care_data());
        let (near, later): (Vec<&Item>, Vec<&Item>) = all.iter().partition(|i| i.due <= end);
        // Dates that are far away need nobody. They are the answer to "what comes next".
        let mut ahead: Vec<(i64, String)> = later.iter().map(|i| (i.due, i.title.clone())).collect();
        for d in self.care_hosts().keys().map(|h| domain_of(h)).collect::<BTreeSet<_>>() { if let Some(e) = data["domains"][&d]["ends"].as_i64().filter(|e| *e > now + 45 * DAY) { ahead.push((e, format!("the domain {d} ends"))); } }
        ahead.sort();
        // While the person is away, a domain that ends in that time counts too, although it is not close today.
        let away: Vec<Value> = ahead.iter().filter(|(t, _)| *t <= end && *t > now + 45 * DAY).map(|(t, text)| json!({ "at": iso(*t), "text": text })).collect();
        let mut projects: BTreeMap<String, (i64, i64, i64)> = BTreeMap::new();
        for s in self.states().values().filter(|s| !s.site["standbyOf"].is_object()) {
            let host = s.site["url"].as_str().and_then(|u| url::Url::parse(u).ok()).and_then(|u| u.host_str().map(str::to_lowercase)).or_else(|| s.site["host"].as_str().map(str::to_lowercase)).unwrap_or_default();
            let p = projects.entry(project_of(&s.site, &host)).or_default(); p.0 += 1; p.1 += i64::from(s.down);
        }
        for i in &near { projects.entry(i.project.clone()).or_default().2 += 1; }
        let line = match (near.len(), ahead.first()) { (0, Some((t, text))) if *t > end => format!("Nothing needs you. The next date is {}: {text}.", date(*t)), (0, _) => "Nothing needs you.".into(), (1, _) => "One thing needs you.".into(), (n, _) => format!("{n} things need you.") };
        Ok(json!({ "text": line, "items": near.iter().map(|i| json!({ "id": i.id, "project": i.project, "kind": i.kind, "title": i.title, "note": i.note, "due": iso(i.due), "own": i.own })).collect::<Vec<_>>(), "ahead": away,
            "projects": projects.iter().map(|(name, (monitors, down, items))| json!({ "name": name, "monitors": monitors, "down": down, "items": items })).collect::<Vec<_>>(),
            "numbers": data["numbers"].as_array().into_iter().flatten().map(|n| json!({ "id": n["id"], "name": n["name"], "unit": n["unit"], "project": n["project"], "last": n["values"].as_array().and_then(|v| v.last()).map(|v| v[1].clone()), "url": format!("{}/v1/numbers/{}/{}", self.url(), n["id"].as_str().unwrap_or(""), n["secret"].as_str().unwrap_or("")) })).collect::<Vec<_>>() }))
    }
    pub fn add_care(&self, v: Value) -> Result<Value, Refusal> {
        let title = v["title"].as_str().unwrap_or("").trim().to_owned();
        need!(!title.is_empty() && title.chars().count() <= 200, "Write what you have to do, in up to 200 characters.");
        let due = v["due"].as_str().and_then(when).ok_or_else(|| Refusal(400, "Add a date, such as 2027-03-14.".into()))?;
        let kind = v["kind"].as_str().unwrap_or("other");
        need!(KINDS.contains(&kind), "The kind is one of {}.", KINDS.join(", "));
        need!(v["every"].is_null() || v["every"].as_i64().is_some_and(|n| (1..=3650).contains(&n)), "every is a number of days.");
        let item = json!({ "id": format!("own-{}", crate::random_token(6)), "title": title, "note": v["note"].as_str().unwrap_or("").chars().take(1000).collect::<String>(), "project": v["project"].as_str().filter(|p| !p.trim().is_empty()).unwrap_or("Everything else"), "kind": kind, "due": due, "every": v["every"] });
        self.edit_care(|d| { let list = d["items"].as_array_mut().ok_or_else(|| Refusal(500, "The care list is damaged.".into()))?; need!(list.len() < 500, "The list is full."); list.push(item.clone()); Ok(()) })?;
        Ok(item)
    }
    /// The person did it. Something that repeats comes back at its next date.
    pub fn care_done(&self, id: &str) -> Result<(), Refusal> {
        let now = now_ms();
        let known = self.care_items(now)?.into_iter().find(|i| i.id == id).ok_or_else(|| Refusal(404, "This is not on the list any more.".into()))?;
        self.edit_care(|d| {
            if known.own {
                let list = d["items"].as_array_mut().unwrap();
                if let Some(at) = list.iter().position(|i| i["id"] == id) { match list[at]["every"].as_i64() { Some(every) => { let mut next = list[at]["due"].as_i64().unwrap_or(now); while next <= now { next += every * DAY; } if next == list[at]["due"].as_i64().unwrap_or(0) { next += every * DAY; } list[at]["due"] = json!(next); } None => { list.remove(at); } } }
            } else {
                // cState looks again. When it is still not right in a few days, it comes back.
                let wait = match known.kind { "backup" => 90, "bill" | "credit" => 30, "domain" if id.starts_with("names:") => 3650, _ => 3 };
                d["done"][id] = json!(now + wait * DAY);
                if let Some(o) = d["done"].as_object_mut() { o.retain(|_, t| t.as_i64().is_some_and(|t| t > now)); }
                // The next look reads the certificate and the registry again.
                for part in ["hosts", "domains"] { if let Some(name) = id.split(':').nth(1) && d[part][name].is_object() { d[part][name]["at"] = json!(0); } }
            }
            Ok(())
        })?;
        self.resolve_key(&format!("care:{id}"))
    }
    /// A number that a tool sends, such as a bill or a prepaid credit.
    pub fn add_number(&self, v: Value) -> Result<Value, Refusal> {
        let name = v["name"].as_str().unwrap_or("").trim().to_owned();
        need!(!name.is_empty() && name.chars().count() <= 100, "Give the number a name, such as \"Map bill\".");
        for k in ["least", "most"] { need!(v[k].is_null() || v[k].is_number(), "{k} is a number."); }
        let id = self.edit_care(|d| {
            let list = d["numbers"].as_array_mut().ok_or_else(|| Refusal(500, "The care list is damaged.".into()))?;
            need!(list.len() < 100, "The list is full.");
            let base = slug(&name); let mut id = base.clone(); let mut n = 2;
            while list.iter().any(|x| x["id"] == id.as_str()) { id = format!("{base}-{n}"); n += 1; }
            list.push(json!({ "id": id, "name": name, "unit": v["unit"].as_str().unwrap_or("").chars().take(8).collect::<String>(), "project": v["project"].as_str().filter(|p| !p.trim().is_empty()).unwrap_or("Everything else"), "least": v["least"], "most": v["most"], "secret": crate::random_token(32), "values": [] }));
            Ok(id)
        })?;
        let all = self.care(30)?;
        Ok(all["numbers"].as_array().into_iter().flatten().find(|n| n["id"] == id.as_str()).cloned().unwrap_or(Value::Null))
    }
    pub fn remove_number(&self, id: &str) -> Result<(), Refusal> { self.edit_care(|d| { if let Some(l) = d["numbers"].as_array_mut() { l.retain(|n| n["id"] != id); } Ok(()) }) }
    /// One line of curl: `curl -d 857 <address>`. False when the address is wrong.
    pub fn take_number(&self, id: &str, secret: &str, query: &str, body: &str) -> Result<bool, Refusal> {
        let given = url::form_urlencoded::parse(query.as_bytes()).find(|(k, _)| k == "value").map(|(_, v)| v.into_owned())
            .or_else(|| serde_json::from_str::<Value>(body).ok().and_then(|v| if v.is_object() { Some(v["value"].as_str().map(str::to_owned).unwrap_or_else(|| v["value"].to_string())) } else { None })).unwrap_or_else(|| body.trim().trim_start_matches("value=").to_owned());
        self.edit_care(|d| {
            let Some(n) = d["numbers"].as_array_mut().into_iter().flatten().find(|n| n["id"] == id && crate::same_secret(n["secret"].as_str().unwrap_or(""), secret)) else { return Ok(false) };
            let value = given.trim().parse::<f64>().ok().filter(|v| v.is_finite()).ok_or_else(|| Refusal(400, "Send one number, such as 857.".into()))?;
            let now = now_ms();
            let mut list = n["values"].as_array().cloned().unwrap_or_default();
            // One value for each day is enough.
            if list.last().is_some_and(|l| l[0].as_i64().unwrap_or(0) / DAY == now / DAY && list.len() > 1) { list.pop(); }
            list.push(json!([now, value]));
            let from = list.len().saturating_sub(400); n["values"] = json!(list[from..]);
            Ok(true)
        })
    }
}

fn project_of(site: &Value, host: &str) -> String {
    if let Some(p) = site["project"].as_str().filter(|p| !p.trim().is_empty()) { return p.to_owned(); }
    if host.contains('.') && host.parse::<IpAddr>().is_err() { domain_of(host) } else { "Everything else".into() }
}
/// "2027-03-14" or a full time, in milliseconds.
fn when(text: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(text).ok().map(|t| t.timestamp_millis())
        .or_else(|| chrono::NaiveDate::parse_from_str(text.get(..10)?, "%Y-%m-%d").ok()?.and_hms_opt(12, 0, 0).map(|t| t.and_utc().timestamp_millis()))
}
/// Free and whole space of a disk, in bytes.
fn free_space(folder: &str) -> Option<(f64, f64)> {
    let out = std::process::Command::new("df").args(["-k", "-P", folder]).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let parts: Vec<&str> = text.lines().nth(1)?.split_whitespace().collect();
    Some((parts.get(3)?.parse::<f64>().ok()? * 1024.0, parts.get(1)?.parse::<f64>().ok()? * 1024.0))
}

/// The end date and the status of a domain, from its registry. RDAP first. Some countries only answer the older WHOIS.
async fn registry(domain: &str) -> Option<(Option<i64>, Vec<String>)> {
    let http = reqwest::Client::builder().timeout(std::time::Duration::from_secs(15)).redirect(reqwest::redirect::Policy::limited(5)).user_agent("cState-Monitor").build().ok()?;
    if let Ok(answer) = http.get(format!("https://rdap.org/domain/{domain}")).header("Accept", "application/rdap+json").send().await && answer.status().is_success()
        && let Some(v) = answer.text().await.ok().and_then(|t| serde_json::from_str::<Value>(&t).ok()) {
        let ends = v["events"].as_array().into_iter().flatten().find(|e| e["eventAction"] == "expiration").and_then(|e| when(e["eventDate"].as_str()?));
        return Some((ends, v["status"].as_array().into_iter().flatten().filter_map(|s| s.as_str().map(str::to_owned)).collect()));
    }
    let first = whois("whois.iana.org", domain.rsplit('.').next()?).await?;
    let server = first.lines().find_map(|l| l.strip_prefix("whois:").map(|s| s.trim().to_owned())).filter(|s| !s.is_empty())?;
    parse_whois(&whois(&server, domain).await?)
}
fn parse_whois(text: &str) -> Option<(Option<i64>, Vec<String>)> {
    let mut ends = None;
    let mut status = vec![];
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else { continue };
        let (key, value) = (key.trim().to_lowercase(), value.trim());
        if ends.is_none() && (key.contains("expir") || key == "paid-till" || key == "renewal date") { ends = when(value).or_else(|| chrono::NaiveDate::parse_from_str(value.split_whitespace().next()?, "%d.%m.%Y").ok()?.and_hms_opt(12, 0, 0).map(|t| t.and_utc().timestamp_millis())); }
        if key.contains("status") { status.push(value.split_whitespace().next().unwrap_or("").to_owned()); }
    }
    (ends.is_some() || !status.is_empty()).then_some((ends, status))
}
async fn whois(server: &str, question: &str) -> Option<String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let mut stream = tokio::net::TcpStream::connect((server, 43)).await.ok()?;
        stream.write_all(format!("{question}\r\n").as_bytes()).await.ok()?;
        let mut out = vec![];
        stream.take(200_000).read_to_end(&mut out).await.ok()?;
        Some(String::from_utf8_lossy(&out).into_owned())
    }).await.ok()?
}
