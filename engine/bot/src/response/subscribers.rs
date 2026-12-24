use std::{
    cmp::Ordering,
    collections::{HashMap, HashSet},
};

use super::delivery::Deliver;
use crate::{api::store::StateStore, integrations::chat_alerts::CHAT_KINDS, prelude::*};

const DAY: f64 = 86_400_000.0;
const MAX_MESSAGES: usize = 10000;
const MAX_ATTEMPTS: f64 = 5.0;
const KEEP_FAILED: f64 = 7.0 * DAY;
const WARN_EVERY: f64 = 60000.0;
const PARALLEL_SENDS: usize = 5;
const MAX_SUBSCRIBERS: usize = 10000;
/// An address that is not confirmed is forgotten after two days; its link works for one day.
const KEEP_PENDING: f64 = 2.0 * DAY;
const MAX_LINKS_PER_DAY: usize = 3;
const GROUPS: [&str; 2] = ["incident", "maintenance"];
const SUBSCRIPTION_RECORD_TYPES: [&str; 8] = ["experiment", "release-note", "changelog", "roadmap", "eval-report", "agent-run", "decision", "research-note"];

fn unconfirmed(entry: &V) -> bool {
    entry.get("channel") == "email" && entry.get("status") == "pending" && entry.get("importedAt").falsy()
}
fn is_failed(message: &V) -> bool {
    message.get("attempts").num() >= MAX_ATTEMPTS
}
/// Messages stored before `failedAt` existed failed at their last retry time.
fn failed_at(message: &V) -> f64 {
    message.get("failedAt").nullish(message.get("nextAttempt")).nullish(0).num()
}
fn expired_failed(message: &V) -> bool {
    is_failed(message) && js::now() - failed_at(message) > KEEP_FAILED
}
fn order(a: f64, b: f64) -> Ordering {
    a.partial_cmp(&b).unwrap_or(Ordering::Equal)
}
fn is_email(value: &V) -> bool {
    re!(r"^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$").test(value.text())
}
fn is_email_text(value: &V) -> bool {
    value.is_str() && value.len() <= 254 && is_email(value)
}
fn accepted() -> V {
    obj! { "accepted": true, "message": "Check your inbox to continue." }
}
fn public_entry(entry: &V) -> V {
    obj! { "id": entry.get("id"), "channel": entry.get("channel"), "status": entry.get("status"), "preferences": entry.get("preferences") }
}

pub fn preferences(input: &V) -> Result<V> {
    need!(input.is_undefined() || input.is_obj(), "Invalid subscription preferences.");
    let list = |key: &str, all: &[&str], allowed: Option<&[&str]>, name: &str, max: usize| {
        let value = input.get(key).nullish_else(|| all.iter().copied().collect());
        need!(value.is_arr() && value.len() <= max && value.every(|v| v.is_str() && (1..=200).contains(&v.len()) && allowed.is_none_or(|allowed| allowed.contains(&v.s()))), format!("Invalid {name}."));
        Ok(value.unique())
    };
    Ok(obj! {
        "components": list("components", &[], None, "components", 100)?,
        "events": list("events", &GROUPS, Some(&GROUPS), "events", 2)?,
        "recordTypes": list("recordTypes", &[], Some(&SUBSCRIPTION_RECORD_TYPES), "record types", 8)?
    })
}
pub fn parse_csv(csv: &str, required_headers: &[&str]) -> Result<V> {
    need!(text::len(csv) <= 5 * 1024 * 1024, "Supply a CSV file up to 5 MiB.");
    let end = |field: &mut String| {
        let field = std::mem::take(field);
        field.strip_suffix('\r').map(String::from).unwrap_or(field)
    };
    let (mut rows, mut row, mut field, mut quoted) = (Vec::new(), Vec::new(), String::new(), false);
    let mut chars = csv.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                field.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            ',' if !quoted => row.push(std::mem::take(&mut field)),
            '\n' if !quoted => {
                row.push(end(&mut field));
                rows.push(std::mem::take(&mut row));
            }
            c => field.push(c),
        }
    }
    need!(!quoted, "Unterminated CSV quote.");
    if !field.is_empty() || !row.is_empty() {
        row.push(end(&mut field));
        rows.push(row);
    }
    let mut rows = rows.into_iter();
    let headers: Vec<String> = rows.next().unwrap_or_default().iter().map(|name| text::trim(name.strip_prefix('\u{feff}').unwrap_or(name)).to_string()).collect();
    need!(!headers.is_empty() && required_headers.iter().all(|wanted| headers.iter().any(|name| name == wanted)), format!("CSV must include {} columns.", required_headers.join(", ")));
    Ok(rows.filter(|row| row.iter().any(|field| !field.is_empty())).map(|row| V::from_entries(headers.iter().enumerate().map(|(at, name)| (name, v(row.get(at).map_or("", String::as_str)))))).collect())
}
pub fn parse_subscriber_csv(csv: &V) -> Result<V> {
    let Some(csv) = csv.as_str() else { return Err(Error::api(400, "Supply a CSV file up to 5 MiB.")) };
    parse_csv(csv, &["email"])
}

pub struct Subscribers {
    store: Rc<StateStore>,
    pub config: V,
    deliver: Deliver,
    dry_run: bool,
    pub running: Flag,
    pub stopping: Flag,
    targets: V,
    batch: usize,
    /// Failed and queued messages that made room since the last warning.
    dropped: Cell<(usize, usize)>,
    last_warning: Cell<f64>,
}
impl Subscribers {
    pub fn new(store: Rc<StateStore>, config: V, deliver: Deliver, dry_run: bool) -> Result<Rc<Subscribers>> {
        let data = store.data();
        data.or_set("subscribers", V::obj);
        data.or_set("subscriberTokens", V::obj);
        data.or_set("subscriberMessages", V::arr);
        let batch = v(config.get("batch").num().floor()).or(10).num().clamp(1.0, 100.0) as usize;
        if config.get("enabled").truthy() {
            let url = site_url(&config)?;
            need!(["http", "https"].contains(&url.scheme()) && url.username().is_empty() && url.password().unwrap_or_default().is_empty(), "Subscriptions need a public siteURL.");
        }
        let targets = config.get("targets").or_else(V::arr);
        Ok(Rc::new(Subscribers { store, config, deliver, dry_run, running: Flag::default(), stopping: Flag::default(), targets, batch, dropped: Cell::default(), last_warning: Cell::new(f64::NEG_INFINITY) }))
    }
    pub fn capabilities(&self) -> V {
        let on = |key: &str| self.config.get(key).truthy();
        obj! { "enabled": on("enabled"), "email": on("email"), "push": on("vapidPublicKey"), "vapidPublicKey": self.config.get("vapidPublicKey").or(V::Null),
        "recordTypes": SUBSCRIPTION_RECORD_TYPES.into_iter().collect::<V>(), "dryRun": self.dry_run }
    }
    pub fn assert_enabled(&self) -> Result<()> {
        need!(self.config.get("enabled").truthy(), "Subscriptions are not enabled.", 404);
        Ok(())
    }
    async fn change<T>(&self, action: impl FnOnce() -> Result<T>) -> Result<T> {
        self.store
            .exclusive(async {
                let before = self.store.data();
                // An action changes the fields of an entry or replaces it, so a copy of each entry is enough to go back.
                self.store.set_data(obj! {
                    ..&before, "subscribers": V::from_entries(before.get("subscribers").entries().into_iter().map(|(key, entry)| (key, entry.spread()))),
                    "subscriberTokens": before.get("subscriberTokens").spread(), "subscriberMessages": before.get("subscriberMessages").map(V::spread)
                });
                let done = action().and_then(|done| self.store.save().map(|()| done));
                if done.is_err() {
                    self.store.set_data(before);
                }
                done
            })
            .await
    }
    /// One new link for each entry, next to its four newest ones. The stored links are read once for all entries,
    /// because a notice for 10,000 people would otherwise read them 10,000 times. Replaces the list, never changes it in place.
    fn tokens(&self, entries: &[V], purpose: &str) -> HashMap<String, String> {
        let now = js::now();
        let mut own: HashMap<String, Vec<(Rc<str>, f64)>> = entries.iter().map(|entry| (entry.get("id").text(), Vec::new())).collect();
        let live: Vec<_> = self.store.get("subscriberTokens").entries().into_iter().filter(|(_, token)| token.get("expires").num() > now).collect();
        for (key, token) in &live {
            if let Some(rows) = own.get_mut(&token.get("subscriberId").text()) {
                rows.push((key.clone(), token.get("expires").num()));
            }
        }
        let mut drop = HashSet::new();
        for mut rows in own.into_values().filter(|rows| rows.len() > 4) {
            rows.sort_by(|a, b| order(b.1, a.1));
            drop.extend(rows.into_iter().skip(4).map(|(key, _)| key));
        }
        let kept = V::from_entries(live.into_iter().filter(|(key, _)| !drop.contains(key)));
        let mut out = HashMap::new();
        for entry in entries {
            let token = crypto::random_base64url(32);
            kept.set(crypto::sha256_hex(&token), obj! { "subscriberId": entry.get("id"), "purpose": purpose, "expires": now + if purpose == "confirm" { DAY } else { 30.0 * DAY } });
            out.insert(entry.get("id").text(), token);
        }
        self.store.set("subscriberTokens", kept);
        out
    }
    fn token(&self, entry: &V, purpose: &str) -> String {
        self.tokens(std::slice::from_ref(entry), purpose).into_values().next().unwrap_or_default()
    }
    fn link(&self, token: &str) -> Result<String> {
        let mut url = site_url(&self.config)?;
        url.set_fragment(Some(&format!("cstate-subscription={token}")));
        Ok(url.into())
    }
    /// Failed messages (all retries used) are kept for 7 days, then removed.
    fn expire_failed(&self) {
        let messages = self.store.get("subscriberMessages");
        if messages.some(expired_failed) {
            self.store.set("subscriberMessages", messages.filter(|message| !expired_failed(message)));
        }
    }
    /// Makes room for `count` more messages. Failed messages go first, oldest first. Then queued ones, oldest
    /// first, unless `evict_queued` is false. Answers false, and changes nothing, when that is not enough.
    fn make_room(&self, count: usize, evict_queued: bool) -> bool {
        let messages = self.store.get("subscriberMessages").list();
        let Some(over) = (messages.len() + count).checked_sub(MAX_MESSAGES).filter(|over| *over > 0) else { return true };
        let (mut failed, mut queued): (Vec<_>, Vec<_>) = messages.iter().enumerate().map(|(at, message)| (at, failed_at(message))).partition(|(at, _)| is_failed(&messages[*at]));
        failed.sort_by(|a, b| order(a.1, b.1));
        if !evict_queued {
            queued.clear();
        }
        if failed.len() + queued.len() < over {
            return false;
        }
        let of_failed = over.min(failed.len());
        let drop: HashSet<usize> = failed.into_iter().chain(queued).take(over).map(|(at, _)| at).collect();
        self.store.set("subscriberMessages", messages.into_iter().enumerate().filter(|(at, _)| !drop.contains(at)).map(|(_, message)| message).collect::<V>());
        let (failed, queued) = self.dropped.get();
        let (failed, queued) = (failed + of_failed, queued + over - of_failed);
        self.dropped.set((failed, queued));
        if js::now() - self.last_warning.get() >= WARN_EVERY {
            self.last_warning.set(js::now());
            log_warn!("The subscriber delivery queue is full ({MAX_MESSAGES} messages). Dropped {failed} failed and {queued} queued messages to make room. Check email and push delivery.");
            self.dropped.set((0, 0));
        }
        true
    }
    fn message(&self, entry: &V, kind: &str, title: V, body: &str, event: V, token: Option<&String>) -> Result<V> {
        let id = crypto::uuid();
        let link = token.map(|token| self.link(token)).transpose()?;
        Ok(obj! {
            "id": id, "subscriberId": entry.get("id"), "type": kind, "title": title, "body": body, "event": event, ..link.map(|link| obj! { "manageURL": link }),
            "createdAt": js::now(), "attempts": 0, "nextAttempt": 0, "status": "queued"
        })
    }
    fn queue(&self, messages: Vec<V>) {
        self.store.set("subscriberMessages", self.store.get("subscriberMessages").concat(&messages.into()));
    }
    fn forget(&self, entries: &[V]) {
        if entries.is_empty() {
            return;
        }
        let ids: HashSet<String> = entries.iter().map(|entry| entry.get("id").text()).collect();
        let stays = |of: &V| !ids.contains(&of.get("subscriberId").text());
        for id in &ids {
            self.store.get("subscribers").delete(id);
        }
        self.store.set("subscriberTokens", V::from_entries(self.store.get("subscriberTokens").entries().into_iter().filter(|(_, token)| stays(token))));
        self.store.set("subscriberMessages", self.store.get("subscriberMessages").filter(stays));
    }
    fn expired_pending(&self) -> Vec<V> {
        let age = |entry: &V| js::now() - entry.get("lastRequested").nullish(entry.get("createdAt")).nullish(0).num();
        self.store.get("subscribers").values().into_iter().filter(|entry| unconfirmed(entry) && age(entry) > KEEP_PENDING).collect()
    }
    /// Addresses that nobody confirmed must not keep others out. The oldest ones make room.
    fn assert_room(&self, count: usize) -> Result<()> {
        self.forget(&self.expired_pending());
        let all = self.store.get("subscribers").values();
        let Some(over) = (all.len() + count).checked_sub(MAX_SUBSCRIBERS).filter(|over| *over > 0) else { return Ok(()) };
        let at = |entry: &V| entry.get("lastRequested").nullish(entry.get("createdAt")).num();
        let mut oldest: Vec<V> = all.into_iter().filter(unconfirmed).collect();
        oldest.sort_by(|a, b| order(at(a), at(b)));
        oldest.truncate(over);
        need!(oldest.len() == over, "Subscriber capacity reached.", 503);
        self.forget(&oldest);
        Ok(())
    }
    pub async fn signup(&self, input: &V) -> Result<V> {
        self.assert_enabled()?;
        need!(self.config.get("email").truthy(), "Email subscriptions are not configured.", 503);
        need!(is_email_text(&input.get("email")), "Enter a valid email address.");
        let (email, selected) = (text::trim(input.get("email").s()).to_lowercase(), preferences(&input.get("preferences"))?);
        self.change(|| {
            let (all, now) = (self.store.get("subscribers"), js::now());
            let mut entry = V::from(all.values()).find(|s| s.get("channel") == "email" && s.get("email") == email);
            if entry.truthy() && now - entry.get("lastRequested").nullish(f64::NEG_INFINITY).num() < 60000.0 {
                return Ok(accepted());
            }
            // Anybody can type any address, so one address gets a few messages a day at most. The answer stays the same.
            let links = entry.get("links").or_else(V::arr).filter(|at| now - at.num() < DAY);
            if links.len() >= MAX_LINKS_PER_DAY {
                return Ok(accepted());
            }
            if entry.falsy() {
                self.assert_room(1)?;
                entry = obj! { "id": crypto::uuid(), "channel": "email", "email": email, "status": "pending", "preferences": selected, "createdAt": now };
                self.store.get("subscribers").set(entry.get("id").text(), entry.clone());
            }
            links.push(now);
            entry.set("lastRequested", now);
            entry.set("links", links);
            // A public request cannot replace a confirmed person's preferences or undo suppression.
            if entry.get("status") == "suppressed" {
                return Ok(accepted());
            }
            let confirm = entry.get("status") != "active";
            let purpose = if confirm { "confirm" } else { "manage" };
            let token = self.token(&entry, purpose);
            // A signup may drop failed messages but never queued notices; with only queued ones left it is refused.
            self.expire_failed();
            need!(self.make_room(1, false), "Subscriber delivery queue is full.", 503);
            let (title, body) = if confirm {
                ("Confirm your status updates", "Confirm your subscription using the link below.")
            } else {
                ("Manage your status updates", "Review your preferences or unsubscribe using the link below.")
            };
            self.queue(vec![self.message(&entry, &format!("subscription.{purpose}"), v(title), body, V::Undefined, Some(&token))?]);
            Ok(accepted())
        })
        .await
    }
    /// The stored link and the person it belongs to.
    fn authorize(&self, token: &V) -> Result<(V, V)> {
        const INVALID: &str = "This subscription link is invalid or expired.";
        need!(token.is_str() && re!(r"^[\w-]{43}$").test(token.s()), INVALID, 401);
        let auth = self.store.get("subscriberTokens").get(&crypto::sha256_hex(token.s()));
        let entry = self.store.get("subscribers").by(&auth.get("subscriberId"));
        need!(auth.truthy() && auth.get("expires").num() > js::now() && entry.truthy(), INVALID, 401);
        Ok((auth, entry))
    }
    pub async fn manage(&self, input: &V) -> Result<V> {
        self.assert_enabled()?;
        let action = input.get("action");
        need!(["get", "confirm", "update", "unsubscribe"].contains(&action.s()), "Choose a subscription action.");
        self.change(|| {
            let (auth, entry) = self.authorize(&input.get("token"))?;
            let (purpose, id) = (auth.get("purpose"), entry.get("id"));
            if action == "get" {
                return Ok(obj! { "subscriber": public_entry(&entry), "confirmationRequired": purpose == "confirm" });
            }
            if action == "confirm" {
                need!(purpose == "confirm" && entry.get("status") != "suppressed", "This link cannot confirm a subscription.", 409);
                entry.set("status", "active");
                entry.set("confirmedAt", js::now());
            } else if action == "update" {
                need!(purpose == "manage" && entry.get("status") == "active", "Confirm the subscription first.", 409);
                entry.set("preferences", preferences(&input.get("preferences"))?);
            } else {
                entry.set("status", "unsubscribed");
                entry.set("unsubscribedAt", js::now());
                self.store.set("subscriberMessages", self.store.get("subscriberMessages").filter(|m| m.get("subscriberId") != id));
            }
            let tokens = self.store.get("subscriberTokens");
            if action == "unsubscribe" {
                self.store.set("subscriberTokens", V::from_entries(tokens.entries().into_iter().filter(|(_, token)| token.get("subscriberId") != id)));
            } else {
                tokens.delete(&crypto::sha256_hex(input.get("token").s()));
            }
            let next = (entry.get("status") == "active").then(|| obj! { "token": self.token(&entry, "manage") });
            Ok(obj! { "subscriber": public_entry(&entry), ..next })
        })
        .await
    }
    pub async fn push(&self, input: &V) -> Result<V> {
        self.assert_enabled()?;
        need!(self.config.get("vapidPublicKey").truthy(), "Browser push is not configured.", 503);
        let (sub, keys) = (input.get("subscription"), input.dig("subscription.keys"));
        let url = url::Url::parse(&sub.get("endpoint").text()).ok();
        let hosts = self.config.get("pushHosts").or_else(|| ["fcm.googleapis.com", "updates.push.services.mozilla.com", "push.apple.com", "notify.windows.com"].into_iter().collect());
        let known = |url: &url::Url| {
            let host = url.host_str().unwrap_or_default();
            url.scheme() == "https" && url.username().is_empty() && url.password().unwrap_or_default().is_empty() && hosts.some(|h| host == h.text() || host.ends_with(&format!(".{}", h.text())))
        };
        let Some(endpoint) = url.filter(known).map(String::from) else { return Err(Error::api(400, "Unsupported browser push endpoint.")) };
        need!(keys.truthy() && re!(r"^[\w-]{80,100}$").test(keys.get("p256dh").text()) && re!(r"^[\w-]{20,30}$").test(keys.get("auth").text()), "Invalid browser push keys.");
        let selected = preferences(&input.get("preferences"))?;
        self.change(|| {
            let mut entry = V::from(self.store.get("subscribers").values()).find(|s| s.get("channel") == "web-push" && s.dig("subscription.endpoint") == endpoint);
            if entry.falsy() {
                self.assert_room(1)?;
                entry = obj! { "id": crypto::uuid(), "channel": "web-push", "createdAt": js::now() };
            }
            entry.assign(&obj! {
                "subscription": obj! { "endpoint": endpoint, "keys": obj! { "p256dh": keys.get("p256dh"), "auth": keys.get("auth") } }, "status": "active", "preferences": selected, "confirmedAt": js::now()
            });
            self.store.get("subscribers").set(entry.get("id").text(), entry.clone());
            Ok(obj! { "subscriber": public_entry(&entry), "token": self.token(&entry, "manage") })
        })
        .await
    }
    /// Never fails for a full queue: a publication must go out even when notices cannot all be queued.
    pub fn enqueue_event(&self, kind: &str, data: &V) -> Result<()> {
        if self.config.get("enabled").falsy() || self.dry_run {
            return Ok(());
        }
        let entries: Vec<V> = self.store.get("subscribers").values().into_iter().filter(|entry| matches(entry, kind, data)).take(MAX_MESSAGES).collect();
        self.expire_failed();
        self.make_room(entries.len(), true);
        if entries.is_empty() {
            return Ok(());
        }
        let tokens = self.tokens(&entries.iter().filter(|entry| entry.get("channel") == "email").cloned().collect::<Vec<_>>(), "manage");
        let state = if data.get("state") != "completed" { data.get("state").text() } else if data.get("recordType") == "incident" && data.get("kind") != "maintenance" { "Resolved".into() } else { "Completed".into() };
        let body = format!("{}\n{state}\n{}", data.get("title").text(), data.get("summary").or("").text());
        let made: Result<Vec<V>> = entries.iter().map(|entry| self.message(entry, kind, data.get("title"), text::trim(&body), data.clone(), tokens.get(&entry.get("id").text()))).collect();
        self.queue(made?);
        Ok(())
    }
    /// Keys: `{ q = '', status }`
    pub fn list(&self, input: &V) -> V {
        let (q, status) = (if input.get("q").is_undefined() { String::new() } else { input.get("q").text().to_lowercase() }, input.get("status"));
        self.store.get("subscribers").values().into_iter().filter(|s| (status.falsy() || s.get("status") == status) && destination(s).or(s.get("id")).text().to_lowercase().contains(&q)).collect()
    }
    pub fn export_csv(&self) -> V {
        let cell = |value: V| format!("\"{}\"", value.text_or_nullish().replace('"', "\"\""));
        let mut lines = vec!["email,status,components,events,recordTypes".to_string()];
        for s in self.list(&V::obj()).list().iter().filter(|s| s.get("channel") == "email") {
            let chosen = |key: &str| v(s.get("preferences").get(key).json());
            lines.push([s.get("email"), s.get("status"), chosen("components"), chosen("events"), chosen("recordTypes")].map(cell).join(","));
        }
        v(lines.join("\r\n") + "\r\n")
    }
    pub async fn import(&self, input: &V) -> Result<V> {
        self.assert_enabled()?;
        let rows = if input.get("csv").is_undefined() { input.get("subscribers") } else { parse_subscriber_csv(&input.get("csv"))? };
        need!(rows.is_arr() && rows.len() <= 10000, "Supply up to 10000 subscribers.");
        let mut normalized = Vec::new();
        for row in rows.list() {
            let email = super::schedule::read(&row, "email")?;
            need!(is_email_text(&email), "Each imported subscriber needs a valid email.");
            let parse = |key: &str| match row.get(key) {
                value if value.falsy() => Ok(V::Undefined),
                value if value.is_arr() => Ok(value),
                value => V::parse(&value.text()).map_err(|_| Error::new("Invalid imported preferences.").status(400)),
            };
            let status = if ["unsubscribed", "suppressed"].contains(&row.get("status").s()) { row.get("status") } else { v("pending") };
            let chosen = if row.get("preferences").truthy() { row.get("preferences") } else { obj! { "components": parse("components")?, "events": parse("events")?, "recordTypes": parse("recordTypes")? } };
            normalized.push(obj! { "email": text::trim(email.s()).to_lowercase(), "preferences": preferences(&chosen)?, "status": status });
        }
        self.change(|| {
            let mut known: HashSet<String> = self.store.get("subscribers").values().iter().filter_map(|entry| entry.get("email").as_str().map(String::from)).collect();
            let rows: Vec<&V> = normalized.iter().filter(|row| known.insert(row.get("email").text())).collect();
            if !rows.is_empty() {
                self.assert_room(rows.len())?;
            }
            for row in &rows {
                let id = crypto::uuid();
                self.store.get("subscribers").set(&id, obj! { "id": &id, "channel": "email", ..*row, "createdAt": js::now(), "importedAt": js::now() });
            }
            Ok(obj! { "added": rows.len(), "skipped": normalized.len() - rows.len(), "sent": 0 })
        })
        .await
    }
    pub async fn managed(&self, input: &V) -> Result<V> {
        self.assert_enabled()?;
        let (channel, email) = (input.get("channel"), input.get("email"));
        need!(["email", "sms", "webhook"].contains(&channel.s()) || CHAT_KINDS.contains(&channel.s()), "Unsupported managed subscription channel.");
        need!(input.get("consent") == true, "Confirm consent before activating a managed subscription.");
        if channel == "email" {
            need!(is_email(&email) && email.len() <= 254, "Invalid email.");
        } else if channel == "sms" {
            need!(re!(r"^\+[1-9]\d{6,14}$").test(input.get("phone").text()), "Use an international phone number.");
        } else {
            need!(self.targets.some(|t| t.get("id") == input.get("targetId") && t.get("kind") == channel), "Choose a configured delivery target.");
        }
        self.change(|| {
            let (key, wanted) = match channel.s() {
                "email" if !email.is_str() => return Err(Error::named("TypeError", "input.email.toLowerCase is not a function")),
                "email" => ("email", v(email.s().to_lowercase())),
                "sms" => ("phone", input.get("phone")),
                _ => ("targetId", input.get("targetId")),
            };
            let exists = self.list(&V::obj()).some(|s| s.get("channel") == channel && destination(s) == wanted);
            need!(!exists, "Subscriber already exists; update its consent/preferences explicitly.", 409);
            self.assert_room(1)?;
            let id = crypto::uuid();
            let entry = obj! { "id": &id, "channel": &channel, "preferences": preferences(&input.get("preferences"))?, "status": "active", "createdAt": js::now(), "confirmedAt": js::now(), [key]: wanted };
            self.store.get("subscribers").set(&id, entry.clone());
            Ok(public_entry(&entry))
        })
        .await
    }
    pub async fn update(&self, id: &V, input: &V) -> Result<V> {
        self.change(|| {
            let (entry, status) = (self.store.get("subscribers").by(id), input.get("status"));
            need!(entry.truthy(), "Subscriber not found.", 404);
            if !status.is_undefined() {
                need!(["pending", "active", "unsubscribed", "suppressed"].contains(&status.s()), "Invalid subscriber status.");
                need!(status != "active" || input.get("consent") == true, "Confirm consent before activating an imported subscriber.");
                entry.set("status", status);
            }
            if input.get("preferences").truthy() {
                entry.set("preferences", preferences(&input.get("preferences"))?);
            }
            if entry.get("status") != "active" {
                self.store.set("subscriberMessages", self.store.get("subscriberMessages").filter(|m| m.get("subscriberId") != *id));
            }
            Ok(public_entry(&entry))
        })
        .await
    }
    pub async fn flush(&self) -> Result<()> {
        if self.running.get() || self.stopping.get() || self.config.get("enabled").falsy() {
            return Ok(());
        }
        let _running = self.running.hold();
        if self.store.get("subscriberMessages").some(expired_failed) {
            self.change(|| Ok(self.expire_failed())).await?;
        }
        if !self.expired_pending().is_empty() {
            self.change(|| Ok(self.forget(&self.expired_pending()))).await?;
        }
        // One message for each person in a batch, so nobody gets the end of an incident before its start.
        let (mut due, mut people) = (Vec::new(), HashSet::new());
        for message in self.store.get("subscriberMessages").list() {
            if due.len() >= self.batch {
                break;
            }
            if message.get("nextAttempt").num() > js::now() || is_failed(&message) || !people.insert(message.get("subscriberId").text()) {
                continue;
            }
            due.push(message.get("id"));
        }
        // A few go out at the same time and share one save. A hard stop can repeat only those few.
        for some in due.chunks(PARALLEL_SENDS) {
            if self.stopping.get() {
                break;
            }
            let results = futures_util::future::join_all(some.iter().map(|id| self.send(id))).await;
            self.change(|| Ok(some.iter().zip(&results).for_each(|(id, failure)| self.settle(id, failure.as_ref())))).await?;
        }
        Ok(())
    }
    /// The person and the error when a message did not go out. None when it is sent, or when nobody wants it any more.
    async fn send(&self, id: &V) -> Option<(V, Error)> {
        // A person can unsubscribe while the messages before this one go out.
        let message = self.store.get("subscriberMessages").find(|m| m.get("id") == *id);
        let entry = self.store.get("subscribers").by(&message.get("subscriberId"));
        if entry.falsy() || !message.get("type").s().starts_with("subscription.") && entry.get("status") != "active" || entry.get("status") == "suppressed" || self.dry_run {
            return None;
        }
        (self.deliver)(message, entry.clone()).await.err().map(|error| (entry, error))
    }
    fn settle(&self, id: &V, failure: Option<&(V, Error)>) {
        let messages = self.store.get("subscriberMessages");
        let current = messages.find(|m| m.get("id") == *id);
        if current.is_undefined() {
            return;
        }
        let Some((entry, error)) = failure else { return self.store.set("subscriberMessages", messages.filter(|m| m.get("id") != *id)) };
        let person = entry.get("id");
        if [404.0, 410.0].contains(&error.get("statusCode").as_num().unwrap_or_default()) && entry.get("channel") == "web-push" {
            let live = self.store.get("subscribers").by(&person);
            if live.truthy() {
                live.set("status", "suppressed");
            }
            return self.store.set("subscriberMessages", messages.filter(|m| m.get("subscriberId") != person));
        }
        let attempts = current.bump("attempts", 1.0);
        current.set("nextAttempt", js::now() + (1000.0 * attempts.exp2()).min(3_600_000.0));
        if is_failed(&current) {
            current.set("status", "failed");
            current.set("failedAt", js::now());
        } else {
            current.set("status", "queued");
        }
    }
}
fn site_url(config: &V) -> Result<url::Url> {
    url::Url::parse(&config.get("siteURL").text()).map_err(|_| Error::named("TypeError", "Invalid URL").code("ERR_INVALID_URL"))
}
fn destination(entry: &V) -> V {
    entry.get("email").or(entry.get("phone")).or(entry.get("targetId"))
}
fn matches(entry: &V, kind: &str, data: &V) -> bool {
    if entry.get("status") != "active" || kind != "record.published" {
        return false;
    }
    let (chosen, record) = (entry.get("preferences"), data.get("recordType"));
    let wanted = match data.get("kind") == "maintenance" {
        true => chosen.get("events").includes("maintenance"),
        false if record == "incident" => chosen.get("events").includes("incident"),
        false => chosen.get("recordTypes").includes(record),
    };
    let (components, affected) = (chosen.get("components"), data.get("affected"));
    wanted && (components.is_empty() || affected.is_empty() || affected.some(|c| components.includes(c)))
}
