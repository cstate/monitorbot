use std::collections::{HashMap, VecDeque};

use crate::{
    api::{
        access::{allowed, service_access},
        events::EventDispatcher,
        store::StateStore,
    },
    prelude::*,
    response::delivery::CloudSend,
};

/// From quiet to loud. cState Cloud and the apps use the same names.
pub const ALERT_LEVELS: [&str; 5] = ["quiet", "normal", "time-sensitive", "critical", "alarm"];
const LIMIT: usize = 500;
const KEY_LIFE: f64 = 24.0 * 3_600_000.0;
/// The place of a level between quiet and loud: -1 when it is not known.
fn rank(level: &V) -> isize {
    ALERT_LEVELS.iter().position(|known| *level == *known).map_or(-1, |at| at as isize)
}
/// `value ? new Date(value).toISOString() : null`
fn moment(value: &V) -> V {
    if value.truthy() { iso(value.num()).into() } else { V::Null }
}
fn missing(value: &V) -> bool {
    value.is_nullish() || value.as_str() == Some("")
}
fn filled(value: &V, max: usize) -> bool {
    value.as_str().is_some_and(|text| !text::trim(text).is_empty() && text::len(text) <= max)
}
fn link(value: &V) -> bool {
    url::Url::parse(value.s()).is_ok_and(|url| matches!(url.scheme(), "http" | "https"))
}
fn public_alert(alert: &V) -> V {
    let (field, time) = (|name: &str| alert.get(name), |name: &str| moment(&alert.get(name)));
    obj! {
        "id": field("id"), "title": field("title"), "message": field("message"), "level": field("level"), "url": field("url"), "key": field("key"),
        "source": field("source"), "to": field("to"), "retry": field("retry"), "state": field("state"), "count": field("count"), "createdAt": time("createdAt"), "updatedAt": time("updatedAt"), "expiresAt": time("expiresAt"),
        "acknowledgedAt": time("acknowledgedAt"), "acknowledgedBy": field("acknowledgedBy"), "resolvedAt": time("resolvedAt")
    }
}

/// Reads the body of POST /v1/alerts. cState Cloud accepts the same fields with the same limits.
pub fn parse_alert(input: &V) -> Result<V> {
    let field = |name: &str| input.get(name);
    let (title, message, url, key, source) = (field("title"), field("message"), field("url"), field("key"), field("source"));
    need!(filled(&title, 200), "title is required (up to 200 characters).");
    need!(missing(&message) || message.is_str() && message.len() <= 2000, "message is up to 2000 characters.");
    let level = field("level").nullish("normal");
    need!(rank(&level) >= 0, format!("level is one of {}.", ALERT_LEVELS.join(", ")));
    need!(missing(&url) || filled(&url, 1000) && link(&url), "url is an http or https address (up to 1000 characters).");
    need!(missing(&key) || filled(&key, 200), "key is up to 200 characters.");
    need!(missing(&source) || filled(&source, 100), "source is up to 100 characters.");
    let to = match field("to") {
        to if missing(&to) => V::arr(),
        V::Arr(list) => V::Arr(list),
        one => arr![one],
    };
    need!(to.len() <= 50 && to.every(|email| filled(email, 254) && re!(r"^[^\s@]+@[^\s@]+$").test(email.s())), "to is a list of up to 50 email addresses.");
    let given = |name: &str| if missing(&field(name)) { V::Null } else { field(name) };
    let (retry, expire) = (given("retry"), given("expire"));
    let whole = |value: &V, from: f64, to: f64| value.is_integer() && (from..=to).contains(&value.num());
    need!(retry.is_null() || rank(&level) >= 2, "retry needs the level time-sensitive, critical or alarm.");
    need!(retry.is_null() || whole(&retry, 30.0, 3600.0), "retry is 30 to 3600 seconds.");
    need!(expire.is_null() || !retry.is_null(), "expire needs retry.");
    need!(expire.is_null() || whole(&expire, 60.0, 10800.0), "expire is 60 to 10800 seconds.");
    Ok(obj! {
        "title": text::trim(title.s()), "message": V::from(text::trim(message.s())).or(V::Null), "level": level, "url": given("url"), "key": given("key"),
        "source": if missing(&source) { V::Null } else { text::trim(source.s()).into() }, "to": to.map(|email| text::trim(email.s()).to_lowercase().into()).unique(),
        "retry": &retry, "expire": if retry.is_null() { V::Null } else { expire.nullish(3600) }
    })
}

/// `notify(event, alert, notify)`
pub type AlertNotify = Rc<dyn Fn(&str, &V, bool)>;

/// A script, a server or an agent sends an alert; the people get it in their cState inbox. Nobody has to answer it.
pub struct Alerts {
    store: Rc<StateStore>,
    push: bool,
    notify: Option<AlertNotify>,
}
impl Alerts {
    pub fn new(store: Rc<StateStore>, push: bool, notify: Option<AlertNotify>) -> Rc<Alerts> {
        store.data().or_set("alerts", V::arr);
        store.data().or_set("audit", V::arr);
        Rc::new(Alerts { store, push, notify })
    }
    pub fn data(&self) -> V {
        self.store.get("alerts")
    }
    async fn change<T>(&self, action: impl FnOnce() -> Result<T>) -> Result<T> {
        self.store
            .exclusive(async {
                let (previous, audit) = (self.data().deep(), self.store.get("audit"));
                action().and_then(|result| self.store.save().map(|()| result)).inspect_err(|_| {
                    self.store.set("alerts", previous);
                    self.store.set("audit", audit);
                })
            })
            .await
    }
    fn audit(&self, principal: &V, action: &str, subject: &V) {
        let log = self.store.get("audit").spread();
        log.push(obj! { "at": now_iso(), "principal": principal.get("id").or("local-service"), "action": action, "subject": subject });
        self.store.set("audit", log.slice(-2000, None));
    }
    /// Delivery never fails the change that caused it.
    fn emit(&self, event: &str, alert: &V, notify: bool) {
        if let Some(send) = &self.notify {
            send(event, &alert.deep(), notify);
        }
    }
    /// Responders and above see every alert. An agent sees only the alerts it sent.
    fn visible(&self, principal: &V) -> Result<impl Fn(&V) -> bool + use<>> {
        let all = !principal.is_object() || allowed(principal, "respond");
        if !all {
            service_access(principal, "agent")?;
        }
        let id = principal.get("id");
        Ok(move |alert: &V| all || alert.get("createdBy") == id)
    }
    fn find(&self, id: &V, principal: &V) -> Result<V> {
        let alert = self.data().find(|alert| alert.get("id") == *id);
        need!(alert.truthy() && self.visible(principal)?(&alert), "Alert not found.", 404);
        Ok(alert)
    }
    /// The unresolved alert that a key stands for. Each sender has its own keys. A key without a post for 24 hours is free again.
    fn current(&self, key: &V, principal: &V) -> Option<V> {
        let (by, now) = (principal.get("id").or("local-service"), js::now());
        self.data().list().into_iter().rfind(|alert| alert.get("key") == *key && alert.get("createdBy") == by && alert.get("state") != "resolved" && now - alert.get("updatedAt").num() < KEY_LIFE)
    }
    pub async fn send(&self, input: &V, principal: &V) -> Result<V> {
        service_access(principal, "agent")?;
        let fields = parse_alert(input)?;
        let (expire, level) = (fields.delete("expire"), fields.get("level"));
        let (alert, created, notify) = self
            .change(|| {
                let now = js::now();
                let expires = || if expire.is_null() { V::Null } else { V::from(now + expire.num() * 1000.0) };
                let known = Some(fields.get("key")).filter(V::truthy).and_then(|key| self.current(&key, principal));
                if let Some(known) = known {
                    // The same key is the same problem: the text changes, and people are told again only when it got louder.
                    let louder = rank(&level) > rank(&known.get("level"));
                    let (source, count) = (fields.get("source").or(known.get("source")), known.get("count").num() + 1.0);
                    known.assign(&fields.without(&["retry"]));
                    known.assign(&obj! { "source": source, "updatedAt": now, "count": count });
                    if louder {
                        known.assign(&obj! { "state": "open", "acknowledgedAt": V::Null, "acknowledgedBy": V::Null, "retry": fields.get("retry"), "expiresAt": expires() });
                    }
                    return Ok((known, false, louder));
                }
                let alert = obj! {
                    "id": crypto::uuid(), ..&fields, "source": fields.get("source").or(principal.get("name")).or(principal.get("id")).or("cState Monitor"), "state": "open",
                    "count": 1, "createdAt": now, "updatedAt": now, "expiresAt": expires(), "acknowledgedAt": V::Null, "acknowledgedBy": V::Null, "resolvedAt": V::Null, "createdBy": principal.get("id").or("local-service")
                };
                let alerts = self.data();
                alerts.push(&alert);
                // Keep the newest alerts. Resolved alerts leave first.
                while alerts.len() > LIMIT {
                    alerts.splice(alerts.find_index(|alert| alert.get("state") == "resolved").unwrap_or(0), 1, Vec::new());
                }
                self.audit(principal, "alert.created", &alert.get("id"));
                Ok((alert, true, true))
            })
            .await?;
        self.emit("alert.created", &alert, notify);
        Ok(obj! { "alert": public_alert(&alert), "created": created, "push": self.push })
    }
    /// Keys: `{ state = 'open' }`
    pub fn list(&self, input: &V, principal: &V) -> Result<V> {
        let state = if input.get("state").is_undefined() { "open".into() } else { input.get("state") };
        need!(state == "open" || state == "all", "state is open or all.");
        // An acknowledged alert is still a problem, so it stays in the open list until it is resolved.
        let visible = self.visible(principal)?;
        Ok(self.data().list().iter().rev().filter(|alert| visible(alert) && (state == "all" || alert.get("state") != "resolved")).map(public_alert).collect())
    }
    pub fn get(&self, id: &V, principal: &V) -> Result<V> {
        Ok(public_alert(&self.find(id, principal)?))
    }
    /// Stops the repeats. Only cState Cloud (an admin token) can name the person who did it in the app.
    pub async fn acknowledge(&self, id: &V, input: &V, principal: &V) -> Result<V> {
        service_access(principal, "respond")?;
        let named = input.get("by");
        let by = if filled(&named, 200) && allowed(principal, "admin") { text::trim(named.s()).into() } else { principal.get("name").or(principal.get("id")).or("local-service") };
        if self.find(id, principal)?.get("state") != "open" {
            return self.get(id, principal);
        }
        self.settle(id, principal, "alert.acknowledged", || obj! { "state": "acknowledged", "acknowledgedAt": js::now(), "acknowledgedBy": by }).await
    }
    /// The problem is over. The sender can say so, and so can every person who may respond.
    pub async fn resolve(&self, id: &V, principal: &V) -> Result<V> {
        if self.find(id, principal)?.get("state") == "resolved" {
            return self.get(id, principal);
        }
        self.settle(id, principal, "alert.resolved", || obj! { "state": "resolved", "resolvedAt": js::now() }).await
    }
    async fn settle(&self, id: &V, principal: &V, event: &str, changes: impl FnOnce() -> V) -> Result<V> {
        let alert = self
            .change(|| {
                let alert = self.find(id, principal)?;
                alert.assign(&changes());
                self.audit(principal, event, id);
                Ok(alert)
            })
            .await?;
        self.emit(event, &alert, true);
        Ok(public_alert(&alert))
    }
    pub async fn resolve_key(&self, key: &V, principal: &V) -> Result<V> {
        service_access(principal, "agent")?;
        need!(filled(key, 200), "key is required (up to 200 characters).");
        match self.current(key, principal) {
            Some(known) => self.resolve(&known.get("id"), principal).await,
            None => Ok(V::Null),
        }
    }
}

/// Alerts reach the apps through cState Cloud, and chat channels and signed webhooks through the outbox.
/// An alert for named people goes only to them, and a quiet alert only to the inbox.
pub fn alert_notifier(send: Option<CloudSend>, events: Rc<EventDispatcher>, store: Rc<StateStore>) -> AlertNotify {
    // One alert's changes go out in order, so a slow "created" never lands after its "resolved".
    let chains: Rc<RefCell<HashMap<String, VecDeque<V>>>> = Rc::default();
    Rc::new(move |event, alert, notify| {
        let field = |name: &str| alert.get(name);
        let (id, message, by) = (field("id"), field("message"), (event == "alert.acknowledged").then(|| obj! { "by": field("acknowledgedBy") }));
        let given = |name: &str| field(name).truthy().then(|| obj! { [name]: field(name) });
        if let Some(send) = &send {
            let payload = obj! {
                "event": event, "id": format!("{id}:{}", field("count")), "alertId": &id, "title": field("title"), "detail": message.or(""), "level": field("level"), "source": field("source"),
                ..given("url"), ..given("key"), ..(field("retry").truthy() && field("expiresAt").truthy()).then(|| obj! { "retry": field("retry"), "expiresAt": moment(&field("expiresAt")) }),
                ..(event == "alert.created").then(|| obj! { "notify": notify }), ..by.clone(), "target": "all", "user_emails": field("to")
            };
            let id = id.text();
            let waiting = chains.borrow().contains_key(&id);
            chains.borrow_mut().entry(id.clone()).or_default().push_back(payload);
            if !waiting {
                let (chains, send) = (chains.clone(), send.clone());
                spawn(async move {
                    let _done = OnDrop(|| drop(chains.borrow_mut().remove(&id)));
                    loop {
                        let next = chains.borrow_mut().get_mut(&id).and_then(VecDeque::pop_front);
                        let Some(payload) = next else { return };
                        send(payload).await;
                    }
                });
            }
        }
        if events.dry_run || !notify || !field("to").is_empty() || field("level") == "quiet" {
            return;
        }
        let data = obj! {
            "id": id, "title": field("title"), "level": field("level"), "source": field("source"), "state": field("state"), ..given("message"), ..given("url"), ..given("key"), ..by
        };
        let (events, store, event) = (events.clone(), store.clone(), event.to_string());
        spawn(async move {
            let queued = store.exclusive(async {
                events.enqueue(&event, &data).await?;
                store.save()
            });
            if let Err(error) = queued.await {
                log_error!("The {event} alert was not queued: {error}");
            }
        });
    })
}
