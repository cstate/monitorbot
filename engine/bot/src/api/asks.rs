use std::collections::HashMap;

use crate::{
    api::{
        access::{allowed, capabilities, service_access},
        store::StateStore,
    },
    prelude::*,
};

const LIMIT: usize = 500;
fn fits(value: &V, max: usize) -> bool {
    value.is_str() && value.len() <= max
}
/// `value ? new Date(value).toISOString() : null`
fn moment(value: &V) -> V {
    if value.truthy() { iso(value.num()).into() } else { V::Null }
}
fn public_ask(ask: &V) -> V {
    let (field, time) = (|name: &str| ask.get(name), |name: &str| moment(&ask.get(name)));
    obj! {
        "id": field("id"), "title": field("title"), "detail": field("detail").or_null(), "agent": field("agent").or_null(), "device": field("device").or_null(), "kind": field("kind"),
        "state": field("state"), "createdAt": time("createdAt"), "expiresAt": time("expiresAt"), "answeredAt": time("answeredAt"), "answeredBy": field("answeredBy").or_null(), "note": field("note").or_null()
    }
}

/// An agent asks; a responder answers. Asks live in the same private state file as pages and records.
pub struct Asks {
    store: Rc<StateStore>,
    notify: Option<Notify>,
    /// Called after each change of an ask. The service that created an ask can act on the answer.
    pub on_change: RefCell<Option<Rc<dyn Fn(&V)>>>,
    /// The scope that an answer needs, or null.
    pub requires: RefCell<Option<Rc<dyn Fn(&V) -> V>>>,
    /// The held requests of each ask.
    waiters: RefCell<HashMap<String, Rc<tokio::sync::Notify>>>,
    stopping: Flag,
}
impl Asks {
    pub fn new(store: Rc<StateStore>, notify: Option<Notify>) -> Rc<Asks> {
        store.data().or_set("asks", V::arr);
        store.data().or_set("audit", V::arr);
        Rc::new(Asks { store, notify, on_change: RefCell::default(), requires: RefCell::default(), waiters: RefCell::default(), stopping: Flag::default() })
    }
    pub fn data(&self) -> V {
        self.store.get("asks")
    }
    async fn change<T>(&self, action: impl FnOnce() -> Result<T>) -> Result<T> {
        self.store
            .exclusive(async {
                let (previous, audit) = (self.data().deep(), self.store.get("audit"));
                action().and_then(|result| self.store.save().map(|()| result)).inspect_err(|_| {
                    self.store.set("asks", previous);
                    self.store.set("audit", audit);
                })
            })
            .await
    }
    fn audit(&self, principal: &V, action: &str, subject: &V, extra: Option<V>) {
        let log = self.store.get("audit").spread();
        log.push(obj! { "at": now_iso(), "principal": principal.get("id").or("local-service"), "action": action, "subject": subject, ..extra });
        self.store.set("audit", log.slice(-2000, None));
    }
    /// Cloud events are best-effort and never fail the ask change that caused them.
    fn emit(&self, event: &str, ask: &V) {
        if let Some(notify) = &self.notify {
            notify(event, ask, &V::Undefined);
        }
    }
    fn changed(&self, ask: &V) {
        let follow = self.on_change.borrow().clone();
        if let Some(follow) = follow.filter(|_| ask.truthy()) {
            follow(ask);
        }
    }
    pub fn wake(&self, id: &V) -> V {
        if let Some(held) = self.waiters.borrow().get(&id.text()) {
            held.notify_waiters();
        }
        V::Undefined
    }
    /// Who has to approve a pending ask: null (anyone who may answer), "respond" (a person with that permission) or "admin".
    /// Only the service that made the ask sets this (see security/responses.rs). It is worked out at each call, so a new setting counts at once.
    fn needed(&self, ask: &V) -> V {
        let requires = self.requires.borrow().clone();
        match requires {
            Some(requires) if ask.get("kind") == "approval" && ask.get("state") == "pending" => requires(ask).or_null(),
            _ => V::Null,
        }
    }
    fn may_approve(&self, ask: &V, principal: &V) -> bool {
        if !principal.is_object() {
            return true;
        }
        let (need, held) = (self.needed(ask), capabilities(principal));
        match need.s() {
            "admin" => held.includes("admin"),
            "respond" => held.includes("respond") || held.includes("admin"),
            _ => allowed(principal, "respond"),
        }
    }
    fn public(&self, ask: &V, principal: &V) -> V {
        obj! { ..public_ask(ask), "requires": self.needed(ask), "canApprove": ask.get("state") == "pending" && self.may_approve(ask, principal) }
    }
    /// The service that made these asks does not need an answer any more.
    pub async fn withdraw(&self, ids: &V) -> Result<V> {
        let due = || self.data().filter(|ask| ids.includes(ask.get("id")) && ask.get("state") == "pending");
        if due().is_empty() {
            return Ok(V::Undefined);
        }
        self.change(|| {
            due().list().iter().for_each(|ask| ask.set("state", "expired"));
            Ok(())
        })
        .await?;
        ids.list().iter().for_each(|id| drop(self.wake(id)));
        Ok(V::Undefined)
    }
    /// Responders and above see every ask. An agent sees only the asks it created.
    fn visible(&self, principal: &V) -> Result<impl Fn(&V) -> bool + use<>> {
        let all = !principal.is_object() || allowed(principal, "respond");
        if !all {
            service_access(principal, "agent")?;
        }
        let id = principal.get("id");
        Ok(move |ask: &V| all || ask.get("createdBy") == id)
    }
    fn find(&self, id: &V, principal: &V) -> Result<V> {
        let ask = self.data().find(|ask| ask.get("id") == *id);
        need!(ask.truthy() && self.visible(principal)?(&ask), "Ask not found.", 404);
        Ok(ask)
    }
    pub async fn expire(&self) -> Result<V> {
        let due = || self.data().filter(|ask| ask.get("state") == "pending" && ask.get("expiresAt").num() <= js::now());
        if due().is_empty() {
            return Ok(V::Undefined);
        }
        let ids = self
            .change(|| {
                Ok(due().map(|ask| {
                    ask.set("state", "expired");
                    ask.get("id")
                }))
            })
            .await?;
        for id in ids.list() {
            self.wake(&id);
            self.changed(&self.data().find(|ask| ask.get("id") == id));
        }
        Ok(V::Undefined)
    }
    pub async fn tick(&self) -> Result<()> {
        self.expire().await.map(drop)
    }
    pub async fn create(&self, input: &V, principal: &V) -> Result<V> {
        service_access(principal, "agent")?;
        let (title, detail, agent, device) = (input.get("title"), input.get("detail"), input.get("agent"), input.get("device"));
        need!(fits(&title, 200) && !text::trim(title.s()).is_empty(), "Ask needs a title (up to 200 characters).");
        need!(detail.is_nullish() || fits(&detail, 4000), "Ask detail is too long (up to 4000 characters).");
        need!(agent.is_nullish() || fits(&agent, 100), "Agent name is too long.");
        need!(device.is_nullish() || fits(&device, 255), "Device name is too long.");
        let kind = input.get("kind").nullish("approval");
        need!(kind == "approval" || kind == "question", "Ask kind is approval or question.");
        let expires_in = input.get("expiresIn").nullish(3600);
        need!(expires_in.is_integer() && (1.0..=86400.0).contains(&expires_in.num()), "expiresIn is 1 to 86400 seconds.");
        self.expire().await?;
        let ask = self
            .change(|| {
                let (now, asks) = (js::now(), self.data());
                let ask = obj! {
                    "id": crypto::uuid(), "title": text::trim(title.s()), "detail": detail.or(V::Null), "agent": agent.or(V::Null), "device": device.or(V::Null), "kind": kind, "state": "pending",
                    "createdAt": now, "expiresAt": now + expires_in.num() * 1000.0, "answeredAt": V::Null, "answeredBy": V::Null, "note": V::Null, "createdBy": principal.get("id").or("local-service")
                };
                asks.push(&ask);
                // Keep the newest asks. Closed asks leave first; a pending ask leaves only when nothing else can.
                while asks.len() > LIMIT {
                    asks.splice(asks.find_index(|ask| ask.get("state") != "pending").unwrap_or(0), 1, Vec::new());
                }
                self.audit(principal, "ask.created", &ask.get("id"), None);
                Ok(ask)
            })
            .await?;
        self.emit("ask.created", &ask);
        Ok(self.public(&ask, principal))
    }
    /// Keys: `{state='pending'}`
    pub async fn list(&self, input: &V, principal: &V) -> Result<V> {
        let state = if input.get("state").is_undefined() { "pending".into() } else { input.get("state") };
        need!(state == "pending" || state == "all", "state is pending or all.");
        let visible = self.visible(principal)?;
        self.expire().await?;
        let asks = self.data().filter(|ask| visible(ask) && (state == "all" || ask.get("state") == "pending"));
        Ok(asks.list().iter().rev().map(|ask| self.public(ask, principal)).collect())
    }
    /// With `wait` (seconds), the caller is held until the ask leaves pending, the wait ends or the caller disconnects.
    pub async fn get(&self, id: &V, principal: &V, wait: f64, signal: Option<&Signal>) -> Result<V> {
        need!(wait.is_finite() && (0.0..=55.0).contains(&wait), "wait is 0 to 55 seconds.");
        self.find(id, principal)?;
        self.expire().await?;
        let ask = self.find(id, principal)?;
        if wait > 0.0 && ask.get("state") == "pending" && !signal.is_some_and(Signal::aborted) && !self.stopping.get() {
            self.hold(&id.text(), (wait * 1000.0).min(ask.get("expiresAt").num() - js::now()), signal).await;
        }
        self.expire().await?;
        Ok(self.public(&self.find(id, principal)?, principal))
    }
    async fn hold(&self, id: &str, ms: f64, signal: Option<&Signal>) {
        let held = self.waiters.borrow_mut().entry(id.into()).or_default().clone();
        // Also when the server drops this request in the middle of the wait. The map holds one share, `held` the other.
        let _gone = OnDrop(|| {
            let mut waiters = self.waiters.borrow_mut();
            if waiters.get(id).is_some_and(|held| Rc::strong_count(held) <= 2) {
                waiters.remove(id);
            }
        });
        let left = async {
            match signal {
                Some(signal) => signal.wait().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = held.notified() => {}
            () = left => {}
            () = js::sleep(ms) => {}
        }
    }
    pub async fn answer(&self, id: &V, input: &V, principal: &V) -> Result<V> {
        service_access(principal, "respond")?;
        let (decision, note) = (input.get("decision"), input.get("note"));
        need!(decision == "approve" || decision == "deny", "decision is approve or deny.");
        need!(note.is_nullish() || fits(&note, 1000), "Note is too long (up to 1000 characters).");
        self.expire().await?;
        let ask = self
            .change(|| {
                let ask = self.find(id, principal)?;
                need!(ask.get("state") == "pending", format!("Ask is already {}.", ask.get("state")), 409);
                // Anyone who may answer can say no.
                need!(
                    decision == "deny" || self.may_approve(&ask, principal),
                    if self.needed(&ask) == "admin" { "An admin approves this. You can still deny it." } else { "This token cannot approve security steps. Sign in as a person who can respond." },
                    403,
                    "approval_not_allowed"
                );
                ask.assign(&obj! {
                    "state": if decision == "approve" { "approved" } else { "denied" }, "answeredAt": js::now(),
                    "answeredBy": principal.get("name").or(principal.get("id")).or("local-service"), "note": note.or(V::Null)
                });
                self.audit(principal, "ask.answered", &ask.get("id"), Some(obj! { "decision": &decision }));
                Ok(ask)
            })
            .await?;
        self.wake(id);
        self.emit("ask.answered", &ask);
        self.changed(&ask);
        Ok(self.public(&ask, principal))
    }
    /// Shutdown releases every held request.
    pub fn stop(&self) {
        self.stopping.set(true);
        self.waiters.borrow().values().for_each(|held| held.notify_waiters());
    }
}
