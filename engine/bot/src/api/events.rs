use std::rc::Weak;

use futures_util::{StreamExt, stream::FuturesUnordered};

use crate::{
    api::store::StateStore,
    fetch,
    integrations::{chat_alerts::*, chat_events::*},
    prelude::*,
    response::{
        delivery::{CloudEvents, send_x},
        subscribers::Subscribers,
    },
};

/// A channel that a person added in an app. It brings its own way to the network, its own secrets, and it wants to know how a delivery went.
pub struct Target {
    pub entry: V,
    pub fetch: Option<Fetch>,
    pub env: Option<Env>,
    /// `settled({ ok, detail })`
    pub settled: Option<Rc<dyn Fn(bool, &str)>>,
}

pub fn sign(secret: &str, timestamp: &str, id: &str, body: &[u8]) -> String {
    format!("sha256={}", crypto::hmac_sha256_hex(secret, &[format!("{timestamp}.{id}.").as_bytes(), body]))
}
/// One signed POST, as every generic webhook gets it.
/// `item` has `id`, `type` and `data`. `timeout` in milliseconds; Node uses 5000 when it is not given.
pub async fn signed_request(fetch: &Fetch, target: &V, item: &V, timeout: f64) -> Result<Response> {
    let id = item.get("id").text();
    let body = obj! { "id": item.get("id"), "type": item.get("type"), "data": item.get("data") }.json();
    let timestamp = js::json::number((js::now() / 1000.0).floor());
    let signature = sign(target.get("secret").s(), &timestamp, &id, body.as_bytes());
    let init = Init::post(body).header("Content-Type", "application/json").header("X-CState-Delivery", id).header("X-CState-Timestamp", timestamp).header("X-CState-Signature", signature);
    fetch(target.get("url").text(), init.redirect(Redirect::Error).timeout(timeout)).await
}

const MAX_QUEUED: usize = 1000;
/// Events that a signed webhook gets only when its settings name them. A receiver without a list keeps the others.
fn must_be_named(kind: &str) -> bool {
    re!(r"^(security|ask|page|device|alert)\.").test(kind)
}
fn log_id(value: &V) -> String {
    text::cut(&re!(r"[^\w-]", "g").swap(value.text_or_nullish(), ""), 80).into()
}

pub struct EventDispatcher {
    me: Weak<EventDispatcher>,
    store: Rc<StateStore>,
    pub dry_run: bool,
    pub running: Flag,
    targets: Vec<Rc<Target>>,
    managed: RefCell<Vec<Rc<Target>>>,
    /// The id of a target with the events that it wants.
    selected: RefCell<Vec<(V, V)>>,
    /// Targets whose oldest events were dropped since the last delivery that worked.
    overflowed: RefCell<Vec<V>>,
    subscribers: Rc<Subscribers>,
    context: V,
    cloud: CloudEvents,
}
impl EventDispatcher {
    pub fn new(store: Rc<StateStore>, targets: V, dry_run: bool, subscribers: Rc<Subscribers>, site_url: V, dashboard_url: V, cloud: CloudEvents) -> Result<Rc<EventDispatcher>> {
        let (targets, env) = (if targets.is_undefined() { V::arr() } else { targets }, env::process());
        if targets.some(V::is_nullish) {
            let kind = if targets.find(V::is_nullish).is_null() { "null" } else { "undefined" };
            return Err(Error::named("TypeError", format!("Cannot read properties of {kind} (reading 'id')")));
        }
        if !targets.is_arr() || targets.map(|target| target.get("id")).unique().len() != targets.len() {
            throw!("Outbound hooks need unique ids.");
        }
        // A broken chat setting turns that target off with a log line; it never stops MonitorBot or its checks.
        let usable = targets.filter(|target| {
            let problem = if is_chat(target) { target_problem(target, &env) } else { None };
            if let Some(problem) = &problem {
                log_error!("{} alerts for \"{}\" are off: {problem}.", provider_name(target), log_id(&target.get("id")));
            }
            problem.is_none()
        });
        let selected = RefCell::default();
        for target in usable.list() {
            let (id, kind, events) = (target.get("id"), target.get("kind"), target.get("events"));
            if is_chat(&target) {
                select(&selected, &id, &events.or_else(default_groups))?;
                let severity = target.get("severity");
                if severity.truthy() && !SEVERITIES.contains(&severity.s()) {
                    log_error!("Alerts for \"{}\" have an unknown severity: {}. They use {DEFAULT_SEVERITY}.", log_id(&id), log_id(&severity));
                }
                continue;
            }
            if !re!("^[a-z0-9-]{1,80}$").test(id.text()) {
                throw!("Outbound hooks need a valid id.");
            }
            if kind == "x" {
                let named = re!("^[A-Z_][A-Z0-9_]*$").test(target.get("tokenEnv").text_or_empty());
                if named && events.is_str() && !events.is_empty() {
                    return Err(Error::named("TypeError", "target.events.some is not a function"));
                }
                if !named || !events.is_arr() || events.is_empty() || events.some(|event| *event != "record.published") {
                    throw!("X targets need a tokenEnv and explicit record.published event selection.");
                }
                select(&selected, &id, &events)?;
                continue;
            }
            let url = url::Url::parse(&target.get("url").text()).map_err(|_| invalid_url())?;
            let private = !url.username().is_empty() || [url.password(), url.fragment()].into_iter().flatten().any(|part| !part.is_empty());
            let secret = target.get("secret");
            if url.scheme() != "https" || private || kind.truthy() && kind != "webhook" || !secret.is_str() || secret.len() < 32 {
                throw!("Outbound hooks require an HTTPS URL without credentials and a secret of at least 32 characters.");
            }
            if events.truthy() {
                select(&selected, &id, &events)?;
            }
        }
        let targets = usable.list().into_iter().map(|entry| Rc::new(Target { entry, fetch: None, env: None, settled: None })).collect();
        Ok(Rc::new_cyclic(|me| EventDispatcher {
            me: me.clone(),
            store,
            dry_run,
            running: Flag::default(),
            targets,
            managed: RefCell::default(),
            selected,
            overflowed: RefCell::default(),
            subscribers,
            context: obj! { "siteURL": site_url, "dashboardURL": dashboard_url },
            cloud,
        }))
    }
    /// `events.targets`: the usable targets of the server settings.
    pub fn targets(&self) -> V {
        self.targets.iter().map(|target| target.entry.clone()).collect()
    }
    /// Channels that people add in the apps (api/connectors.rs). They change while MonitorBot runs.
    pub fn set_managed(&self, targets: Vec<Target>) -> Result<()> {
        for target in self.managed.take() {
            let id = target.entry.get("id");
            self.selected.borrow_mut().retain(|(known, _)| *known != id);
        }
        let managed: Vec<_> = targets.into_iter().filter(|target| !self.targets.iter().any(|other| other.entry.get("id") == target.entry.get("id"))).map(Rc::new).collect();
        self.managed.replace(managed.clone());
        managed.iter().try_for_each(|target| select(&self.selected, &target.entry.get("id"), &target.entry.get("events")))
    }
    fn all(&self) -> Vec<Rc<Target>> {
        self.targets.iter().chain(self.managed.borrow().iter()).cloned().collect()
    }
    fn wants(&self, target: &V, kind: &str, data: &V) -> bool {
        let id = target.get("id");
        let events = self.selected.borrow().iter().find(|(known, _)| *known == id).map(|(_, events)| events.clone());
        if is_chat(target) {
            let severity = target.get("severity");
            let lowest = if SEVERITIES.contains(&severity.s()) { severity.s() } else { DEFAULT_SEVERITY };
            return events.is_some_and(|events| chat_wants(&events, kind, data, lowest)) && describe_event(kind, data).truthy();
        }
        events.map_or_else(|| !must_be_named(kind), |events| events.includes(kind))
    }
    pub async fn enqueue(&self, kind: &str, data: &V) -> Result<()> {
        if self.dry_run {
            return Ok(());
        }
        self.subscribers.enqueue_event(kind, data)?;
        (self.cloud)(kind, data);
        for target in self.all().iter().filter(|target| self.wants(&target.entry, kind, data)) {
            self.store.get("events").push(obj! { "id": crypto::uuid(), "type": kind, "data": data, "target": target.entry.get("id"), "attempts": 0, "nextAttempt": 0, "at": js::now() });
        }
        self.trim();
        Ok(())
    }
    /// A full outbox makes room by dropping the oldest event of the target with the longest backlog,
    /// which is the receiver that is failing. Other targets keep their events.
    fn trim(&self) {
        let events = self.store.get("events");
        while events.len() > MAX_QUEUED {
            let mut backlog: Vec<(V, usize)> = Vec::new();
            for event in events.list() {
                let target = event.get("target");
                match backlog.iter_mut().find(|(known, _)| *known == target) {
                    Some((_, count)) => *count += 1,
                    None => backlog.push((target, 1)),
                }
            }
            let Some((target, _)) = backlog.into_iter().reduce(|longest, entry| if entry.1 > longest.1 { entry } else { longest }) else { return };
            events.splice(events.find_index(|event| event.get("target") == target).unwrap_or(0), 1, Vec::new());
            if self.overflowed.borrow().contains(&target) {
                continue;
            }
            log_error!("The outbound queue is full ({MAX_QUEUED} events). The oldest events for \"{}\" are being dropped. Check that receiver.", log_id(&target));
            self.overflowed.borrow_mut().push(target);
        }
    }
    pub async fn flush(&self) -> Result<()> {
        if self.running.get() || self.dry_run {
            return Ok(());
        }
        let _running = self.running.hold();
        // Bound each batch so shutdown cannot wait behind the entire outbox.
        // Chat alerts keep their order: one message a second for each channel (the limit of Slack and Google Chat),
        // and a waiting retry holds the later alerts for the same channel.
        let (now, targets) = (js::now(), self.all());
        let (mut held, mut batch): (Vec<V>, Vec<(Rc<Target>, Vec<V>)>) = Default::default();
        let mut size = 0;
        for event in self.store.get("events").list() {
            if size >= 8 {
                break;
            }
            let (id, waits) = (event.get("target"), event.get("nextAttempt").num() > now);
            let Some(target) = targets.iter().find(|target| target.entry.get("id") == id) else { continue };
            if is_chat(&target.entry) {
                if held.contains(&id) {
                    continue;
                }
                held.push(id);
                if waits {
                    continue;
                }
            } else if waits || event.get("attempts").num() >= 5.0 {
                continue;
            }
            match batch.iter_mut().find(|(known, _)| Rc::ptr_eq(known, target)) {
                Some((_, items)) => items.push(event),
                None => batch.push((target.clone(), vec![event])),
            }
            size += 1;
        }
        let Some(me) = self.me.upgrade() else { return Ok(()) };
        // Targets do not wait for each other: a receiver that hangs delays only itself.
        let mut work: FuturesUnordered<_> = batch
            .into_iter()
            .map(|(target, items)| {
                let me = me.clone();
                async move {
                    for item in items {
                        me.deliver(&target, &item).await?;
                    }
                    Ok::<(), Error>(())
                }
            })
            .collect();
        while let Some(done) = work.next().await {
            if done.is_err() {
                // The answer does not wait for the other targets, and they still finish.
                spawn(async move { while work.next().await.is_some() {} });
                return done;
            }
        }
        Ok(())
    }
    /// Sends one event. The error is what went wrong; destination details and credentials never enter logs.
    async fn attempt(&self, target: &Target, item: &V) -> Result<()> {
        let (entry, data) = (&target.entry, item.get("data"));
        let (fetch, env) = (target.fetch.clone().unwrap_or_else(fetch::net), target.env.clone().unwrap_or_else(env::process));
        if is_chat(entry) {
            let message = chat_message(entry, item.get("type").s(), &data, &obj! { "at": item.get("at"), ..&self.context });
            return if message.truthy() { send_chat_message(entry, &message, &fetch, &env).await } else { Ok(()) };
        }
        if entry.get("kind") == "x" {
            let event = obj! { "id": item.get("id"), "type": item.get("type"), "data": &data, "title": data.get("title") };
            return send_x(entry, &event, &fetch::net(), &env::process()).await;
        }
        let response = signed_request(&fetch, entry, item, 5000.0).await?;
        if response.ok() { Ok(()) } else { Err(chat_delivery_error(&format!("HTTP {}", response.status), false, None)) }
    }
    async fn deliver(&self, target: &Target, item: &V) -> Result<()> {
        let (entry, chat, dropped) = (&target.entry, is_chat(&target.entry), Cell::new(false));
        let failure = self.attempt(target, item).await.err();
        let known = failure.as_ref().filter(|error| error.is("ChatDeliveryError"));
        let permanent = known.is_some_and(|error| error.get("permanent").truthy());
        self.store
            .exclusive(async {
                let remove = || {
                    let id = item.get("id");
                    self.store.set("events", self.store.get("events").filter(|event| event.get("id") != id));
                };
                if failure.is_none() {
                    remove();
                    let id = entry.get("id");
                    self.overflowed.borrow_mut().retain(|known| *known != id);
                } else {
                    let attempts = item.bump("attempts", 1.0);
                    // Drop a dead chat alert: it must not hold the later alerts or fill the queue.
                    // A webhook that a person added in an app has no operator who reads the queue, so its last failure drops the event too.
                    if chat && (permanent || attempts >= CHAT_MAX_ATTEMPTS) || entry.get("managed").truthy() && !chat && attempts >= 5.0 {
                        dropped.set(true);
                        remove();
                    } else {
                        let asked = if chat { known.map_or(0.0, |error| error.get("retryAfter").num_or(0.0)) } else { 0.0 };
                        item.set("nextAttempt", js::now() + (1000.0 * 2_f64.powf(attempts)).min(3_600_000.0).max(asked));
                    }
                }
                if let Some(settled) = &target.settled {
                    settled(failure.is_none(), known.map_or("network error", |error| &error.message));
                }
                self.store.save()
            })
            .await?;
        if !chat || failure.is_none() {
            return Ok(());
        }
        let detail = known.map_or("internal error", |error| &error.message);
        let (kind, name) = (item.get("type"), format!("{} alert to \"{}\"", provider_name(entry), entry.get("id")));
        // A log can have more readers than the channel, so the text of an ask or a finding stays out of it.
        let what = if re!(r"^(ask|security|page|alert)\.").test(kind.s()) {
            kind.text()
        } else {
            let headline = describe_event(kind.s(), &item.get("data")).get("headline").or(&kind).text();
            re!(r"[\r\n]+", "g").swap(text::cut(&headline, 120), " ")
        };
        if !dropped.get() {
            let seconds = text::round((item.get("nextAttempt").num() - js::now()) / 1000.0);
            log_error!("{name} failed ({detail}); retry {} of {CHAT_MAX_ATTEMPTS} in {} s: {what}", js::json::number(item.get("attempts").num() + 1.0), js::json::number(seconds));
        } else if permanent {
            log_error!("{name} was dropped ({detail}). Check {}: {what}", provider_fix(entry));
        } else {
            log_error!("{name} was dropped after {CHAT_MAX_ATTEMPTS} attempts ({detail}): {what}");
        }
        Ok(())
    }
}
fn select(selected: &RefCell<Vec<(V, V)>>, id: &V, list: &V) -> Result<()> {
    let (events, unknown) = expand_events(list)?;
    if !unknown.is_empty() {
        log_error!("Alerts for \"{}\" name unknown events: {}. The other events still work.", log_id(id), unknown.map(|name| log_id(name).into()).join(", "));
    }
    let mut selected = selected.borrow_mut();
    selected.retain(|(known, _)| known != id);
    selected.push((id.clone(), events));
    Ok(())
}
