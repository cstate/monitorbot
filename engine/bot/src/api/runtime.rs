//! The monitors of this server: their definitions, their checks and their results.
use std::collections::HashMap;

use super::{events::EventDispatcher, store::StateStore};
use crate::{
    monitoring::{
        catalog::{GROUPS, validate_monitor},
        diagnostics::{preserve_redactions, redact_definition},
        env_names::assert_env_names,
        heartbeats::Heartbeats,
        metrics::MonitorMetrics,
    },
    monitors,
    prelude::*,
    response::oncall::OnCall,
    utils::incident_manager::IncidentManager,
};

/// A check whose result could not be published runs again after this time, also when its interval is longer.
const PUBLISH_RETRY: f64 = 5.0 * 60000.0;

/// What a webhook batch does around each check.
pub struct Lifecycle<'a> {
    pub before_start: Box<dyn Fn() -> LocalBoxFuture<'a, Result<()>> + 'a>,
    pub before_each: Box<dyn Fn(V) -> LocalBoxFuture<'a, Result<()>> + 'a>,
    pub after_each: Box<dyn Fn(V) -> LocalBoxFuture<'a, Result<()>> + 'a>,
}

pub struct MonitorRuntime {
    pub config: V,
    pub running: Flag,
    pub last_run: RefCell<V>,
    pub metrics: MonitorMetrics,
    pub heartbeats: Heartbeats,
    /// Set by the worker coordinator.
    pub validate_workers: RefCell<Option<Rc<dyn Fn(&V) -> Result<()>>>>,
    store: Rc<StateStore>,
    events: Rc<EventDispatcher>,
    oncall: Rc<OnCall>,
    check_env: V,
    monitors: RefCell<V>,
    last_checked: RefCell<HashMap<String, f64>>,
}
/// `monitor.type`, where the old name `port` is `tcp`.
fn type_of(monitor: &V) -> V {
    if monitor.get("type") == "port" { v("tcp") } else { monitor.get("type") }
}
fn is(id: &V) -> impl Fn(&V) -> bool + '_ {
    move |monitor| monitor.get("id") == *id
}
fn has_workers(site: &V) -> bool {
    let workers = site.get("workers");
    workers.is_arr() && !workers.is_empty()
}
/// The id of a monitor in the config file. One without an id gets its place in the list.
fn id_in_group(kind: &str, index: usize, site: &V) -> V {
    site.get("id").or_else(|| v(format!("{kind}-{}", index + 1)))
}
impl MonitorRuntime {
    pub fn new(config: V, store: Rc<StateStore>, events: Rc<EventDispatcher>, oncall: Rc<OnCall>, check_env: V) -> Result<Rc<MonitorRuntime>> {
        const UNIQUE: &str = "Monitor ids must be unique slugs.";
        let (monitors, data) = (V::arr(), store.data());
        let excluded = |id: &V| data.get("excludedMonitorIds").includes(id);
        let changed = |id: &V| data.get("monitorOverrides").get(&id.text());
        for (kind, group, key) in GROUPS {
            for (index, site) in config.get(group).get(key).list().iter().enumerate() {
                let id = id_in_group(kind, index, site);
                need!(id.as_str().is_some_and(|id| re!("^[a-z0-9][a-z0-9-]{0,79}$").test(id)) && !monitors.some(is(&id)), UNIQUE);
                if !excluded(&id) {
                    monitors.push(obj! { "id": &id, "type": kind, "site": obj! { ..site, "id": &id, ..&changed(&id) } });
                }
            }
        }
        for input in config.get("monitors").list().iter().chain(data.get("managedMonitors").list().iter()) {
            let site = validate_monitor(input)?;
            let id = site.get("id");
            need!(!monitors.some(is(&id)), UNIQUE);
            if !excluded(&id) {
                monitors.push(obj! { "id": &id, "type": site.get("type"), "site": obj! { ..&site, ..&changed(&id) } });
            }
        }
        Ok(Rc::new_cyclic(|own: &std::rc::Weak<MonitorRuntime>| {
            let own = own.clone();
            MonitorRuntime {
                config,
                running: Flag::default(),
                last_run: RefCell::new(V::Null),
                metrics: MonitorMetrics::new(store.clone(), Rc::new(move |id| own.upgrade().map_or(3_600_000.0, |own| own.max_gap(id)))),
                heartbeats: Heartbeats::new(store.clone()),
                validate_workers: RefCell::default(),
                store,
                events,
                oncall,
                check_env,
                monitors: RefCell::new(monitors),
                last_checked: RefCell::default(),
            }
        }))
    }
    /// `runtime.monitors`: a list of `{ id, type, site }`.
    pub fn monitors(&self) -> V {
        self.monitors.borrow().clone()
    }
    pub fn find(&self, id: &V) -> Result<V> {
        let monitor = self.monitors().find(is(id));
        need!(monitor.truthy(), "Monitor not found.", 404);
        Ok(monitor)
    }
    pub fn definition(&self, id: &V, include_secrets: bool) -> Result<V> {
        let monitor = self.find(id)?;
        let site = obj! { ..&monitor.get("site"), "id": id, "type": type_of(&monitor) };
        if include_secrets { Ok(site.deep()) } else { redact_definition(&site) }
    }
    pub fn export(&self, include_secrets: bool) -> Result<V> {
        let monitors = self.monitors().list().iter().map(|monitor| self.definition(&monitor.get("id"), include_secrets)).collect::<Result<Vec<V>>>()?;
        let archived = self.store.get("monitorArchives").values().into_iter().map(|monitor| {
            obj! { "id": monitor.get("id"), "name": monitor.get("site").get("name"), "type": monitor.get("type"), "archivedAt": monitor.get("archivedAt") }
        });
        Ok(obj! { "schemaVersion": 1, "monitors": V::from_list(monitors), "archived": archived.collect::<V>() })
    }
    /// Changes the definitions. When the change or its write fails, everything is as before.
    async fn registry_change(&self, action: impl FnOnce() -> Result<V>) -> Result<V> {
        self.store.exclusive(async {
            need!(!self.running.get(), "Wait for the current monitor run before editing or archiving a monitor.", 409);
            let (before, monitors) = (self.store.data(), self.monitors());
            let copy = |key: &str, empty: fn() -> V| before.get(key).or_else(empty).deep();
            self.store.set_data(obj! {
                ..&before, "managedMonitors": copy("managedMonitors", V::arr), "monitorOverrides": copy("monitorOverrides", V::obj),
                "monitorArchives": copy("monitorArchives", V::obj), "excludedMonitorIds": copy("excludedMonitorIds", V::arr), "paused": before.get("paused").spread()
            });
            self.monitors.replace(monitors.map(|monitor| obj! { ..monitor, "site": monitor.get("site").deep() }));
            action().and_then(|result| self.store.save().map(|()| result)).inspect_err(|_| {
                self.store.set_data(before.clone());
                self.monitors.replace(monitors.clone());
            })
        }).await
    }
    fn check_workers(&self, site: &V) -> Result<()> {
        let check = self.validate_workers.borrow().clone();
        check.map_or(Ok(()), |check| check(site))
    }
    /// Without a principal the caller is MonitorBot itself.
    fn assert_credentials(&self, site: &V, principal: &V) -> Result<()> {
        let stored = self.monitors().list().iter().cloned().chain(self.store.get("monitorArchives").values()).map(|monitor| arr![monitor.get("site"), monitor.get("site").get("url")]).collect::<V>();
        assert_env_names(site, &site.get("url"), principal, &stored, &self.check_env)
    }
    fn assert_no_prepared_worker_result(&self, id: &V) -> Result<()> {
        let prepared = self.store.get("workerState").get("jobs").values().iter().any(|job| job.get("monitorId") == *id && job.get("status") == "prepared");
        need!(!prepared, "Wait for the prepared worker result to finish publishing before editing or archiving this monitor.", 409);
        Ok(())
    }
    fn has_open_local_cycle(&self, monitor: &V) -> Result<bool> {
        let kind = match monitor.get("type").as_str().unwrap_or("") {
            "http" => "http-status",
            "api" => "api-response",
            "ssl" => "ssl-certificate",
            "dns" => "dns-resolution",
            "tcp" | "port" => "port-connectivity",
            "ping" => "ping",
            "udp" => "udp-response",
            _ => "undefined",
        };
        IncidentManager::new(&self.config, &self.store.directory)?.has_open_cycle(kind, &monitor.get("site"))
    }
    fn unpause(&self, id: &V) {
        self.store.set("paused", self.store.get("paused").filter(|value| value != id));
    }
    pub async fn update(&self, id: &V, changes: &V, principal: &V) -> Result<V> {
        need!(changes.is_obj(), "Supply monitor changes.");
        self.registry_change(|| {
            let monitor = self.find(id)?;
            let (site, kind) = (monitor.get("site"), type_of(&monitor));
            self.assert_no_prepared_worker_result(id)?;
            need!(changes.get("id").falsy() || changes.get("id") == *id, "Monitor id cannot change; clone it instead.");
            need!(changes.get("type").falsy() || changes.get("type") == kind, "Monitor type cannot change; clone it instead.");
            let next = validate_monitor(&obj! { ..&site, ..&preserve_redactions(changes, &site), "id": id, "type": kind })?;
            self.check_workers(&next)?;
            self.assert_credentials(&next, principal)?;
            if has_workers(&site) != has_workers(&next) {
                let (state, key) = (self.store.get("workerState"), id.text());
                let remote = state.get("monitors").get(&key);
                let record = remote.get("recordId");
                need!(
                    record.falsy() || self.store.get("records").get(&record.text()).get("state") != "active",
                    "Finish the current remote incident before switching between worker and local checks. Recover the monitor or resolve its incident, then retry.",
                    409
                );
                need!(!self.has_open_local_cycle(&monitor)?, "Recover the current local monitoring cycle before switching to workers, then retry.", 409);
                if remote.truthy() {
                    self.store.set("workerState", obj! { ..&state, "monitors": state.get("monitors").without(&[&key]) });
                }
            }
            monitor.set("site", &next);
            let managed = self.store.get("managedMonitors");
            match managed.list().iter().position(is(id)) {
                Some(at) => managed.set(at.to_string(), &next),
                None => self.store.get("monitorOverrides").set(id.text(), &next),
            }
            if !changes.get("enabled").is_undefined() {
                self.unpause(id);
                if next.get("enabled").falsy() {
                    self.store.get("paused").push(id);
                }
            }
            Ok(obj! { "monitor": self.definition(id, false)? })
        }).await
    }
    pub async fn clone_monitor(&self, id: &V, input: &V) -> Result<V> {
        let own = input.get("id");
        need!(own.truthy() && !self.monitors().some(is(&own)) && self.store.get("monitorArchives").get(&own.text()).falsy(), "Choose an unused clone id.");
        let site = self.definition(id, true)?;
        let name = input.get("name").or_else(|| v(format!("{} copy", site.get("name").text())));
        let clone = obj! { ..&site, "id": own, "name": name, "enabled": false };
        if site.get("type") == "heartbeat" {
            clone.set("secret", crypto::random_base64url(32));
        }
        self.add_monitors(&arr![clone], &V::Undefined).await
    }
    pub async fn archive(&self, id: &V) -> Result<V> {
        self.registry_change(|| {
            let monitor = self.find(id)?;
            self.assert_no_prepared_worker_result(id)?;
            self.store.get("monitorArchives").set(id.text(), obj! { ..&monitor, "archivedAt": now_iso() });
            self.store.set("excludedMonitorIds", self.store.get("excludedMonitorIds").concat(&arr![id]).unique());
            self.store.set("managedMonitors", self.store.get("managedMonitors").filter(|monitor| monitor.get("id") != *id));
            self.unpause(id);
            self.monitors.replace(self.monitors().filter(|monitor| monitor.get("id") != *id));
            Ok(obj! { "id": id, "archived": true, "historyRetained": true, "incidentsUnchanged": true })
        }).await
    }
    pub async fn restore(&self, id: &V) -> Result<V> {
        self.registry_change(|| {
            let archives = self.store.get("monitorArchives");
            let monitor = archives.get(&id.text());
            need!(monitor.truthy() && !self.monitors().some(is(id)), "Archived monitor not found.", 404);
            let site = validate_monitor(&obj! { ..&monitor.get("site"), "id": id, "type": type_of(&monitor), "enabled": false })?;
            self.store.set("excludedMonitorIds", self.store.get("excludedMonitorIds").filter(|value| value != id));
            self.store.get("monitorOverrides").set(id.text(), &site);
            // Persist a managed definition as well when the original came from an import.
            let configured = GROUPS.iter().any(|(kind, group, key)| self.config.get(group).get(key).list().iter().enumerate().any(|(index, site)| id_in_group(kind, index, site) == *id))
                || self.config.get("monitors").list().iter().any(is(id));
            if !configured {
                self.store.get("managedMonitors").push(&site);
            }
            self.monitors().push(obj! { "id": id, "type": site.get("type"), "site": &site });
            archives.delete(&id.text());
            let paused = self.store.get("paused");
            if !paused.includes(id) {
                paused.push(id);
            }
            Ok(obj! { "monitor": self.definition(id, false)?, "restored": true, "paused": true })
        }).await
    }
    pub async fn add_monitors(&self, inputs: &V, principal: &V) -> Result<V> {
        need!(inputs.is_arr() && !inputs.is_empty() && inputs.len() <= 1000, "Supply 1–1000 monitors.");
        let sites = inputs.list().iter().map(validate_monitor).collect::<Result<Vec<V>>>()?;
        for site in &sites {
            self.check_workers(site)?;
            self.assert_credentials(site, principal)?;
        }
        let ids: V = sites.iter().map(|site| site.get("id")).collect();
        need!(ids.unique().len() == sites.len(), "Duplicate monitor ids.");
        let (monitors, archives) = (self.monitors(), self.store.get("monitorArchives"));
        let (added, skipped): (Vec<V>, Vec<V>) = sites.into_iter().partition(|site| !monitors.some(is(&site.get("id"))) && archives.get(&site.get("id").text()).falsy());
        self.store.exclusive(async {
            let previous = self.store.get("managedMonitors");
            self.store.set("managedMonitors", previous.or_else(V::arr).concat(&V::from_list(added.clone())));
            self.store.save().inspect_err(|_| self.store.set("managedMonitors", &previous))?;
            for site in &added {
                self.monitors().push(obj! { "id": site.get("id"), "type": site.get("type"), "site": site });
            }
            Ok(())
        }).await?;
        let ids = |sites: &[V]| sites.iter().map(|site| site.get("id")).collect::<V>();
        Ok(obj! { "added": ids(&added), "skipped": ids(&skipped) })
    }
    pub async fn set_enabled(&self, id: &V, enabled: bool) -> Result<V> {
        let monitor = self.find(id)?;
        self.store.exclusive(async {
            const KEYS: [&str; 3] = ["managedMonitors", "paused", "monitorOverrides"];
            let site = monitor.get("site");
            let (previous, before) = (site.deep(), KEYS.map(|key| self.store.get(key).deep()));
            site.set("enabled", enabled);
            let managed = self.store.get("managedMonitors").list().iter().find(|monitor| is(id)(monitor)).cloned();
            match managed {
                Some(managed) => managed.set("enabled", enabled),
                None => self.store.set("monitorOverrides", obj! { ..&self.store.get("monitorOverrides"), [id.text()]: site.spread() }),
            }
            self.unpause(id);
            if !enabled {
                self.store.get("paused").push(id);
            }
            self.store.save().inspect_err(|_| {
                monitor.set("site", &previous);
                for (key, value) in KEYS.iter().zip(&before) {
                    self.store.set(key, value);
                }
            })?;
            Ok(obj! { "id": id, "enabled": enabled })
        }).await
    }
    pub fn list(&self) -> V {
        let paused = self.store.get("paused");
        self.monitors().map(|monitor| {
            let (id, site) = (monitor.get("id"), monitor.get("site"));
            let samples = self.store.samples_of(&id.text());
            let last = samples.last();
            let interval = site.get("interval").or_else(|| self.config.get("checkInterval"));
            let old = || last.is_none_or(|last| js::now() - last.at > self.worker_gap(&site));
            obj! {
                "id": &id, "type": monitor.get("type"), "name": site.get("name"), "interval": interval, "workers": site.get("workers").or_else(V::arr), "unknown": has_workers(&site) && old(),
                "paused": site.get("enabled") == false || paused.includes(&id), "last": last.map_or(V::Null, |last| last.to_v())
            }
        })
    }
    /// A worker that is silent for this long says nothing about the monitor any more.
    fn worker_gap(&self, site: &V) -> f64 {
        60000f64.max(2.0 * site.get("interval").or_else(|| self.config.get("checkInterval")).or(30000).num())
    }
    pub async fn pause(&self, id: &V, paused: bool) -> Result<V> {
        self.find(id)?;
        self.store.exclusive(async {
            let previous = self.store.get("paused");
            self.unpause(id);
            if paused {
                self.store.get("paused").push(id);
            }
            self.store.save().inspect_err(|_| self.store.set("paused", &previous))?;
            Ok(obj! { "id": id, "paused": paused })
        }).await
    }
    fn interval(&self, monitor: &V) -> f64 {
        monitor.get("site").get("interval").or_else(|| self.config.get("checkInterval")).or(0).num()
    }
    /// Two results further apart than this say nothing about the time between them.
    pub fn max_gap(&self, id: &str) -> f64 {
        3_600_000f64.max(2.0 * self.interval(&self.monitors().find(|monitor| monitor.get("id") == id)))
    }
    pub async fn accept_result(&self, monitor: &V, value: &V, remote: bool, record_events: bool) -> Result<()> {
        let (id, site) = (monitor.get("id").text(), monitor.get("site"));
        let Some(ok) = value.get("ok").as_bool() else { return Ok(()) };
        if remote && self.store.samples_of(&id).iter().any(|sample| sample.get("assignmentId") == value.get("assignmentId")) {
            return self.oncall.result(monitor, value).await;
        }
        self.store.exclusive(async {
            const KEYS: [&str; 3] = ["events", "subscriberMessages", "subscriberTokens"];
            let samples = self.store.has_samples(&id).then(|| self.store.samples_of(&id));
            let before = KEYS.map(|key| self.store.get(key));
            let last = samples.as_ref().and_then(|samples| samples.last()).map(|sample| sample.ok);
            self.store.set("events", before[0].spread());
            let work = async {
                let source = if remote {
                    let get = |key: &str| value.get(key);
                    obj! { "at": get("at"), "workerId": get("workerId"), "location": get("location"), "assignmentId": get("assignmentId"), "maxGapMs": self.worker_gap(&site) }
                } else {
                    V::obj()
                };
                self.metrics.append(&id, value, &site.get("diagnostics"), &source);
                let mut queued = false;
                if last.is_some_and(|last| last != ok) || last.is_none() && !ok {
                    queued = true;
                    let title = format!("{}: {}", site.get("name").text(), if ok { "recovered" } else { "check failed" });
                    self.events.enqueue("monitor.state.changed", &obj! { "id": &id, "name": site.get("name"), "ok": ok, "title": title }).await?;
                }
                if record_events {
                    for publication in value.get("publications").list().iter() {
                        queued = true;
                        self.events.enqueue("record.published", &obj! { ..publication, "automated": true }).await?;
                    }
                }
                if queued { self.store.save() } else { self.store.save_samples() }
            };
            work.await.inspect_err(|_| {
                self.store.set_samples(&id, samples.clone());
                for (key, value) in KEYS.iter().zip(&before) {
                    self.store.set(key, value);
                }
            })
        }).await?;
        self.oncall.result(monitor, value).await
    }
    /// Runs one check. Answers `checked`, `failed` or `skipped`.
    async fn check(&self, monitor: &V, scheduled: bool) -> &'static str {
        // A person can archive a monitor while a run is busy.
        if monitor.falsy() {
            return "skipped";
        }
        let (id, site, now, interval) = (monitor.get("id").text(), monitor.get("site"), js::now(), self.interval(monitor));
        let last = self.last_checked.borrow().get(&id).copied().unwrap_or(0.0);
        if has_workers(&site) || site.get("enabled") == false || self.store.get("paused").includes(id.as_str()) || scheduled && now - last < interval {
            return "skipped";
        }
        self.last_checked.borrow_mut().insert(id.clone(), now);
        let work = async {
            let kind = monitor.get("type");
            let result = if kind == "heartbeat" { self.heartbeats.inspect(&site).await? } else { monitors::check(&kind.text(), &site, self.config.get("testMode").truthy()).await? };
            self.accept_result(monitor, &result, false, true).await
        };
        let Err(error) = work.await else { return "checked" };
        log_error!("[{id}] Monitor execution/publication failed: {}", error.message);
        self.last_checked.borrow_mut().insert(id.clone(), now - 0f64.max(interval - PUBLISH_RETRY));
        // The status site could not be reached, but the check has an answer. Keep it and tell the people on call.
        let result = error.get("checkResult");
        if result.truthy() {
            if let Err(failure) = self.accept_result(monitor, &result, false, true).await {
                log_error!("[{id}] The result was not saved: {}", failure.message);
            }
        }
        "failed"
    }
    /// `ids`: an id, a list of ids, or undefined for every monitor.
    pub async fn run(&self, ids: &V, lifecycle: Option<&Lifecycle<'_>>, scheduled: bool) -> Result<V> {
        need!(!self.running.get(), "A monitor run is already in progress.", 409);
        let ids = match ids {
            V::Arr(_) => ids.clone(),
            _ if ids.truthy() => arr![ids],
            _ => self.monitors().map(|monitor| monitor.get("id")),
        };
        need!(ids.every(|id| self.monitors().some(is(id))), "Monitor not found.", 404);
        // Hold one reservation for the entire webhook batch, including its journal checkpoints. A busy rejection happens
        // before `before_start` can reserve it.
        let _running = self.running.hold();
        const OUTCOMES: [&str; 3] = ["checked", "failed", "skipped"];
        let result = obj! { "startedAt": now_iso(), "checked": arr![], "failed": arr![], "skipped": arr![] };
        if let Some(lifecycle) = lifecycle {
            (lifecycle.before_start)().await?;
        }
        // Several checks run at the same time, so one slow site does not hold up the others.
        // A webhook batch saves its progress after each check, so it runs them one by one.
        let wanted = self.config.get("parallelChecks").num().floor();
        let parallel = if lifecycle.is_some() { 1 } else if wanted.is_nan() || wanted == 0.0 { 10 } else { wanted.clamp(1.0, 50.0) as usize };
        let entries = map_limit(ids.unique().list().iter().cloned(), parallel, |id| async move {
            if let Some(lifecycle) = lifecycle {
                (lifecycle.before_each)(id.clone()).await?;
            }
            let outcome = self.check(&self.monitors().find(is(&id)), scheduled).await;
            let entry = obj! { "id": &id, "checked": arr![], "failed": arr![], "skipped": arr![], [outcome]: arr![&id] };
            if let Some(lifecycle) = lifecycle {
                (lifecycle.after_each)(entry.clone()).await?;
            }
            Ok(entry)
        }).await?;
        for (entry, outcome) in entries.iter().flat_map(|entry| OUTCOMES.map(|outcome| (entry, outcome))) {
            for id in entry.get(outcome).list().iter() {
                result.get(outcome).push(id);
            }
        }
        result.set("finishedAt", now_iso());
        self.last_run.replace(result.clone());
        if !scheduled || !result.get("checked").is_empty() || !result.get("failed").is_empty() {
            self.store.exclusive(async {
                let previous = self.store.get("events");
                self.store.set("events", previous.spread());
                let work = async {
                    self.events.enqueue("monitor.run.completed", &result).await?;
                    // Without a receiver for this event nothing changed, and the samples are saved already.
                    let events = self.store.get("events");
                    if events.len() != previous.len() || events.at(-1) != previous.at(-1) { self.store.save() } else { Ok(()) }
                };
                work.await.inspect_err(|_| self.store.set("events", &previous))
            }).await?;
        }
        Ok(result)
    }
}
