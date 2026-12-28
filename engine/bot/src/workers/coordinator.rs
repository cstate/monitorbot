use crate::{
    api::{records::{RecordService, Write, record_section}, runtime::MonitorRuntime, store::StateStore},
    monitoring::diagnostics::{capture_response, redact_text, request_secrets},
    prelude::*,
};

fn assignment_site(site: &V) -> V {
    site.deep().without(&["record", "outputMode", "description", "workers", "publish"])
}
/// The start of the id of a record that a worker result makes.
fn record_prefix(monitor: &V) -> String {
    text::cut(&format!("worker-{}", monitor.get("id").text()), 40).to_string()
}

pub struct WorkerCoordinator {
    pub running: Flag,
    store: Rc<StateStore>,
    started: f64,
    runtime: Rc<MonitorRuntime>,
    records: Rc<RecordService>,
    workers: V,
    tail: tokio::sync::Mutex<()>,
}
impl WorkerCoordinator {
    pub fn new(store: Rc<StateStore>, runtime: Rc<MonitorRuntime>, records: Rc<RecordService>, workers: V) -> Result<Rc<WorkerCoordinator>> {
        let workers = workers.nullish_else(V::arr);
        need!(workers.is_arr() && workers.map(|w| w.get("id")).unique().len() == workers.len(), "Workers need unique ids.");
        for w in workers.list() {
            let (token, location) = (w.get("token"), w.get("location"));
            need!(
                re!(r"^[a-z0-9][a-z0-9-]{0,79}$").test(w.get("id").text()) && token.is_str() && token.len() >= 32 && location.is_str() && location.len() <= 100,
                "Workers need an id, location and a 32-character token."
            );
        }
        store.data().or_set("workerState", || obj! { "peers": V::obj(), "jobs": V::obj(), "monitors": V::obj() });
        let known = workers.clone();
        let validate = Rc::new(move |site: &V| -> Result<()> {
            for id in site.get("workers").or_else(V::arr).list() {
                need!(site.get("type") != "heartbeat" && known.some(|w| w.get("id") == id), format!("Monitor selects an unconfigured worker or heartbeat: {}", id.text()));
            }
            Ok(())
        });
        *runtime.validate_workers.borrow_mut() = Some(validate.clone());
        for m in runtime.monitors().list() {
            validate(&obj! { ..m.get("site"), "type": m.get("type") })?;
        }
        Ok(Rc::new(WorkerCoordinator { started: js::now(), running: Flag::default(), store, runtime, records, workers, tail: tokio::sync::Mutex::new(()) }))
    }
    pub fn data(&self) -> V {
        self.store.get("workerState")
    }
    fn jobs(&self) -> V {
        self.data().get("jobs")
    }
    fn monitor(&self, job: &V) -> V {
        let id = job.get("monitorId");
        self.runtime.monitors().find(|m| m.get("id") == id)
    }
    fn paused(&self, monitor: &V) -> bool {
        self.store.get("paused").includes(monitor.get("id"))
    }
    fn interval(&self, monitor: &V) -> f64 {
        monitor.dig("site.interval").or(self.runtime.config.get("checkInterval")).or(30000).num()
    }
    fn last_seen(&self, id: &V) -> V {
        self.data().get("peers").by(id).get("lastSeen")
    }
    fn current_assignment(&self, job: &V) -> bool {
        let monitor = self.monitor(job);
        monitor.truthy() && monitor.get("type") == job.get("type") && assignment_site(&monitor.get("site")).deep_eq(&job.get("site"))
    }
    /// The worker, or null.
    pub fn authenticate(&self, authorization: &str) -> V {
        self.workers.find(|w| crypto::same(format!("Bearer {}", w.get("token").text()), authorization))
    }
    /// One change of the worker state. When it fails, the state is as before.
    async fn save<T>(&self, action: impl FnOnce() -> Result<T>) -> Result<T> {
        self.store
            .exclusive(async {
                let before = self.data().deep();
                let work = || {
                    let value = action()?;
                    self.store.save()?;
                    Ok(value)
                };
                work().inspect_err(|_| self.store.set("workerState", before))
            })
            .await
    }
    pub fn list(&self) -> V {
        let now = js::now();
        let workers = self.workers.map(|w| {
            let seen = self.last_seen(&w.get("id"));
            obj! { "id": w.get("id"), "location": w.get("location"), "lastSeen": seen.or(V::Null), "online": now - seen.or(0).num() < 60000.0 }
        });
        let monitors = self.runtime.monitors().filter(|m| !m.dig("site.workers").is_empty()).map(|m| {
            let s = self.data().get("monitors").by(&m.get("id"));
            let fresh = s.get("at").truthy() && now - s.get("at").num() <= f64::max(60000.0, 2.0 * self.interval(m));
            let status = match (fresh, s.get("ok").truthy()) {
                (false, _) => "unknown",
                (true, true) => "ok",
                (true, false) => "down",
            };
            obj! { "id": m.get("id"), "workers": m.dig("site.workers"), "status": status, "lastObserved": s.get("at").or(V::Null), "workerId": s.get("workerId").or(V::Null) }
        });
        obj! { "workers": workers, "monitors": monitors }
    }
    pub async fn pull(&self, worker: &V) -> Result<V> {
        let _turn = self.tail.lock().await;
        let job = self.save(|| self.assign(&worker.get("id"))).await?;
        let assignment = if job.truthy() {
            obj! {
                "id": job.get("id"), "monitorId": job.get("monitorId"), "type": job.get("type"), "site": job.get("site"), "resume": job.get("status") == "prepared", "expiresAt": iso(job.get("expires").num())
            }
        } else {
            V::Null
        };
        Ok(obj! { "assignment": assignment, "pollAfterMs": 1000 })
    }
    /// The job of this worker: one that is open, or a new one for a monitor that is due. Undefined when there is nothing to do.
    fn assign(&self, worker: &V) -> Result<V> {
        let (now, jobs) = (js::now(), self.jobs());
        self.data().get("peers").set(worker.text(), obj! { "lastSeen": now });
        for (id, j) in jobs.entries() {
            let status = j.get("status");
            if status == "done" && now - j.get("finishedAt").num() > 86_400_000.0 || status == "assigned" && (j.get("expires").num() < now || !self.current_assignment(&j)) {
                jobs.delete(&id);
            }
        }
        self.release();
        // A result that cannot be published yet waits for its next try. The worker checks its other monitors in the meantime.
        let mine = V::from_list(jobs.values()).filter(|j| j.get("workerId") == *worker);
        let existing = mine
            .find(|j| j.get("status") == "prepared" && self.accepts(j) && j.get("retryAt").or(0).num() <= now)
            .or_else(|| mine.find(|j| j.get("status") == "assigned" && j.get("expires").num() > now));
        if existing.truthy() {
            return Ok(existing);
        }
        for m in self.runtime.monitors().list() {
            let (id, site) = (m.get("id"), m.get("site"));
            if !site.get("workers").includes(worker.clone()) || site.get("enabled") == false || self.paused(&m) {
                continue;
            }
            let state = self.data().get("monitors").by(&id).or_else(|| obj! { "cursor": 0 });
            if state.get("soon").falsy() && now - state.get("at").or(0).num() < self.interval(&m) {
                continue;
            }
            if jobs.values().iter().any(|j| j.get("monitorId") == id && j.get("status") != "done" && (j.get("status") == "prepared" || j.get("expires").num() > now)) {
                continue;
            }
            let candidates = site.get("workers").filter(|id| now - self.last_seen(id).or(0).num() < 60000.0);
            if candidates.idx(state.get("cursor").num() as usize % candidates.len().max(1)) != *worker {
                continue;
            }
            let site = assignment_site(&site);
            need!(jobs.keys().len() < 2000, "Worker job capacity reached; wait for old jobs to expire.", 503);
            let expires = now + f64::max(30000.0, site.get("timeout").or(15000).num() + 15000.0);
            let job = obj! {
                "id": crypto::uuid(), "workerId": worker, "monitorId": id, "site": site, "type": m.get("type"), "issuedAt": now, "expires": expires, "status": "assigned"
            };
            jobs.set(job.get("id").text(), &job);
            return Ok(job);
        }
        Ok(V::Undefined)
    }
    pub async fn receive(&self, worker: &V, input: &V) -> Result<V> {
        const FIELDS: [&str; 10] = ["assignmentId", "monitorId", "workerId", "sampledAt", "ok", "latencyMs", "reason", "severity", "diagnostics", "tools"];
        const CHANGED: &str = "Monitor definition changed; discard this result and request a new assignment.";
        let _turn = self.tail.lock().await;
        need!(input.is_object() && input.keys().iter().all(|key| FIELDS.contains(&&**key)), "Unexpected worker result fields.");
        let (job, id) = (self.jobs().by(&input.get("assignmentId")), worker.get("id"));
        need!(job.truthy() && job.get("workerId") == id && input.get("workerId") == id && job.get("monitorId") == input.get("monitorId"), "Assignment not found for this worker.", 404);
        if job.get("status") == "done" {
            return Ok(obj! { "accepted": true, "replayed": true });
        }
        let monitor = self.runtime.find(&job.get("monitorId"))?;
        let site = monitor.get("site");
        need!(site.get("workers").includes(id.clone()) && site.get("enabled") != false && !self.paused(&monitor), "Monitor is no longer assigned/enabled.", 409);
        if job.get("status") != "prepared" {
            need!(self.current_assignment(&job), CHANGED, 409);
            need!(job.get("expires").num() >= js::now(), "Assignment expired; no observation was accepted.", 409);
            let at = date::parse(&input.get("sampledAt").text());
            need!(at.is_finite() && at >= job.get("issuedAt").num() - 60000.0 && at <= js::now() + 60000.0, "Invalid sample timestamp.");
            let (ok, latency, severity) = (input.get("ok"), input.get("latencyMs"), input.get("severity"));
            need!(
                ok.is_bool() && (latency.is_null() || latency.is_finite() && (0.0..=300_000.0).contains(&latency.num())) && (severity.is_undefined() || severity == "notice") && !(ok == true && severity.truthy()),
                "Invalid probe result."
            );
            let reason = redact_text(text::cut(&input.get("reason").or("").text(), 1000), &request_secrets(&site));
            let result = obj! { "ok": ok, "latencyMs": latency, "reason": reason, "at": at, "workerId": &id, "location": worker.get("location"), "assignmentId": job.get("id") };
            if severity.truthy() {
                result.set("severity", severity);
            }
            let tools = input.get("tools");
            if !tools.is_undefined() {
                let fits = tools.is_obj() && tools.len() <= 500 && tools.entries().iter().all(|(name, print)| re!(r"^[\w./:?-]{1,64}$").test(&**name) && re!("^[0-9a-f]{16}$").test(print.text()));
                need!(monitor.get("type") == "mcp" && fits, "Invalid list of tools.");
                result.set("tools", tools);
            }
            let diagnostics = input.get("diagnostics");
            if diagnostics.truthy() {
                let status = diagnostics.get("statusCode");
                need!(status.is_integer() && (100.0..=599.0).contains(&status.num()), "Invalid HTTP diagnostics.");
                result.set("diagnostics", capture_response(&site, &obj! { "status": status, "headers": diagnostics.get("headers").or_else(V::obj), "data": diagnostics.get("body").or("") }));
            }
            let plan = self.plan(&monitor, &job, &result, &format!("{}-{}", record_prefix(&monitor), job.get("id").text()));
            self.save(|| {
                need!(self.current_assignment(&job), CHANGED, 409);
                job.assign(&obj! { "result": result, ..&plan, "preparedAt": js::now(), "status": "prepared" });
                Ok(())
            })
            .await?;
        }
        self.finish(&monitor, &job).await?;
        Ok(obj! { "accepted": true, "replayed": false })
    }
    /// The monitor still exists, runs, and belongs to this worker.
    fn accepts(&self, job: &V) -> bool {
        let monitor = self.monitor(job);
        monitor.truthy() && monitor.dig("site.workers").includes(job.get("workerId")) && monitor.dig("site.enabled") != false && !self.paused(&monitor)
    }
    /// What the status site must show after a result: a new record, a worse severity, or the end. Every other result publishes nothing,
    /// so a monitor that stays down sends no notice on each check, and the text and severity that an operator set stay.
    /// The reason of a failure can hold internal addresses. It stays in the private history; the public text is the configured one.
    fn plan(&self, monitor: &V, job: &V, result: &V, record_id: &str) -> V {
        let config = &self.runtime.config;
        let previous = self.data().get("monitors").by(&monitor.get("id")).or_else(|| obj! { "cursor": 0, "failures": 0 });
        let (ok, warning) = (result.get("ok").truthy(), result.get("severity") == "notice");
        let failures = if ok { 0.0 } else { previous.get("failures").num() + 1.0 };
        let outages = if ok || warning { 0.0 } else { previous.get("outages").nullish(previous.get("failures")).num() + 1.0 };
        // The newest word of each place. One place alone does not make an incident when there are more of them.
        let (now, worker) = (result.get("at").num(), job.get("workerId").text());
        let online = monitor.dig("site.workers").filter(|id| js::now() - self.last_seen(id).or(0).num() < 60000.0).len();
        let old = now - f64::max(180_000.0, 2.0 * self.interval(monitor) * online.max(1) as f64);
        let places = V::obj();
        for (id, place) in previous.get("places").or_else(V::obj).entries() {
            if place.get("at").num() >= old {
                places.set(id.as_ref(), place);
            }
        }
        places.set(&*worker, obj! { "ok": ok, "at": now });
        let failing = places.values().iter().filter(|place| place.get("ok") == false).count();
        // Right after a start the other places had no time to report. Then one place waits for them.
        let needed = if js::now() - self.started < 90_000.0 { monitor.dig("site.workers").len() } else { online }.clamp(1, 2);
        let of = format!("{failing}/{}", online.max(places.keys().len()));
        let answer = self.store.get("postAnswers").by(&monitor.get("id"));
        let way = if self.runtime.quiet(monitor).truthy() { v("never") } else { monitor.dig("site.publish").or(config.get("publish")).or("auto") };
        let next = obj! {
            ..&previous, "places": places, "placesText": &*of, "soon": !ok && failing < needed && monitor.dig("site.workers").len() > 1, "seenAt": if ok { V::Null } else { previous.get("seenAt").or(iso(now)) }, "at": result.get("at"), "ok": ok, "workerId": job.get("workerId"), "cursor": previous.get("cursor").num() + 1.0, "failures": failures, "outages": outages
        };
        let name = monitor.dig("site.name").text();
        let text = |key: &str, fallback: &str| {
            let message = config.get("incidentMessages").get(key).or(fallback).text();
            message.replacen("{{type}}", &job.get("type").text(), 1).replacen("{{site.name}}", &name, 1)
        };
        let record = if previous.get("recordId").truthy() { self.store.get("records").by(&previous.get("recordId")) } else { V::Null };
        let open = record.get("state") == "active";
        let body = |more: String| format!("{}\n\n{more}", record.get("body").text());
        let change = |input: V| obj! { "id": record.get("id"), "expectedRevision": record.get("revision"), "input": input };
        let mut write = V::Null;
        if ok && open && record.get("recordType") == "incident" && (failing >= needed || {
            // One good check is not the end. The checks pass for some time first.
            let (hold, since) = (config.get("clearAfter").nullish(120_000).num(), previous.get("okSince").or(now).num());
            next.set("okSince", since);
            self.interval(monitor) < hold && now - since < hold
        }) {
            next.assign(&obj! { "failures": previous.get("failures"), "outages": previous.get("outages"), "seenAt": previous.get("seenAt") });
            return obj! { "next": next, "write": V::Null };
        }
        // One place that still fails alone does not stop the clock of the others.
        if ok || failing >= needed {
            next.set("okSince", V::Null);
        }
        if ok {
            next.set("waiting", false);
            if answer.truthy() {
                self.store.get("postAnswers").delete(&monitor.get("id").text());
            }
            if open {
                write = change(obj! { "state": "completed", "unconfirmed": false, "body": body(format!("{} Recovered at {}.", text("resolved", "Recovered."), iso(result.get("at").num()))) });
            }
            next.assign(&obj! { "recordId": V::Null, "escalated": false });
        } else if previous.get("recordId").falsy() {
            let due = failures >= f64::max(1.0, config.get("initialDelay").or(1).num()) && failing >= needed && way != "never" && answer != "no";
            let public = way != "ask" || answer == "yes";
            next.set("waiting", due && !public);
            if due && public {
                let mode = monitor.dig("site.outputMode").or(config.get("outputMode")).or("incident").text();
                let kind_of_record = if record_section(&mode).is_some() { &*mode } else { "incident" };
                let kind = if matches!(&*mode, "announcement" | "maintenance") { &*mode } else { kind_of_record };
                let state = if kind == kind_of_record && matches!(kind_of_record, "incident" | "experiment" | "roadmap") { "active" } else { "completed" };
                let severity = match (kind_of_record, warning) {
                    ("incident", true) => "notice",
                    ("incident", false) => "disrupted",
                    _ => "none",
                };
                write = obj! { "input": obj! {
                    "id": record_id, "title": format!("{name}{}", if warning { " needs attention" } else { " check failed" }), "recordType": kind_of_record, "kind": kind, "affected": arr![&*name],
                    "state": state, "severity": severity, "body": text("initial", "A check of this system fails.")
                } };
                if kind == "incident" {
                    let input = write.get("input");
                    input.set("seenAt", next.get("seenAt"));
                    if online > 1 {
                        input.set("places", &*of);
                    }
                    if answer == "yes" {
                        input.set("confirmedAt", now_iso());
                    } else if !warning {
                        input.set("unconfirmed", true);
                    }
                }
                next.assign(&obj! { "recordId": record_id, "escalated": false });
            }
        } else if open && record.get("recordType") == "incident" {
            let down = record.get("severity") == "down";
            if warning && previous.get("escalated").truthy() {
                if down {
                    write = change(obj! { "severity": "notice" });
                }
                next.set("escalated", false);
            } else if previous.get("escalated").falsy() && outages >= config.get("escalationThreshold").or(5).num() {
                if !down {
                    write = change(obj! { "severity": "down", "body": body(text("escalated", "This problem continues.")) });
                }
                next.set("escalated", true);
            }
        }
        obj! { "next": next, "write": write }
    }
    /// Publishes the reserved write. When the record changed in the meantime, plans again from the record as it is now.
    async fn publish(&self, monitor: &V, job: &V) -> Result<()> {
        let mut tries = 0;
        loop {
            let write = job.get("write");
            if write.falsy() {
                return Ok(());
            }
            let options = Write {
                id: write.get("id"),
                expected_revision: write.get("expectedRevision"),
                request_key: v(format!("worker:{}", job.get("id").text())),
                fingerprint: v(write.json()),
                ..Write::default()
            };
            let error = match self.records.write(&write.get("input"), options).await {
                Ok(publication) => {
                    if publication.get("dryRun").falsy() {
                        job.get("result").set("publications", arr![obj! { ..publication.get("record"), "filePath": publication.get("filePath") }]);
                    }
                    return Ok(());
                }
                Err(error) => error,
            };
            // The status site or the state file does not answer, or an earlier publication is still open. The same write goes out later.
            if self.store.get("pending").truthy() || !(400..500).contains(&error.status) {
                return Err(error);
            }
            let plan = if tries < 3 && matches!(error.status, 404 | 409 | 412) {
                self.plan(monitor, job, &job.get("result"), &format!("{}-{}", record_prefix(monitor), crypto::uuid()))
            } else {
                log_error!("[{}] The status site does not show this worker result: {error}", monitor.get("id").text());
                let record = if write.get("id").truthy() && job.dig("result.ok").falsy() { write.get("id") } else { V::Null };
                obj! { "next": obj! { ..job.get("next"), "recordId": record }, "write": V::Null }
            };
            self.save(|| {
                job.assign(&plan);
                Ok(())
            })
            .await?;
            tries += 1;
        }
    }
    async fn finish(&self, monitor: &V, job: &V) -> Result<()> {
        if let Err(error) = self.publish(monitor, job).await {
            // The observation counts also when the status site cannot be reached, and the people on call still hear of it.
            self.runtime.accept_result(monitor, &job.get("result"), true, false).await?;
            self.save(|| {
                let tries = job.get("tries").or(0).num() + 1.0;
                job.set("tries", tries);
                job.set("retryAt", js::now() + f64::min(300_000.0, 5000.0 * f64::min(tries - 1.0, 6.0).exp2()));
                Ok(())
            })
            .await?;
            return Err(error);
        }
        self.runtime.accept_result(monitor, &job.get("result"), true, false).await?;
        self.save(|| {
            self.data().get("monitors").set(monitor.get("id").text(), job.get("next"));
            let peer = self.data().get("peers").by(&job.get("workerId"));
            if peer.truthy() {
                peer.set("lastSeen", js::now());
            }
            job.assign(&obj! { "status": "done", "finishedAt": js::now() });
            for key in ["result", "write", "site"] {
                job.delete(key);
            }
            Ok(())
        })
        .await
    }
    /// A monitor that was removed, paused or given to other workers takes no more results, so its prepared result must not wait for ever.
    /// A publication that is already reserved goes out by itself; the monitor then keeps the record that belongs to it.
    fn release(&self) {
        for (id, job) in self.jobs().entries() {
            let key = format!("worker:{id}");
            if job.get("status") != "prepared" || self.accepts(&job) || self.store.get("pending").get("key") == key.as_str() {
                continue;
            }
            if self.store.get("deliveries").get(&key).truthy() && self.monitor(&job).truthy() {
                self.data().get("monitors").set(job.get("monitorId").text(), job.get("next"));
            }
            self.jobs().delete(&id);
        }
    }
    /// The main loop calls this. It finishes the results whose worker did not come back for them.
    pub async fn tick(&self) -> Result<()> {
        let prepared = |job: &V| job.get("status") == "prepared";
        if self.running.get() || !self.jobs().values().iter().any(prepared) {
            return Ok(());
        }
        let _running = self.running.hold();
        let _turn = self.tail.lock().await;
        if self.jobs().values().iter().any(|job| prepared(job) && !self.accepts(job)) {
            self.save(|| {
                self.release();
                Ok(())
            })
            .await?;
        }
        for job in self.jobs().values() {
            if prepared(&job) && self.accepts(&job) && job.get("retryAt").or(job.get("preparedAt")).or(0).num() + 30000.0 <= js::now() {
                self.finish(&self.runtime.find(&job.get("monitorId"))?, &job).await?;
            }
        }
        Ok(())
    }
}
