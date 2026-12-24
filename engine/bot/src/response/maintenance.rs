use super::{calendar::calendar, oncall::growing, schedule::when};
use crate::{
    api::{events::EventDispatcher, records::{RecordService, Write}, store::StateStore},
    prelude::*,
};

const MINUTE: f64 = 60000.0;

pub struct Maintenance {
    pub running: Flag,
    store: Rc<StateStore>,
    records: Rc<RecordService>,
    events: Rc<EventDispatcher>,
}
impl Maintenance {
    pub fn new(store: Rc<StateStore>, records: Rc<RecordService>, events: Rc<EventDispatcher>) -> Rc<Maintenance> {
        store.data().or_set("maintenance", V::obj);
        Rc::new(Maintenance { running: Flag::default(), store, records, events })
    }
    pub fn list(&self) -> V {
        self.store.get("maintenance").values().into()
    }
    pub async fn configure(&self, input: &V) -> Result<V> {
        let record = self.records.get(&input.get("recordId"))?;
        need!(record.get("kind") == "maintenance", "Choose a managed maintenance record.");
        let planned = ["scheduledStart", "scheduledEnd"].map(|key| record.get(key));
        let (start, end) = (when(&input.get("start").or(&planned[0])), when(&input.get("end").or(&planned[1])));
        need!(start.is_finite() && end > start, "Maintenance end must follow start.");
        need!(start == when(&planned[0]) && end == when(&planned[1]), "Publish the scheduled maintenance window on the record before enabling its automation.");
        let reminders = input.get("reminders").nullish_else(|| arr![1440, 60]);
        need!(reminders.is_arr() && reminders.len() <= 10 && reminders.every(|m| m.is_finite() && (0.0..=43200.0).contains(&m.num())), "Choose up to 10 reminders in minutes (0–43200).");
        let automatic = input.get("automatic");
        need!(automatic.is_undefined() || automatic.is_bool(), "automatic must be boolean.");
        let id = record.get("id");
        let value = obj! {
            "recordId": &id, "start": iso(start), "end": iso(end), "reminders": reminders.unique(), "automatic": automatic.nullish(false), "revision": crypto::uuid(), "sent": arr![], "createdAt": js::now()
        };
        self.store
            .exclusive(async {
                let before = self.store.get("maintenance");
                self.store.set("maintenance", obj! { ..&before, [id.text()]: &value });
                if let Err(error) = self.store.save() {
                    self.store.set("maintenance", before);
                    return Err(error);
                }
                Ok(value)
            })
            .await
    }
    pub fn calendar(&self) -> Result<V> {
        let events: Result<Vec<V>> = self.list().list().iter().map(|m| Ok(obj! { ..m, "id": m.get("recordId"), "title": self.records.get(&m.get("recordId"))?.get("title") })).collect();
        Ok(obj! { "ics": calendar(&events?.into(), &obj! { "name": "cState maintenance", "now": js::now() }) })
    }
    /// The phases of this maintenance that are done.
    fn sent(&self, job: &V) -> Result<V> {
        growing(self.store.get("maintenance").by(&job.get("recordId")).get("sent"), "sent")
    }
    async fn finish(&self, job: &V, phase: &str) -> Result<()> {
        self.store
            .exclusive(async {
                self.sent(job)?.push(phase);
                self.store.save()
            })
            .await
    }
    async fn notice(&self, job: &V, phase: &str) -> Result<()> {
        self.store
            .exclusive(async {
                if self.sent(job)?.includes(phase) {
                    return Ok(());
                }
                let (record, before) = (self.records.get(&job.get("recordId"))?, self.store.data());
                self.store.set_data(obj! {
                    ..&before, "maintenance": before.get("maintenance").deep(), "events": before.get("events").spread(),
                    "subscriberMessages": before.get("subscriberMessages").deep(), "subscriberTokens": before.get("subscriberTokens").deep()
                });
                let what = match phase {
                    "start" => "Starting",
                    "end" => "Completed",
                    _ => "Reminder",
                };
                let notice = obj! {
                    ..record.without(&["privateSource"]), "title": format!("{what}: {}", record.get("title").text()), "kind": "maintenance", "maintenancePhase": phase,
                    "summary": format!("{} – {}\n{}", job.get("start").text(), job.get("end").text(), record.get("summary").or("").text())
                };
                let work = async {
                    self.events.enqueue("record.published", &notice).await?;
                    self.sent(job)?.push(phase);
                    self.store.save()
                };
                let done = work.await;
                if done.is_err() {
                    self.store.set_data(before);
                }
                done
            })
            .await
    }
    pub async fn tick(&self) -> Result<()> {
        if self.running.get() || self.records.dry_run {
            return Ok(());
        }
        let _running = self.running.hold();
        for job in self.list().list() {
            let (now, start, end) = (js::now(), when(&job.get("start")), when(&job.get("end")));
            for before in job.get("reminders").list() {
                let at = start - before.num() * MINUTE;
                if now >= at && now < start && job.get("createdAt").num() <= at {
                    self.notice(&job, &format!("reminder-{}", before.text())).await?;
                }
            }
            if now >= end && !self.sent(&job)?.includes("start") {
                self.finish(&job, "start").await?;
            }
            for (phase, at, state) in [("start", start, "active"), ("end", end, "completed")] {
                if now < at || self.sent(&job)?.includes(phase) {
                    continue;
                }
                if job.get("automatic").falsy() {
                    self.notice(&job, phase).await?;
                    continue;
                }
                let record = self.records.get(&job.get("recordId"))?;
                let key = v(format!("maintenance-{}-{phase}", job.get("revision").text()));
                self.records.write(&obj! { "state": state }, Write { id: record.get("id"), expected_revision: record.get("revision"), request_key: key.clone(), fingerprint: key, ..Write::default() }).await?;
                self.finish(&job, phase).await?;
            }
        }
        Ok(())
    }
}
