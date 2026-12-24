use crate::{api::store::StateStore, config::config::config, monitoring::catalog::CronTime, monitors::probe::publish_probe, prelude::*};

pub struct Heartbeats {
    store: Rc<StateStore>,
}
impl Heartbeats {
    pub fn new(store: Rc<StateStore>) -> Heartbeats {
        store.data().or_set("heartbeats", V::obj);
        Heartbeats { store }
    }
    /// `action`: undefined is success.
    pub async fn signal(&self, site: &V, secret: &V, action: &V) -> Result<V> {
        need!(crypto::same(crypto::sha256(secret.text()), crypto::sha256(site.get("secret").text())), "Invalid heartbeat secret.", 401);
        let action = if action.is_undefined() { v("success") } else { action.clone() };
        need!(action.as_str().is_some_and(|action| ["start", "success", "fail"].contains(&action)), "Unknown heartbeat action.");
        self.store.exclusive(async {
            let id = site.get("id").text();
            let saved = self.store.get("heartbeats").get(&id);
            let previous = saved.or_else(V::obj);
            let stamp = js::now();
            let entry = obj! { ..&previous, "lastSignal": stamp, "action": &action };
            // A new start after a failure proves nothing yet. The job is healthy again when it reports success.
            entry.set("failed", match action.s() {
                "fail" => v(true),
                "start" => previous.get("failed").nullish(previous.get("action") == "fail"),
                _ => v(false),
            });
            if action == "start" {
                entry.set("startedAt", stamp);
            } else {
                if !previous.get("startedAt").is_nullish() {
                    entry.set("durationMs", stamp - previous.get("startedAt").num());
                }
                entry.set("startedAt", V::Null);
                if action == "success" {
                    entry.set("lastSuccess", stamp);
                }
            }
            self.store.get("heartbeats").set(&id, entry);
            if let Err(error) = self.store.save() {
                if saved.truthy() { self.store.get("heartbeats").set(&id, saved) } else { self.store.get("heartbeats").delete(&id); }
                return Err(error);
            }
            Ok(obj! { "id": site.get("id"), "action": action, "receivedAt": iso(stamp) })
        }).await
    }
    pub async fn inspect(&self, site: &V) -> Result<V> {
        self.inspect_with(site, config()?.get("testMode").truthy()).await
    }
    pub(crate) async fn inspect_with(&self, site: &V, dry_run: bool) -> Result<V> {
        let id = site.get("id").text();
        if self.store.get("heartbeats").get(&id).falsy() {
            self.store.get("heartbeats").set(&id, obj! { "createdAt": js::now() });
            self.store.save()?;
        }
        let entry = self.store.get("heartbeats").get(&id);
        let last = entry.get("lastSuccess").nullish(entry.get("createdAt")).nullish(entry.get("lastSignal")).num();
        let period = site.get("period").num() * 1000.0;
        let grace = site.get("grace").or(0).num() * 1000.0;
        let next = if site.get("schedule").truthy() { CronTime::new(&site.get("schedule"), &site.get("timezone").or("UTC"))?.next(last)? } else { last + period };
        let runtime = site.get("maxRuntime").or_else(|| site.get("period")).num() * 1000.0;
        let started = entry.get("startedAt");
        // A new start does not move the second deadline, so a job that starts again and again but never finishes goes down.
        let due = if started.is_nullish() { next + grace } else { (started.num() + runtime + grace).min(next + runtime + grace) };
        publish_probe(site, "heartbeat", dry_run, async {
            if entry.get("failed").nullish(entry.get("action") == "fail").truthy() {
                throw!("Job reported a failure");
            }
            if js::now() > due {
                throw!("{}", if entry.get("startedAt").is_nullish() { "Expected heartbeat was not received" } else { "Job exceeded its completion window" });
            }
            Ok(V::Undefined)
        }).await
    }
}
