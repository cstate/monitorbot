use crate::{
    api::{access::service_access, events::EventDispatcher, store::StateStore},
    integrations::chat_events::device_kinds,
    prelude::*,
};

fn filled(value: &V, max: usize) -> bool {
    value.as_str().is_some_and(|text| !text::trim(text).is_empty() && text::len(text) <= max)
}
fn trimmed(value: &V) -> V {
    text::trim(value.s()).into()
}
const REPEAT_AFTER: f64 = 6.0 * 3_600_000.0;
const MAX_KEPT: usize = 500;

/// A Mac, a phone or a script reports a device problem, and MonitorBot tells the chat channels and webhooks.
/// Two Macs can watch the same phone, so the same report counts once until the state changes or 6 hours pass.
pub struct DeviceAlerts {
    store: Rc<StateStore>,
    events: Rc<EventDispatcher>,
}
impl DeviceAlerts {
    pub fn new(store: Rc<StateStore>, events: Rc<EventDispatcher>) -> Rc<DeviceAlerts> {
        Rc::new(DeviceAlerts { store, events })
    }
    pub async fn report(&self, input: &V, principal: &V) -> Result<V> {
        service_access(principal, "agent")?;
        let (device, device_id, kind, title, detail) = (input.get("device"), input.get("deviceId"), input.get("kind"), input.get("title"), input.get("detail"));
        need!(filled(&device, 120), "device is the name of the device (up to 120 characters).");
        need!(device_id.is_undefined() || filled(&device_id, 120), "deviceId is up to 120 characters.");
        let kinds = device_kinds();
        need!(kinds.has(&kind.text_or_nullish()), format!("kind is one of {}.", kinds.keys().join(", ")));
        let state = input.get("state").nullish("problem");
        need!(state == "problem" || state == "ok", "state is problem or ok.");
        need!(filled(&title, 200), "title is required (up to 200 characters).");
        need!(detail.is_nullish() || detail.is_str() && detail.len() <= 1000, "detail is up to 1000 characters.");
        let key = arr![trimmed(&device_id.or(&device)), &kind].json();
        self.store
            .exclusive(async {
                let (stored, now, queued) = (self.store.get("deviceAlerts"), js::now(), self.store.get("events"));
                let known = stored.or_else(V::obj);
                let last = known.get(&key);
                let was_problem = last.get("state") == "problem";
                // "ok" says something only after a problem.
                if if state == "ok" { !was_problem } else { was_problem && now - last.get("at").num() < REPEAT_AFTER } {
                    return Ok(obj! { "accepted": true, "duplicate": true });
                }
                let mut kept: Vec<_> = known.entries().into_iter().filter(|(name, _)| **name != *key).collect();
                kept.sort_by(|(_, a), (_, b)| b.get("at").num().total_cmp(&a.get("at").num()));
                kept.truncate(MAX_KEPT - 1);
                let detail = Some(trimmed(&detail)).filter(V::truthy).map(|detail| obj! { "detail": detail });
                // The last report of each device and check stays, so people can read it later in the Console.
                let entry = obj! { "state": &state, "at": now, "device": trimmed(&device), "kind": &kind, "title": trimmed(&title), ..detail.clone() };
                let next = obj! { [&key]: entry };
                kept.into_iter().for_each(|(name, entry)| next.set(name, entry));
                self.store.set("deviceAlerts", next);
                self.store.set("events", queued.spread());
                let news = obj! { "device": trimmed(&device), "kind": &kind, "state": &state, "title": trimmed(&title), ..detail };
                let done = self.events.enqueue("device.alert", &news).await.and_then(|()| self.store.save());
                done.inspect_err(|_| {
                    self.store.set("deviceAlerts", known);
                    self.store.set("events", queued);
                })?;
                Ok(obj! { "accepted": true, "duplicate": false })
            })
            .await
    }
    /// Newest first. Reports stored before titles were kept show the device and the check only.
    pub fn list(&self, principal: &V) -> Result<V> {
        service_access(principal, "respond")?;
        let mut alerts: Vec<(String, V)> = Vec::new();
        for (key, entry) in self.store.get("deviceAlerts").entries() {
            let (named, at) = (V::parse(&key).unwrap_or_else(|_| V::arr()), iso(entry.get("at").num()));
            let field = |name: &str| entry.get(name).or(V::Null);
            let alert = obj! {
                "device": entry.get("device").or(named.get("0")).or(V::Null), "kind": entry.get("kind").or(named.get("1")).or("other"), "state": entry.get("state"),
                "title": field("title"), "detail": field("detail"), "at": &at
            };
            alerts.push((at, alert));
        }
        alerts.sort_by(|(a, _), (b, _)| b.cmp(a));
        Ok(obj! { "alerts": alerts.into_iter().map(|(_, alert)| alert).collect::<V>() })
    }
}
