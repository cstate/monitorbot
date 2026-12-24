use crate::{
    api::{samples::Sample, store::StateStore},
    prelude::*,
};

const RETENTION: f64 = 30.0 * 86_400_000.0;

pub struct MonitorMetrics {
    store: Rc<StateStore>,
    max_gap: Rc<dyn Fn(&str) -> f64>,
}
impl MonitorMetrics {
    pub fn new(store: Rc<StateStore>, max_gap: Rc<dyn Fn(&str) -> f64>) -> MonitorMetrics {
        MonitorMetrics { store, max_gap }
    }
    pub fn append(&self, id: &str, result: &V, policy: &V, metadata: &V) {
        let Some(ok) = result.get("ok").as_bool() else { return };
        let at = metadata.get("at").nullish_else(|| v(js::now()));
        let stamp = at.num();
        let cutoff = stamp - policy.get("retentionDays").or(7).num() * 86_400_000.0;
        let samples = self.store.samples_of(id);
        let keep = |sample: &Sample| sample.at >= stamp - RETENTION || sample.get("imported").truthy();
        let detailed_from = samples.iter().filter(|sample| keep(sample)).count() as f64 - (policy.get("maxSamples").or(100).num() - 1.0);
        // The one copy of the list: plain numbers, and a shared object for a sample with more fields.
        let mut retained: Vec<Sample> = Vec::with_capacity(samples.len() + 1);
        for sample in samples.iter().filter(|sample| keep(sample)) {
            let detailed = sample.at >= cutoff && retained.len() as f64 >= detailed_from;
            retained.push(if detailed || sample.get("diagnostics").falsy() { sample.clone() } else { Sample::from_v(&sample.to_v().without(&["diagnostics"])) });
        }
        let added = obj! { ..metadata, "at": at, "ok": ok, "latencyMs": result.get("latencyMs").or_null() };
        if result.get("reason").truthy() {
            added.set("reason", text::cut(&result.get("reason").text(), 1000));
        }
        if result.get("diagnostics").truthy() {
            added.set("diagnostics", result.get("diagnostics"));
        }
        retained.push(Sample::from_v(&added));
        if retained.len() > 50000 {
            retained.drain(..retained.len() - 50000);
        }
        self.store.set_samples(id, Some(Rc::new(retained)));
    }
    pub fn read(&self, id: &str, from: f64, to: f64) -> V {
        let all = self.store.samples_of(id);
        let samples: Vec<&Sample> = all.iter().filter(|sample| sample.at <= to).collect();
        let max_gap = (self.max_gap)(id);
        let (mut known, mut up) = (0.0, 0.0);
        for pair in samples.windows(2) {
            // A stopped worker is an unobserved interval, not proof of uptime.
            if pair[1].at - pair[0].at > pair[0].get("maxGapMs").or(max_gap).num() {
                continue;
            }
            let duration = (to.min(pair[1].at) - from.max(pair[0].at)).max(0.0);
            known += duration;
            if pair[0].ok {
                up += duration;
            }
        }
        obj! {
            "id": id, "from": iso(from), "to": iso(to),
            "availability": if known == 0.0 { V::Null } else { v(100.0 * up / known) }, "observedMs": known,
            "samples": samples.iter().filter(|sample| sample.at >= from).map(|sample| sample.to_v()).collect::<V>(),
            "last": samples.last().map_or(V::Null, |sample| sample.to_v()),
        }
    }
}
