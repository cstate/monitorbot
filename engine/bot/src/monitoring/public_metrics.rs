//! The numbers that the status site shows: sent by a person, read from another product, or made from the checks here.
use std::collections::HashMap;

use super::collectors::collect_metric;
use crate::{
    api::{runtime::MonitorRuntime, samples::Sample, store::StateStore},
    integrations::providers::{field, to_iso},
    prelude::*,
    utils::deployer::Deployer,
};

pub const METRICS_PATH: &str = "data/monitorbot/metrics.json";
const DAY: f64 = 86_400_000.0;

pub fn normalize_metric(input: &V) -> Result<V> {
    let get = |key: &str| input.get(key);
    need!(input.is_object() && re!(r"^[a-z0-9][a-z0-9-]{0,79}$").test(get("id").text()), "Metric id must be a slug.");
    let (title, unit) = (get("title"), get("unit"));
    need!(
        title.is_str() && !text::trim(title.s()).is_empty() && title.len() <= 160 && (unit.is_nullish() || unit.is_str()) && text::len(unit.s()) <= 20,
        "Supply a metric title and short unit."
    );
    need!(get("public").is_undefined() || get("public").is_bool(), "Metric public visibility must be boolean.");
    need!(get("points").is_arr() && get("points").len() <= 5000, "Supply up to 5000 metric points.");
    let points = V::obj();
    for point in get("points").list() {
        let at = match field(&point, "at")? {
            V::Num(at) => at,
            other => date::parse(&other.text()),
        };
        let value = point.get("value");
        need!(at.is_finite() && (value.is_null() || value.is_finite()), "Metric points need a valid timestamp and finite number or null.");
        let at = to_iso(at)?;
        points.set(&at, obj! { "at": &at, "value": value });
    }
    let sorted = V::from(points.values()).sort_by(|a, b| text::locale_compare(a.get("at").s(), b.get("at").s()));
    let interval = get("intervalSeconds").nullish(60);
    let stale = get("staleAfterSeconds").nullish_else(|| v(interval.num() * 3.0));
    need!(interval.is_finite() && interval.num() > 0.0 && stale.is_finite() && stale.num() > 0.0, "Metric intervals must be positive seconds.");
    need!(get("source").is_undefined() || get("source").is_str() && get("source").len() <= 80, "Metric source label is too long.");
    Ok(obj! {
        "id": get("id"), "title": text::trim(title.s()), "unit": unit.or(""), "public": get("public") == true,
        "intervalSeconds": interval, "staleAfterSeconds": stale, "source": get("source").or("manual"), "points": &sorted, "updatedAt": sorted.at(-1).get("at").or(V::Null)
    })
}
/// The part of each interval in which the monitor was up, in percent. Null when nothing is known about it.
pub fn availability_points(samples: &[Sample], from: f64, to: f64, interval_seconds: f64, max_gap: f64) -> Result<V> {
    let interval = interval_seconds * 1000.0;
    let mark = |at: f64| (at + 0.0).to_bits();
    let mut buckets: HashMap<u64, (f64, f64)> = HashMap::new();
    for pair in samples.windows(2) {
        let (sample, next) = (&pair[0], pair[1].at);
        let end = to.min(next);
        if next - sample.at > sample.get("maxGapMs").or(max_gap).num() {
            continue;
        }
        let mut cursor = from.max(sample.at);
        while cursor < end {
            let start = (cursor / interval).floor() * interval;
            let until = end.min(start + interval);
            let (known, up) = buckets.entry(mark(start)).or_default();
            *known += until - cursor;
            if sample.ok {
                *up += until - cursor;
            }
            cursor = until;
        }
    }
    let points = V::arr();
    let mut at = (from / interval).floor() * interval;
    while at < to {
        let value = buckets.get(&mark(at)).filter(|(known, _)| *known != 0.0).map(|(known, up)| 100.0 * up / known);
        points.push(obj! { "at": to_iso(at)?, "value": value });
        at += interval;
    }
    Ok(points)
}

pub struct PublicMetrics {
    pub sources: V,
    /// `{ at, ok }`, or null before the first one.
    pub last_collection: RefCell<V>,
    pub running: Flag,
    pub stopping: Flag,
    store: Rc<StateStore>,
    runtime: Rc<MonitorRuntime>,
    deployer: Rc<Deployer>,
    dry_run: bool,
    poll_interval_seconds: f64,
    auto_publish: bool,
    next_collect: Cell<f64>,
}
impl PublicMetrics {
    pub fn new(store: Rc<StateStore>, runtime: Rc<MonitorRuntime>, deployer: Rc<Deployer>, dry_run: bool, sources: V, poll_interval_seconds: f64, auto_publish: bool) -> Result<Rc<PublicMetrics>> {
        store.data().or_set("publicMetrics", V::obj);
        need!(poll_interval_seconds == 0.0 || poll_interval_seconds.is_finite() && poll_interval_seconds >= 30.0, "Metric polling must be disabled or at least 30 seconds.");
        let ids = sources.list().iter().map(|source| field(source, "id")).collect::<Result<V>>()?;
        need!(sources.is_arr() && sources.len() <= 100 && ids.unique().len() == sources.len(), "Metric sources need unique ids.");
        Ok(Rc::new(PublicMetrics {
            sources,
            last_collection: RefCell::new(V::Null),
            running: Flag::default(),
            stopping: Flag::default(),
            store,
            runtime,
            deployer,
            dry_run,
            poll_interval_seconds,
            auto_publish,
            next_collect: Cell::new(0.0),
        }))
    }
    pub fn list(&self) -> V {
        self.store.get("publicMetrics").values().into()
    }
    fn document(&self) -> V {
        obj! { "schemaVersion": 1, "series": self.list().filter(|series| series.get("public").truthy()) }
    }
    pub async fn ingest(&self, input: &V) -> Result<V> {
        let version = field(input, "schemaVersion")?;
        need!(version.is_undefined() || version == 1, "Unsupported metric schema.");
        let series = input.get("series").or_else(|| arr![input]);
        need!(series.is_arr() && series.len() <= 100, "Supply up to 100 metric series.");
        let normalized = series.list().iter().map(normalize_metric).collect::<Result<V>>()?;
        need!(normalized.map(|one| one.get("id")).unique().len() == normalized.len(), "Duplicate metric ids.");
        self.store
            .exclusive(async {
                let previous = self.store.get("publicMetrics");
                let next = previous.spread();
                normalized.list().iter().for_each(|one| next.set(one.get("id").text(), one));
                need!(next.len() <= 100, "Metric capacity is 100 series.");
                self.store.set("publicMetrics", next);
                self.store.save().inspect_err(|_| self.store.set("publicMetrics", previous))?;
                Ok(obj! { "series": &normalized })
            })
            .await
    }
    /// `range`: `{ from, to }` in milliseconds, each only when it is not the usual one.
    pub async fn collect(&self, id: &V, range: &V) -> Result<V> {
        let selected = if id.truthy() { self.sources.filter(|source| source.get("id") == *id) } else { self.sources.clone() };
        need!(!selected.is_empty(), "Configured metric source not found.", 404);
        let series = V::arr();
        for source in selected.list() {
            let window = source.get("windowSeconds").nullish(86400);
            need!(window.is_finite() && window.num() > 0.0, "Metric windowSeconds must be positive.");
            let limit = |key: &str, usual: f64| if range.get(key).is_undefined() { usual } else { range.get(key).as_num().unwrap_or(f64::NAN) };
            series.push(collect_metric(&source, limit("from", js::now() - window.num() * 1000.0), limit("to", js::now())).await?);
        }
        self.ingest(&obj! { "series": series }).await
    }
    pub async fn tick(&self) -> Result<()> {
        if self.running.get() || self.stopping.get() || self.poll_interval_seconds == 0.0 || self.sources.is_empty() || js::now() < self.next_collect.get() {
            return Ok(());
        }
        let _running = self.running.hold();
        self.next_collect.set(js::now() + self.poll_interval_seconds * 1000.0);
        let done = async {
            self.collect(&V::Undefined, &V::Undefined).await?;
            if self.auto_publish {
                self.publish().await?;
            }
            Ok(())
        }
        .await;
        self.last_collection.replace(obj! { "at": now_iso(), "ok": done.is_ok() });
        done
    }
    /// Makes series from the results of the monitors here: the latency, or the availability.
    pub async fn from_monitors(&self, input: &V) -> Result<V> {
        let definitions = field(input, "series")?;
        need!(definitions.is_arr() && definitions.len() <= 100, "Supply monitor metric definitions.");
        let limit = |key: &str, usual: f64| if input.get(key).truthy() { date::parse(&input.get(key).text()) } else { usual };
        let (from, to) = (limit("from", js::now() - DAY), limit("to", js::now()));
        need!(from.is_finite() && to.is_finite() && from < to, "Use valid from/to timestamps.");
        let monitors = self.runtime.monitors();
        let series = V::arr();
        for definition in definitions.list() {
            let (id, kind) = (if monitors.is_empty() { V::Undefined } else { field(&definition, "monitorId")? }, definition.get("kind"));
            need!(monitors.some(|monitor| monitor.get("id") == id), "Monitor not found.", 404);
            need!(matches!(kind.s(), "latency" | "availability"), "Choose latency or availability.");
            let interval = definition.get("intervalSeconds").or(60);
            need!(interval.num() > 0.0 && (to - from) / (interval.num() * 1000.0) <= 5000.0, "Choose a bounded aggregate interval.");
            let samples = self.store.samples_of(id.s());
            let points = if kind == "latency" {
                let inside: Vec<&Sample> = samples.iter().filter(|sample| sample.at >= from && sample.at <= to).collect();
                inside[inside.len().saturating_sub(5000)..].iter().map(|sample| obj! { "at": sample.at, "value": Some(sample.latency).filter(|latency| sample.ok && latency.is_finite()) }).collect()
            } else {
                availability_points(&samples, from, to, interval.num(), self.runtime.max_gap(id.s()))?
            };
            series.push(obj! { ..definition, "unit": if kind == "latency" { "ms" } else { "%" }, "source": "monitorbot", "points": points, "intervalSeconds": interval });
        }
        self.ingest(&obj! { "series": series }).await
    }
    pub async fn publish(&self) -> Result<V> {
        let document = self.document();
        if !self.dry_run {
            self.store.exclusive(self.deployer.deploy(&(document.json_pretty() + "\n"), METRICS_PATH, false)).await?;
        }
        Ok(obj! { "dryRun": self.dry_run, "filePath": METRICS_PATH, ..document })
    }
}
