//! Moves records, monitors, check history and subscribers from one MonitorBot to another, and the incidents of a Statuspage account.
//! A person first sees a preview. Only that exact document can be applied then, and it notifies nobody.
use std::collections::{HashMap, HashSet};

use crate::{
    api::{
        records::{RecordService, Write, normalize_record},
        runtime::MonitorRuntime,
        samples::Sample,
        store::StateStore,
    },
    imports::providers::parse_json,
    integrations::providers::{field, to_iso},
    monitoring::{catalog::validate_monitor, diagnostics::redact_definition, upstreams::sort_by_time},
    prelude::*,
    response::subscribers::{Subscribers, parse_csv, parse_subscriber_csv, preferences},
};

const FIELDS: [&str; 14] = ["id", "recordType", "kind", "title", "date", "state", "severity", "pin", "affected", "summary", "body", "scheduledStart", "scheduledEnd", "resolvedAt"];
const PRIVATE_FIELDS: [&str; 4] = ["revision", "updatedAt", "filePath", "privateSource"];
const MAX_SAMPLES: usize = 50_000;

fn hash(value: &V) -> String {
    crypto::sha256_hex(value.json())
}
fn input_of(record: &V) -> V {
    V::from_entries(FIELDS.iter().map(|key| (key, record.get(key))).filter(|(_, value)| !value.is_nullish()))
}
/// The record as MonitorBot would keep it. The time of resolution stays unknown when the document does not tell it.
fn canonical(raw: &V) -> Result<V> {
    let record = normalize_record(raw, &V::Undefined, &V::Undefined)?;
    if record.get("recordType") == "incident" && record.get("state") != "active" && raw.get("resolvedAt").falsy() {
        record.set("resolvedAt", V::Null);
    }
    Ok(record)
}
/// `[...value]`, which is a TypeError for a value that is no list.
fn items(value: &V) -> Result<Vec<V>> {
    match value {
        V::Arr(_) => Ok(value.list()),
        V::Str(text) => Ok(text.chars().map(|letter| letter.to_string().into()).collect()),
        _ => Err(Error::named("TypeError", "The value is not iterable")),
    }
}
/// The list of a document, or an empty one. Another value, or a longer list, is refused.
fn limited(input: &V, key: &str, max: usize, message: &str) -> Result<Vec<V>> {
    let list = input.get(key).or_else(V::arr);
    need!(list.is_arr() && list.len() <= max, message);
    Ok(list.list())
}
fn csv(input: &V, key: &str, columns: &[&str]) -> Result<V> {
    let text = input.get(key);
    need!(text.is_str(), "Supply a CSV file up to 5 MiB.");
    parse_csv(text.s(), columns)
}
fn source_document(input: &V) -> Result<V> {
    if field(input, "format")? != "statuspage-incidents" {
        return Ok(input.clone());
    }
    need!(input.get("incidents").is_arr(), "Statuspage history needs incidents.");
    let records = input.get("incidents").list().iter().map(|incident| statuspage_record(incident, &input.get("componentNames"))).collect::<Result<Vec<V>>>()?;
    Ok(obj! {
        "schemaVersion": 1, "kind": "cstate-export", "records": records,
        "warnings": arr!["Statuspage import maps public incident fields only. Missing component names retain their original ids; supply componentNames for explicit mapping."]
    })
}
fn statuspage_record(incident: &V, names: &V) -> Result<V> {
    let id = re!("[^a-z0-9-]", "g").replace(field(incident, "id")?.text().to_lowercase(), |found| "-".repeat(text::len(found.s(0))));
    let (resolved, impact) = (incident.get("resolved_at"), incident.get("impact"));
    let components = incident.get("components").or_else(V::arr);
    if !components.is_arr() {
        return Err(Error::named("TypeError", "(i.components || []).map is not a function"));
    }
    let affected = components.list().iter().map(|component| Ok(field(component, "name")?.or_else(|| names.by(&component.get("id"))).or_else(|| component.get("id").text().into()))).collect::<Result<Vec<V>>>()?;
    let updates = items(&incident.get("incident_updates").or_else(V::arr))?;
    if updates.iter().any(V::is_nullish) {
        return field(&V::Null, "created_at");
    }
    let updates = sort_by_time(updates, |update| date::parse(&update.get("created_at").text()), |a, b| a - b < 0.0);
    let body: Vec<String> = updates.iter().map(|update| format!("### {}\n\n{}", update.get("created_at"), update.get("body"))).collect();
    Ok(obj! {
        "id": format!("statuspage-{id}"), "recordType": "incident", "title": incident.get("name"), "date": incident.get("created_at"), "state": if resolved.truthy() { "completed" } else { "active" },
        ..resolved.truthy().then(|| obj! { "resolvedAt": resolved }),
        "severity": match impact.s() { "major" | "critical" => "down", "minor" => "disrupted", _ => "notice" }, "affected": affected, "body": body.join("\n\n")
    })
}

pub struct MigrationService {
    store: Rc<StateStore>,
    records: Rc<RecordService>,
    runtime: Rc<MonitorRuntime>,
    subscribers: Rc<Subscribers>,
}
impl MigrationService {
    pub fn new(store: Rc<StateStore>, records: Rc<RecordService>, runtime: Rc<MonitorRuntime>, subscribers: Rc<Subscribers>) -> MigrationService {
        MigrationService { store, records, runtime, subscribers }
    }
    /// What `apply` would do, with the hash that it asks for. It changes nothing.
    pub fn preview(&self, original: &V) -> Result<V> {
        let input = source_document(original)?.spread();
        if input.has("incidentCSV") {
            let rows = csv(&input, "incidentCSV", &["id", "title", "date", "state"])?.list();
            let records = rows.iter().map(|row| {
                let affected = if row.get("affected").truthy() { parse_json(row.get("affected").s())? } else { V::arr() };
                let filled = V::from_entries(row.entries().into_iter().filter(|(_, value)| *value != ""));
                Ok(obj! { ..filled, "recordType": "incident", "affected": affected, ..row.get("pin").truthy().then(|| obj! { "pin": row.get("pin") == "true" }) })
            });
            input.set("records", records.collect::<Result<Vec<V>>>()?);
        }
        if input.has("sampleCSV") {
            let rows = csv(&input, "sampleCSV", &["monitorId", "at", "ok", "latencyMs"])?;
            input.set("samples", rows.map(|row| {
                let (ok, latency) = (row.get("ok"), row.get("latencyMs"));
                let ok = match ok.s() {
                    "true" => true.into(),
                    "false" => false.into(),
                    _ => ok,
                };
                obj! { ..row, "ok": ok, "latencyMs": if latency == "" { V::Null } else { text::number(latency.s()).into() } }
            }));
        }
        need!(input.get("schemaVersion") == 1 && input.get("kind") == "cstate-export", "Use canonical cstate-export schemaVersion 1 or a documented history format.");
        let warnings = V::from_list(items(&input.get("warnings").or_else(V::arr))?);
        let (records, conflicts) = self.preview_records(&input, &warnings)?;
        let present = self.runtime.monitors();
        let monitors = V::arr();
        for raw in limited(&input, "monitors", 1000, "Import up to 1000 monitors.")? {
            monitors.push(validate_monitor(&obj! { ..&raw, "enabled": false })?);
            if raw.json().contains("[redacted]") {
                warnings.push(format!("Monitor {}: redacted credentials must be restored privately before enabling.", raw.get("id")));
            }
            if present.some(|monitor| monitor.get("id") == raw.get("id")) {
                warnings.push(format!("Monitor {}: already exists and will be skipped.", raw.get("id")));
            }
        }
        let known = present.list().iter().chain(&monitors.list()).map(|monitor| monitor.get("id").text()).chain(self.store.get("monitorArchives").keys().iter().map(ToString::to_string)).collect();
        let samples = self.preview_samples(&input, &known, &warnings)?;
        let subscribers = preview_subscribers(&input)?;
        if !subscribers.is_empty() {
            warnings.push("New active addresses become pending. Existing unsubscribed/suppressed records stay suppressed. No mail is sent.");
        }
        let can_apply = conflicts.is_empty();
        Ok(obj! {
            "hash": hash(original), "counts": obj! { "records": records.len(), "monitors": monitors.len(), "samples": samples.len(), "subscribers": subscribers.len() },
            "records": records, "monitors": monitors, "samples": samples, "subscribers": subscribers, "warnings": warnings, "conflicts": conflicts, "canApply": can_apply
        })
    }
    fn preview_records(&self, input: &V, warnings: &V) -> Result<(V, V)> {
        let (records, conflicts, mut ids) = (V::arr(), V::arr(), HashSet::new());
        for raw in limited(input, "records", 1000, "Import up to 1000 records per batch.")? {
            if raw.is_nullish() {
                return Err(Error::named("TypeError", "Cannot convert undefined or null to object"));
            }
            let extra: Vec<Rc<str>> = raw.keys().into_iter().filter(|key| !FIELDS.contains(&&**key) && !PRIVATE_FIELDS.contains(&&**key)).collect();
            if !extra.is_empty() {
                warnings.push(format!("Record {}: unsupported fields {}.", raw.get("id").or_else(|| raw.get("title")), extra.join(", ")));
            }
            need!(raw.get("id").is_str() && raw.get("date").truthy(), "Canonical records need explicit ids and original dates.");
            let value = input_of(&raw);
            let record = canonical(&value)?;
            records.push(&value);
            ids.insert(value.get("id").text());
            let existing = self.store.get("records").by(&record.get("id"));
            if existing.truthy() && hash(&input_of(&canonical(&input_of(&existing))?)) != hash(&input_of(&record)) {
                conflicts.push(obj! { "type": "record", "id": record.get("id"), "reason": "Existing managed record differs; import never overwrites it." });
            }
        }
        need!(ids.len() == records.len(), "Canonical records need explicit unique ids.");
        Ok((records, conflicts))
    }
    fn preview_samples(&self, input: &V, known: &HashSet<String>, warnings: &V) -> Result<V> {
        let samples = limited(input, "samples", 100_000, "Import up to 100000 samples.")?;
        let (normal, mut times, mut order) = (V::arr(), HashMap::<String, HashSet<u64>>::new(), Vec::new());
        for sample in &samples {
            let at = field(sample, "at")?;
            let at = at.as_num().unwrap_or_else(|| date::parse(&at.text()));
            let (id, ok, latency) = (sample.get("monitorId"), sample.get("ok"), sample.get("latencyMs"));
            let measured = latency.is_nullish() || latency.as_num().is_some_and(|ms| ms.is_finite() && ms >= 0.0);
            need!(id.as_str().is_some_and(|id| known.contains(id)) && at.is_finite() && ok.is_bool() && measured, "Samples need a known monitor, timestamp, boolean ok and nonnegative latency or null.");
            normal.push(obj! { "monitorId": &id, "at": at, "ok": ok, "latencyMs": latency.or_null() });
            let seen = times.entry(id.text()).or_insert_with(|| {
                order.push(id.text());
                self.store.samples_of(id.s()).iter().map(|sample| moment(sample.at)).collect()
            });
            seen.insert(moment(at));
        }
        for id in order {
            need!(times[&id].len() <= MAX_SAMPLES, format!("Monitor {id}: merged sample history exceeds the 50000-sample limit."));
        }
        if samples.iter().any(|sample| sample.get("diagnostics").truthy() || sample.get("reason").truthy()) {
            warnings.push("Private diagnostics/reasons are excluded from migration samples.");
        }
        Ok(normal)
    }
    pub fn export(&self, include_secrets: bool) -> Result<V> {
        let monitors = self.runtime.export(include_secrets)?.get("monitors").spread();
        for archived in self.store.get("monitorArchives").values() {
            let site = if include_secrets { archived.get("site") } else { redact_definition(&archived.get("site"))? };
            let kind = archived.get("type");
            monitors.push(obj! { ..site, "id": archived.get("id"), "type": if kind == "port" { "tcp".into() } else { kind }, "enabled": false, "archived": true });
        }
        let samples = V::arr();
        for (id, list) in self.store.samples() {
            for sample in list.iter() {
                let latency = sample.to_v().get("latencyMs");
                samples.push(obj! { "monitorId": id.as_str(), "at": to_iso(sample.at)?, "ok": sample.ok, "latencyMs": latency });
            }
        }
        let subscribers = self.subscribers.list(&V::Undefined).filter(|one| one.get("channel") == "email").map(|one| obj! { "email": one.get("email"), "status": one.get("status"), "preferences": one.get("preferences") });
        Ok(obj! {
            "schemaVersion": 1, "kind": "cstate-export", "exportedAt": now_iso(), "records": self.records.list().map(input_of), "monitors": monitors, "samples": samples, "subscribers": subscribers,
            "warnings": arr!["Private export: contains subscriber addresses. Tokens, response notes, source metadata and detailed diagnostics are omitted. Monitors have redacted credentials unless a full export was explicitly selected. Archived source monitors restore paused; their samples are retained."]
        })
    }
    /// Imported monitors stay paused, and nobody gets a message. A second run with the same document adds nothing.
    pub async fn apply(&self, original: &V, expected_hash: &V, principal: &V) -> Result<V> {
        let preview = self.preview(original)?;
        let hash = preview.get("hash");
        need!(*expected_hash == hash, "Preview this exact document before applying.", 409);
        need!(preview.get("canApply").truthy(), "Resolve the listed import conflicts first.", 409);
        need!(!self.records.dry_run, "Migration apply requires publication mode; preview remains available in dry-run.", 409);
        let monitors = if preview.get("monitors").is_empty() { obj! { "added": arr![], "skipped": arr![] } } else { self.runtime.add_monitors(&preview.get("monitors"), principal).await? };
        let published = V::arr();
        for record in preview.get("records").list() {
            let id = record.get("id");
            if self.store.get("records").by(&id).truthy() {
                continue;
            }
            let options = Write { request_key: format!("migration:{hash}:{id}").into(), fingerprint: hash.clone(), emit_events: false, preserve_unknown_resolution: true, ..Write::default() };
            self.records.write(&record, options).await?;
            published.push(id);
        }
        self.store.exclusive(async { self.merge_samples(&preview.get("samples")) }).await?;
        let subscribers = if preview.get("subscribers").is_empty() {
            obj! { "added": 0, "skipped": 0, "sent": 0 }
        } else {
            self.subscribers.import(&obj! { "subscribers": preview.get("subscribers").map(|one| obj! { ..one, ..one.get("preferences") }) }).await?
        };
        Ok(obj! { "imported": obj! { "records": published, "monitors": monitors, "samples": preview.get("samples").len(), "subscribers": subscribers }, "notifications": 0, "monitorsEnabled": 0 })
    }
    /// A sample that MonitorBot has for the same moment wins.
    fn merge_samples(&self, samples: &V) -> Result<()> {
        let mut added: HashMap<String, Vec<V>> = HashMap::new();
        for sample in samples.list() {
            added.entry(sample.get("monitorId").text()).or_default().push(sample);
        }
        let before = self.store.samples();
        for (id, new) in added {
            let mut merged: Vec<Sample> = Vec::new();
            let mut places: HashMap<u64, usize> = HashMap::new();
            for sample in self.store.samples_of(&id).iter() {
                match places.get(&moment(sample.at)) {
                    Some(place) => merged[*place] = sample.clone(),
                    None => {
                        places.insert(moment(sample.at), merged.len());
                        merged.push(sample.clone());
                    }
                }
            }
            for sample in new {
                let at = moment(sample.get("at").num());
                if !places.contains_key(&at) {
                    places.insert(at, merged.len());
                    merged.push(Sample::from_v(&obj! { ..sample.without(&["monitorId"]), "imported": true }));
                }
            }
            merged.sort_by(|a, b| a.at.total_cmp(&b.at));
            merged.drain(..merged.len().saturating_sub(MAX_SAMPLES));
            self.store.set_samples(&id, Some(Rc::new(merged)));
        }
        self.store.save().inspect_err(|_| self.store.replace_samples(before))
    }
}
/// A time as a key: 0 and -0 are the same moment.
fn moment(at: f64) -> u64 {
    (at + 0.0).to_bits()
}
fn preview_subscribers(input: &V) -> Result<V> {
    let rows = if input.has("subscriberCSV") { parse_subscriber_csv(&input.get("subscriberCSV"))? } else { input.get("subscribers").or_else(V::arr) };
    need!(rows.is_arr() && rows.len() <= 10_000, "Import up to 10000 email subscribers.");
    let subscribers = rows.list().into_iter().map(|row| {
        let (email, status) = (field(&row, "email")?, row.get("status"));
        need!(email.as_str().is_some_and(|email| text::len(email) <= 254 && re!(r"^[^\s@]+@[^\s@]+\.[^\s@]+$").test(email)), "Subscribers need a valid email.");
        need!(status.falsy() || matches!(status.s(), "active" | "pending" | "unsubscribed" | "suppressed"), "Invalid subscriber status.");
        // A CSV file holds these lists as JSON.
        let list = |key: &str| {
            let value = row.get(key);
            if value.is_arr() || value.falsy() { Ok(value.or(V::Undefined)) } else { parse_json(&value.text()) }
        };
        let chosen = match row.get("preferences") {
            given if given.truthy() => given,
            _ => obj! { "components": list("components")?, "events": list("events")?, "recordTypes": list("recordTypes")? },
        };
        Ok(obj! { "email": email, "status": status, "preferences": preferences(&chosen)? })
    });
    Ok(subscribers.collect::<Result<Vec<V>>>()?.into())
}
