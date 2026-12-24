use crate::{
    api::{access::service_access, events::EventDispatcher, store::StateStore},
    prelude::*,
    utils::deployer::Deployer,
};

/// The folder in `content/` for each type of record.
pub const RECORD_SECTIONS: [(&str, &str); 9] = [
    ("incident", "issues"),
    ("experiment", "experiments"),
    ("release-note", "release-notes"),
    ("changelog", "changelog"),
    ("roadmap", "roadmap"),
    ("eval-report", "evals"),
    ("agent-run", "agent-runs"),
    ("decision", "decisions"),
    ("research-note", "research"),
];
/// `recordSections[type]`
pub fn record_section(kind: &str) -> Option<&'static str> {
    RECORD_SECTIONS.iter().find(|(name, _)| *name == kind).map(|(_, section)| *section)
}
/// What a post can say in fixed places. All of it is optional, so an old post stays valid.
const FACTS: [&str; 11] = ["works", "broken", "workaround", "nextUpdate", "impactStart", "impacts", "seenAt", "confirmedAt", "unconfirmed", "falseAlarm", "places"];
const FIELDS: [&str; 14] = ["id", "recordType", "kind", "title", "date", "state", "severity", "pin", "affected", "summary", "body", "scheduledStart", "scheduledEnd", "resolvedAt"];

fn string(value: &V, name: &str, max: usize, empty: bool) -> Result<V> {
    need!(value.as_str().is_some_and(|text| text::len(text) <= max && (empty || !text::trim(text).is_empty()) && !text.contains('\0')), format!("{name} must be a string of at most {max} characters."));
    Ok(value.clone())
}
fn time(value: &V) -> f64 {
    value.as_str().map_or(f64::NAN, date::parse)
}
/// `previous` and `forced_type` are undefined when there are none.
pub fn normalize_record(input: &V, previous: &V, forced_type: &V) -> Result<V> {
    need!(input.is_obj(), "Expected a JSON object.");
    need!(input.keys().iter().all(|key| FIELDS.contains(&&**key) || FACTS.contains(&&**key)), "Unknown record field.");
    let kind = previous.get("recordType").or(forced_type).or(input.get("recordType")).or("incident");
    need!(kind.as_str().is_some_and(|kind| record_section(kind).is_some()), "Unsupported recordType.");
    need!(input.get("recordType").falsy() || input.get("recordType") == kind, "recordType cannot change.");
    for field in ["id", "date"] {
        need!(previous.falsy() || !input.has(field) || input.get(field) == previous.get(field), format!("{field} cannot change."));
    }
    let incident = kind == "incident";
    let value = obj! { ..previous, ..input, "recordType": &kind };
    let id = value.get("id").or_else(|| crypto::uuid().into());
    need!(id.as_str().is_some_and(|id| re!(r"^[a-z0-9][a-z0-9-]{0,79}$").test(id)), "id must be a lowercase slug, up to 80 characters.");
    let date = value.get("date").or_else(|| now_iso().into());
    need!(date.as_str().is_some_and(|date| re!(r"^\d{4}-\d\d-\d\dT.*(?:Z|[+-]\d\d:\d\d)$").test(date)) && time(&date).is_finite(), "date must be an ISO timestamp with timezone.");
    let state = value.get("state").nullish(if matches!(kind.s(), "incident" | "experiment" | "roadmap") { "active" } else { "completed" });
    need!(matches!(state.s(), "active" | "completed" | "archived"), "Invalid state.");
    let severity = value.get("severity").nullish(if incident { "notice" } else { "none" });
    need!(matches!(severity.s(), "notice" | "disrupted" | "down") || severity == "none" && !incident, "Invalid severity.");
    need!(value.get("pin").is_undefined() || value.get("pin").is_bool(), "pin must be boolean.");
    let affected = value.get("affected").nullish_else(V::arr);
    need!(affected.is_arr() && affected.len() <= 100, "affected must be an array of at most 100 system names.");
    for name in affected.list() {
        string(&name, "affected name", 200, false)?;
    }
    let resolved = input.get("resolvedAt");
    need!(resolved.falsy() || incident && state != "active" && time(&resolved).is_finite() && time(&resolved) >= time(&date), "resolvedAt must follow the incident date and requires a completed/archived incident.");
    need!(previous.get("resolvedAt").falsy() || resolved.falsy() || resolved == previous.get("resolvedAt"), "resolvedAt cannot change after resolution.");
    let window = V::obj();
    let (start, end) = (value.get("scheduledStart"), value.get("scheduledEnd"));
    if start.truthy() || end.truthy() {
        need!(incident && value.get("kind") == "maintenance", "Scheduled windows belong to maintenance records.");
        let zoned = |at: &V| at.as_str().is_some_and(|at| re!(r"T.*(?:Z|[+-]\d\d:\d\d)$").test(at)) && time(at).is_finite();
        need!(zoned(&start) && zoned(&end) && time(&end) > time(&start), "Maintenance end must follow start, with explicit timezones.");
        window.assign(&obj! { "scheduledStart": start, "scheduledEnd": end });
    }
    let facts = facts(&value, incident, &date, &affected)?;
    // The worst part gives the whole post its severity.
    let severity = ["down", "disrupted", "notice"].iter().find(|one| facts.get("impacts").values().iter().any(|value| value == *one)).map_or(severity, |one| v(*one));
    let state = if facts.get("falseAlarm").truthy() { v("completed") } else { state };
    let now = now_iso();
    let marks = marks(previous, &value.get("body").nullish("").text(), &now);
    Ok(obj! {
        ..window, ..facts, ..(!marks.is_empty()).then(|| obj! { "marks": marks }), "id": id, "recordType": &kind, "kind": string(&value.get("kind").nullish(&kind), "kind", 80, false)?,
        "title": string(&value.get("title"), "title", 300, false)?, "date": date, "state": &state, "severity": severity, "pin": value.get("pin").nullish(false),
        "affected": affected.unique(), "summary": string(&value.get("summary").nullish(""), "summary", 2000, true)?,
        "body": string(&value.get("body").nullish(""), "body", 100_000, true)?, "revision": previous.get("revision").or(0).num() + 1.0,
        "updatedAt": &now,
        "resolvedAt": if incident && state != "active" { previous.get("resolvedAt").or(resolved).or(&now) } else { V::Null },
        // A post that was in the site before Monitor. Only setup/site.rs sets these.
        ..previous.get("file").truthy().then(|| obj! { "file": previous.get("file"), "front": previous.get("front").or_else(V::obj) })
    })
}
/// Where each update of the text ends, and its time. An update is new text after the old text. Any other change of the text starts again.
fn marks(previous: &V, body: &str, now: &str) -> V {
    let (old, known) = (previous.get("body").text(), previous.get("marks").or_else(V::arr));
    if previous.falsy() || previous.get("recordType") != "incident" || previous.get("file").truthy() || text::trim(&old).is_empty() || body.contains("{{<") {
        return V::arr();
    }
    let Some(more) = body.strip_prefix(old.as_str()) else { return V::arr() };
    let made = if known.is_empty() { arr![obj! { "at": previous.get("date"), "end": old.len() as f64 }] } else { known.spread() };
    if !text::trim(more).is_empty() {
        made.push(obj! { "at": now, "end": body.len() as f64 });
        return made;
    }
    known
}
/// The text with the time of each update, as the status page reads it.
fn marked_body(record: &V) -> String {
    let (body, mut made, mut from) = (record.get("body").text(), String::new(), 0);
    for mark in record.get("marks").or_else(V::arr).list() {
        let end = mark.get("end").num() as usize;
        let Some(part) = body.get(from..end) else { return body };
        made += &format!("{}{} {{{{< track \"{}\" >}}}}", if from > 0 { "\n\n" } else { "" }, text::trim(part), mark.get("at").text());
        from = end;
    }
    made + body.get(from..).unwrap_or("")
}
fn facts(value: &V, incident: bool, date: &V, affected: &V) -> Result<V> {
    let made = V::obj();
    for key in FACTS {
        let one = value.get(key);
        // Null, an empty text and false take a fact away.
        if one.falsy() {
            continue;
        }
        need!(incident, format!("{key} belongs to an incident."));
        match key {
            "works" | "broken" | "workaround" => drop(string(&one, key, 1000, false)?),
            "unconfirmed" | "falseAlarm" => need!(one.is_bool(), format!("{key} must be boolean.")),
            "places" => need!(one.as_str().is_some_and(|one| re!(r"^\d{1,3}/\d{1,3}$").test(one)), "places is a text such as 2/3."),
            "impacts" => {
                need!(one.is_obj(), "impacts gives a severity to each component.");
                for (name, severity) in one.entries() {
                    need!(affected.includes(name.as_ref()), format!("impacts names {name}, but affected does not."));
                    need!(matches!(severity.s(), "notice" | "disrupted" | "down"), "A severity in impacts is notice, disrupted or down.");
                }
                if one.keys().is_empty() {
                    continue;
                }
            }
            _ => {
                need!(one.as_str().is_some_and(|one| re!(r"^\d{4}-\d\d-\d\dT.*(?:Z|[+-]\d\d:\d\d)$").test(one)) && time(&one).is_finite(), format!("{key} must be an ISO timestamp with timezone."));
                need!(key != "impactStart" || time(&one) <= time(date), "impactStart is the start of the problem. It cannot be later than the post.");
            }
        }
        made.set(key, one);
    }
    Ok(made)
}
pub fn record_markdown(record: &V) -> String {
    let front = obj! {
        "title": record.get("title"), "date": record.get("date"), "id": record.get("id"),
        "affected": record.get("affected"), "severity": record.get("severity"), "pin": record.get("pin"), "summary": record.get("summary"),
        "recordKind": record.get("kind"), "automated": true, "lastmod": record.get("updatedAt")
    };
    if record.get("recordType") == "incident" {
        front.set("section", "issue");
        front.set("resolved", record.get("state") != "active");
        if matches!(record.get("kind").s(), "maintenance" | "announcement") {
            front.set("informational", true);
            front.set("resolved", true);
        }
        for key in FACTS {
            if record.get(key).truthy() {
                front.set(key, record.get(key));
            }
        }
        if record.get("falseAlarm").truthy() {
            front.set("informational", true);
        }
        if record.get("scheduledStart").truthy() {
            front.set("scheduledStart", record.get("scheduledStart"));
            front.set("scheduledEnd", record.get("scheduledEnd"));
        }
        if record.get("resolvedAt").truthy() {
            front.set("resolvedWhen", record.get("resolvedAt"));
        }
    } else {
        front.set("recordType", record.get("recordType"));
        front.set("state", record.get("state"));
    }
    // The date and the unknown settings stay as the person wrote them.
    front.assign(&record.get("front"));
    // JSON is valid YAML frontmatter and cannot be escaped by a quoted title or newline.
    format!("---\n{}\n---\n\n{}\n", front.json_pretty(), marked_body(record))
}
pub fn content_path(record: &V) -> String {
    if record.get("file").truthy() {
        return record.get("file").text();
    }
    format!("content/{}/monitorbot-{}.md", record_section(record.get("recordType").s()).unwrap_or("undefined"), record.get("id"))
}
/// The mark of one request, to tell a retry from a new request with an old key.
pub fn fingerprint(method: &str, pathname: &str, raw: &[u8]) -> String {
    crypto::sha256_hex([method.as_bytes(), b"\n", pathname.as_bytes(), b"\n", raw].concat())
}

/// The options of `RecordService::write`. `Write::default()` has none.
pub struct Write {
    /// The record to change. Undefined makes a new one.
    pub id: V,
    pub expected_revision: V,
    pub request_key: V,
    pub fingerprint: V,
    pub forced_type: V,
    pub private_source: V,
    pub emit_events: bool,
    pub preserve_unknown_resolution: bool,
    pub principal: V,
}
impl Default for Write {
    fn default() -> Write {
        let none = V::Undefined;
        Write { id: none.clone(), expected_revision: none.clone(), request_key: none.clone(), fingerprint: none.clone(), forced_type: none.clone(), private_source: none.clone(), emit_events: true, preserve_unknown_resolution: false, principal: none }
    }
}

pub struct RecordService {
    pub store: Rc<StateStore>,
    deployer: Rc<Deployer>,
    pub dry_run: bool,
    events: Rc<EventDispatcher>,
    pub running: Flag,
    next_try: Cell<f64>,
    tries: Cell<i32>,
}
impl RecordService {
    pub fn new(store: Rc<StateStore>, deployer: Rc<Deployer>, dry_run: bool, events: Rc<EventDispatcher>) -> Rc<RecordService> {
        Rc::new(RecordService { store, deployer, dry_run, events, running: Flag::default(), next_try: Cell::new(0.0), tries: Cell::new(0) })
    }
    pub fn list(&self) -> V {
        self.store.get("records").values().into()
    }
    pub fn get(&self, id: &V) -> Result<V> {
        let value = self.store.get("records").by(id);
        need!(value.truthy(), "Record not found.", 404);
        Ok(value)
    }
    fn save_pending(&self, pending: V) -> Result<()> {
        let previous = self.store.get("pending");
        self.store.set("pending", pending);
        self.store.save().inspect_err(|_| self.store.set("pending", previous))
    }
    pub async fn write(&self, input: &V, options: Write) -> Result<V> {
        service_access(&options.principal, "write")?;
        self.store
            .exclusive(async {
                let Write { id, expected_revision, request_key, fingerprint, forced_type, private_source, emit_events, preserve_unknown_resolution, .. } = options;
                self.store.prune_deliveries();
                let prior = if request_key.truthy() { self.store.get("deliveries").by(&request_key) } else { V::Undefined };
                if prior.truthy() {
                    need!(prior.get("fingerprint") == fingerprint, "Idempotency key was already used for a different request.", 409);
                    return Ok(obj! { ..prior.get("result"), "replayed": true });
                }
                self.store.make_delivery_room();
                // An earlier publication must finish first, or the files on the status site get out of order.
                let pending = self.store.get("pending");
                if pending.truthy() && pending.get("key") != request_key {
                    if let Err(error) = self.finish().await {
                        log_error!("An earlier publication is still unfinished: {error}");
                    }
                    need!(self.store.get("pending").falsy(), "An earlier publication is unfinished. MonitorBot repeats it by itself. Send this request again in a minute.", 409);
                }
                let previous = if id.truthy() { self.get(&id)? } else { V::Undefined };
                need!(previous.falsy() || expected_revision == previous.get("revision"), "If-Match revision is stale or missing.", 412);
                let record = normalize_record(input, &previous, &forced_type)?;
                need!(previous.truthy() || !self.store.get("records").has(record.get("id").s()), "Record already exists.", 409);
                if preserve_unknown_resolution && previous.falsy() && record.get("recordType") == "incident" && record.get("state") != "active" && input.get("resolvedAt").falsy() {
                    record.set("resolvedAt", V::Null);
                }
                let source = private_source.or(previous.get("privateSource"));
                if source.truthy() {
                    record.set("privateSource", source);
                }
                let result = obj! { "record": &record, "filePath": content_path(&record), "dryRun": self.dry_run };
                if !self.dry_run {
                    // Persist the exact intended write before publishing; failed requests can be retried safely.
                    need!(request_key.truthy(), "Idempotency-Key is required for writes.");
                    let pending = self.store.get("pending");
                    if pending.truthy() {
                        need!(pending.get("fingerprint") == fingerprint, "Pending request differs.", 409);
                    } else {
                        self.save_pending(obj! { "key": request_key, "fingerprint": fingerprint, "result": result, "emitEvents": emit_events })?;
                        self.next_try.set(0.0);
                        self.tries.set(0);
                    }
                    return self.finish().await;
                }
                self.settle(async {
                    if request_key.truthy() {
                        self.store.get("deliveries").set(request_key.s(), obj! { "fingerprint": fingerprint, "result": &result, "expires": js::now() + 86_400_000.0 });
                    }
                    Ok(())
                })
                .await?;
                Ok(result)
            })
            .await
    }
    /// Publish the reserved record and close its reservation. Call this inside `store.exclusive` only.
    async fn finish(&self) -> Result<V> {
        let pending = self.store.get("pending");
        let (result, record) = (pending.get("result"), pending.dig("result.record"));
        let previous = self.store.get("records").by(&record.get("id"));
        if let Err(error) = self.deployer.deploy(&record_markdown(&record), result.get("filePath").s(), previous.falsy()).await {
            if error.status == 409 {
                // A known pre-write collision did not publish anything and must not block other records.
                self.save_pending(V::Null)?;
            } else {
                // The next try waits 5 seconds, then twice as long each time, up to 5 minutes.
                self.next_try.set(js::now() + (5000.0 * f64::from(2_i32.pow(self.tries.get().min(6) as u32))).min(300_000.0));
                self.tries.set(self.tries.get() + 1);
            }
            return Err(error);
        }
        self.settle(async {
            self.store.get("records").set(record.get("id").s(), &record);
            self.store.set("pending", V::Null);
            if pending.get("emitEvents").nullish(true).truthy() {
                let field = |name: &str| record.get(name);
                let data = obj! {
                    "id": field("id"), "title": field("title"), "recordType": field("recordType"), "kind": field("kind"), "state": field("state"),
                    "severity": field("severity"), "affected": field("affected"), "summary": field("summary"), "revision": field("revision"), "filePath": result.get("filePath"), "previousState": previous.get("state").or_null()
                };
                self.events.enqueue("record.published", &data).await?;
            }
            self.store.get("deliveries").set(pending.get("key").s(), obj! { "fingerprint": pending.get("fingerprint"), "result": &result, "expires": js::now() + 86_400_000.0 });
            Ok(())
        })
        .await?;
        Ok(result)
    }
    /// Publish acknowledgements, revisions, replay keys, and outbox entries
    /// become visible together only if their final durable save succeeds.
    async fn settle(&self, change: impl Future<Output = Result<()>>) -> Result<()> {
        let before = self.store.data();
        self.store.set_data(obj! { ..&before, "records": before.get("records").spread(), "deliveries": before.get("deliveries").spread(), "events": before.get("events").spread() });
        let done = change.await.and_then(|()| self.store.save());
        done.inspect_err(|_| self.store.set_data(before))
    }
    /// Try the unfinished publication now. A failure stays with the main loop.
    pub async fn retry(&self) {
        self.next_try.set(0.0);
        if let Err(error) = self.tick().await {
            log_error!("An earlier publication is still unfinished: {error}");
        }
    }
    /// The main loop calls this. A publication that failed goes out as soon as the status site can be reached again.
    pub async fn tick(&self) -> Result<()> {
        if self.dry_run || self.running.get() || self.store.get("pending").falsy() || js::now() < self.next_try.get() {
            return Ok(());
        }
        let _running = self.running.hold();
        self.store
            .exclusive(async {
                let title = self.store.get("pending").dig("result.record.title");
                if title.truthy() {
                    self.finish().await?;
                    log_info!("Published after an earlier failure: {title}");
                }
                Ok(())
            })
            .await
    }
}
