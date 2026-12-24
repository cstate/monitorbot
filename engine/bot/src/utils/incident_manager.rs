use std::path::{Path, PathBuf};

use crate::{
    api::records::{normalize_record, record_markdown, record_section},
    config::config::config,
    prelude::*,
    utils::{deployer::Deployer, monitor_identity::monitor_identity},
};

pub struct IncidentManager {
    config: V,
    deployer: Rc<Deployer>,
    state_file: PathBuf,
    state: V,
    publications: V,
}
fn has_history(state: &V) -> bool {
    ["incidentCreated", "recordCreated", "record", "pending"].iter().any(|key| state.get(key).truthy())
}
fn slug(value: &str) -> String {
    let text = re!("[^a-z0-9-]+", "g").swap(value.to_lowercase(), "-");
    let text = text::cut(text.trim_matches('-'), 40);
    if text.is_empty() { "monitor".into() } else { text.into() }
}
fn dashed(value: &V) -> String {
    re!(r"\s+", "g").swap(value.text(), "-").to_lowercase()
}
fn publication(id: &V, title: &str, site: &V, record_type: &str, kind: &str, state: &V, severity: &V, summary: &str) -> V {
    obj! { "id": id, "title": title, "recordType": record_type, "kind": kind, "state": state, "severity": severity, "affected": arr![site.get("name")], "summary": summary }
}
fn incident_severity(severity: &V, fallback: &str) -> V {
    if ["notice", "disrupted", "down"].iter().any(|known| severity == known) { severity.clone() } else { v(fallback) }
}
fn yaml(value: impl Into<V>) -> String {
    value.into().or("").json()
}
fn record_body(message: &str, stamp: &str) -> String {
    format!("{message}\n\n{{{{< track \"{stamp}\" >}}}}\n")
}
fn incident_update(message: &str, stamp: &str) -> String {
    format!("*{message}* {{{{< track \"{stamp}\" >}}}}\n")
}
fn prepend_update(state: &V, message: &str, stamp: &str) {
    if !state.get("updates").is_arr() {
        state.set("updates", V::arr());
    }
    state.get("updates").unshift(incident_update(message, stamp));
}
fn incident_updates(state: &V) -> String {
    if state.get("updates").is_arr() { state.get("updates").join("") } else { String::new() }
}
/// `resolved_when`: undefined while the incident is open.
fn incident_markdown(id: &V, title: &str, description: &str, severity: &V, date: &V, resolved_when: &V, site: &V) -> String {
    let resolved_line = if resolved_when.truthy() { format!("\nresolvedWhen: {resolved_when}") } else { String::new() };
    format!(
        "---\ntitle: {}\ndate: {date}\nresolved: {}{resolved_line}\nseverity: \"{}\"\naffected:\n  - {}\nid: {}\nsection: issue\nautomated: true\n---\n\n{description}",
        yaml(title), resolved_when.truthy(), incident_severity(severity, "disrupted"), yaml(site.get("name")), yaml(id)
    )
}
fn experiment_markdown(id: &V, title: &str, description: &str, date: &V, state: &V, severity: &V, pin: &V, summary: &str, site: &V) -> String {
    let state = if ["active", "completed", "archived"].iter().any(|known| state == known) { state.s() } else { "active" };
    let severity = if severity == "notice" { "notice" } else { "none" };
    format!(
        "---\ntitle: {}\ndate: {date}\nrecordType: experiment\nrecordKind: experiment\nstate: {state}\nseverity: {severity}\npin: {}\naffected:\n  - {}\nsummary: {}\nid: {}\nautomated: true\n---\n\n{description}",
        yaml(title), pin.truthy(), yaml(site.get("name")), yaml(summary), yaml(id)
    )
}
fn informational_markdown(id: &V, title: &str, description: &str, date: &V, kind: &str, severity: &V, pin: &V, summary: &str, site: &V) -> String {
    format!(
        "---\ntitle: {}\ndate: {date}\nresolved: true\ninformational: true\nseverity: \"{}\"\naffected:\n  - {}\nid: {}\nsection: issue\nrecordKind: {kind}\npin: {}\nsummary: {}\nautomated: true\n---\n\n{description}",
        yaml(title), incident_severity(severity, "notice"), yaml(site.get("name")), yaml(id), pin.truthy(), yaml(summary)
    )
}
fn read_state(file: &Path) -> std::io::Result<Option<V>> {
    let raw = std::fs::read(file)?;
    Ok(V::parse(&String::from_utf8_lossy(&raw)).ok().filter(V::is_obj))
}
fn load_state(file: &Path) -> Result<V> {
    match read_state(file) {
        Ok(Some(state)) => Ok(state),
        // The very first write was cut off just before it got its name. Use it when it is complete.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut left = file.as_os_str().to_owned();
            left.push(".tmp");
            Ok(read_state(Path::new(&left)).ok().flatten().unwrap_or_else(V::obj))
        }
        _ => throw!("Cannot load incident_state.json; restore or repair it before running monitors."),
    }
}

impl IncidentManager {
    pub fn new(config: &V, state_directory: &Path) -> Result<IncidentManager> {
        let deployer = Deployer::new()?;
        let state_file = state_directory.join("incident_state.json");
        Ok(IncidentManager { config: config.clone(), deployer, state: load_state(&state_file)?, state_file, publications: V::arr() })
    }
    /// `new IncidentManager()`: with the settings and the state directory of this server.
    pub fn standard() -> Result<IncidentManager> {
        let directory = env::get("MONITORBOT_STATE_DIR").filter(|directory| !directory.is_empty()).unwrap_or_else(|| ".".into());
        IncidentManager::new(&config()?, Path::new(&directory))
    }
    fn save_state(&self) -> Result<()> {
        if let Some(directory) = self.state_file.parent() {
            make_private_directory(directory)?;
        }
        write_atomic(&self.state_file, self.state.json_pretty().as_bytes(), false)
    }
    /// The key of a monitor in the state file. An entry with the old key of the monitor's name moves to the new key.
    fn state_key(&self, kind: &str, site: &V, mode: &str) -> Result<String> {
        let (id, ambiguous) = monitor_identity(kind, site, &self.config);
        let key = format!("monitor:{kind}:{id}:{mode}");
        let name = site.get("name").text();
        let old_key = if mode == "incident" { format!("{name}-{kind}") } else { format!("{name}-{kind}-{mode}") };
        if self.state.has(&old_key) {
            let old = self.state.get(&old_key);
            let owns_history = has_history(&old);
            if ambiguous && owns_history {
                throw!("Ambiguous legacy incident state for {name}/{kind}. Assign its existing state entry to the correct monitor id before running checks.");
            }
            let current = self.state.get(&key);
            if owns_history && has_history(&current) {
                throw!("Legacy and monitor-id histories both exist for {name}/{kind}; reconcile them before running checks.");
            }
            if !ambiguous && (current.falsy() || owns_history) {
                let id = old.get("incidentId").or_else(|| v(format!("{kind}-{}", dashed(&site.get("name")))));
                self.state.set(&key, obj! { ..&old, "incidentId": id });
            }
            // A subthreshold counter has no published history and can safely reset.
            self.state.delete(&old_key);
            self.save_state()?;
        }
        Ok(key)
    }
    fn new_record_id(&self, kind: &str, site: &V) -> V {
        let name = format!("{}-{}", slug(kind), slug(&monitor_identity(kind, site, &self.config).0));
        v(format!("{}-{}", text::cut(&name, 42), crypto::uuid()))
    }
    pub fn take_publications(&self) -> V {
        let taken = self.publications.spread();
        self.publications.refill(Vec::new());
        taken
    }
    pub fn has_open_cycle(&self, kind: &str, site: &V) -> Result<bool> {
        let state = self.state.get(&self.state_key(kind, site, &self.output_mode(kind, site))?);
        Ok(state.get("pending").truthy()
            || state.get("incidentCreated").truthy()
            || state.get("recordCreated").truthy() && state.get("state") != "completed" && state.get("state") != "archived"
            || state.get("record").get("state") == "active")
    }
    async fn finish_pending(&self, key: &str) -> Result<()> {
        let pending = self.state.get(key).get("pending");
        if pending.falsy() {
            return Ok(());
        }
        let create = pending.get("create").truthy();
        self.deployer.deploy(&pending.get("content").text(), &pending.get("filePath").text(), create).await?;
        let reserved = self.state.get(key);
        self.state.set(key, pending.get("nextState"));
        if let Err(error) = self.save_state() {
            self.state.set(key, reserved);
            return Err(error);
        }
        if pending.get("publication").truthy() {
            // previousState: null marks a new record, so chat alerts can say "opened".
            let done = obj! { ..pending.get("publication"), "filePath": pending.get("filePath") };
            if create {
                done.set("previousState", V::Null);
            }
            self.publications.push(done);
        }
        Ok(())
    }
    async fn publish(&self, key: &str, next_state: V, content: String, file_path: V, create: bool, publication: V) -> Result<()> {
        let previous = self.state.get(key).or_else(V::obj);
        self.state.set(key, obj! { ..&previous, "pending": obj! { "content": content, "filePath": file_path, "create": create, "nextState": next_state, "publication": publication } });
        self.save_state()?; // Freeze the exact document and identity before any external write.
        if let Err(error) = self.finish_pending(key).await {
            // A create conflict is a proven non-write. Leave the failed check's
            // counter intact, but allocate a fresh identity on the next attempt.
            if error.status == 409 && create {
                self.state.set(key, previous);
                self.save_state()?;
            }
            return Err(error);
        }
        Ok(())
    }
    fn message(&self, name: &str) -> V {
        self.config.get("incidentMessages").get(name)
    }
    pub async fn create_or_update_incident(&self, kind: &str, title: &str, description: &str, severity: &str, site: &V) -> Result<()> {
        let mode = self.output_mode(kind, site);
        let key = self.state_key(kind, site, &mode)?;
        self.finish_pending(&key).await?;
        match mode.as_str() {
            "experiment" => return self.create_or_update_experiment(kind, title, description, severity, site).await,
            "announcement" | "maintenance" => return self.create_or_update_informational(kind, title, description, site, &mode).await,
            "incident" => {}
            _ => return self.write_operational(kind, title, description, site, &mode, false).await,
        }
        let previous = self.state.get(&key).or_else(V::obj);
        // A notice is a warning, such as a certificate that ends soon. The site works, so a notice never counts towards an outage.
        let severity = incident_severity(&v(severity), "disrupted");
        let warning = severity == "notice";
        let failures = previous.get("consecutiveFailures").or(0).num() + 1.0;
        let outage = if warning { 0.0 } else { previous.get("outageFailures").nullish(previous.get("consecutiveFailures")).nullish(0).num() + 1.0 };
        let state = obj! { ..&previous, "consecutiveFailures": failures, "outageFailures": outage, "lastFailure": js::now(), "updates": previous.get("updates").or_else(V::arr).spread() };
        let now = now_iso();
        let open = state.get("incidentCreated").truthy();
        if !open && failures >= self.config.get("initialDelay").or(1).num().max(1.0) {
            let id = self.new_record_id(kind, site);
            state.set("incidentId", &id);
            state.set("initialIncidentDate", &now);
            state.set("incidentFile", format!("content/issues/{}-{id}.md", text::cut(&now, 10)));
            state.set("severity", severity);
            let message = self.message("initial").text().replacen("{{type}}", kind, 1).replacen("{{site.name}}", &site.get("name").text(), 1);
            state.set("updates", arr![incident_update(&message, &now)]);
            state.set("incidentCreated", true);
            return self.publish_incident(&key, &state, title, &V::Undefined, state.clone(), true, site).await;
        }
        if open && warning && state.get("severity") == "down" {
            state.set("severity", "notice");
            return self.publish_incident(&key, &state, title, &V::Undefined, state.clone(), false, site).await;
        }
        if open && outage >= self.config.get("escalationThreshold").num() && state.get("severity") != "down" {
            prepend_update(&state, &self.message("escalated").text(), &now);
            state.set("severity", "down");
            return self.publish_incident(&key, &state, title, &V::Undefined, state.clone(), false, site).await;
        }
        self.state.set(&key, state);
        self.save_state()
    }
    /// Publishes the document of an incident as `state` describes it. `resolved_when`: undefined while it is open.
    async fn publish_incident(&self, key: &str, state: &V, title: &str, resolved_when: &V, next_state: V, create: bool, site: &V) -> Result<()> {
        let (id, severity) = (state.get("incidentId"), state.get("severity"));
        let content = incident_markdown(&id, title, &incident_updates(state), &severity, &state.get("initialIncidentDate"), resolved_when, site);
        let phase = v(if resolved_when.truthy() { "completed" } else { "active" });
        self.publish(key, next_state, content, state.get("incidentFile"), create, publication(&id, title, site, "incident", "incident", &phase, &severity, "")).await
    }
    pub async fn resolve_incident_if_existing(&self, kind: &str, site: &V) -> Result<()> {
        let mode = self.output_mode(kind, site);
        let key = self.state_key(kind, site, &mode)?;
        self.finish_pending(&key).await?;
        let previous = self.state.get(&key);
        if previous.falsy() {
            return Ok(());
        }
        if mode == "experiment" {
            return self.complete_experiment(kind, site).await;
        }
        let name = site.get("name").text();
        if mode == "incident" && previous.get("incidentCreated").truthy() {
            if previous.get("incidentFile").falsy() || previous.get("initialIncidentDate").falsy() {
                throw!("Open incident state has no path/date; inspect incident_state.json before resolving it.");
            }
            let now = now_iso();
            let state = obj! { ..&previous, "updates": previous.get("updates").or_else(V::arr).spread() };
            prepend_update(&state, &self.message("resolved").text().replacen("{{site.name}}", &name, 1), &now);
            return self.publish_incident(&key, &state, &format!("{name} is back online!"), &v(now), V::obj(), false, site).await;
        }
        if mode != "incident" && record_section(&mode).is_some() && previous.get("record").get("state") == "active" {
            return self.write_operational(kind, &format!("{name} update completed"), "Checks are passing again.", site, &mode, true).await;
        }
        // A passing probe breaks the consecutive-failure streak even before any
        // document exists, and ends informational/completed-record cycles.
        self.state.set(&key, V::obj());
        self.save_state()
    }
    async fn create_or_update_experiment(&self, kind: &str, title: &str, description: &str, severity: &str, site: &V) -> Result<()> {
        let key = self.state_key(kind, site, "experiment")?;
        let previous = self.state.get(&key).or_else(V::obj);
        let now = now_iso();
        let created = previous.get("recordCreated").truthy();
        let id = previous.get("recordId").or_else(|| if created { self.record_id(kind, site) } else { self.new_record_id(kind, site) });
        let file = previous.get("recordFile").or_else(|| v(format!("content/experiments/{}-{id}.md", text::cut(&now, 10))));
        let options = self.record_config(kind, site);
        let next = obj! { "recordCreated": true, "recordId": &id, "recordFile": &file, "initialRecordDate": previous.get("initialRecordDate").or(&now), "state": options.get("state").or("active") };
        let severity = options.get("severity").or(if severity == "notice" { "notice" } else { "none" });
        let summary = options.get("summary").or(description).text();
        let state = next.get("state");
        let content = experiment_markdown(&id, title, &record_body(description, &now), &next.get("initialRecordDate"), &state, &severity, &options.get("pin"), &summary, site);
        self.publish(&key, next, content, file, !created, publication(&id, title, site, "experiment", "experiment", &state, &severity, &summary)).await
    }
    async fn complete_experiment(&self, kind: &str, site: &V) -> Result<()> {
        let key = self.state_key(kind, site, "experiment")?;
        let state = self.state.get(&key);
        if state.get("recordCreated").falsy() || state.get("recordFile").falsy() {
            return Ok(());
        }
        let now = now_iso();
        let options = self.record_config(kind, site);
        let name = site.get("name").text();
        let title = options.get("resolvedTitle").or_else(|| v(format!("{name} experiment completed"))).text();
        let summary = options.get("resolvedSummary").or_else(|| v(format!("\"{name}\" is passing checks again."))).text();
        let id = state.get("recordId").or_else(|| self.record_id(kind, site));
        let content = experiment_markdown(&id, &title, &record_body(&summary, &now), &state.get("initialRecordDate").or(&now), &v("completed"), &v("none"), &options.get("pin"), &summary, site);
        let done = publication(&state.get("recordId"), &title, site, "experiment", "experiment", &v("completed"), &v("none"), "");
        self.publish(&key, V::obj(), content, state.get("recordFile"), false, done).await
    }
    async fn create_or_update_informational(&self, kind: &str, title: &str, description: &str, site: &V, record_kind: &str) -> Result<()> {
        let key = self.state_key(kind, site, record_kind)?;
        let previous = self.state.get(&key).or_else(V::obj);
        let now = now_iso();
        let id = previous.get("recordId").or_else(|| self.new_record_id(kind, site));
        let file = previous.get("recordFile").or_else(|| v(format!("content/issues/{}-{id}.md", text::cut(&now, 10))));
        let options = self.record_config(kind, site);
        let next = obj! { "recordId": &id, "recordFile": &file, "initialRecordDate": previous.get("initialRecordDate").or(&now) };
        let severity = options.get("severity").or("notice");
        let summary = options.get("summary").or(description).text();
        let pin = options.get("pin").nullish(record_kind == "announcement");
        let content = informational_markdown(&id, title, &record_body(description, &now), &next.get("initialRecordDate"), record_kind, &severity, &pin, &summary, site);
        self.publish(&key, next, content, file, previous.get("recordFile").falsy(), publication(&id, title, site, "incident", record_kind, &v("completed"), &severity, &summary)).await
    }
    async fn write_operational(&self, kind: &str, title: &str, body: &str, site: &V, record_type: &str, completed: bool) -> Result<()> {
        let key = self.state_key(kind, site, record_type)?;
        let previous = self.state.get(&key).get("record");
        let options = self.record_config(kind, site);
        let state = if completed { v("completed") } else { options.get("state").or(if record_type == "roadmap" { "active" } else { "completed" }) };
        let input = obj! {
            "id": previous.get("id").or_else(|| self.new_record_id(kind, site)), "recordType": record_type,
            "title": options.get("title").or(title), "body": body, "kind": options.get("kind").or(record_type),
            "state": state, "severity": options.get("severity").or("none"), "pin": options.get("pin").nullish(false),
            "summary": options.get("summary").or(body), "affected": arr![site.get("name")],
        };
        let record = normalize_record(&input, &previous, &V::Undefined)?;
        let section = record_section(record_type).unwrap_or("undefined");
        let file = self.state.get(&key).get("recordFile").or_else(|| v(format!("content/{section}/{}.md", record.get("id"))));
        let next = if completed { V::obj() } else { obj! { "record": &record, "recordFile": &file } };
        self.publish(&key, next, record_markdown(&record), file, previous.falsy(), record).await
    }
    /// A choice for one check: of the site, or of its `cstate` or `monitorbot` part.
    fn choice(&self, site: &V, many: &str, one: &str, kind: &str) -> V {
        let places = [site.clone(), site.get("cstate"), site.get("monitorbot")];
        let found = places.iter().map(|place| place.get(many).get(kind)).chain(places.iter().map(|place| place.get(one))).find(V::truthy);
        found.unwrap_or_default()
    }
    fn output_mode(&self, kind: &str, site: &V) -> String {
        let mode = self.choice(site, "outputModes", "outputMode", kind);
        let mode = mode.or_else(|| self.config.get("outputModes").get(kind)).or_else(|| self.config.get("outputMode"));
        mode.as_str().filter(|mode| record_section(mode).is_some() || ["announcement", "maintenance"].contains(mode)).unwrap_or("incident").into()
    }
    fn record_config(&self, kind: &str, site: &V) -> V {
        self.choice(site, "records", "record", kind).or_else(V::obj)
    }
    fn record_id(&self, kind: &str, site: &V) -> V {
        let explicit = self.record_config(kind, site).get("id").or_else(|| site.get("id")).or_else(|| site.get("name"));
        v(format!("{kind}-{}", dashed(&explicit)))
    }
}
