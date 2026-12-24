//! What a chat alert says, and which events a target gets. No provider details here: see chat_alerts.rs.
use crate::prelude::*;

// A target lists group names, single event names, or "all" in `events`. A minus sign leaves one out: "-asks".
const GROUPS: [(&str, &[&str]); 7] = [
    ("checks", &["monitor.state.changed"]),
    ("incidents", &["record.published"]),
    ("pages", &["page.triggered", "page.acknowledged", "page.resolved"]),
    ("devices", &["device.alert"]),
    ("asks", &["ask.created", "ask.answered"]),
    ("alerts", &["alert.created", "alert.acknowledged", "alert.resolved"]),
    ("security", &["security.finding", "security.response", "security.scan", "security.digest", "security.fix_pr.opened"]),
];
fn members_of(group: &str) -> Option<&'static [&'static str]> {
    GROUPS.iter().find(|(name, _)| *name == group).map(|(_, events)| *events)
}
/// The names of the groups with their events, in the order of the apps.
pub fn alert_groups() -> V {
    V::from_entries(GROUPS.iter().map(|(name, events)| (*name, events.iter().copied().collect())))
}
/// A channel without a choice gets every group. Messages never hold the detail of an ask, a page or a finding.
pub fn default_groups() -> V {
    arr!["all"]
}
/// Findings below the severity of a target stay in cState.
pub const SEVERITIES: [&str; 5] = ["critical", "high", "medium", "low", "info"];
pub const DEFAULT_SEVERITY: &str = "high";
pub const SECURITY_AGENT: &str = "cState Security";

fn plain(value: &V) -> &str {
    text::trim(value.s())
}
fn capital(value: &str) -> String {
    let mut rest = value.chars();
    match rest.next() {
        // JavaScript changes one UTF-16 unit, and half of a character has no large form.
        Some(first) if first.len_utf16() == 1 => first.to_uppercase().chain(rest).collect(),
        _ => value.into(),
    }
}
fn field(name: &str, value: impl Into<V>) -> Option<V> {
    Some(arr![name, value.into()])
}
fn filled(name: &str, value: &V) -> Option<V> {
    Some(plain(value)).filter(|value| !value.is_empty()).and_then(|value| field(name, value))
}
fn severity(value: &V) -> Option<V> {
    Some(plain(value)).filter(|value| !value.is_empty()).and_then(|value| field("Severity", capital(value)))
}
fn fields<const N: usize>(all: [Option<V>; N]) -> V {
    V::from_list(all.into_iter().flatten().collect())
}
fn one_of(value: &V, names: &[&str]) -> bool {
    value.as_str().is_some_and(|value| names.contains(&value))
}

/// The names of the events (each one once), and the names that are not known.
pub fn expand_events(list: &V) -> Result<(V, V)> {
    let names: Vec<String> = match list {
        V::Arr(items) => items.borrow().iter().map(V::text).collect(),
        // `[...text]`: the letters, and no letter is the name of an event.
        V::Str(text) => text.chars().map(String::from).collect(),
        _ => return Err(Error::named("TypeError", "list is not iterable")),
    };
    let all = || GROUPS.iter().flat_map(|(_, events)| events.iter().copied());
    let members = |name: &str| -> Option<Vec<&'static str>> {
        if name == "all" {
            return Some(all().collect());
        }
        members_of(name).map(<[_]>::to_vec).or_else(|| all().chain(["monitor.run.completed"]).find(|event| *event == name).map(|event| vec![event]))
    };
    let (without, mut wanted): (Vec<&str>, Vec<&str>) = names.iter().map(String::as_str).partition(|name| name.starts_with('-'));
    // A list that only leaves things out starts from everything.
    if !without.is_empty() && wanted.is_empty() {
        wanted.push("all");
    }
    let (mut events, unknown) = (Vec::new(), V::arr());
    for name in wanted {
        match members(name) {
            Some(found) => found.into_iter().for_each(|event| if !events.contains(&event) { events.push(event) }),
            None => unknown.push(name),
        }
    }
    for name in without {
        match members(&name[1..]) {
            Some(found) => events.retain(|event| !found.contains(event)),
            None => unknown.push(name),
        }
    }
    Ok((events.into(), unknown))
}
/// The groups that a set of event names covers, for the test message. `events` is a list, as the first answer of `expand_events`.
pub fn groups_of(events: &V) -> V {
    GROUPS.iter().filter(|(_, own)| own.iter().any(|event| events.includes(*event))).map(|(name, _)| *name).collect()
}

/// One failure must not say the same thing twice, and a page or an ask must not carry a security finding
/// into a channel that did not ask for security.
pub fn chat_wants(events: &V, kind: &str, data: &V, lowest: &str) -> bool {
    if !events.includes(kind) {
        return false;
    }
    let rank = |severity: &str| SEVERITIES.iter().position(|known| *known == severity);
    if let (true, Some(rank_of_finding)) = (kind == "security.finding", data.get("severity").as_str().and_then(rank)) {
        // A lowest severity that is not known lets nothing through.
        return rank(lowest).is_some_and(|lowest| rank_of_finding <= lowest);
    }
    let page = kind.starts_with("page.");
    if !page && !kind.starts_with("ask.") {
        return true;
    }
    let escalated = data.get("escalated").truthy();
    if data.get("agent") == SECURITY_AGENT {
        return events.includes("security.finding") && !(kind == "page.triggered" && !escalated);
    }
    if page && data.get("monitorId").truthy() && events.includes("monitor.state.changed") {
        return kind == "page.acknowledged" || escalated && kind == "page.triggered";
    }
    true
}

fn describe_record(data: &V) -> V {
    let (title, state) = (data.get("title"), data.get("state"));
    if data.get("recordType") != "incident" || !title.is_str() || state == "archived" {
        return V::Null;
    }
    let affected = data.get("affected");
    let service = if affected.is_arr() && !affected.is_empty() { affected.join(", ") } else { "—".into() };
    let alert = |icon: &str, level: &str, headline: String, state: &str| {
        obj! {
            "icon": icon, "level": level, "headline": headline, "fields": fields([field("Service", service.as_str()), field("State", state), severity(&data.get("severity"))]),
            "summary": data.get("summary"), "link": "record"
        }
    };
    if data.get("kind") == "maintenance" {
        let phase = data.get("maintenancePhase");
        if phase.truthy() {
            // response/maintenance.rs prefixes the title with the phase.
            let name = re!("^(Starting|Completed|Reminder): ").swap(title.s(), "");
            return match phase.s() {
                "start" => alert("🛠️", "info", format!("Maintenance started: {name}"), "In progress"),
                "end" => alert("✅", "good", format!("Maintenance completed: {name}"), "Completed"),
                _ => alert("🛠️", "info", format!("Maintenance reminder: {name}"), "Scheduled"),
            };
        }
        let done = state != "active";
        let what = if done { "completed" } else if data.get("revision") == 1 { "scheduled" } else { "updated" };
        return alert("🛠️", if done { "good" } else { "info" }, format!("Maintenance {what}: {title}"), if done { "Completed" } else { "Scheduled" });
    }
    // previousState null means a new record; undefined means it is not known.
    let before = if data.has("previousState") { data.get("previousState") } else if data.get("revision") == 1 { V::Null } else { V::Undefined };
    if state == "active" {
        if before.is_null() {
            return alert("🟠", "warn", format!("Incident opened: {title}"), "Open");
        }
        if before == "completed" || before == "archived" {
            return alert("🟠", "warn", format!("Incident reopened: {title}"), "Open");
        }
        return alert("🔵", "info", format!("Incident updated: {title}"), "Open");
    }
    if before == "completed" {
        return alert("🔵", "info", format!("Incident updated: {title}"), "Resolved");
    }
    alert("✅", "good", format!("Incident resolved: {title}"), "Resolved")
}

fn describe_page(kind: &str, data: &V) -> V {
    let (title, from) = (data.get("title"), filled("From", &data.get("agent")));
    match kind {
        "page.resolved" => obj! { "icon": "✅", "level": "good", "headline": format!("Page resolved: {title}"), "fields": fields([field("State", "Resolved"), from]), "link": "dashboard" },
        "page.acknowledged" => {
            obj! { "icon": "👀", "level": "info", "headline": format!("Page acknowledged: {title}"), "fields": fields([field("State", "Acknowledged"), filled("By", &data.get("by"))]), "link": "dashboard" }
        }
        _ => {
            let people = data.get("people").filter(|name| !plain(name).is_empty()).join(", ");
            obj! {
                "icon": "📟", "level": "bad", "urgent": true, "headline": format!("{}: {title}", if data.get("escalated").truthy() { "Page escalated" } else { "On-call page" }),
                "fields": fields([field("Paged", if people.is_empty() { "Nobody is on call" } else { &people }), field("State", "Not acknowledged"), from]), "link": "dashboard"
            }
        }
    }
}

fn describe_ask(kind: &str, data: &V) -> V {
    let title = data.get("title");
    let (agent, device) = (filled("Agent", &data.get("agent")).or_else(|| field("Agent", "An agent")), filled("Device", &data.get("device")));
    if kind == "ask.created" {
        return obj! {
            "icon": "🤖", "level": "warn", "headline": format!("{}: {title}", if data.get("kind") == "question" { "Question" } else { "Approval needed" }),
            "fields": fields([agent, field("State", "Waiting for an answer"), device]),
            "summary": format!("{}Read and answer it in cState.", if data.get("hasDetail").truthy() { "The full request is not shown here. " } else { "" }), "link": "dashboard"
        };
    }
    let approved = data.get("state") == "approved";
    let state = if approved { "Approved" } else { "Denied" };
    obj! {
        "icon": if approved { "✅" } else { "⛔" }, "level": if approved { "good" } else { "info" }, "headline": format!("{state}: {title}"),
        "fields": fields([agent, field("State", state), filled("By", &data.get("by")), device]), "link": "dashboard"
    }
}

fn response_state(state: &V) -> Option<V> {
    field(
        "State",
        match state.s() {
            "done" => "Done",
            "failed" => "Failed",
            "blocked" => "Blocked",
            "stopped" => "Stopped",
            "asking" => "Waiting for an answer",
            "running" => "Running",
            "watching" => "Checking the result",
            _ => return None,
        },
    )
}
fn describe_security(kind: &str, data: &V) -> V {
    let (title, state, level) = (data.get("title"), data.get("state"), data.get("severity"));
    let (place, bad) = (filled("Where", &data.get("repo")), one_of(&level, &["critical", "high"]));
    match kind {
        "security.finding" => {
            let count = data.get("count");
            obj! {
                "icon": if bad { "🚨" } else { "🛡️" }, "level": if bad { "bad" } else { "info" }, "headline": format!("Security: {title}"),
                "fields": fields([place, severity(&level), if count.num() > 1.0 { field("Findings", count.text()) } else { None }]), "link": "dashboard"
            }
        }
        "security.response" => {
            let (done, trouble) = (state == "done", bad || one_of(&state, &["failed", "blocked"]));
            obj! {
                "icon": if done { "✅" } else if trouble { "🚨" } else { "🛡️" }, "level": if done { "good" } else if trouble { "bad" } else { "info" }, "headline": format!("Security response: {title}"),
                "fields": fields([response_state(&state), if level == "info" { None } else { severity(&level) }]), "link": "dashboard"
            }
        }
        "security.scan" => {
            obj! { "icon": "⚠️", "level": "warn", "headline": title, "fields": fields([place, field("State", if state == "failed" { "Failed" } else { "Stopped early" })]), "link": "dashboard" }
        }
        "security.fix_pr.opened" => obj! {
            "icon": "🔧", "level": "info", "headline": title, "fields": fields([place, severity(&level)]), "summary": "A person must review it. Nothing is merged.",
            "link": obj! { "url": data.get("url"), "label": "Open pull request" }
        },
        _ => obj! { "icon": "🛡️", "level": "info", "headline": format!("Security digest: {title}"), "fields": arr![], "link": "dashboard" },
    }
}

const DEVICE_KINDS: [(&str, &str, &str); 7] = [
    ("battery", "🪫", "Battery"),
    ("heat", "🌡️", "Heat"),
    ("storage", "💾", "Storage"),
    ("network", "📡", "Network"),
    ("offline", "🔌", "Offline"),
    ("update", "⬆️", "Update"),
    ("other", "💻", "Device"),
];
/// The kinds of device problems: `{ kind: [icon, label] }`.
pub fn device_kinds() -> V {
    V::from_entries(DEVICE_KINDS.iter().map(|(kind, icon, label)| (*kind, arr![*icon, *label])))
}
fn describe_device(data: &V) -> V {
    let (kind, ok) = (data.get("kind"), data.get("state") == "ok");
    let (_, icon, label) = DEVICE_KINDS.iter().find(|(name, ..)| kind == *name).unwrap_or(&DEVICE_KINDS[6]);
    obj! {
        "icon": if ok { "🟢" } else { icon }, "level": if ok { "good" } else { "warn" }, "headline": data.get("title"),
        "fields": fields([filled("Device", &data.get("device")).or_else(|| field("Device", "—")), field("State", if ok { "OK" } else { "Needs attention" }), field("Check", *label)]),
        "summary": data.get("detail"), "link": "dashboard"
    }
}

/// Text that a script or an agent sent to people with POST /v1/alerts. Unlike an ask, its message is written to be read.
fn describe_sent(kind: &str, data: &V) -> V {
    let (title, source, url) = (data.get("title"), filled("From", &data.get("source")), data.get("url"));
    let link = if url.truthy() { obj! { "url": url, "label": "Open link" } } else { "dashboard".into() };
    match kind {
        "alert.resolved" => obj! { "icon": "✅", "level": "good", "headline": format!("Alert resolved: {title}"), "fields": fields([field("State", "Resolved"), source]), "link": link },
        "alert.acknowledged" => {
            obj! { "icon": "👀", "level": "info", "headline": format!("Alert acknowledged: {title}"), "fields": fields([field("State", "Acknowledged"), filled("By", &data.get("by"))]), "link": link }
        }
        _ => {
            let (level, message) = (data.get("level"), data.get("message"));
            let (urgent, summary) = (one_of(&level, &["critical", "alarm"]), text::cut(plain(&message), 1000));
            obj! {
                "icon": if urgent { "🚨" } else { "🔔" }, "level": if urgent { "bad" } else if level == "time-sensitive" { "warn" } else { "info" }, ..urgent.then(|| obj! { "urgent": true }),
                "headline": title, "fields": fields([source]), ..(!summary.is_empty()).then(|| obj! { "summary": summary }), "link": link
            }
        }
    }
}

/// Maps an outbox event to a provider-neutral alert, or null when chat has nothing to say about it.
pub fn describe_event(kind: &str, data: &V) -> V {
    if kind == "monitor.state.changed" {
        let Some(ok) = data.get("ok").as_bool() else { return V::Null };
        let service = data.get("name").or(data.get("id")).or("Monitor").text();
        let (icon, level, what, state) = if ok { ("🟢", "good", "recovered", "Up") } else { ("🔴", "bad", "failed", "Down") };
        return obj! { "icon": icon, "level": level, "headline": format!("Check {what}: {service}"), "fields": fields([field("Service", service), field("State", state)]), "link": "status" };
    }
    if kind == "record.published" {
        return describe_record(data);
    }
    if plain(&data.get("title")).is_empty() {
        return V::Null;
    }
    match GROUPS.iter().find(|(_, events)| events.contains(&kind)).map(|(group, _)| *group) {
        Some("pages") => describe_page(kind, data),
        Some("asks") => describe_ask(kind, data),
        Some("alerts") => describe_sent(kind, data),
        Some("security") => describe_security(kind, data),
        Some("devices") => describe_device(data),
        _ => V::Null,
    }
}
