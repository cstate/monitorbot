//! The webhooks of other monitoring products, each turned into the same few fields.
use crate::prelude::*;

pub const PROVIDER_KINDS: [&str; 10] = ["updown", "better-stack", "uptimerobot", "hetrixtools", "pingdom", "checkly", "new-relic", "site24x7", "dynatrace", "jira"];

/// `value.key` where null and undefined are a TypeError. The API answers it with 500, so a list with a hole in it is refused and not skipped.
pub(crate) fn field(value: &V, key: &str) -> Result<V> {
    if value.is_nullish() {
        return Err(Error::named("TypeError", format!("Cannot read properties of {value} (reading '{key}')")));
    }
    Ok(value.get(key))
}
/// `new Date(at).toISOString()`, which is an error for a time that is not valid.
pub(crate) fn to_iso(at: f64) -> Result<String> {
    if at.is_nan() || at.abs() > 8.64e15 {
        return Err(Error::named("RangeError", "Invalid time value"));
    }
    Ok(iso(at))
}
fn time(value: &V) -> Result<String> {
    let number = value.num();
    // Seconds or milliseconds: 1e12 milliseconds is the year 2001.
    let at = if *value != "" && !value.is_null() && number.is_finite() { number * if number < 1e12 { 1000.0 } else { 1.0 } } else { date::parse(&value.text()) };
    need!(at.is_finite(), "Provider event requires an explicit timestamp.");
    to_iso(at)
}
fn named(value: &V, fallback: &str) -> V {
    text::cut(&value.or(fallback).text(), 300).into()
}
fn filled(value: &V) -> bool {
    !text::trim(&value.text_or_nullish()).is_empty()
}

/// A list of `{ key, ok, date, title }`, or of `{ subject, eventAt, ok, title }` for a product that names the check and not the outage.
pub fn provider_alerts(kind: &str, payload: &V) -> Result<V> {
    let get = |key: &str| payload.get(key);
    let one = |alert: V| Ok(arr![alert]);
    if kind == "updown" {
        need!(payload.is_arr(), "Updown sends an event array.");
        let names = payload.list().iter().map(|event| field(event, "event")).collect::<Result<Vec<V>>>()?;
        let known = payload.list().into_iter().zip(names).filter(|(_, name)| matches!(name.s(), "check.down" | "check.up"));
        return known
            .map(|(event, name)| {
                Ok(obj! { "key": event.dig("downtime.id").text_or_nullish(), "ok": name == "check.up", "date": time(&event.dig("downtime.started_at"))?, "title": named(&event.dig("check.alias"), "Updown check") })
            })
            .collect::<Result<Vec<V>>>()
            .map(V::from);
    }
    need!(payload.is_obj(), "Expected a provider object.");
    match kind {
        "better-stack" => {
            if payload.dig("data.type") != "incident" || matches!(get("event").s(), "comment" | "acknowledged") {
                return Ok(V::arr());
            }
            let (id, about) = (payload.dig("data.id"), payload.dig("data.attributes"));
            let resolved = about.get("resolved_at");
            one(obj! { "key": id.text_or_nullish(), "ok": resolved.truthy() && resolved != "null", "date": time(&about.get("started_at"))?, "title": named(&about.get("name"), "Better Stack incident") })
        }
        "uptimerobot" => {
            let state = get("alertType").num();
            if state != 1.0 && state != 2.0 {
                return Ok(V::arr());
            }
            need!(filled(&get("monitorID")), "UptimeRobot needs a monitorID.");
            let start = time(&get("incidentStartTime"))?;
            one(obj! { "key": format!("{}:{start}", get("monitorID")), "ok": state == 2.0, "date": &start, "title": named(&get("monitorFriendlyName"), "UptimeRobot incident") })
        }
        "hetrixtools" => {
            let state = get("monitor_status");
            need!(matches!(state.s(), "online" | "offline"), "Unknown HetrixTools status.");
            one(obj! { "subject": get("monitor_id").text_or_nullish(), "eventAt": time(&get("timestamp"))?, "ok": state == "online", "title": named(&get("monitor_name"), "HetrixTools monitor") })
        }
        "pingdom" => {
            if get("description") == "test" {
                return Ok(V::arr());
            }
            let state = get("current_state");
            need!(matches!(state.s(), "UP" | "DOWN" | "SUCCESS" | "FAILING"), "Unknown Pingdom state.");
            one(obj! { "subject": get("check_id").text_or_nullish(), "eventAt": time(&get("state_changed_timestamp"))?, "ok": matches!(state.s(), "UP" | "SUCCESS"), "title": named(&get("check_name"), "Pingdom check") })
        }
        "checkly" => {
            let (reminder, state) = (get("isReminder"), get("alertType"));
            if reminder == true || reminder == "true" || !matches!(state.s(), "ALERT_FAILURE" | "ALERT_RECOVERY") {
                return Ok(V::arr());
            }
            one(obj! { "subject": get("checkId").text_or_nullish(), "eventAt": time(&get("startedAt"))?, "ok": state == "ALERT_RECOVERY", "title": named(&get("title"), "Checkly check") })
        }
        "new-relic" => {
            let state = get("state");
            if !matches!(state.s(), "ACTIVATED" | "CLOSED") {
                return Ok(V::arr());
            }
            one(obj! { "key": get("issueId").text_or_nullish(), "ok": state == "CLOSED", "date": time(&get("createdAt"))?, "title": named(&get("title"), "New Relic issue") })
        }
        "site24x7" => {
            let state = get("status");
            if !matches!(state.s(), "DOWN" | "UP" | "CRITICAL" | "TROUBLE") {
                return Ok(V::arr());
            }
            need!(filled(&get("monitor")), "Site24x7 needs a stable monitor identifier.");
            let start = time(&get("outageTime"))?;
            one(obj! { "key": format!("{}:{start}", get("monitor")), "date": &start, "ok": state == "UP", "title": named(&get("title").or(get("monitor")), "Site24x7 monitor") })
        }
        "dynatrace" => {
            let state = get("State");
            if !matches!(state.s(), "OPEN" | "RESOLVED") {
                return Ok(V::arr());
            }
            one(obj! { "key": get("PID").text_or_nullish(), "ok": state == "RESOLVED", "title": named(&get("ProblemTitle"), "Dynatrace problem") })
        }
        "jira" => {
            let state = get("state");
            if !matches!(state.s(), "open" | "resolved") {
                return Ok(V::arr());
            }
            one(obj! { "key": get("cycle").text_or_nullish(), "ok": state == "resolved", "title": named(&get("title").or(get("issueKey")), "Jira incident") })
        }
        _ => Ok(V::Null),
    }
}
