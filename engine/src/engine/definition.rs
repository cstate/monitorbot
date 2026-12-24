//! The definition of a monitor. The fields and the rules are those of the MonitorBot server, so a definition moves between both.

use super::Refusal;
use serde_json::{Value, json};
use std::str::FromStr;

pub const TYPES: [&str; 8] = ["http", "api", "heartbeat", "ping", "tcp", "udp", "dns", "ssl"];

macro_rules! need { ($ok:expr, $($text:tt)*) => { if !$ok { return Err(Refusal(400, format!($($text)*))); } } }
pub(super) use need;

pub fn is_slug(id: &str) -> bool { !id.is_empty() && id.len() <= 80 && !id.starts_with('-') && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') }
/// The id of a workspace in the apps, such as a team of cState Cloud. The engine only compares it.
pub fn is_space(id: &str) -> bool { !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') }
pub fn slug(name: &str) -> String {
    let mut out = String::new();
    for c in name.to_lowercase().chars() { if c.is_ascii_alphanumeric() { out.push(c) } else if !out.ends_with('-') && !out.is_empty() { out.push('-') } }
    let out: String = out.trim_end_matches('-').chars().take(60).collect();
    if out.is_empty() { "monitor".into() } else { out }
}
fn is_status(v: &Value) -> bool {
    let text = v.as_str().map(str::to_owned).unwrap_or_else(|| v.to_string());
    let code = |t: &str| t.len() == 3 && t.parse::<u16>().is_ok_and(|n| (100..600).contains(&n));
    match text.split_once('-') { Some((a, b)) => code(a) && code(b) && a <= b, None => code(&text) }
}

pub fn validate(mut site: Value) -> Result<Value, Refusal> {
    need!(site.is_object(), "Expected a monitor.");
    let kind = match site["type"].as_str().unwrap_or("http") { "website" => "http", "cron" => "heartbeat", "port" => "tcp", other => other }.to_owned();
    site["type"] = json!(kind);
    need!(site["id"].as_str().is_some_and(is_slug), "The monitor id must be a slug of up to 80 characters.");
    need!(site["name"].as_str().is_some_and(|n| !n.trim().is_empty() && n.chars().count() <= 200), "Add a name.");
    need!(TYPES.contains(&kind.as_str()), "\"{kind}\" is not a type of monitor.");
    need!(site["space"].is_null() || site["space"].as_str().is_some_and(is_space), "The id of the workspace is not valid.");
    if let Some(v) = site.get("backups").filter(|v| !v.is_null()) {
        need!(kind != "heartbeat", "A job sends its signal to one computer, so it has no backup.");
        let list = v.as_array().cloned().unwrap_or_default();
        let ids: std::collections::BTreeSet<&str> = list.iter().filter_map(|b| b["id"].as_str()).collect();
        need!(v.is_array() && list.len() <= 5 && ids.len() == list.len() && ids.iter().all(|id| crate::net::parse_id(id).is_ok()) && list.iter().all(|b| b["name"].as_str().is_some_and(|n| !n.is_empty() && n.len() <= 400)), "backups is a list of up to 5 different locations, each with an id and a name.");
    }
    need!(site["standbyOf"].is_null(), "standbyOf is not a field of a monitor.");
    if let Some(v) = site.get("interval") { need!(v.as_f64().is_some_and(|n| (1000.0..=86_400_000.0).contains(&n)), "Check at least one time a day and at most one time a second."); }
    if let Some(v) = site.get("timeout") { need!(v.as_f64().is_some_and(|n| n > 0.0 && n <= 300_000.0), "The timeout is up to 5 minutes."); }
    if let Some(v) = site.get("failAfter") { need!(v.as_i64().is_some_and(|n| (1..=20).contains(&n)), "failAfter is 1 to 20 checks."); }
    let host = |site: &Value| site["host"].as_str().or(site["url"].as_str()).is_some_and(|h| !h.is_empty() && h.len() <= 255 && !h.starts_with('-') && h.bytes().all(|b| b.is_ascii_graphic()) && !h.contains('/'));
    match kind.as_str() {
        "http" | "api" => {
            let url = site["url"].as_str().and_then(|u| url::Url::parse(u).ok());
            need!(url.as_ref().is_some_and(|u| ["http", "https"].contains(&u.scheme()) && u.has_host() && u.username().is_empty() && u.password().is_none()), "Use an address that starts with https:// or http://, without a password in it.");
            let method = site["method"].as_str().unwrap_or("GET").to_uppercase();
            need!(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"].contains(&method.as_str()), "This HTTP method is not supported.");
            if site.get("method").is_some() { site["method"] = json!(method); }
            if let Some(v) = site.get("auth").filter(|v| !v.is_null()) { 
                need!(["basic", "bearer", "apiKey"].contains(&v["type"].as_str().unwrap_or("")), "Choose a supported type of sign-in.");
                for name in ["tokenEnv", "passwordEnv"].iter().filter_map(|k| v[*k].as_str()) { need!(may_send(name), "The name of the variable must start with CHECK_, or be in MONITORBOT_CHECK_ENV on this computer."); }
            }
            if let Some(v) = site.get("expectStatus").filter(|v| !v.is_null()) {
                let list = v.as_array().cloned().unwrap_or_else(|| vec![v.clone()]);
                need!(!list.is_empty() && list.len() <= 30 && list.iter().all(is_status), "Statuses are numbers such as 200, or ranges such as 200-299.");
            }
            if let Some(v) = site.get("assertions").filter(|v| !v.is_null()) {
                need!(v.is_array(), "assertions must be a list.");
                for a in v.as_array().unwrap() {
                    need!(["status", "responseTime", "body", "header", "json"].contains(&a["type"].as_str().unwrap_or("")), "This type of assertion is not supported.");
                    need!(a.get("operator").is_none_or(|o| ["equals", "notEquals", "contains", "notContains", "exists", "notExists", "lessThan", "greaterThan"].contains(&o.as_str().unwrap_or(""))), "This assertion operator is not supported.");
                }
            }
        }
        "heartbeat" => {
            need!(site["period"].as_f64().is_some_and(|p| p >= 1.0), "A heartbeat needs a period in seconds.");
            need!(site.get("grace").is_none_or(|g| g.as_f64().is_some_and(|g| g >= 0.0)), "The grace time is in seconds.");
            need!(site["secret"].as_str().is_some_and(|s| s.len() >= 32 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.~".contains(&b))), "A heartbeat needs a secret of at least 32 characters.");
            if let Some(plan) = site["schedule"].as_str() {
                need!(croner::Cron::from_str(plan).is_ok() && site["timezone"].as_str().is_none_or(|z| z.parse::<chrono_tz::Tz>().is_ok()), "The cron schedule or the time zone is not valid.");
            }
        }
        "tcp" | "udp" => {
            let port = &site[if kind == "udp" { "udpConfig" } else { "portConfig" }]["port"];
            need!(port.as_i64().is_some_and(|p| (1..=65_535).contains(&p)), "Use a port from 1 to 65535.");
            need!(host(&site), "Add a host name.");
        }
        "dns" => need!(site["dnsConfig"]["host"].is_string() && ["A", "AAAA", "MX", "TXT", "CNAME", "NS", "SRV", "PTR", "SOA", "CAA"].contains(&site["dnsConfig"]["recordType"].as_str().unwrap_or("")), "Add a domain and a type of DNS record."),
        _ => need!(host(&site), "Add a host name."),
    }
    super::trust::validate(&site)?;
    Ok(site)
}

/// A check sends the value of a variable to the address in the monitor. The environment also holds other secrets, so not every name is allowed.
pub fn may_send(name: &str) -> bool { name.starts_with("CHECK_") || std::env::var("MONITORBOT_CHECK_ENV").is_ok_and(|list| list.split(',').any(|n| n.trim() == name)) }

pub fn interval(site: &Value) -> i64 {
    match site["type"].as_str() {
        // Looks often enough to see a missed beat soon.
        Some("heartbeat") => ((site["period"].as_f64().unwrap_or(60.0) * 250.0) as i64).clamp(1000, 60_000),
        Some("ssl") => site["interval"].as_i64().unwrap_or(3_600_000),
        _ => site["interval"].as_i64().unwrap_or(60_000),
    }
}
pub fn timeout(site: &Value) -> i64 { site["timeout"].as_i64().unwrap_or(15_000) }
/// The longest time between two checks that still counts as watched.
pub fn watched(site: &Value) -> i64 { interval(site) * 2 + timeout(site) + 30_000 }
/// What the monitor looks at, for people.
pub fn target(site: &Value) -> String {
    let host = site["host"].as_str().or(site["url"].as_str()).unwrap_or("");
    match site["type"].as_str() {
        Some("heartbeat") => "Waits for a signal".into(),
        Some("tcp") => format!("{host}:{}", site["portConfig"]["port"]),
        Some("udp") => format!("{host}:{}", site["udpConfig"]["port"]),
        Some("dns") => format!("{} {}", site["dnsConfig"]["recordType"].as_str().unwrap_or(""), site["dnsConfig"]["host"].as_str().unwrap_or("")),
        _ => host.into(),
    }
}
