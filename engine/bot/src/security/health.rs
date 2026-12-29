//! What stands still or is set up badly on a server: services, the programs of Supervisor, PHP and memory. These findings are not about attackers.
use crate::prelude::*;

pub const HEALTH_RULES: [&str; 4] = ["service", "program", "php", "memory"];
const SCRIPT_VERSION: f64 = 2.0;

pub fn topic_of(rule: &str) -> &'static str {
    match rule {
        rule if rule.starts_with("new-") => "intrusion",
        "software" => "software",
        rule if HEALTH_RULES.contains(&rule) => "health",
        _ => "exposure",
    }
}
fn name_of(unit: &str) -> String {
    match unit {
        "apache2" | "httpd" => "Apache",
        "caddy" => "Caddy",
        "frankenphp" => "FrankenPHP",
        "mysql" | "mysqld" => "MySQL",
        "mariadb" => "MariaDB",
        "postgresql" => "PostgreSQL",
        "redis" | "redis-server" => "Redis",
        "valkey" | "valkey-server" => "Valkey",
        "docker" => "Docker",
        "haproxy" => "HAProxy",
        "traefik" => "Traefik",
        "crond" => "cron",
        _ => match unit.strip_prefix("php").and_then(|rest| rest.strip_suffix("-fpm")).filter(|version| version.bytes().all(|b| b.is_ascii_digit() || b == b'.')) {
            Some("") => "PHP-FPM",
            Some(version) => return format!("PHP-FPM {version}"),
            None => unit,
        },
    }
    .into()
}
/// Two programs of one family can be there while only one works: an old Apache next to nginx, or an old PHP next to the new one.
fn family(unit: &str) -> &str {
    match unit {
        "nginx" | "apache2" | "httpd" | "caddy" | "frankenphp" | "traefik" => "web",
        unit if unit.starts_with("php") => "php",
        unit => unit,
    }
}
fn effect(family: &str) -> &'static str {
    match family {
        "web" => "Websites on this server do not answer.",
        "php" => "PHP websites on this server do not answer.",
        "cron" | "crond" => "Scheduled tasks do not start.",
        _ => "",
    }
}
/// Why a service does not run. None: it runs, it starts now, or the report does not say.
fn down(state: &V) -> Option<&'static str> {
    match state.s() {
        "failed" => Some("It ended with an error."),
        "failing" => Some("It stops soon after each start."),
        "inactive" => Some("It starts with the server, but it does not run now."),
        _ => None,
    }
}
fn many(count: &V, word: &str) -> String {
    format!("{count} {word}{}", if *count == 1.0 { "" } else { "s" })
}

/// The rows of the report. An older script sends none of them.
pub(super) fn parse_health<'a>(of: &dyn Fn(&str) -> Vec<Vec<&'a str>>) -> V {
    let at = |row: &[&str], at: usize| row.get(at).copied().unwrap_or("").to_string();
    let number = |row: &[&str], place: usize| Some(text::number(&at(row, place))).filter(|n| !n.is_nan()).unwrap_or(0.0);
    let count = |row: &[&str], place: usize| if at(row, place).is_empty() { V::Null } else { v(number(row, place)) };
    let on = |row: &[&str], place: usize| !["", "off", "0", "no value", "none", "stderr"].contains(&at(row, place).to_lowercase().as_str());
    let first = |kind: &str| of(kind).into_iter().next();
    let state = |rows: Vec<Vec<&'a str>>| rows.iter().map(|row| obj! { "name": at(row, 1), "state": at(row, 2) }).collect::<V>();
    obj! {
        "script": first("script").map(|row| number(&row, 1)).filter(|n| *n != 0.0).unwrap_or(1.0),
        "services": state(of("svc").into_iter().filter(|row| !at(row, 1).is_empty()).collect()),
        "failed": of("failed").iter().map(|row| v(at(row, 1))).filter(V::truthy).collect::<V>(),
        "supervisor": first("sup").map_or(V::Null, |row| obj! { "state": at(&row, 1), "enabled": at(&row, 2) == "enabled", "configured": count(&row, 3), "listed": count(&row, 4), "running": count(&row, 5), "bad": state(of("supbad")) }),
        "php": of("php").iter().map(|row| obj! { "version": at(row, 1), "opcache": on(row, 2), "display_errors": on(row, 3), "xdebug": on(row, 4) }).collect::<V>(),
        "memory": first("mem").map_or(V::Null, |row| obj! { "total_kb": number(&row, 1), "swap_kb": number(&row, 2) })
    }
}
/// The rules that this report can answer. Without the right to ask Supervisor, the state of its programs stays as it was.
pub fn health_covers(report: &V) -> Vec<&'static str> {
    let unknown = report.dig("supervisor.state") == "active" && report.dig("supervisor.listed").is_null();
    HEALTH_RULES.into_iter().filter(|rule| *rule != "program" || !unknown).collect()
}

pub fn health(report: &V, source: &V) -> V {
    let out = V::arr();
    let add = |rule: &str, key: String, severity: &str, title: String, detail: String, fix: String| {
        out.push(obj! { "rule": rule, "key": key, "severity": severity, "title": title, "detail": detail, "fix": fix });
    };
    let (services, supervisor) = (report.get("services").or_else(V::arr), report.get("supervisor"));
    let unit = if ["ubuntu", "debian"].contains(&report.dig("os.name").s()) { "supervisor" } else { "supervisord" };
    for row in services.list() {
        let (service, Some(why)) = (row.get("name"), down(&row.get("state"))) else { continue };
        let (name, kind) = (name_of(service.s()), family(service.s()));
        let other = services.find(|row| row.get("name") != service && family(row.get("name").s()) == kind && down(&row.get("state")).is_none());
        let more = if other.truthy() { format!("{} runs, so this one may be left over.", name_of(other.get("name").s())) } else { effect(kind).into() };
        let fix = format!("Run \"journalctl -u {service}\" to see why, then \"systemctl start {service}\". If you do not need it, run \"systemctl disable {service}\" and this finding closes by itself.");
        add("service", name.clone(), if other.truthy() { "low" } else { "high" }, format!("{name} is not running"), format!("{why} {more}").trim().into(), fix);
    }
    for name in report.get("failed").or_else(V::arr).list() {
        if services.some(|row| row.get("name") == name) || ["supervisor", "supervisord"].contains(&name.s()) {
            continue;
        }
        let fix = format!("Run \"journalctl -u {name}\" to see why. After the repair, run \"systemctl restart {name}\".");
        add("service", format!("failed {name}"), "medium", format!("The service {name} failed"), "It ended with an error and does not run.".into(), fix);
    }
    let (state, configured, listed) = (supervisor.get("state"), supervisor.get("configured"), supervisor.get("listed"));
    if down(&state).is_some() {
        let idle = configured == 0.0;
        if idle && supervisor.get("enabled").truthy() {
            let fix = format!("If you do not need Supervisor, remove it. If you do, run \"systemctl start {unit}\".");
            add("service", "Supervisor".into(), "low", "Supervisor is not running".into(), "Its settings name no program, so nothing is missing now.".into(), fix);
        } else if !idle {
            let named = if configured.truthy() { format!("Its settings name {}. ", many(&configured, "program")) } else { String::new() };
            let fix = format!("Run \"journalctl -u {unit}\" to see why, then \"systemctl start {unit}\".");
            add("service", "Supervisor".into(), "high", "Supervisor is not running".into(), format!("{named}Queue workers and other programs that it starts do not run."), fix);
        }
    } else if state == "active" {
        let bad = supervisor.get("bad");
        for row in bad.list() {
            let (name, gave_up) = (row.get("name"), row.get("state") == "FATAL");
            let why = if gave_up { "It stopped too often after a start, so Supervisor does not try again." } else { "It stops soon after each start. Supervisor tries again." };
            let fix = "Read the log of this program. \"supervisorctl status\" shows its full name. After the repair, run \"supervisorctl start\" with that name.";
            add("program", name.text(), "high", format!("{name} does not run in Supervisor"), why.into(), fix.into());
        }
        let idle = |severity: &str, title: &str, detail: String, fix: &str| add("service", "Supervisor idle".into(), severity, title.into(), detail, fix.into());
        if listed == 0.0 && configured.truthy() {
            idle("medium", "Supervisor did not load its programs", format!("Its settings name {}, and it runs none.", many(&configured, "program")), "Run \"supervisorctl reread\", then \"supervisorctl update\".");
        } else if listed == 0.0 {
            idle("low", "Supervisor runs, but nothing uses it", "Its settings name no program.".into(), "Add your queue workers to its settings. If you do not need Supervisor, remove it.");
        } else if listed.truthy() && supervisor.get("running").falsy() && bad.is_empty() {
            idle("medium", "Supervisor runs, but all its programs are stopped", format!("It knows {}.", many(&listed, "program")), "Run \"supervisorctl status\", then \"supervisorctl start all\" for the ones that you need.");
        }
    }
    for row in report.get("php").or_else(V::arr).list() {
        let line = row.get("version").text().split('.').take(2).collect::<Vec<_>>().join(".");
        if row.get("opcache").falsy() {
            let fix = "Install the OPcache extension if it is missing, set \"opcache.enable=1\" in php.ini, then restart PHP-FPM.";
            add("php", format!("opcache {line}"), "low", format!("OPcache is off in PHP {line}"), "PHP reads and compiles each file again for every request. OPcache makes PHP websites much faster.".into(), fix.into());
        }
        if row.get("display_errors").truthy() {
            let fix = "Set \"display_errors=Off\" and \"log_errors=On\" in php.ini, then restart PHP-FPM.";
            add("php", format!("errors {line}"), "medium", format!("PHP {line} shows errors to visitors"), "An error page can show file paths, queries and passwords.".into(), fix.into());
        }
        if row.get("xdebug").truthy() {
            let fix = "Remove the Xdebug extension from this server, or set \"xdebug.mode=off\", then restart PHP-FPM.";
            add("php", format!("xdebug {line}"), "low", format!("Xdebug is on in PHP {line}"), "It makes every request slower. It is a tool for development.".into(), fix.into());
        }
    }
    let (total, swap) = (report.dig("memory.total_kb"), report.dig("memory.swap_kb"));
    if total.truthy() && total.num() < 4.0 * 1_048_576.0 && swap.falsy() {
        let detail = format!("This server has {:.1} GB of memory. When it is full, Linux ends a program, and that is often the database.", total.num() / 1_048_576.0);
        add("memory", "swap".into(), "low", "There is no swap space".into(), detail, "Add a swap file of 1 to 2 GB.".into());
    }
    if report.get("script").or(1).num() < SCRIPT_VERSION {
        let fix = if *source == "ssh" { "Update the cstate command on the computer with the runner." } else { "Save the new script over the old one on the server. \"cstate security servers collector\" prints it, and so does \"Set up reports\" in the web console." };
        add("coverage", "script".into(), "low", "The report script of this server is old".into(), "It does not look at services, Supervisor and PHP settings.".into(), fix.into());
    }
    out
}
