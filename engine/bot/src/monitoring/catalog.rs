use std::collections::BTreeSet;

use crate::prelude::*;

pub const MONITOR_TYPES: [&str; 9] = ["http", "api", "heartbeat", "ping", "tcp", "udp", "dns", "ssl", "mcp"];
/// `[type, group in the settings, key of the list]`
pub const GROUPS: [(&str, &str, &str); 9] = [
    ("http", "httpMonitor", "urls"),
    ("ssl", "sslMonitor", "sites"),
    ("dns", "dnsMonitor", "sites"),
    ("port", "portMonitor", "sites"),
    ("ping", "pingMonitor", "sites"),
    ("api", "apiMonitor", "sites"),
    ("udp", "udpMonitor", "sites"),
    ("heartbeat", "heartbeatMonitor", "sites"),
    ("mcp", "mcpMonitor", "sites"),
];

fn one_of(value: &V, list: &[&str]) -> bool {
    value.as_str().is_some_and(|text| list.contains(&text))
}
pub fn validate_monitor(input: &V) -> Result<V> {
    let site = input.deep();
    need!(site.is_obj(), "Expected a monitor.");
    for (old, new) in [("website", "http"), ("cron", "heartbeat"), ("port", "tcp")] {
        if site.get("type") == old {
            site.set("type", new);
        }
    }
    let slug = |id: &V| re!("^[a-z0-9][a-z0-9-]{0,79}$").test(id.text());
    let get = |key: &str| site.get(key);
    need!(slug(&get("id").or("")), "Monitor id must be a slug of up to 80 characters.");
    need!(get("name").as_str().is_some_and(|name| !text::trim(name).is_empty() && text::len(name) <= 200), "Monitor needs a name.");
    need!(one_of(&get("type"), &MONITOR_TYPES), "Unknown monitor type.");
    need!(get("enabled").is_undefined() || get("enabled").is_bool(), "enabled must be boolean.");
    need!(get("publish").is_undefined() || ["auto", "ask", "never"].iter().any(|way| get("publish") == *way), "publish is auto, ask or never.");
    let kind = get("type");
    let workers = get("workers");
    if !workers.is_undefined() {
        need!(kind != "heartbeat" && workers.is_arr() && workers.len() <= 20 && workers.every(|id| id.is_str() && slug(id)), "Remote workers require up to 20 worker ids and a pull probe.");
    }
    let policy = get("diagnostics");
    if !policy.is_undefined() {
        need!(policy.is_obj(), "Invalid diagnostics policy.");
        let within = |key: &str, whole: bool, from: f64, to: f64| {
            let value = policy.get(key);
            value.is_undefined() || (if whole { value.is_integer() } else { value.is_finite() }) && (from..=to).contains(&value.num())
        };
        need!(policy.get("body").is_undefined() || policy.get("body").is_bool(), "Diagnostic body capture must be boolean.");
        let headers = policy.get("headers");
        need!(headers.falsy() || headers.is_arr() && headers.len() <= 30 && headers.every(|name| name.as_str().is_some_and(|name| re!("^[a-z0-9-]+$", "i").test(name))), "Choose diagnostic header names.");
        need!(within("maxBodyLength", true, 1.0, 16384.0), "Diagnostic bodies are limited to 16384 characters.");
        need!(within("retentionDays", false, 1.0, 30.0), "Diagnostic retention is 1–30 days.");
        need!(within("maxSamples", true, 1.0, 1000.0), "Retain 1–1000 detailed diagnostic samples.");
    }
    if !get("interval").is_undefined() {
        need!(get("interval").is_finite() && get("interval").num() >= 1000.0, "Monitor interval is in milliseconds, at least 1000.");
    }
    if !get("timeout").is_undefined() {
        need!(get("timeout").is_finite() && get("timeout").num() > 0.0 && get("timeout").num() <= 300_000.0, "Invalid timeout.");
    }
    let has_host = || get("host").or_else(|| get("url")).as_str().is_some_and(|host| !host.is_empty());
    match kind.s() {
        "http" | "api" | "mcp" => {
            let url = url::Url::parse(&get("url").text()).ok();
            need!(url.is_some_and(|url| matches!(url.scheme(), "http" | "https") && url.username().is_empty() && url.password().unwrap_or("").is_empty()), "Use an HTTP(S) URL without embedded credentials.");
            let method = get("method").or("GET");
            let Some(method) = method.as_str().map(str::to_uppercase) else { return Err(Error::named("TypeError", "(site.method || \"GET\").toUpperCase is not a function")) };
            need!(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"].contains(&method.as_str()), "Unsupported HTTP method.");
            if get("method").truthy() {
                site.set("method", method);
            }
            if get("auth").truthy() {
                need!(one_of(&get("auth").get("type"), &["basic", "bearer", "apiKey"]), "Choose a supported authentication type.");
            }
            let expected = get("expectStatus");
            if !expected.is_undefined() {
                let statuses = if expected.is_arr() { expected.list() } else { vec![expected] };
                let fits = |value: &V| {
                    let text = value.text();
                    re!(r"^(?:[1-5]\d\d)(?:-[1-5]\d\d)?$").test(&text) && text.split_once('-').is_none_or(|(from, to)| text::number(from) <= text::number(to))
                };
                need!(!statuses.is_empty() && statuses.len() <= 30 && statuses.iter().all(fits), "Expected status must be an HTTP code, range or list.");
            }
            need!(get("assertions").falsy() || get("assertions").is_arr(), "assertions must be an array.");
            for assertion in get("assertions").list() {
                if assertion.is_nullish() {
                    return Err(Error::named("TypeError", format!("Cannot read properties of {} (reading 'type')", assertion.text())));
                }
                need!(one_of(&assertion.get("type"), &["status", "responseTime", "body", "header", "json"]), "Invalid assertion type.");
                let operator = assertion.get("operator");
                need!(operator.falsy() || one_of(&operator, &["equals", "notEquals", "contains", "notContains", "exists", "notExists", "lessThan", "greaterThan"]), "Invalid assertion operator.");
            }
        }
        "heartbeat" => {
            need!(get("period").is_finite() && get("period").num() >= 1.0, "Heartbeat period is seconds, at least 1.");
            need!(get("grace").is_undefined() || get("grace").is_finite() && get("grace").num() >= 0.0, "Heartbeat grace must be nonnegative seconds.");
            need!(get("secret").as_str().is_some_and(|secret| text::len(secret) >= 32), "Heartbeat needs a secret of at least 32 characters.");
            if get("schedule").truthy() {
                need!(CronTime::new(&get("schedule"), &get("timezone").or("UTC")).is_ok(), "Invalid cron schedule or timezone.");
            }
        }
        "udp" | "tcp" => {
            let port = get(if kind == "udp" { "udpConfig" } else { "portConfig" }).get("port");
            need!(port.is_integer() && port.num() > 0.0 && port.num() <= 65535.0, "Invalid port.");
            need!(has_host(), "Monitor needs a host.");
        }
        "dns" => {
            let options = get("dnsConfig");
            need!(options.get("host").truthy() && one_of(&options.get("recordType"), &["A", "AAAA", "MX", "TXT", "CNAME", "NS", "SRV", "PTR", "SOA", "CAA"]), "Invalid DNS configuration.");
        }
        _ => need!(has_host(), "Monitor needs a host."),
    }
    Ok(site)
}

// ---------- cron ----------
// The rules of the `cron` package, so a schedule means the same time here: the same fields, names and jumps of the clock.

#[derive(Clone, Copy)]
enum Zone {
    /// The offset in milliseconds.
    Fixed(i64),
    Named(chrono_tz::Tz),
    Local,
}
impl Zone {
    fn new(zone: &V) -> Option<Zone> {
        if let Some(minutes) = zone.as_num() {
            return Some(Zone::Fixed((minutes * 60000.0) as i64));
        }
        let name = zone.as_str()?.to_lowercase();
        let hours = |sign: &str, hours: &str, minutes: &str| {
            let at = (text::number(hours) * 60.0 + text::number(minutes)) as i64 * 60000;
            if sign == "-" { -at } else { at }
        };
        match name.as_str() {
            "default" | "local" | "system" => return Some(Zone::Local),
            "utc" | "gmt" => return Some(Zone::Fixed(0)),
            _ => {}
        }
        if let Some(found) = re!(r"^utc(?:([+-])(\d{1,2})(?::(\d{2}))?)?$").exec(&name) {
            return Some(Zone::Fixed(hours(found.s(1), found.s(2), found.s(3))));
        }
        if let Some(found) = re!(r"^([+-])([01]\d|2[0-3])(?::?([0-5]\d))?$").exec(&name) {
            return Some(Zone::Fixed(hours(found.s(1), found.s(2), found.s(3))));
        }
        crate::js::zone::named(zone.s()).map(Zone::Named)
    }
    fn offset(self, at: i64) -> i64 {
        match self {
            Zone::Fixed(offset) => offset,
            Zone::Named(zone) => crate::js::zone::seconds(zone, at as f64) as i64 * 1000,
            Zone::Local => crate::js::zone::seconds_of(&chrono::Local, at as f64) as i64 * 1000,
        }
    }
}
fn days_in_month(year: i64, month: i64) -> i64 {
    let (year, month) = (year + (month - 1).div_euclid(12), (month - 1).rem_euclid(12) + 1);
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}
/// The days from 1970 to a date. A month or a day out of its range counts on.
fn days(year: i64, month: i64, day: i64) -> i64 {
    let (year, month) = (year + (month - 1).div_euclid(12), (month - 1).rem_euclid(12) + 1);
    let year = if month <= 2 { year - 1 } else { year };
    let (era, of_era) = (year.div_euclid(400), year.rem_euclid(400));
    let of_year = (153 * ((month + 9) % 12) + 2) / 5;
    era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year + day - 1 - 719_468
}
/// One moment with its clock in a zone, as a `DateTime` of luxon.
#[derive(Clone, Copy)]
struct Clock {
    at: i64,
    offset: i64,
    zone: Zone,
    year: i64,
    month: i64,
    day: i64,
    hour: i64,
    minute: i64,
    second: i64,
    ms: i64,
}
impl Clock {
    fn new(at: i64, offset: i64, zone: Zone) -> Clock {
        use chrono::{Datelike, Timelike};
        let local = chrono::DateTime::from_timestamp_millis(at + offset).unwrap_or_default().naive_utc();
        Clock {
            at, offset, zone,
            year: local.year().into(), month: local.month().into(), day: local.day().into(),
            hour: local.hour().into(), minute: local.minute().into(), second: local.second().into(), ms: (at + offset).rem_euclid(1000),
        }
    }
    /// The moment when the clock of the zone shows these fields. In a jump of the clock it is the time after the jump.
    fn fixed(self) -> Clock {
        let local = ((((days(self.year, self.month, self.day) * 24 + self.hour) * 60) + self.minute) * 60 + self.second) * 1000 + self.ms;
        let first = self.zone.offset(local - self.offset);
        if first == self.offset {
            return Clock::new(local - first, first, self.zone);
        }
        let second = self.zone.offset(local - first);
        if first == second {
            return Clock::new(local - first, first, self.zone);
        }
        Clock::new(local - first.min(second), first.max(second), self.zone)
    }
    fn plus(self, months: i64, more: i64) -> Clock {
        let month = self.month + months;
        Clock { month, day: self.day.min(days_in_month(self.year, month)) + more, ..self }.fixed()
    }
    fn shift(self, ms: i64) -> Clock {
        Clock::new(self.at + ms, self.zone.offset(self.at + ms), self.zone)
    }
    fn weekday(self) -> i64 {
        (days(self.year, self.month, self.day) + 4).rem_euclid(7)
    }
}

/// The units in their order: seconds, minutes, hours, days of the month, months, days of the week.
const UNITS: [(&str, i64, i64); 6] = [("second", 0, 59), ("minute", 0, 59), ("hour", 0, 23), ("dayOfMonth", 1, 31), ("month", 1, 12), ("dayOfWeek", 0, 7)];
pub struct CronTime {
    source: String,
    zone: Zone,
    zone_name: String,
    units: [BTreeSet<i64>; 6],
}
impl CronTime {
    pub fn new(source: &V, zone: &V) -> Result<CronTime> {
        let Some(known) = Zone::new(zone) else { throw!("Invalid timezone.") };
        let Some(source) = source.as_str() else { return Err(Error::named("TypeError", "source.toLowerCase is not a function")) };
        let mut cron = CronTime { source: source.into(), zone: known, zone_name: zone.text(), units: Default::default() };
        cron.parse()?;
        cron.verify();
        Ok(cron)
    }
    fn parse(&mut self) -> Result<()> {
        let source = self.source.to_lowercase();
        let source = match source.as_str() {
            "@yearly" => "0 0 0 1 1 *",
            "@monthly" => "0 0 0 1 * *",
            "@weekly" => "0 0 0 * * 0",
            "@daily" => "0 0 0 * * *",
            "@hourly" => "0 0 * * * *",
            "@minutely" => "0 * * * * *",
            "@secondly" => "* * * * * *",
            "@weekdays" => "0 0 0 * * 1-5",
            "@weekends" => "0 0 0 * * 0,6",
            other => other,
        };
        const MONTHS: [&str; 12] = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
        const DAYS: [&str; 7] = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];
        let mut unknown = None;
        let source = re!("[a-z]{1,3}", "g").replace(source, |found| {
            let alias = found.s(0);
            let number = MONTHS.iter().position(|name| *name == alias).map(|at| at + 1).or_else(|| DAYS.iter().position(|name| *name == alias));
            number.map_or_else(|| { unknown.get_or_insert_with(|| alias.to_string()); String::new() }, |number| number.to_string())
        });
        if let Some(alias) = unknown {
            throw!("Unknown alias: {alias}");
        }
        let fields: Vec<&str> = text::trim(&source).split(|c: char| text::trim(c.encode_utf8(&mut [0; 4])).is_empty()).filter(|field| !field.is_empty()).collect();
        if fields.len() < 5 {
            throw!("Too few fields");
        }
        if fields.len() > 6 {
            throw!("Too many fields");
        }
        for at in 0..6 {
            let field = if fields.len() == 6 { fields[at] } else if at == 0 { "0" } else { fields[at - 1] };
            self.parse_field(field, at)?;
        }
        Ok(())
    }
    fn parse_field(&mut self, value: &str, at: usize) -> Result<()> {
        let (unit, low, high) = UNITS[at];
        for field in value.split(',') {
            if field.find('*').is_some_and(|place| place != 0) {
                throw!("Field ({field}) has an invalid wildcard expression");
            }
        }
        let value = value.replace('*', &format!("{low}-{high}"));
        for range in value.split(',') {
            let Some(found) = re!(r"^(\d+)(?:-(\d+))?(?:\/(\d+))?$").exec(range) else { throw!("Field ({unit}) cannot be parsed") };
            let number = |group: usize| found.get(group).map(|digits| digits.parse::<i64>().unwrap_or(i64::MAX));
            let (lower, upper, step) = (number(1).unwrap_or(0), number(2), number(3));
            if step == Some(0) {
                throw!("Field ({unit}) has a step of zero");
            }
            if upper.is_some_and(|upper| lower > upper) {
                throw!("Field ({unit}) has an invalid range");
            }
            if lower < low || upper.unwrap_or(lower) > high {
                throw!("Field value ({value}) is out of range");
            }
            let upper = upper.unwrap_or(if step.is_some() { high } else { lower });
            self.units[at].extend((lower..=upper).step_by(step.unwrap_or(1).min(1000) as usize));
            if at == 5 && self.units[5].remove(&7) {
                self.units[5].insert(0);
            }
        }
        Ok(())
    }
    fn verify(&mut self) {
        let mut wrong = None;
        for month in &self.units[4] {
            let limit = if *month == 2 { 29 } else { days_in_month(2024, *month) };
            if self.units[3].iter().any(|day| *day <= limit) {
                return;
            }
            wrong = Some(limit);
            log_warn!("Month '{month}' is limited to '{limit}' days.");
        }
        if let Some(limit) = wrong {
            self.units[3] = self.units[3].iter().map(|day| if *day > limit { day % limit } else { *day }).collect();
        }
    }
    fn has(&self, unit: usize, value: i64) -> bool {
        self.units[unit].contains(&value)
    }
    /// The first time after `start`, in milliseconds.
    pub fn next(&self, start: f64) -> Result<f64> {
        if !start.is_finite() || start.abs() > 8.64e15 {
            throw!("ERROR: You specified an invalid date.");
        }
        let start = start.trunc() as i64;
        let mut date = Clock::new(start, self.zone.offset(start), self.zone);
        if date.ms > 0 {
            date = Clock { ms: 0, second: date.second + 1, ..date }.fixed();
        }
        let now = js::now() as i64;
        let limit = Clock::new(now, Zone::Local.offset(now), Zone::Local).plus(96, 0).at;
        loop {
            let diff = date.at - start;
            if date.at > limit {
                throw!("Something went wrong. No execution date was found in the next 8 years.\n\t\t\t\t\t\t\tPlease provide the following string if you would like to help debug:\n\t\t\t\t\t\t\tTime Zone: {} - Cron String: {} - UTC offset: {} - current Date: {}",
                    self.zone_name, self.source, date.offset / 60000, chrono::Local::now().format("%Y-%m-%dT%H:%M:%S%.3f%:z"));
            }
            let every = |unit: usize, all: usize| self.units[unit].len() == all;
            let (month, day, weekday) = (self.has(4, date.month), self.has(3, date.day), self.has(5, date.weekday()));
            // The new date, and the hour and minute that it should show. A later time there means that the clock jumped.
            let (next, hour, minute) = if !month && !every(4, 12) {
                (Clock { day: 1, hour: 0, minute: 0, second: 0, ..date.plus(1, 0) }.fixed(), 0, 0)
            } else if !day && !every(3, 31) && !(weekday && !every(5, 7)) || !weekday && !every(5, 7) && !(day && !every(3, 31)) {
                (Clock { hour: 0, minute: 0, second: 0, ..date.plus(0, 1) }.fixed(), 0, 0)
            } else if !self.has(2, date.hour) && !every(2, 24) {
                let hour = if date.hour == 23 && diff > 86_400_000 { 0 } else { date.hour + 1 };
                let next = Clock { hour, ..date }.fixed();
                (Clock { minute: 0, second: 0, ..next }.fixed(), hour, date.minute)
            } else if !self.has(1, date.minute) && !every(1, 60) {
                let minute = if date.minute == 59 && diff > 3_600_000 { 0 } else { date.minute + 1 };
                let next = Clock { minute, ..date }.fixed();
                (Clock { second: 0, ..next }.fixed(), date.hour + i64::from(minute == 60), minute)
            } else if !self.has(0, date.second) && !every(0, 60) || date.at == start {
                let second = if date.at != start && date.second == 59 && diff > 60000 { 0 } else { date.second + 1 };
                let minute = date.minute + i64::from(second == 60);
                (Clock { second, ..date }.fixed(), date.hour + i64::from(minute == 60), minute)
            } else {
                break;
            };
            date = next;
            if hour % 24 < date.hour || minute % 60 < date.minute {
                let (done, after) = self.previous_jump(date)?;
                date = after;
                if done {
                    break;
                }
            }
        }
        Ok(date.at as f64)
    }
    fn previous_jump(&self, date: Clock) -> Result<(bool, Clock)> {
        let mut point = date;
        let mut rounds = 0;
        loop {
            rounds += 1;
            if rounds > 60 * 24 {
                throw!("ERROR: This DST checking related function assumes the input DateTime ({}) is within 24 hours of a DST jump.", js::iso(date.at as f64));
            }
            let expected = if point.minute == 0 { ((point.hour + 23) % 24, 59) } else { (point.hour, point.minute - 1) };
            point = point.shift(-60000);
            if (point.hour, point.minute) != expected {
                break;
            }
        }
        let after = Clock { second: 0, ms: 0, ..point.shift(60000) }.fixed();
        let before = after.shift(-1000);
        let fits = self.has(4, date.month + 1) && self.has(3, date.day) && self.has(5, date.weekday());
        Ok((fits && self.in_skipped(before, after)?, after))
    }
    fn in_skipped(&self, before: Clock, after: Clock) -> Result<bool> {
        let minute = (before.minute + 1) % 60;
        let hour = (before.hour + i64::from(minute == 0)) % 24;
        let size = after.hour - hour + 1;
        let ends = |hour: i64| self.has(2, hour) && self.has(1, after.minute) && self.has(0, 0);
        if size == 2 && minute == 0 && after.minute == 0 {
            return Ok(self.has(2, hour));
        }
        if size == 1 {
            return Ok(self.has(2, hour) && ((minute..after.minute).any(|minute| self.has(1, minute)) || self.has(1, after.minute) && self.has(0, 0)));
        }
        if hour >= after.hour {
            throw!("ERROR: This DST checking related function assumes the forward jump starting hour ({hour}) is less than the end hour ({})", after.hour);
        }
        let range = |at: i64| if at == hour { minute..60 } else if at == after.hour { 0..after.minute } else { 0..60 };
        Ok((hour..=after.hour).any(|at| self.has(2, at) && range(at).any(|minute| self.has(1, minute))) || ends(after.hour))
    }
}
