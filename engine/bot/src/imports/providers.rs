//! Exports of other monitoring products become monitors here. They stay off until a person enables them.
use url::{Url, quirks};

use crate::{integrations::providers::field, monitoring::catalog::validate_monitor, prelude::*};

pub fn suggest_service_url() -> V {
    "https://github.com/cstate/monitorbot/issues/new?title=Monitor%20import%3A%20&body=Service%20name%3A%0AOfficial%20API%20or%20export%20documentation%3A%0AMonitor%20types%20needed%3A".into()
}
const PROVIDERS: [[&str; 3]; 7] = [
    ["pingdom", "Pingdom", "https://docs.pingdom.com/"],
    ["uptimerobot", "UptimeRobot", "https://uptimerobot.com/api/legacy/"],
    ["better-stack", "Better Stack", "https://betterstack.com/docs/uptime/api/list-all-existing-monitors/"],
    ["uptime-kuma", "Uptime Kuma", "https://github.com/louislam/uptime-kuma/wiki/Internal-API"],
    ["hetrixtools", "HetrixTools", "https://docs.hetrixtools.com/api/v3/"],
    ["sentry", "Sentry", "https://docs.sentry.io/api/crons/retrieve-monitors-for-an-organization/"],
    ["oh-dear", "Oh Dear", "https://ohdear.app/docs/api/monitors"],
];
/// A list of `{ id, name, docs }`.
pub fn providers() -> V {
    PROVIDERS.iter().map(|[id, name, docs]| obj! { "id": *id, "name": *name, "docs": *docs }).collect()
}

const REVIEW: &str = "Review request authentication and headers before enabling.";
fn type_error(message: impl Into<String>) -> Error {
    Error::named("TypeError", message)
}
fn parse_url(text: &str) -> Result<Url> {
    Url::parse(text).map_err(|_| type_error("Invalid URL").code("ERR_INVALID_URL"))
}
fn host(value: &V) -> Result<V> {
    let address = value.text_or_empty();
    if !re!("^https?:").test(&address) {
        return Ok(address.into());
    }
    Ok(quirks::hostname(&parse_url(&address)?).into())
}
fn seconds(value: &V, fallback: f64) -> f64 {
    let number = value.num();
    if number.is_finite() && number > 0.0 { number } else { fallback }
}
/// `Number(value) || other`
fn number_or(value: &V, other: f64) -> f64 {
    v(value.num()).or(other).num()
}
fn rows(source: &str, data: &V) -> Result<Vec<V>> {
    if data.is_arr() {
        return Ok(data.list());
    }
    let found = match source {
        "pingdom" => field(data, "checks")?,
        "uptime-kuma" => field(data, "monitorList")?,
        _ => field(data, "monitors")?.or(data.get("data")).or(data.get("sites")),
    };
    if !found.is_object() {
        throw!("Export does not contain a monitor list.");
    }
    Ok(found.values())
}
/// `{ ...site, ...changes }`. A change that is undefined stays in the object, as in JavaScript.
fn with(site: &V, changes: V) -> V {
    site.with(&changes)
}
fn http(site: &V, options: V) -> V {
    let usual = obj! { "type": "http", "url": options.get("url").or(site.get("url")), "expectStatus": "200-299" };
    with(&with(site, usual), options)
}
fn headers(value: &V) -> Result<V> {
    if value.falsy() {
        return Ok(V::Undefined);
    }
    let value = match value {
        V::Str(text) => parse_json(text)?,
        other => other.clone(),
    };
    if !value.is_arr() {
        return Ok(value);
    }
    let out = V::obj();
    for one in value.list() {
        if let V::Str(line) = &one {
            // Without a colon the name loses its last letter and the value is the whole line, as on Node.
            let (name, rest) = line.split_once(':').unwrap_or((text::slice(line, 0, Some(-1)), line));
            out.set(text::trim(name), text::trim(rest));
        } else {
            out.set(field(&one, "name")?.text(), one.get("value"));
        }
    }
    Ok(out)
}
fn basic(user: V, password: V) -> Option<V> {
    user.truthy().then(|| obj! { "auth": obj! { "type": "basic", "username": user, "password": password.or("") } })
}
fn body_check(operator: &str, value: V) -> V {
    obj! { "type": "body", "operator": operator, "value": value }
}
fn heartbeat(site: &V, period: &V, grace: &V, notes: &mut Vec<&'static str>) -> V {
    notes.push("Replace the old job ping URL with this MonitorBot heartbeat URL.");
    with(site, obj! { "type": "heartbeat", "period": seconds(period, 60.0), "grace": number_or(grace, 0.0), "secret": crypto::random_hex(24) })
}
fn or_undefined(value: V) -> V {
    value.or(V::Undefined)
}

fn convert(source: &str, row: &V, notes: &mut Vec<&'static str>) -> Result<V> {
    let attributes = field(row, "attributes")?;
    let r = if attributes.truthy() { with(&attributes, obj! { "id": row.get("id") }) } else { row.clone() };
    let get = |key: &str| r.get(key);
    let source_id = get("id").nullish(get("ID")).nullish(get("slug")).nullish_else(|| crypto::sha256_hex(r.json())[..12].into()).text();
    let suffix = re!("^-+|-+$", "g").swap(re!("[^a-z0-9-]+", "g").swap(source_id.to_lowercase(), "-"), "");
    let name = ["name", "friendly_name", "pronounceable_name", "Name", "label"].iter().fold(V::Undefined, |name, key| name.or(get(key)));
    let site = obj! {
        "id": text::cut(&format!("{source}-{suffix}"), 80), "name": name.or(source_id.as_str()).text(), "enabled": false, "interval": 60000,
        "source": obj! { "provider": source, "id": source_id }
    };
    let to = |kind: &str, url: V| with(&site, obj! { "type": kind, "url": url });
    let port = |value: V| obj! { "portConfig": obj! { "port": value.num() } };
    match source {
        "pingdom" => {
            let kind = get("type");
            let nested = kind.is_null() || kind.is_object();
            if kind.is_null() {
                return Err(type_error("Cannot convert undefined or null to object"));
            }
            let name = if nested { kind.keys().first().map_or(V::Undefined, V::from) } else { kind.clone() };
            let o = if nested { kind.by(&name) } else { r.clone() };
            let hostname = get("hostname").or(get("host"));
            site.set("interval", seconds(&get("resolution"), 1.0) * 60000.0);
            match name.s() {
                "http" | "httpcustom" => {
                    let path = field(&o, "url")?;
                    if !path.is_nullish() && !path.is_str() {
                        return Err(type_error("o.url?.startsWith is not a function"));
                    }
                    let address = if path.s().starts_with("http") { path.text() } else { format!("{}://{hostname}{}", if o.get("encryption").truthy() { "https" } else { "http" }, path.or("/")) };
                    let mut url = parse_url(&address)?;
                    if o.get("port").truthy() {
                        let _ = quirks::set_port(&mut url, &o.get("port").text());
                    }
                    let assertions = V::arr();
                    for (key, operator) in [("shouldcontain", "contains"), ("shouldnotcontain", "notContains")] {
                        if o.get(key).truthy() {
                            assertions.push(body_check(operator, o.get(key)));
                        }
                    }
                    if o.get("username").truthy() || o.get("password").truthy() || o.dig("requestheaders.length").truthy() {
                        notes.push(REVIEW);
                    }
                    return Ok(http(
                        &site,
                        obj! { "url": url.as_str(), "assertions": assertions, "headers": headers(&o.get("requestheaders"))?, ..basic(o.get("username"), o.get("password")), "followRedirect": true },
                    ));
                }
                "ping" => return Ok(to("ping", hostname)),
                "tcp" => return Ok(with(&to("tcp", hostname), port(field(&o, "port")?))),
                "udp" => {
                    let options = obj! { "port": field(&o, "port")?.num(), "payload": o.get("stringtosend").or(""), "expect": o.get("stringtoexpect") };
                    return Ok(with(&to("udp", hostname), obj! { "udpConfig": options }));
                }
                "dns" => {
                    let options = obj! { "host": field(&o, "domain")?.or(&hostname), "recordType": o.get("recordtype").or("A"), "expectedValue": o.get("expectedip"), "servers": arr![hostname] };
                    return Ok(with(&site, obj! { "type": "dns", "dnsConfig": options }));
                }
                _ => {}
            }
        }
        "uptimerobot" => {
            site.set("interval", seconds(&get("interval"), 60.0) * 1000.0);
            let kind = get("type").num();
            if kind == 1.0 || kind == 2.0 {
                let assertions = V::arr();
                if kind == 2.0 {
                    let check = body_check(if get("keyword_type").num() == 1.0 { "notContains" } else { "contains" }, get("keyword_value"));
                    check.set("caseSensitive", get("keyword_case_type").num() != 1.0);
                    assertions.push(check);
                }
                if get("http_username").truthy() || get("http_password").truthy() || get("custom_http_headers").truthy() {
                    notes.push(REVIEW);
                }
                let method = match get("http_method").text().as_str() {
                    "1" => "HEAD",
                    "3" => "POST",
                    "4" => "PUT",
                    "5" => "PATCH",
                    "6" => "DELETE",
                    "7" => "OPTIONS",
                    _ => "GET",
                };
                // "200:1_404:0": the codes that count as up.
                let codes = get("custom_http_statuses");
                let codes = codes.truthy().then(|| codes.text().split('_').filter(|part| part.ends_with(":1")).map(|part| text::number(part.split(':').next().unwrap_or(""))).collect::<V>());
                return Ok(http(
                    &site,
                    obj! {
                        "url": get("url"), "method": method, "body": or_undefined(get("post_value")), "headers": headers(&get("custom_http_headers"))?,
                        ..basic(get("http_username"), get("http_password")), ..codes.map(|codes| obj! { "expectStatus": codes }), "assertions": assertions, "followRedirect": true
                    },
                ));
            }
            if kind == 3.0 {
                return Ok(to("ping", host(&get("url"))?));
            }
            if kind == 4.0 {
                let usual = match get("sub_type").text().as_str() {
                    "1" => 80.into(),
                    "2" => 443.into(),
                    "3" => 21.into(),
                    "4" => 25.into(),
                    "5" => 110.into(),
                    "6" => 143.into(),
                    _ => V::Undefined,
                };
                return Ok(with(&to("tcp", host(&get("url"))?), port(get("port").or(usual))));
            }
            if kind == 5.0 {
                return Ok(heartbeat(&site, &get("interval"), &0.into(), notes));
            }
        }
        "better-stack" => {
            let kind = get("monitor_type");
            site.set("interval", seconds(&get("check_frequency"), 60.0) * 1000.0);
            match kind.s() {
                "status" | "expected_status_code" | "keyword" | "keyword_absence" => {
                    let assertions = V::arr();
                    if kind.s().starts_with("keyword") {
                        assertions.push(body_check(if kind == "keyword" { "contains" } else { "notContains" }, get("required_keyword")));
                    }
                    if r.dig("request_headers.length").truthy() || get("auth_username").truthy() {
                        notes.push(REVIEW);
                    }
                    let codes = get("expected_status_codes");
                    return Ok(http(
                        &site,
                        obj! {
                            "url": get("url"), "method": get("http_method").or("GET"), "body": or_undefined(get("request_body")), "headers": headers(&get("request_headers"))?,
                            ..basic(get("auth_username"), get("auth_password")), "expectStatus": if codes.get("length").truthy() { codes } else { "200-299".into() },
                            "assertions": assertions, "timeout": seconds(&get("request_timeout"), 30.0) * 1000.0, "followRedirect": get("follow_redirects").truthy()
                        },
                    ));
                }
                "ping" => return Ok(to("ping", host(&get("url"))?)),
                "tcp" => return Ok(with(&to("tcp", host(&get("url"))?), port(get("port")))),
                "udp" => {
                    let options = obj! { "port": get("port").num(), "payload": get("request_body").or(""), "expect": get("required_keyword") };
                    return Ok(with(&to("udp", host(&get("url"))?), obj! { "udpConfig": options }));
                }
                "dns" => return Ok(with(&site, obj! { "type": "dns", "dnsConfig": obj! { "host": get("request_body"), "recordType": "A", "servers": arr![host(&get("url"))?] } })),
                _ if kind == "heartbeat" || get("period").truthy() => return Ok(heartbeat(&site, &get("period"), &get("grace"), notes)),
                _ => {}
            }
        }
        "uptime-kuma" => {
            let kind = get("type");
            site.set("interval", seconds(&get("interval"), 60.0) * 1000.0);
            match kind.s() {
                "http" | "keyword" | "json-query" => {
                    let assertions = V::arr();
                    if kind == "keyword" {
                        assertions.push(body_check(if get("invertKeyword").truthy() { "notContains" } else { "contains" }, get("keyword")));
                    }
                    if kind == "json-query" {
                        if !re!(r"^(?:\$\.)?[\w.\[\]\d]+$").test(get("jsonPath").text_or_empty()) {
                            throw!("JSONata expressions need a manual assertion mapping.");
                        }
                        // Uptime Kuma compares the answer as text: 200 and "200", true and "true" are the same to it.
                        let operator = match get("jsonPathOperator").or("==").text().as_str() {
                            "==" => "equals",
                            "!=" => "notEquals",
                            ">" => "greaterThan",
                            "<" => "lessThan",
                            "contains" => "contains",
                            _ => throw!("This comparison requires a manual assertion mapping."),
                        };
                        assertions.push(obj! {
                            "type": "json", "path": get("jsonPath"), ..(operator != "equals").then(|| obj! { "operator": operator }), "value": get("expectedValue"),
                            ..matches!(operator, "equals" | "notEquals").then(|| obj! { "asText": true })
                        });
                    }
                    let auth = get("authMethod");
                    if get("headers").truthy() || auth.truthy() && auth != "none" {
                        notes.push(REVIEW);
                    }
                    if auth.truthy() && !matches!(auth.s(), "none" | "basic") {
                        throw!("This authentication method requires a manual mapping.");
                    }
                    let login = (auth == "basic").then(|| obj! { "auth": obj! { "type": "basic", "username": get("basic_auth_user"), "password": get("basic_auth_pass").or("") } });
                    return Ok(http(
                        &site,
                        obj! {
                            "url": get("url"), "method": get("method").or("GET"), "body": or_undefined(get("body")), "headers": headers(&get("headers"))?, ..login,
                            "expectStatus": get("accepted_statuscodes").or("200-299"), "assertions": assertions,
                            "followRedirect": get("maxredirects").num() > 0.0, "maxRedirects": number_or(&get("maxredirects"), 5.0)
                        },
                    ));
                }
                "ping" => return Ok(to("ping", get("hostname"))),
                "port" => return Ok(with(&to("tcp", get("hostname")), port(get("port")))),
                "dns" => {
                    let (server, at) = (get("dns_resolve_server"), get("dns_resolve_port"));
                    let servers = server.truthy().then(|| obj! { "servers": arr![if at.truthy() { format!("{server}:{at}") } else { server.text() }] });
                    return Ok(with(&site, obj! { "type": "dns", "dnsConfig": obj! { "host": get("hostname"), "recordType": get("dns_resolve_type").or("A"), ..servers } }));
                }
                "push" => return Ok(heartbeat(&site, &get("interval"), &get("retryInterval"), notes)),
                _ => {}
            }
        }
        "hetrixtools" => {
            let kind = get("type").or(get("Type")).text().to_lowercase();
            let target = get("target").or(get("Target"));
            let interval = seconds(&get("check_frequency").or(get("frequency")).or(get("Frequency")), 1.0) * 60000.0;
            site.set("interval", interval);
            if get("timeout").truthy() {
                site.set("timeout", get("timeout").num() * 1000.0);
            }
            match kind.as_str() {
                "website" | "http" | "https" => {
                    let url = if re!(r"^https?:\/\/", "i").test(target.text()) { target } else { format!("https://{target}").into() };
                    let assertions = if get("keyword").truthy() { arr![body_check("contains", get("keyword"))] } else { V::arr() };
                    return Ok(http(&site, obj! { "url": url, "followRedirect": true, "assertions": assertions }));
                }
                "ping" => return Ok(to("ping", host(&target)?)),
                "service" => return Ok(with(&to("tcp", host(&target)?), port(get("port").or(get("Port"))))),
                "heartbeat" => {
                    let monitor = heartbeat(&site, &get("timeout").or(interval / 1000.0), &get("grace"), notes);
                    if get("cron_expression").truthy() {
                        monitor.set("schedule", get("cron_expression"));
                        monitor.set("timezone", get("cron_timezone").or("UTC"));
                    }
                    return Ok(monitor);
                }
                _ => {}
            }
        }
        "sentry" => {
            let config = get("config");
            let schedule = config.get("schedule");
            let period = if schedule.is_arr() {
                let unit = match schedule.idx(1).text().as_str() {
                    "minute" => 60.0,
                    "hour" => 3600.0,
                    "day" => 86400.0,
                    "week" => 604_800.0,
                    _ => f64::NAN,
                };
                schedule.idx(0).num() * unit
            } else {
                60.0
            };
            let monitor = heartbeat(&site, &period.into(), &(seconds(&config.get("checkin_margin"), 1.0) * 60.0).into(), notes);
            if config.get("schedule_type") == "crontab" {
                monitor.set("schedule", schedule.text());
                monitor.set("timezone", config.get("timezone").or("UTC"));
            }
            if config.get("max_runtime").truthy() {
                monitor.set("maxRuntime", config.get("max_runtime").num() * 60.0);
            }
            notes.push("Imports Sentry Cron definitions, not error tracking alerts or issue history.");
            return Ok(monitor);
        }
        "oh-dear" => {
            let (kind, o) = (get("type"), get("uptime_check_settings"));
            if kind.falsy() || kind == "http" {
                if o.dig("headers.length").truthy() || o.get("auth_username").truthy() {
                    notes.push(REVIEW);
                }
                let verb = o.get("http_verb").or("GET");
                let Some(method) = verb.as_str().map(str::to_uppercase) else { return Err(type_error("(o.http_verb || \"GET\").toUpperCase is not a function")) };
                let assertions = if o.get("look_for_string").truthy() { arr![body_check("contains", o.get("look_for_string"))] } else { V::arr() };
                return Ok(http(
                    &site,
                    obj! {
                        "url": get("url"), "method": method, "body": or_undefined(o.get("payload")), "headers": headers(&o.get("headers"))?,
                        ..basic(o.get("auth_username"), o.get("auth_password")), "assertions": assertions, "followRedirect": true
                    },
                ));
            }
            if kind == "ping" {
                return Ok(to("ping", host(&get("url"))?));
            }
            if kind == "tcp" {
                let url = parse_url(&format!("tcp://{}", get("url")))?;
                return Ok(with(&to("tcp", quirks::hostname(&url).into()), port(quirks::port(&url).into())));
            }
        }
        _ => {}
    }
    throw!("Unsupported provider monitor type: {}", get("type").or(get("monitor_type")).or(get("Type")).or("unknown"))
}
/// The monitors that an export would make, what a person must look at, and what cannot be imported with the reason.
pub fn preview_import(source: &V, data: &V) -> Result<V> {
    let source = source.s();
    if !PROVIDERS.iter().any(|[id, ..]| *id == source) {
        throw!("Unknown import provider.");
    }
    let (monitors, warnings, skipped) = (V::arr(), V::arr(), V::arr());
    let mut ids = std::collections::HashSet::new();
    for row in rows(source, data)? {
        let mut notes = Vec::new();
        let made = convert(source, &row, &mut notes).and_then(|monitor| validate_monitor(&monitor)).and_then(|monitor| if ids.insert(monitor.get("id").text()) { Ok(monitor) } else { Err(Error::new("Duplicate provider id in export.")) });
        match made {
            Ok(monitor) => {
                notes.iter().for_each(|message| warnings.push(obj! { "id": monitor.get("id"), "message": *message }));
                monitors.push(monitor);
            }
            Err(error) => skipped.push(obj! {
                "id": field(&row, "id")?.or(row.get("ID")).or(row.get("slug")).text_or_empty(), "name": row.get("name").or(row.get("Name")).or(row.get("friendly_name")).or(""), "reason": error.message
            }),
        }
    }
    Ok(obj! { "source": source, "monitors": monitors, "warnings": warnings, "skipped": skipped, "suggestServiceURL": suggest_service_url() })
}

/// `JSON.parse(text)` with the error texts of Node. The person who imports sees them as the reason.
pub(crate) fn parse_json(text: &str) -> Result<V> {
    V::parse(text).map_err(|_| Error::named("SyntaxError", json_error(text)))
}
fn json_error(text: &str) -> String {
    let source: Vec<u16> = text.encode_utf16().collect();
    let mut reader = Reader { source: &source, at: 0 };
    let done = reader.value().and_then(|()| {
        reader.space();
        if reader.at < source.len() { Err(reader.expected("Unexpected non-whitespace character after JSON")) } else { Ok(()) }
    });
    done.err().unwrap_or_else(|| "Unexpected end of JSON input".into())
}
struct Reader<'a> {
    source: &'a [u16],
    at: usize,
}
impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.source.get(self.at).map(|unit| u8::try_from(*unit).unwrap_or(255))
    }
    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.at += 1;
        }
    }
    fn takes(&mut self, wanted: u8) -> bool {
        let found = self.peek() == Some(wanted);
        self.at += usize::from(found);
        found
    }
    fn expected(&self, message: &str) -> String {
        let before = &self.source[..self.at];
        let (mut line, mut start) = (1, 0);
        for (at, unit) in before.iter().enumerate() {
            // "\r\n" is one line end.
            if *unit == 10 || *unit == 13 && self.source.get(at + 1) != Some(&10) {
                (line, start) = (line + 1, at + 1);
            }
        }
        format!("{message}{} at position {} (line {line} column {})", if message.contains("JSON") { "" } else { " in JSON" }, self.at, self.at - start + 1)
    }
    fn unexpected(&self) -> String {
        let (length, at) = (self.source.len(), self.at);
        if at >= length {
            return "Unexpected end of JSON input".into();
        }
        let part = |from: usize, to: usize| String::from_utf16_lossy(&self.source[from..to]);
        let whole = part(0, length);
        if matches!(whole.as_str(), "NaN" | "Infinity" | "undefined" | "[object Object]") {
            return format!("\"{whole}\" is not valid JSON");
        }
        match self.source[at] {
            34 => return self.expected("Unexpected string"),
            45 | 48..=57 => return self.expected("Unexpected number"),
            _ => {}
        }
        let near = match () {
            () if length <= 20 => format!("\"{whole}\""),
            () if at < 10 => format!("\"{}\"...", part(0, at + 10)),
            () if at < length - 10 => format!("...\"{}\"...", part(at - 10, at + 10)),
            () => format!("...\"{}\"", part(at - 10, length)),
        };
        format!("Unexpected token '{}', {near} is not valid JSON", part(at, at + 1))
    }
    fn value(&mut self) -> std::result::Result<(), String> {
        self.space();
        match self.peek() {
            Some(b'{') => {
                self.at += 1;
                self.space();
                if self.takes(b'}') {
                    return Ok(());
                }
                let mut wanted = "Expected property name or '}'";
                loop {
                    self.space();
                    if self.peek() != Some(b'"') {
                        return Err(self.expected(wanted));
                    }
                    self.string()?;
                    self.space();
                    if !self.takes(b':') {
                        return Err(self.expected("Expected ':' after property name"));
                    }
                    self.value()?;
                    self.space();
                    if self.takes(b'}') {
                        return Ok(());
                    }
                    if !self.takes(b',') {
                        return Err(self.expected("Expected ',' or '}' after property value"));
                    }
                    wanted = "Expected double-quoted property name";
                }
            }
            Some(b'[') => {
                self.at += 1;
                self.space();
                if self.takes(b']') {
                    return Ok(());
                }
                loop {
                    self.value()?;
                    self.space();
                    if self.takes(b']') {
                        return Ok(());
                    }
                    if !self.takes(b',') {
                        return Err(self.expected("Expected ',' or ']' after array element"));
                    }
                }
            }
            Some(b'"') => self.string(),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(first @ (b't' | b'f' | b'n')) => {
                for letter in match first { b't' => "true", b'f' => "false", _ => "null" }.bytes() {
                    if !self.takes(letter) {
                        return Err(self.unexpected());
                    }
                }
                Ok(())
            }
            _ => Err(self.unexpected()),
        }
    }
    fn string(&mut self) -> std::result::Result<(), String> {
        self.at += 1;
        loop {
            match self.peek() {
                None => return Err(self.expected("Unterminated string")),
                Some(b'"') => {
                    self.at += 1;
                    return Ok(());
                }
                Some(b'\\') => {
                    self.at += 1;
                    match self.peek() {
                        None => return Err(self.unexpected()),
                        Some(b'u') => {
                            for _ in 0..4 {
                                self.at += 1;
                                if !self.peek().is_some_and(|digit| digit.is_ascii_hexdigit()) {
                                    return Err(self.expected("Bad Unicode escape"));
                                }
                            }
                            self.at += 1;
                        }
                        Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => self.at += 1,
                        Some(_) if self.source[self.at] > 255 => return Err(self.unexpected()),
                        Some(_) => return Err(self.expected("Bad escaped character")),
                    }
                }
                Some(0..32) => return Err(self.expected("Bad control character in string literal")),
                Some(_) => self.at += 1,
            }
        }
    }
    fn digits(&mut self) -> bool {
        let from = self.at;
        while self.peek().is_some_and(|digit| digit.is_ascii_digit()) {
            self.at += 1;
        }
        self.at > from
    }
    fn number(&mut self) -> std::result::Result<(), String> {
        if self.takes(b'-') && !self.peek().is_some_and(|digit| digit.is_ascii_digit()) {
            return Err(self.expected("No number after minus sign"));
        }
        if self.takes(b'0') {
            if self.peek().is_some_and(|digit| digit.is_ascii_digit()) {
                return Err(self.expected("Unexpected number"));
            }
        } else {
            self.digits();
        }
        if self.takes(b'.') && !self.digits() {
            return Err(self.expected("Unterminated fractional number"));
        }
        if self.takes(b'e') || self.takes(b'E') {
            if !self.takes(b'+') {
                self.takes(b'-');
            }
            if !self.digits() {
                return Err(self.expected("Exponent part is missing a number"));
            }
        }
        Ok(())
    }
}
