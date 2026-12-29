use std::{cmp::Ordering, collections::HashSet, rc::Weak, sync::LazyLock};

use super::{
    advisories::{cvss3, severity_from_score},
    assets::Assets,
    health::{health, health_covers, parse_health, topic_of},
    quantum::quantum_ssh,
    service::SecurityService,
    store::SecurityStore,
    util::{compare_versions, severity_rank, sha},
};
use crate::prelude::*;

const DAY: f64 = 86_400_000.0;

fn slug(text: &str) -> String {
    let text = re!("[^a-z0-9.-]+", "g").swap(text.to_lowercase(), "-");
    text::cut(&re!(r"\.{2,}", "g").swap(re!("^[-.]+|[-.]+$", "g").swap(text, ""), "."), 60).to_string()
}
/// What Node says when a report row or an answer has a hole where a value must be.
fn hole(reading: &str) -> Error {
    Error::named("TypeError", format!("Cannot read properties of undefined (reading '{reading}')"))
}

/// Debian package versions: epoch, upstream, revision. "~" sorts before everything, letters before other signs. Answers -1, 0 or 1.
pub(super) fn compare_deb(a: &str, b: &str) -> i32 {
    fn split(value: &str) -> (f64, Vec<u16>, Vec<u16>) {
        let (epoch, rest) = match value.split_once(':') {
            Some((epoch, rest)) if !epoch.is_empty() && epoch.bytes().all(|b| b.is_ascii_digit()) => (text::number(epoch), rest),
            _ => (0.0, value),
        };
        let (upstream, revision) = rest.rsplit_once('-').unwrap_or((rest, "0"));
        (epoch, upstream.encode_utf16().collect(), revision.encode_utf16().collect())
    }
    let digit = |unit: u16| (48..58).contains(&unit);
    let order = |unit: Option<&u16>| match unit {
        Some(unit) if digit(*unit) => 0,
        None => 0,
        Some(126) => -1,
        Some(unit) if (65..91).contains(unit) || (97..123).contains(unit) => i32::from(*unit),
        Some(unit) => i32::from(*unit) + 256,
    };
    let part = |x: &[u16], y: &[u16]| {
        let (mut i, mut j) = (0, 0);
        while i < x.len() || j < y.len() {
            while x.get(i).is_some_and(|unit| !digit(*unit)) || y.get(j).is_some_and(|unit| !digit(*unit)) {
                let (left, right) = (order(x.get(i)), order(y.get(j)));
                if left != right {
                    return left - right;
                }
                i += usize::from(x.get(i).is_some_and(|unit| !digit(*unit)));
                j += usize::from(y.get(j).is_some_and(|unit| !digit(*unit)));
            }
            let number = |all: &[u16], at: &mut usize| {
                let digits: Vec<u16> = all[*at..].iter().copied().take_while(|unit| digit(*unit)).collect();
                *at += digits.len();
                digits.into_iter().skip_while(|unit| *unit == 48).collect::<Vec<_>>()
            };
            let (left, right) = (number(x, &mut i), number(y, &mut j));
            match left.len().cmp(&right.len()).then_with(|| left.cmp(&right)) {
                Ordering::Equal => {}
                other => return other as i32,
            }
        }
        0
    };
    let (x, y) = (split(a), split(b));
    if x.0 != y.0 {
        return if x.0 > y.0 { 1 } else { -1 };
    }
    match part(&x.1, &y.1) {
        0 => part(&x.2, &y.2).signum(),
        other => other.signum(),
    }
}
/// The comparison for a row of `bugs`: Debian packages have their own.
fn compare_for(row: &V) -> fn(&str, &str) -> i32 {
    if row.get("deb").truthy() { compare_deb } else { compare_versions }
}
/// The newest of the versions that have a fix.
fn newest(row: &V, fixes: &[V]) -> String {
    let compare = compare_for(row);
    fixes.iter().map(|fix| fix.get("version").text()).reduce(|best, next| if compare(&next, &best) >= 0 { next } else { best }).unwrap_or_default()
}

fn pattern(text: &str, flags: &str) -> Result<Re> {
    Re::parse(text, flags).ok_or_else(|| Error::named("SyntaxError", format!("Invalid regular expression: /{text}/{flags}")))
}
/// Who built this package? The version text says it.
pub(super) fn origin(name: &str, version: &str, os: &V) -> Result<String> {
    let said = |who: &str| Ok(who.to_string());
    if version.contains("sury") || re!(r"^php\d").test(name) && re!(r"\+0~\d{8}").test(version) {
        return said("sury.org");
    }
    if version.contains("pgdg") {
        return said("postgresql.org");
    }
    if version.contains("nodesource") {
        return said("nodesource.com");
    }
    if (name.starts_with("docker") || name.starts_with("containerd")) && (version.contains("~ubuntu") || version.contains("~debian")) {
        return said("docker.com");
    }
    if name == "nginx" && pattern(&format!(r"-\d+~{}$", os.get("codename").or("x")), "")?.test(version) {
        return said("nginx.org");
    }
    if ["redis", "valkey"].contains(&name) && re!(r"~[a-z]+\d*$").test(version) && !re!(r"ubuntu|deb\d").test(version) {
        return said("redis.io");
    }
    if (name.starts_with("mysql") || name.starts_with("mariadb")) && re!(r"(\+maria~|\d+(ubuntu|debian)\d+\.\d+$)").test(version) && !version.contains("-0ubuntu") {
        return said(if name.starts_with("mysql") { "mysql.com" } else { "mariadb.org" });
    }
    let first = os.get("pretty").s().split(' ').next().unwrap_or("").to_string();
    Ok(match os.get("name").s() {
        "ubuntu" => "Ubuntu".into(),
        "debian" => "Debian".into(),
        _ if first.is_empty() => "system".into(),
        _ => first,
    })
}
fn is_distro(source: &str) -> bool {
    ["Ubuntu", "Debian", "Kali", "system"].contains(&source)
}
/// Debian testing and unstable have a name and no number.
fn debian_number(os: &V) -> Option<&'static str> {
    let pretty = os.get("pretty").text_or_empty();
    let name = os.get("codename").text_or_empty();
    let name = if name.is_empty() { re!(r"(\w+)\/sid").exec(&pretty).map(|found| found.s(1).to_string()).unwrap_or_default() } else { name.to_string() };
    match &*name {
        "trixie" => Some("13"),
        "forky" => Some("14"),
        "duke" => Some("15"),
        _ => None,
    }
}
/// Kali takes its packages from Debian testing.
const DEBIAN_TESTING: &str = "14";
fn upstream_of(version: &str) -> Option<String> {
    re!(r"^(?:\d+:)?(\d+(?:\.\d+)+)").exec(version).map(|found| found.s(1).to_string())
}
/// Names people know, and the name that OSV ("Bitnami") and endoflife.date use for the upstream program. "" is none.
struct Known {
    pattern: Re,
    label: &'static str,
    bitnami: &'static str,
    eol: &'static str,
}
fn name_of(value: &V) -> Option<&'static Known> {
    static ALL: LazyLock<Vec<Known>> = LazyLock::new(|| {
        [
            (r"^php[\d.]*$", "PHP", "php", "php"),
            ("^nginx$", "nginx", "nginx", "nginx"),
            ("^apache2|httpd$", "Apache", "apache", "apache-http-server"),
            ("^node(js)?$", "Node.js", "node", "nodejs"),
            (r"^postgres(ql(-\d+)?)?$", "PostgreSQL", "postgresql", "postgresql"),
            ("^redis(-server)?$", "Redis", "redis", "redis"),
            ("^valkey(-server)?$", "Valkey", "valkey", "valkey"),
            ("^memcached$", "memcached", "memcached", "memcached"),
            (r"^(mysql(-[\d.]+)?|mysqld|mysql-community)$", "MySQL", "mysql", "mysql"),
            (r"^mariadb(d|-[\d.]+)?$", "MariaDB", "mariadb", "mariadb"),
            ("^openssh$", "OpenSSH", "", ""),
            ("^openssl$", "OpenSSL", "openssl", "openssl"),
            ("^docker(-ce)?$", "Docker", "", "docker-engine"),
            ("^caddy$", "Caddy", "caddy", ""),
            ("^haproxy$", "HAProxy", "haproxy", "haproxy"),
            ("^traefik$", "Traefik", "traefik", "traefik"),
            ("^python$", "Python", "python", "python"),
            ("^golang$", "Go", "golang", "go"),
            ("^pg$", "PostgreSQL", "postgresql", "postgresql"),
            ("^sudo$", "sudo", "", ""),
        ]
        .into_iter()
        .map(|(pattern, label, bitnami, eol)| Known { pattern: Re::new(pattern, ""), label, bitnami, eol })
        .collect()
    });
    let value = value.text();
    ALL.iter().find(|known| known.pattern.test(&value))
}
fn risky(port: &V) -> Option<&'static str> {
    Some(match &*port.text() {
        "5432" => "PostgreSQL",
        "3306" => "MySQL",
        "6379" => "Redis",
        "11211" => "memcached",
        "27017" => "MongoDB",
        "9200" => "Elasticsearch",
        "2375" => "Docker without a password",
        "5984" => "CouchDB",
        "8086" => "InfluxDB",
        "1433" => "SQL Server",
        "9000" => "PHP-FPM or an admin page",
        "15672" => "RabbitMQ",
        "2379" => "etcd",
        "10250" | "6443" => "Kubernetes",
        "5601" => "Kibana",
        "8500" => "Consul",
        "4000" => "LiteLLM or a development server",
        "5678" => "n8n",
        "7860" => "Gradio or Langflow",
        "8188" => "ComfyUI",
        "11434" => "Ollama",
        _ => return None,
    })
}
/// 0.0.0.0 and :: stand for every network here, so they are not private.
pub fn is_private(address: &str) -> bool {
    re!(r"^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)").test(address) || re!("^(::1|fe80|f[cd])", "i").test(address)
}

pub(super) fn parse_report(text: &str) -> Result<V> {
    need!(text::len(text) <= 2 * 1024 * 1024, "The report is too large.", 413);
    struct Row<'a>(Vec<&'a str>);
    impl Row<'_> {
        /// Undefined when the row is shorter.
        fn at(&self, at: usize) -> V {
            self.0.get(at).map_or(V::Undefined, |value| v(*value))
        }
        fn or(&self, at: usize, other: impl Into<V>) -> V {
            self.at(at).or(other)
        }
        fn number(&self, at: usize) -> f64 {
            self.at(at).num()
        }
        /// `Number(value) || other`
        fn count(&self, at: usize, other: f64) -> f64 {
            Some(self.number(at)).filter(|n| *n != 0.0 && !n.is_nan()).unwrap_or(other)
        }
    }
    let rows: Vec<Row> = text.split('\n').map(|line| Row(line.split('|').map(|value| text::cut(text::trim(value), 500)).collect())).collect();
    let of = |kind: &str| rows.iter().filter(|row| row.0[0] == kind).take(5000).collect::<Vec<_>>();
    let one = |kind: &str| rows.iter().find(|row| row.0[0] == kind);
    let list = |kind: &str, make: &dyn Fn(&Row) -> V| of(kind).into_iter().map(make).collect::<V>();
    let os = one("os").filter(|_| one("v").is_some_and(|row| row.at(1) == "1") && one("end").is_some());
    need!(os.is_some(), "This is not a complete cState server report.");
    let (none, os) = (Row(Vec::new()), os.map(|os| obj! { "name": os.at(1), "version": os.at(2), "pretty": os.at(3), "codename": os.at(4) }));
    let (auto, firewall) = (one("auto").unwrap_or(&none), one("fw"));
    let mut listeners = Vec::new();
    for row in of("listen") {
        let Some(place) = row.0.get(2) else { return Err(hole("lastIndexOf")) };
        // Without a colon Node cuts the last letter from the address and reads the whole text as the port.
        let (address, port) = place.rsplit_once(':').unwrap_or((text::slice(place, 0, Some(-1)), place));
        let port = text::number(port);
        if port != 0.0 && !port.is_nan() {
            listeners.push(obj! { "proto": row.at(1), "address": re!("%.*").swap(re!(r"^\[|\]$", "g").swap(address, ""), ""), "port": port, "process": row.or(3, V::Null) });
        }
    }
    Ok(obj! {
        "os": os, "kernel": one("kernel").map_or(V::Null, |row| row.or(1, V::Null)), "uptime_s": one("up").map_or(0.0, |row| row.count(1, 0.0)), "reboot_required": one("reboot").is_some(), "root": one("root").is_some(),
        "pending": one("pending").map_or(V::Null, |row| v(row.count(1, 0.0))), "lists_age_s": one("lists").map_or(V::Null, |row| v(row.count(1, 0.0))),
        "packages": of("pkg").into_iter().filter(|row| re!(r"^[\w][\w.+-]*$").test(row.at(1).text()) && row.at(2).truthy()).map(|row| obj! { "name": row.at(1), "version": row.at(2) }).collect::<V>(),
        "runtimes": of("run").into_iter().filter(|row| row.at(2).truthy()).map(|row| obj! { "name": row.at(1), "version": row.at(2) }).collect::<V>(),
        "containers": list("ctr", &|row| obj! { "name": row.at(1), "image": row.at(2), "ports": row.or(3, "") }),
        "container_versions": list("ctrver", &|row| obj! { "container": row.at(1), "name": row.at(2), "version": row.at(3) }),
        "stale": list("stale", &|row| obj! { "name": row.at(1), "count": row.count(2, 1.0) }),
        "addresses": of("addr").into_iter().map(|row| row.at(1)).filter(V::truthy).collect::<V>(),
        "listeners": V::from_list(listeners),
        "ssh": V::from_entries(of("ssh").into_iter().map(|row| (row.at(1).text(), row.at(2)))),
        "users": list("user", &|row| obj! { "name": row.at(1), "uid": row.number(2) }),
        "keys": list("key", &|row| obj! { "user": row.at(1), "fingerprint": row.at(2), "type": row.at(3).text_or_empty().replace(['(', ')'], "") }),
        "jobs": list("job", &|row| obj! { "file": row.at(1), "sum": row.at(2) }),
        "drops": list("drop", &|row| obj! { "file": row.at(1), "at": row.at(2), "size": row.count(3, 0.0), "owner": row.at(4), ..(row.at(5) == "x").then(|| obj! { "plain": true }) }),
        "login": one("login").map_or(V::Null, |row| obj! { "accepted": row.count(1, 0.0), "addresses": row.count(2, 0.0), "failed": row.count(3, 0.0) }),
        "auto": obj! { "timer": auto.at(1) == "enabled", "on": auto.at(2) == "1" || auto.at(1) == "enabled" && auto.at(2).falsy(), "origins": auto.or(3, "") },
        "firewall": firewall.map_or(V::Null, |row| obj! { "name": row.at(1), "active": row.at(2) == "active" || row.at(2) == "running" || row.number(2) > 0.0 }),
        "allow": list("allow", &|row| obj! { "to": row.at(1), "from": row.at(2) }),
        ..parse_health(&|kind| of(kind).into_iter().map(|row| row.0.clone()).collect())
    })
}

/// What to ask about one server, and the programs that people know.
struct Inventory {
    rows: V,
    software: V,
}
/// The servers of this workspace. Each sends a report, by itself or through a runner, and this looks for what is wrong in it.
pub struct Servers {
    service: Weak<SecurityService>,
    store: Rc<SecurityStore>,
    matching: Flag,
    looking: RefCell<HashSet<String>>,
}
impl Servers {
    pub fn new(service: &Weak<SecurityService>, store: Rc<SecurityStore>) -> Result<Servers> {
        Ok(Servers { service: service.clone(), store, matching: Flag::default(), looking: RefCell::default() })
    }
    fn s(&self) -> Rc<SecurityService> {
        self.service.upgrade().expect("the security service is there")
    }
    pub fn find(&self, id: &V) -> Result<V> {
        let server = self.store.servers.get(&v(id.text()));
        need!(server.truthy(), "Server not found.", 404);
        Ok(server)
    }
    pub fn label(&self, port: &V) -> V {
        risky(port).map_or(V::Null, v)
    }
    fn asset(&self, server: &V) -> V {
        obj! { "type": "server", "id": server.get("id"), "name": server.get("name"), "kind": "server" }
    }
    fn reference(&self, server: &V) -> V {
        v(Assets::reference("server", &server.get("id").text()))
    }
    fn is_looking(&self, server: &V) -> bool {
        self.looking.borrow().contains(&server.get("id").text())
    }
    /// The script that a server runs to write its report.
    pub fn collector(&self) -> Result<V> {
        Ok(v(include_str!("collector.sh")))
    }

    /// What should run and does not, by name. A finding that you dismissed does not count.
    fn stopped(&self, server: &V) -> V {
        let mut names: Vec<String> = Vec::new();
        for finding in self.s().assets.all(&self.reference(server)).list() {
            if ["service", "program"].contains(&finding.get("rule").s()) && finding.get("state") == "open" && finding.get("severity") == "high" {
                names.push(finding.get("key").text());
            }
        }
        names.sort();
        names.into_iter().map(v).collect()
    }
    /// Keys: `{ detail = false }`
    pub fn summary(&self, server: &V, options: &V) -> V {
        let (report, last, paused, software) = (server.get("report"), server.get("last_report_at"), server.get("paused").truthy(), server.get("software").or_else(V::arr));
        let late = last.falsy() || js::now() - date::time_of(&last) > 45.0 * 60000.0;
        let firewall = report.get("firewall");
        let base = obj! {
            "id": server.get("id"), "name": server.get("name"), "source": server.get("source"), "paused": paused, "checking": self.is_looking(server), "state": if last.falsy() { "new" } else if late && !paused { "silent" } else { "ok" }, "last_report_at": &last,
            "address": server.get("address").or(V::Null), "os": report.dig("os.pretty").or(V::Null), "kernel": report.get("kernel").or(V::Null), "uptime_s": report.get("uptime_s").or(0), "reboot_required": report.get("reboot_required").truthy(), "stopped": self.stopped(server), "software": &software,
            "counts": self.s().assets.counts(&self.reference(server)), "packages": report.get("packages").len() as f64, "firewall": if firewall.truthy() { v(format!("{} {}", firewall.get("name"), if firewall.get("active").truthy() { "active" } else { "off" })) } else { V::Null },
            "auto_updates": if report.falsy() { V::Null } else if report.dig("auto.on").falsy() { v("off") } else if software.some(|item| item.get("auto_update").falsy()) { v("system packages only") } else { v("on") },
            "pending": report.get("pending").or_null(), "error": server.get("error").or(V::Null)
        };
        if options.get("detail").falsy() {
            return base;
        }
        let events = server.get("events").or_else(V::arr).slice(-100, None);
        base.assign(&obj! {
            "listeners": report.get("listeners").map(|row| obj! { ..row, "public": !is_private(&row.get("address").text()) }), "ssh": report.get("ssh").or_else(V::obj), "users": report.get("users").or_else(V::arr), "keys": report.get("keys").or_else(V::arr),
            "containers": report.get("containers").or_else(V::arr), "login": report.get("login").or(V::Null), "allow": report.get("allow").or_else(V::arr), "expected": server.get("expected").or_else(|| obj! { "listeners": arr![] }), "events": events.list().into_iter().rev().collect::<V>()
        });
        base
    }
    pub fn list(&self) -> V {
        let rows: V = self.store.servers.all().iter().map(|server| self.summary(server, &V::Undefined)).collect();
        obj! { "servers": rows.sort_by(|a, b| text::locale_compare(a.get("name").s(), b.get("name").s())) }
    }
    pub fn get(&self, id: &V) -> Result<V> {
        Ok(self.summary(&self.find(id)?, &obj! { "detail": true }))
    }
    pub fn packages(&self, id: &V) -> Result<V> {
        let report = self.find(id)?.get("report");
        let rows = report.get("packages").list().iter().map(|item| Ok(obj! { ..item, "source": origin(&item.get("name").text(), &item.get("version").text(), &report.get("os"))? })).collect::<Result<Vec<V>>>()?;
        Ok(obj! { "packages": rows })
    }

    fn make(&self, name: &str, source: &str) -> Result<V> {
        let (id, all) = (slug(name), &self.store.servers);
        need!(!id.is_empty(), "Name the server, for example web-1.");
        need!(all.get(&v(&*id)).falsy(), "A server with this name exists already.", 409);
        need!(all.len() < 500, "There are 500 servers already.");
        all.put(&id, &obj! {
            "id": &*id, "name": text::cut(text::trim(name), 60), "source": source, "created_at": now_iso(), "last_report_at": V::Null, "report": V::Null, "software": arr![], "baseline": V::Null, "expected": obj! { "listeners": arr![] }, "events": arr![]
        })
    }
    pub fn create(&self, input: &V, principal: &V) -> Result<V> {
        let (s, name) = (self.s(), input.get("name"));
        s.assert_writable()?;
        need!(name.is_str() && !text::trim(name.s()).is_empty(), "Name the server, for example web-1.");
        let (server, token) = (self.make(name.s(), "push")?, format!("css_{}", crypto::random_hex(32)));
        server.set("token", crypto::sha256_hex(&token));
        s.log("server added", &server.get("name"), principal, &V::Undefined);
        self.store.save()?;
        Ok(obj! { "server": self.summary(&server, &V::Undefined), "token": token })
    }
    pub fn update(&self, id: &V, input: &V, principal: &V) -> Result<V> {
        let server = self.find(id)?;
        if input.has("name") {
            let name = input.get("name");
            need!(name.is_str() && !text::trim(name.s()).is_empty() && name.len() <= 60, "Name the server.");
            server.set("name", text::trim(name.s()));
        }
        if input.has("paused") {
            need!(input.get("paused").is_bool(), "paused must be true or false.");
            server.set("paused", input.get("paused"));
        }
        if input.get("expected").truthy() {
            let rows = input.dig("expected.listeners");
            need!(rows.is_arr() && rows.len() <= 100 && rows.every(|row| row.is_str() && re!(r"^[\w.:%[\]*-]{1,80}$").test(row.s())), "expected.listeners is a list such as [\"0.0.0.0:5432\"].");
            server.set("expected", obj! { "listeners": rows });
            if server.get("report").truthy() {
                self.settle(&server, &self.settings(&server)?)?;
            }
        }
        self.store.servers.touch(&server.get("id").text());
        self.s().log("server changed", &server.get("name"), principal, &V::Undefined);
        self.store.save()?;
        Ok(self.summary(&server, &V::Undefined))
    }
    pub fn remove(&self, id: &V, principal: &V) -> Result<V> {
        let (server, s) = (self.find(id)?, self.s());
        self.store.servers.delete(&server.get("id").text())?;
        s.assets.drop(&self.reference(&server))?;
        s.log("server removed", &server.get("name"), principal, &V::Undefined);
        self.store.save()?;
        Ok(obj! { "deleted": true })
    }
    /// The server, or null.
    pub fn authenticate(&self, authorization: &str) -> V {
        let Some(token) = re!("^Bearer (css_[0-9a-f]{64})$").exec(authorization) else { return V::Null };
        let digest = crypto::sha256_hex(token.s(1));
        self.store.servers.all().into_iter().find(|server| server.get("token").truthy() && crypto::same(server.get("token").s(), &digest)).unwrap_or(V::Null)
    }

    // ---------- a report arrives ----------
    pub async fn from_runner(&self, runner: &V, name: &V, text: &str) -> Result<V> {
        need!(runner.get("servers").some(|entry| entry == name), "This runner did not name that server.", 403);
        let mut server = self.store.servers.get(&v(slug(&name.text())));
        if server.falsy() {
            server = self.make(&name.text(), "ssh")?;
            server.set("runner_id", runner.get("id"));
            self.s().log("server added", &server.get("name"), &obj! { "id": runner.get("name") }, &V::Undefined);
        }
        need!(server.get("source") == "ssh", "This server sends its own reports.", 409);
        self.receive(&server, text).await
    }
    pub fn failed(&self, _runner: &V, name: &V, message: &V) -> Result<V> {
        let server = self.store.servers.get(&v(slug(&name.text())));
        if server.truthy() {
            server.set("error", text::cut(&message.text(), 300));
            self.store.servers.touch(&server.get("id").text());
            self.store.save()?;
        }
        Ok(obj! { "ok": true })
    }
    pub async fn receive(&self, server: &V, text: &str) -> Result<V> {
        if server.get("paused").truthy() {
            return Ok(obj! { "ok": true, "paused": true });
        }
        let (report, before, id) = (parse_report(text)?, server.get("report"), server.get("id").text());
        server.set("report", &report);
        server.set("last_report_at", now_iso());
        server.set("error", V::Null);
        server.set("address", report.get("addresses").find(|value| !is_private(value.s()) && !value.s().contains(':')).or(server.get("address")).or(V::Null));
        let first = server.get("baseline").falsy();
        if first {
            let drops = report.get("drops").list().iter().map(|drop| self.place(&drop.get("file"))).collect::<Result<Vec<_>>>()?;
            server.set("baseline", obj! {
                "keys": report.get("keys").map(|key| v(format!("{} {}", key.get("user"), key.get("fingerprint")))), "users": report.get("users").map(|user| user.get("name")),
                "jobs": V::from_entries(report.get("jobs").list().iter().map(|job| (job.get("file").text(), job.get("sum")))), "drops": drops, "root": report.get("root")
            });
        }
        if before.truthy() {
            self.changes(server, &before, &report);
        }
        self.store.servers.touch(&id);
        self.quiet(server)?;
        self.settle(server, &self.settings(server)?)?;
        let digest = crypto::sha256_hex(arr![report.get("packages"), report.get("runtimes"), report.get("container_versions")].json());
        let matched = server.get("matched_at");
        let due = server.get("digest") != digest || matched.falsy() || js::now() - matched.num() > self.store.main.dig("settings.watch_minutes").num() * 60000.0;
        // The first look reads hundreds of advisories. The server gets its answer now and the look runs on.
        if due && !self.is_looking(server) {
            let (inventory, service, server) = (self.inventory(server), self.s(), server.clone());
            self.looking.borrow_mut().insert(id.clone());
            spawn(async move {
                let servers = &service.servers;
                let done = match inventory {
                    Ok(inventory) => servers.match_(&server, inventory).await,
                    Err(error) => Err(error),
                };
                let done = done.and_then(|()| {
                    server.set("digest", digest);
                    service.store.save()
                });
                if let Err(error) = done {
                    log_error!("Advisory check for {} failed: {}", server.get("name"), error.message);
                }
                servers.looking.borrow_mut().remove(&id);
            });
        }
        self.store.save()?;
        Ok(obj! { "ok": true, "first": first, "checking": self.is_looking(server), "counts": self.s().assets.counts(&self.reference(server)) })
    }
    pub fn event(&self, server: &V, text: &V) -> V {
        let events = server.or_set("events", V::arr);
        events.push(obj! { "at": now_iso(), "text": text::cut(text.s(), 200) });
        server.set("events", events.slice(-300, None));
        V::Undefined
    }
    fn note(&self, server: &V, text: String) {
        self.event(server, &v(text));
    }
    fn changes(&self, server: &V, before: &V, after: &V) {
        let was = V::from_entries(before.get("packages").list().iter().map(|item| (item.get("name").text(), item.get("version"))));
        let changed: Vec<V> = after.get("packages").list().into_iter().filter(|item| was.has(item.get("name").s()) && was.by(&item.get("name")) != item.get("version")).collect();
        for item in changed.iter().take(20) {
            self.note(server, format!("{} {} → {}", item.get("name"), was.by(&item.get("name")), item.get("version")));
        }
        if changed.len() > 20 {
            self.note(server, format!("{} more packages changed", changed.len() - 20));
        }
        if after.get("uptime_s").num() < before.get("uptime_s").num() {
            self.note(server, "Restarted".into());
        }
        let ports = |report: &V| report.get("listeners").filter(|row| !is_private(row.get("address").s())).map(|row| v(format!("{} {} ({})", row.get("proto"), row.get("port"), row.get("process").or("unknown")))).unique();
        let old = ports(before);
        for row in ports(after).list() {
            if !old.includes(&row) {
                self.note(server, format!("Now listens on {row}"));
            }
        }
    }
    /// Folders of a release have a date or a commit in the name. One file must not look new after each release.
    fn place(&self, file: &V) -> Result<String> {
        let file = file.as_str().ok_or_else(|| hole("replace"))?;
        Ok(re!(r"\/(?:\d{6,}[\d_-]*|[0-9a-f]{7,40})(?=\/)", "g").swap(file, "/*"))
    }
    /// Findings that need no lookup: open ports, SSH, updates, services and signs of a break-in.
    pub fn settings(&self, server: &V) -> Result<V> {
        let (report, baseline, out, outside) = (server.get("report"), server.get("baseline"), V::arr(), server.get("outside"));
        let add = |rule: &str, key: &str, severity: &str, title: String, detail: V, fix: &str| {
            let finding = obj! { "rule": rule, "key": key, "severity": severity, "title": title, "detail": detail, "fix": fix };
            out.push(&finding);
            finding
        };
        let (firewall, ssh, os) = (report.get("firewall"), report.get("ssh"), report.get("os"));
        let guarded = firewall.get("active").truthy();
        let open = |port: &V| {
            let port = port.text();
            report.get("allow").some(|row| row.get("to").s().strip_prefix(&*port).is_some_and(|rest| rest.is_empty() || rest.starts_with(['/', ' '])) && row.get("from").s().starts_with("Anywhere"))
        };
        let listed = V::arr();
        for row in report.get("listeners").list() {
            let (port, address) = (row.get("port"), row.get("address"));
            let Some(label) = risky(&port) else { continue };
            if is_private(address.s()) || listed.includes(&port) || server.dig("expected.listeners").some(|entry| *entry == format!("{address}:{port}") || *entry == port.text()) {
                continue;
            }
            // A port that answered cState from outside is open, whatever the firewall says. Docker goes around ufw.
            let answers = outside.truthy() && outside.get("same").falsy() && outside.get("open").includes(&port);
            listed.push(&port);
            let reach = !guarded || open(&port) || answers;
            let title = if reach { format!("{label} listens for the whole internet (port {port})") } else { format!("Only the firewall protects {label} (port {port})") };
            let name = firewall.get("name");
            let why = if answers && guarded && !open(&port) {
                format!("{name} is active, but the port answers from outside. Docker opens ports past ufw.")
            } else if reach {
                "No firewall rule stops other networks.".into()
            } else {
                format!("{name} is active and has no rule that opens it. One wrong rule would open it.")
            };
            let detail = format!("{} listens on {address}:{port}. {why}", row.get("process").or("A program"));
            add("listener", &port.text(), if reach { "high" } else { "low" }, title, v(detail), "Let it listen on 127.0.0.1 or on the private network only, then restart it.");
        }
        if firewall.truthy() && !guarded {
            add("firewall", "off", "medium", "The firewall is off".into(), v(format!("{} is installed and not active.", firewall.get("name"))), "Allow SSH first, then turn the firewall on.");
        }
        if ssh.get("passwordauthentication") == "yes" {
            add("ssh", "password", "high", "SSH accepts passwords".into(), v("Automated attacks guess passwords all day."), "Set \"PasswordAuthentication no\" after you check that your key works.");
        }
        if ssh.get("permitrootlogin") == "yes" && ssh.get("passwordauthentication") == "yes" {
            add("ssh", "root", "high", "Root can sign in with a password".into(), V::Null, "Set \"PermitRootLogin prohibit-password\" or \"no\".");
        }
        if ssh.get("permitemptypasswords") == "yes" {
            add("ssh", "empty", "critical", "SSH accepts empty passwords".into(), V::Null, "Set \"PermitEmptyPasswords no\".");
        }
        let exchanges = ssh.get("kexalgorithms").or_else(|| outside.get("exchanges"));
        if exchanges.truthy() && quantum_ssh(&exchanges).falsy() {
            add("quantum", "ssh", "low", "SSH has no post-quantum key exchange".into(), v("Sessions that someone stores today can be opened later with a quantum computer."), "Update OpenSSH to 9.0 or newer. If it is new enough, remove the old KexAlgorithms line from the settings.");
        }
        let foreign = server.get("software").filter(|item| item.get("auto_update") == false && item.get("where") == "system");
        if report.dig("auto.on").falsy() {
            let fix = if os.get("name") == "ubuntu" || os.get("name") == "debian" { "Install unattended-upgrades and turn it on, or let a cState runner do it with the command \"update-packages\"." } else { "Turn on automatic security updates." };
            add("updates", "off", "medium", "Security updates are not automatic".into(), v("Nothing installs security updates on its own."), fix);
        } else if !foreign.is_empty() {
            let title = format!("{} {} not updated automatically", foreign.map(|item| item.get("name")).unique().join(", "), if foreign.len() > 1 { "are" } else { "is" });
            let detail = format!("They come from {}. The automatic updates of this server cover only the system's own packages.", foreign.map(|item| item.get("source")).unique().join(", "));
            add("updates", "sources", "medium", title, v(detail), "Add these sources to Unattended-Upgrade::Origins-Pattern, or let a cState runner do it with the command \"update-packages\".");
        }
        if report.get("reboot_required").truthy() {
            let severity = if report.get("uptime_s").num() > 14.0 * 86400.0 { "medium" } else { "low" };
            add("restart", "reboot", severity, "A restart is needed to finish an update".into(), v("A new kernel or library is installed, and the old one still runs."), "Restart the server at a quiet hour.");
        }
        let stale = report.get("stale");
        if !stale.is_empty() {
            let title = format!("{} program{} still run an old version", stale.len(), if stale.len() > 1 { "s" } else { "" });
            add("restart", "stale", "low", title, v(stale.map(|item| item.get("name")).join(", ")), "Restart these services.");
        }
        if !report.get("packages").is_empty() && self.ecosystem(&report.get("os"))?.is_none() {
            let name = report.dig("os.pretty").or(report.dig("os.name"));
            let detail = "It has no list of known bugs for this system. Only well-known programs from other sources are checked, by their version.";
            add("coverage", "packages", "medium", format!("cState cannot check the packages of {name}"), v(detail), "Turn on the automatic security updates of the system and follow its security notices.");
        }
        for finding in health(&report, &server.get("source")).list() {
            out.push(finding);
        }
        if baseline.truthy() {
            for key in report.get("keys").list() {
                let id = format!("{} {}", key.get("user"), key.get("fingerprint"));
                if !baseline.get("keys").includes(&*id) {
                    let fix = "If you did not add it: remove the key, look at the sign-ins since then and change every secret on this server. If you did, dismiss this.";
                    add("new-key", &id, "high", format!("New SSH key for {}", key.get("user")), v(format!("{} {}. It was not there in the first report.", key.get("type"), key.get("fingerprint"))), fix).set("topic", "intrusion");
                }
            }
            if baseline.get("root").truthy() || report.get("root").falsy() {
                for user in report.get("users").list() {
                    let name = user.get("name");
                    if !baseline.get("users").includes(&name) {
                        let fix = "If you did not add this user, treat it as a break-in. If you did, dismiss this.";
                        add("new-user", &name.text(), "high", format!("New user with a shell: {name}"), v(format!("User id {}.", user.get("uid"))), fix).assign(&obj! { "key": name, "topic": "intrusion" });
                    }
                }
            }
            for job in report.get("jobs").list() {
                let file = job.get("file");
                if !baseline.get("jobs").has(&file.text()) && !re!(r"\/(snap|run-)|\.(dpkg|apt)|cstate").test(file.text()) {
                    let last = file.as_str().ok_or_else(|| hole("split"))?.rsplit('/').next().unwrap_or("");
                    add("new-job", file.s(), "medium", format!("New scheduled job or service: {last}"), file.clone(), "Open the file and check what it starts. If you know it, dismiss this.").set("topic", "intrusion");
                }
            }
            let mut plain = Vec::new();
            for drop in report.get("drops").list() {
                if drop.get("plain").truthy() && !baseline.get("drops").includes(&*self.place(&drop.get("file"))?) {
                    plain.push(format!("{}, {} bytes, owner {}, changed {}", drop.get("file"), drop.get("size"), drop.get("owner"), drop.get("at")));
                }
            }
            if !plain.is_empty() {
                let title = format!("{} program{} without the right to run in a temporary folder", plain.len(), if plain.len() > 1 { "s" } else { "" });
                let fix = "Another program can still start such a file. Find out who wrote it. If you do not know it, copy it for evidence, then delete it.";
                add("new-program", "plain", "medium", title, v(plain[..plain.len().min(10)].join("\n")), fix).set("topic", "intrusion");
            }
            let mut places = HashSet::new();
            for drop in report.get("drops").list() {
                if drop.get("plain").truthy() {
                    continue;
                }
                let (file, place) = (drop.get("file"), self.place(&drop.get("file"))?);
                if baseline.get("drops").includes(&*place) || !places.insert(place.clone()) {
                    continue;
                }
                let script = re!(r"\.(php\d?|phtml|phar|jsp)$", "i").test(file.s());
                let title = if script { "A script appeared in an upload folder" } else { "A program appeared in a temporary folder" };
                let detail = format!("{file}, {} bytes, owner {}, changed {}.", drop.get("size"), drop.get("owner"), drop.get("at"));
                let fix = "Upload folders must not hold scripts. Copy the file for evidence, then take it away and look at the web log around that time.";
                add("new-program", &place, if script { "critical" } else { "high" }, title.into(), v(detail), fix).set("topic", "intrusion");
            }
        }
        Ok(out)
    }
    /// Stores the findings of `settings`, and starts what follows from the new ones.
    pub fn settle(&self, server: &V, entries: &V) -> Result<()> {
        let rules = arr!["listener", "firewall", "ssh", "updates", "restart", "coverage", "new-key", "new-user", "new-job", "new-program"];
        for rule in health_covers(&server.get("report")) {
            rules.push(rule);
        }
        if server.dig("report.ssh.kexalgorithms").truthy() || server.dig("outside.exchanges").truthy() {
            rules.push("quantum");
        }
        let outcome = self.s().assets.reconcile(&self.asset(server), &rules, entries)?;
        self.react(server, &outcome.get("opened"))
    }
    /// The snooze of these findings ended and the problem is still there.
    pub fn again(&self, id: &V, findings: &V) -> Result<()> {
        let server = self.store.servers.get(id);
        if server.falsy() || server.get("paused").truthy() {
            return Ok(());
        }
        if findings.some(|finding| finding.get("rule") == "silent") {
            self.tell_silent(&server);
        }
        self.react(&server, findings)
    }
    fn react(&self, server: &V, opened: &V) -> Result<()> {
        let (s, name, groups) = (self.s(), server.get("name"), V::obj());
        for finding in opened.list() {
            if finding.get("state") != "open" || severity_rank(&finding.get("severity")) > 1.0 {
                continue;
            }
            let rule = finding.get("rule");
            groups.or_set(topic_of(rule.s()), V::arr).push(finding);
        }
        for (topic, findings) in groups.entries() {
            findings.sort_by(|a, b| severity_rank(&a.get("severity")).total_cmp(&severity_rank(&b.get("severity"))));
            let (worst, exploited, count) = (findings.idx(0), findings.some(|finding| finding.get("exploited").truthy()), findings.len());
            let mut ids: Vec<String> = findings.list().iter().map(|finding| format!("{}{}", finding.get("id"), finding.dig("package.fixed_version").text_or_empty())).collect();
            ids.sort();
            let title = worst.get("title");
            let action = if &*topic != "software" { format!("{title} on {name}") } else if count == 1 { format!("Update {} on {name}", worst.dig("package.name")) } else { format!("Update {count} packages on {name}") };
            let response = s.responses.signal(&obj! {
                "kind": "server", "topic": &topic, "key": format!("server:{}:{topic}:{}", server.get("id"), &sha(&ids.iter().map(String::as_str).collect::<Vec<_>>())[..12]), "severity": worst.get("severity"), "exploited": exploited, "server_id": server.get("id"),
                "finding_ids": findings.map(|finding| finding.get("id")), "title": format!("{title}{}", if count > 1 { format!(" and {} more", count - 1) } else { String::new() }), "action": action,
                "detail": findings.map(|finding| v(format!("{}. {}", finding.get("title"), finding.get("detail").text_or_empty()))).join("\n")
            })?;
            if response.falsy() || response.get("state") == "blocked" {
                let (s, name) = (s.clone(), name.text());
                spawn(async move {
                    let _ = s.alert_asset(&name, &findings, &worst, exploited, true).await;
                });
            }
        }
        Ok(())
    }

    // ---------- known bugs in what runs ----------
    fn ecosystem(&self, os: &V) -> Result<Option<String>> {
        let version = os.get("version");
        let text = version.text();
        let major = text.split('.').next().unwrap_or("");
        Ok(Some(match os.get("name").s() {
            "ubuntu" => format!("Ubuntu:{text}{}", if text::number(major) % 2.0 == 0.0 && text.ends_with(".04") { ":LTS" } else { "" }),
            "debian" => match if major.is_empty() { debian_number(os) } else { Some(major) } {
                Some(number) => format!("Debian:{number}"),
                None => return Ok(None),
            },
            "kali" => format!("Debian:{DEBIAN_TESTING}"),
            "alpine" => format!("Alpine:v{}", version.as_str().ok_or_else(|| hole("split"))?.split('.').take(2).collect::<Vec<_>>().join(".")),
            "rocky" => format!("Rocky Linux:{major}"),
            "almalinux" => format!("AlmaLinux:{major}"),
            _ => return Ok(None),
        }))
    }
    /// What to ask: distribution packages by source package, and everything built elsewhere by its upstream version.
    fn inventory(&self, server: &V) -> Result<Inventory> {
        let report = server.get("report");
        let (os, auto, rows, software) = (report.get("os"), report.get("auto"), V::arr(), V::obj());
        let ecosystem = self.ecosystem(&os)?;
        let show = |known: &Known, version: &V, source: &str, place: &V| -> Result<V> {
            let key = format!("{} {version} {place}", known.label);
            if !software.has(&key) {
                let updated = if *place != "system" {
                    v(false)
                } else if is_distro(source) {
                    auto.get("on")
                } else {
                    v(pattern(source.split('.').next().unwrap_or(""), "i")?.test(auto.get("origins").text()))
                };
                software.set(&key, obj! { "name": known.label, "version": version, "source": source, "where": place, "auto_update": updated, "eol": v(known.eol).or(V::Null) });
            }
            Ok(v(key))
        };
        let upstream = |known: &Known, version: &V, shown: &V, source: &str, place: &V| {
            if !known.bitnami.is_empty() {
                rows.push(obj! { "ecosystem": "Bitnami", "name": known.bitnami, "version": version, "label": known.label, "shown": shown, "source": source, "where": place });
            }
        };
        // Old kernels stay installed next to the new one. Only the newest counts; a server that still runs an older one gets the "restart" finding.
        let (kernels, system) = (V::obj(), v("system"));
        for item in report.get("packages").list() {
            let (name, version) = (item.get("name"), item.get("version"));
            if re!("^linux(-|$)").test(name.s()) && (!kernels.has(name.s()) || compare_deb(&version.text(), &kernels.by(&name).text()) > 0) {
                kernels.set(name.s(), version);
            }
        }
        for item in report.get("packages").list() {
            let (name, full) = (item.get("name"), item.get("version"));
            if kernels.has(name.s()) && kernels.by(&name) != full {
                continue;
            }
            let (source, known, version) = (origin(name.s(), full.s(), &os)?, name_of(&name), upstream_of(full.s()));
            let shown = match (known, &version) {
                (Some(known), Some(version)) => show(known, &v(version), &source, &system)?,
                _ => V::Null,
            };
            if is_distro(&source) {
                if let Some(ecosystem) = &ecosystem {
                    rows.push(obj! { "ecosystem": ecosystem, "name": &name, "version": full, "label": known.map_or(name.clone(), |known| v(known.label)), "shown": shown, "source": source, "where": "system", "deb": true });
                }
            } else if let (Some(known), Some(version)) = (known, version) {
                upstream(known, &v(version), &shown, &source, &system);
            }
        }
        for item in report.get("runtimes").list() {
            let (known, version) = (name_of(&item.get("name")), item.get("version"));
            if let Some(known) = known.filter(|known| !software.values().iter().any(|entry| entry.get("name") == known.label && entry.get("version") == version)) {
                let shown = show(known, &version, "installed by hand", &system)?;
                upstream(known, &version, &shown, "installed by hand", &system);
            }
        }
        for item in report.get("container_versions").list() {
            if let Some(known) = name_of(&item.get("name")) {
                let (version, place) = (upstream_of(&item.get("version").text()).map_or_else(|| item.get("version"), V::from), item.get("container"));
                let shown = show(known, &version, "container image", &place)?;
                upstream(known, &version, &shown, "container image", &place);
            }
        }
        Ok(Inventory { rows, software })
    }
    /// The bugs of each row: fixes have a fix above its version, waiting have no fix yet. rows: `[{ ecosystem, name, version, where, deb }]`. Answers `[{ row, fixes, waiting }]`.
    pub async fn bugs(&self, rows: &V) -> Result<V> {
        let (s, cache, out) = (self.s(), &self.store.os, V::arr());
        let changed = &V::obj();
        let hits = s.advisories.match_changed(&rows.map(|row| obj! { ..row, "manifest_path": row.get("where") }), changed).await?;
        let found: Vec<(V, V)> = rows
            .list()
            .into_iter()
            .map(|row| {
                let key = ["ecosystem", "name", "version", "where"].map(|part| row.get(part).text_or_nullish()).join("\0");
                (row, hits.get(&key).or_else(V::arr))
            })
            .filter(|(_, ids)| !ids.is_empty())
            .collect();
        let wanted = found.iter().flat_map(|(_, ids)| ids.list()).collect::<V>().unique().filter(|id| {
            let known = cache.get(&id.text());
            known.falsy() || js::now() - known.get("at").num() > 14.0 * DAY || known.get("modified").or_null() != changed.get(&id.text()).or_null()
        });
        js::rt::map_limit(wanted.list(), 32, |id| async move {
            let id = id.text();
            // The next check asks again when this fails.
            if let Ok(response) = fetch(&format!("https://api.osv.dev/v1/vulns/{}", text::encode_component(&id)), Init::get().timeout(20000.0)).await {
                if response.ok() {
                    if let Ok(record) = response.json().await.and_then(|vuln| shrink(&vuln, js::now())) {
                        record.set("modified", changed.get(&id).or_null());
                        cache.set(&id, record);
                    }
                }
            }
            Ok(())
        })
        .await?;
        let kev = match s.advisories.kev().await {
            Ok(kev) => kev,
            Err(_) => V::from_entries(self.store.main.dig("kev.ids").list().iter().map(|id| (id.text(), v(true)))),
        };
        for (row, ids) in found {
            let (compare, version, fixes, waiting) = (compare_for(&row), row.get("version").text(), V::obj(), V::obj());
            let key = format!("{}|{}", row.get("ecosystem"), row.get("name"));
            for id in ids.list() {
                let advisory = cache.get(&id.text());
                if advisory.falsy() {
                    continue;
                }
                let versions = advisory.get("fixed").get(&key);
                let above = versions.list().into_iter().filter(|value| compare(&value.text(), &version) > 0).reduce(|best, next| if compare(&next.text(), &best.text()) < 0 { next } else { best });
                if above.is_none() && !versions.is_empty() {
                    continue;
                }
                let (cves, planted) = (advisory.get("cves"), advisory.get("backdoor").truthy());
                let (cve, list) = (cves.idx(0).or(&id), if above.is_some() { &fixes } else { &waiting });
                let bug = obj! {
                    "id": &id, "version": above.clone().unwrap_or(V::Null), "severity": if planted { v("critical") } else { advisory.get("severity") }, "kev": cves.some(|cve| kev.has(cve.s())), "backdoor": planted, "cve": &cve, "summary": advisory.get("summary")
                };
                // Two advisories can tell of the same bug, for example the CVE and the notice of the distribution.
                let known = list.get(&cve.text());
                if known.falsy() {
                    list.set(cve.text(), bug);
                    continue;
                }
                if above.is_some_and(|fixed| compare(&fixed.text(), &known.get("version").text()) > 0) {
                    known.set("version", bug.get("version"));
                }
                if severity_rank(&bug.get("severity")) < severity_rank(&known.get("severity")) {
                    known.set("severity", bug.get("severity"));
                }
                for flag in ["kev", "backdoor"] {
                    known.set(flag, known.get(flag).truthy() || bug.get(flag).truthy());
                }
            }
            for (cve, _) in fixes.entries() {
                waiting.delete(&cve);
            }
            let sorted = |list: &V| {
                let mut list = list.values();
                let flag = |bug: &V, name: &str| bug.get(name).truthy();
                list.sort_by(|a, b| {
                    flag(b, "backdoor").cmp(&flag(a, "backdoor")).then(flag(b, "kev").cmp(&flag(a, "kev"))).then(severity_rank(&a.get("severity")).total_cmp(&severity_rank(&b.get("severity"))))
                });
                V::from_list(list)
            };
            if !fixes.is_empty() || !waiting.is_empty() {
                out.push(obj! { "row": row, "fixes": sorted(&fixes), "waiting": sorted(&waiting) });
            }
        }
        Ok(out)
    }
    async fn match_(&self, server: &V, inventory: Inventory) -> Result<()> {
        let (Inventory { rows, software }, findings, mut quiet) = (inventory, V::arr(), Vec::new());
        let tell = |bugs: &[V]| {
            let mark = |bug: &V| if bug.get("backdoor").truthy() { " (backdoor)" } else if bug.get("kev").truthy() { " (exploited)" } else { "" };
            bugs.iter().take(5).map(|bug| format!("{}{}: {}", bug.get("cve"), mark(bug), bug.get("summary"))).collect::<Vec<_>>().join("\n")
        };
        for bug in self.bugs(&rows).await?.list() {
            let (row, fixes) = (bug.get("row"), bug.get("fixes").list());
            let (name, version, label, place) = (row.get("name"), row.get("version"), row.get("label"), row.get("where"));
            let (exploited, target, system) = (fixes.iter().any(|fix| fix.get("kev").truthy()), newest(&row, &fixes), place == "system");
            let shown = upstream_of(&version.text()).unwrap_or_else(|| version.text());
            let title = format!("{label} {shown}{}", if system { String::new() } else { format!(" in {place}") });
            // A usual system has hundreds of bugs without a fix, most of them old or minor. Only a backdoor and a bug that attackers use are urgent.
            let (urgent, others): (Vec<V>, Vec<V>) = bug.get("waiting").list().into_iter().partition(|bug| bug.get("backdoor").truthy() || bug.get("kev").truthy());
            let serious = others.iter().filter(|bug| severity_rank(&bug.get("severity")) <= 1.0).count();
            if serious > 0 {
                quiet.push(format!("{title}: {serious}"));
            }
            if let Some(first) = urgent.first() {
                let what = if first.get("backdoor").truthy() { "this version has a backdoor" } else { "attackers use a bug in this version" };
                let stop = if system { format!("Remove {name} or turn it off") } else { format!("Stop {place} or use another image") };
                findings.push(obj! {
                    "rule": "software-unfixed", "key": format!("{name} {place}"), "severity": "critical", "exploited": urgent.iter().any(|bug| bug.get("kev").truthy()), "title": format!("{title}: {what}, and there is no fix yet"),
                    "detail": tell(&urgent), "fix": format!("{stop} until there is a fixed version. cState tells you when there is one."), "advisories": urgent.iter().map(|bug| obj! { "id": bug.get("cve"), "kev": bug.get("kev") }).collect::<V>()
                });
            }
            if fixes.is_empty() {
                continue;
            }
            let backdoor = fixes[0].get("backdoor").truthy();
            let after = if backdoor { " Then check the sign-ins, users and scheduled jobs, because someone could have used the backdoor." } else { "" };
            let what = if backdoor { "this version has a backdoor".into() } else if exploited { "attackers use a bug in this version".into() } else { format!("{} known bug{} with a fix", fixes.len(), if fixes.len() > 1 { "s" } else { "" }) };
            findings.push(obj! {
                "rule": "software", "key": format!("{name} {place}"), "severity": if exploited { v("critical") } else { fixes.first().map(|fix| fix.get("severity")).unwrap_or_default() }, "exploited": exploited,
                "title": format!("{title}: {what}"), "detail": tell(&fixes),
                "fix": if system { format!("Update {name} to {target} or later, then restart it.{after}") } else { format!("Pull a newer image for {place}. It needs {label} {target} or later.{after}") },
                "package": obj! { "name": &label, "version": &version, "fixed_version": &*target, "source": row.get("source") }, "advisories": fixes.iter().map(|fix| obj! { "id": fix.get("cve"), "kev": fix.get("kev") }).collect::<V>()
            });
            if row.get("shown").truthy() {
                let item = software.by(&row.get("shown"));
                item.or_set("exploited", || v(exploited));
                item.set("fixed_version", target);
            }
        }
        if !quiet.is_empty() {
            let more = if quiet.len() > 20 { format!("\nand {} more", quiet.len() - 20) } else { String::new() };
            findings.push(obj! {
                "rule": "software-waiting", "key": "packages", "severity": "info", "title": format!("{} package{} serious bugs without a fix", quiet.len(), if quiet.len() > 1 { "s have" } else { " has" }),
                "detail": format!("{}{more}", quiet[..quiet.len().min(20)].join("\n")), "fix": "There is nothing to install yet. cState looks for a fix by itself."
            });
        }
        // Old release lines get no more fixes, so an advisory may never name them.
        for item in software.values() {
            let (name, place, source) = (item.get("name"), item.get("where"), item.get("source"));
            let cycle = if item.get("eol").truthy() { self.cycle(&item.get("eol").text(), &item.get("version")).await? } else { V::Null };
            item.delete("eol");
            if cycle.falsy() {
                continue;
            }
            let (line, eol) = (cycle.get("cycle"), cycle.get("eol"));
            item.set("latest", cycle.get("latest").or(V::Null));
            item.set("ends_at", if eol.is_str() { eol.clone() } else { V::Null });
            let ends = item.get("ends_at");
            let over = eol == true || ends.truthy() && date::time_of(&ends) < js::now();
            if over && !is_distro(source.s()) {
                findings.push(obj! {
                    "rule": "software-end", "key": format!("{name} {line} {place}"), "severity": "medium", "title": format!("{name} {line}{} gets no more security fixes", if place == "system" { String::new() } else { format!(" in {place}") }),
                    "detail": if ends.truthy() { v(format!("Support ended on {ends}.")) } else { V::Null }, "fix": format!("Move to a newer {name} release line."), "package": obj! { "name": &name, "version": item.get("version"), "fixed_version": V::Null, "source": source }
                });
            }
        }
        let list: V = software.values().iter().map(|item| obj! { "exploited": false, "fixed_version": V::Null, "latest": V::Null, "ends_at": V::Null, ..item }).collect();
        server.set("software", list.sort_by(|a, b| b.get("exploited").truthy().cmp(&a.get("exploited").truthy()).then_with(|| text::locale_compare(a.get("name").s(), b.get("name").s()))));
        server.set("matched_at", js::now());
        self.store.servers.touch(&server.get("id").text());
        let outcome = self.s().assets.reconcile(&self.asset(server), &arr!["software", "software-end", "software-unfixed", "software-waiting"], &findings)?;
        let fixed = outcome.get("fixed").len();
        if fixed > 0 {
            self.note(server, format!("{fixed} finding{} fixed", if fixed > 1 { "s" } else { "" }));
        }
        self.react(server, &outcome.get("opened"))?;
        self.settle(server, &self.settings(server)?)
    }
    /// The release line of a version, from endoflife.date. null when nobody knows it.
    async fn cycle(&self, product: &str, version: &V) -> Result<V> {
        let (cache, key) = (self.store.main.get("feeds"), format!("eol:{product}"));
        let known = cache.get(&key);
        if known.falsy() || js::now() - known.get("at").num() > DAY {
            // Without an answer the old one stays.
            if let Ok(response) = fetch(&format!("https://endoflife.date/api/{product}.json"), Init::get().timeout(15000.0)).await {
                if response.ok() {
                    if let Ok(answer) = response.json().await {
                        let rows = answer.slice(0, Some(80));
                        if rows.is_arr() && rows.every(|row| !row.is_nullish()) {
                            cache.set(&key, obj! { "at": js::now(), "rows": rows.map(|row| obj! { "cycle": row.get("cycle").text(), "eol": row.get("eol"), "latest": row.get("latest") }) });
                        }
                    }
                }
            }
        }
        for row in cache.get(&key).get("rows").list() {
            let line = row.get("cycle");
            if *version == line || version.as_str().ok_or_else(|| hole("startsWith"))?.strip_prefix(line.s()).is_some_and(|rest| rest.starts_with('.')) {
                return Ok(row);
            }
        }
        Ok(V::Null)
    }
    /// New advisories reach a server that did not change. One request covers a thousand packages.
    pub async fn watch(&self) -> Result<()> {
        if self.matching.get() {
            return Ok(());
        }
        let _held = self.matching.hold();
        for server in self.store.servers.all() {
            if server.get("report").falsy() || server.get("paused").truthy() || self.is_looking(&server) {
                continue;
            }
            let done = match self.inventory(&server) {
                Ok(inventory) => self.match_(&server, inventory).await,
                Err(error) => Err(error),
            };
            if let Err(error) = done {
                log_error!("Advisory check for {} failed: {}", server.get("name"), error.message);
            }
        }
        for server in self.store.servers.all() {
            self.quiet(&server)?;
        }
        Ok(())
    }
    /// A server that stops sending reports is a device alert, and so is its first report after that.
    fn quiet(&self, server: &V) -> Result<()> {
        let (last, name, paused) = (server.get("last_report_at"), server.get("name"), server.get("paused").truthy());
        let silent = last.truthy() && !paused && js::now() - date::time_of(&last) > 6.0 * 3_600_000.0;
        let entries = V::arr();
        if silent {
            entries.push(obj! {
                "rule": "silent", "key": "report", "severity": "medium", "title": format!("{name} sends no reports"), "detail": text::trim(&format!("The last report came at {last}. {}", server.get("error").text_or_empty())),
                "fix": if server.get("source") == "ssh" { "Check that the runner is on and can reach the server over SSH." } else { "Check the timer cstate-report on the server." }
            });
        }
        let outcome = self.s().assets.reconcile(&self.asset(server), &arr!["silent"], &entries)?;
        if !outcome.get("opened").is_empty() {
            self.tell_silent(server);
        } else if !outcome.get("fixed").is_empty() && !paused {
            self.tell(server, "ok", format!("{name} sends reports again"), None);
        }
        Ok(())
    }
    fn tell_silent(&self, server: &V) {
        let last = server.get("last_report_at");
        self.tell(server, "problem", format!("{} sends no reports", server.get("name")), Some(format!("The last report came at {} UTC.", text::cut(last.s(), 16).replacen('T', " ", 1))));
    }
    fn tell(&self, server: &V, state: &str, title: String, detail: Option<String>) {
        let (events, alert) = (self.s().events.clone(), obj! { "device": server.get("name"), "kind": "offline", "state": state, "title": title, ..detail.map(|detail| obj! { "detail": detail }) });
        spawn(async move {
            let _ = events.enqueue("device.alert", &alert).await;
        });
    }
}

/// An advisory about code that someone put in on purpose. "Attackers can install a backdoor" is not one.
fn is_backdoor(vuln: &V) -> bool {
    let words = re!(r"\bmalicious code (was|has been|is) (discovered|found|injected|added|present)|\bbackdoored\b|\b(has|had|contain(s|ed|ing)?|includ(es|ed|ing)|hidden|embedded|introduc(es|ed|ing))\b[^.;]{0,60}\bbackdoor", "i");
    words.test(format!("{}\n{}", vuln.get("summary").text_or_empty(), vuln.get("details").text_or_empty())) || vuln.get("affected").list().iter().any(|affected| re!("backdoor", "i").test(affected.dig("ecosystem_specific.priority_reason").text_or_empty()))
}
/// Keep only what a server check needs from an OSV record.
pub(super) fn shrink(vuln: &V, at: f64) -> Result<V> {
    let told = arr![vuln.get("id"), vuln.get("aliases"), vuln.get("upstream"), vuln.get("related")].json();
    let cves = re!(r"CVE-\d{4}-\d{4,}", "g").all(told).iter().map(|found| v(found.s(0))).collect::<V>().unique().slice(0, Some(20));
    let (fixed, whole) = (V::obj(), |one: &V, reading: &str| if one.is_nullish() { Err(Error::named("TypeError", format!("Cannot read properties of {one} (reading '{reading}')"))) } else { Ok(()) });
    whole(vuln, "id")?;
    for affected in vuln.get("affected").list() {
        whole(&affected, "package")?;
        let key = format!("{}|{}", affected.dig("package.ecosystem"), affected.dig("package.name"));
        for range in affected.get("ranges").list() {
            whole(&range, "events")?;
            for event in range.get("events").list() {
                whole(&event, "fixed")?;
                let version = event.get("fixed");
                if version.truthy() && range.get("type") != "GIT" {
                    let known = fixed.or_set(&key, V::arr);
                    if !known.includes(&version) {
                        known.push(version);
                    }
                }
            }
        }
    }
    let score = |pattern: &Re| vuln.get("severity").find(|entry| pattern.test(entry.get("type").text())).get("score");
    let vendor = match &*score(re!("^(Ubuntu|Debian)$", "i")).or_else(|| vuln.dig("database_specific.severity")).text_or_empty().to_lowercase() {
        "critical" => Some("critical"),
        "high" | "important" => Some("high"),
        "medium" | "moderate" => Some("medium"),
        "low" => Some("low"),
        "negligible" | "unimportant" => Some("info"),
        _ => None,
    };
    let severity = vendor.unwrap_or_else(|| cvss3(&score(re!("CVSS_V3"))).as_num().map_or("medium", severity_from_score));
    let summary = vuln.get("summary").or_else(|| vuln.get("details")).or_else(|| vuln.get("id")).text();
    Ok(obj! { "at": at, "cves": cves, "fixed": fixed, "severity": severity, "summary": text::cut(summary.split('\n').next().unwrap_or(""), 200), ..is_backdoor(vuln).then(|| obj! { "backdoor": true }) })
}
