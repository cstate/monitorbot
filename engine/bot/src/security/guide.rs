//! The Threats tab: which of the 26 threats is open here, what to do first, and who can reach what.
//! The texts are in threat_guide.rs. The state is `main.threats` in security.json. It lists weak places, so it goes to no AI provider, push or public page.
use std::{
    cmp::Ordering,
    collections::{HashMap, HashSet},
    net::IpAddr,
    rc::Weak,
};

use crate::{
    prelude::*,
    security::{
        assets::Assets,
        servers, service::SecurityService,
        store::SecurityStore,
        surface::{Get, is_private},
        threat_guide::{device_kinds, groups, owners, proofs, questions, reviewed, rule_key, threats},
        util::{new_id, security_error, severity_rank},
    },
};

const MINUTE: f64 = 60_000.0;
const HOUR: f64 = 3_600_000.0;
const DAY: f64 = 86_400_000.0;
const KEEP: f64 = 180.0 * DAY;
/// What a person should do first when no hole is open. The rest follows in the order of the catalogue.
const PERSONAL: [&str; 14] = [
    "sign-ins/passkeys", "backups/first", "backups/separate", "apple-updates/install", "sign-ins/second-admin", "apple-lost/delay", "agent-access/production", "ai-bills/limit", "fakes/call-back", "mac-fakes/sources", "apple-account/code",
    "edge/updates", "gadgets/list", "quantum/vpn",
];
/// A gate stops strangers, so it answers these findings. It does not answer a bad certificate or a second way in.
const GATED: [&str; 8] = ["admin", "listing", "file", "api", "cors", "script-secret", "source-map", "version"];
const LANES: [&str; 4] = ["everyone", "only_you", "off", "unknown"];
/// One of these without a check means that nothing was checked yet.
const CHECKED: [&str; 3] = ["surface", "server", "repo"];

fn plural(count: usize, word: &str) -> String {
    format!("{count} {word}{}", if count == 1 { "" } else { "s" })
}
/// A text that a person typed, on one line.
fn typed(value: &V, max: usize, message: &str) -> Result<String> {
    need!(value.is_str() && !text::trim(value.s()).is_empty() && value.len() <= max, message);
    Ok(re!(r"\s+", "g").swap(text::trim(value.s()), " "))
}
/// `Date.parse(value)` for a value that a person sent.
fn time(value: &V) -> f64 {
    date::parse(&value.text())
}
/// The first text in the order of the alphabet, or null. For times: the oldest one.
fn first_of(values: impl IntoIterator<Item = V>) -> V {
    values.into_iter().filter(V::is_str).min_by(|a, b| a.s().cmp(b.s())).unwrap_or(V::Null)
}
fn last_of(values: impl IntoIterator<Item = V>) -> V {
    values.into_iter().filter(V::is_str).max_by(|a, b| a.s().cmp(b.s())).unwrap_or(V::Null)
}
/// The place of a severity in a list. One that is not known comes last.
fn place(severity: &V) -> f64 {
    let rank = severity_rank(severity);
    if rank.is_nan() { 9.0 } else { rank }
}
fn by_severity(a: &V, b: &V) -> Ordering {
    place(a).total_cmp(&place(b))
}
/// `isIP(text)`: an address, also with the zone of an IPv6 address.
fn ip_of(text: &str) -> Option<IpAddr> {
    match text.split_once('%') {
        Some((address, zone)) => address.parse().ok().filter(|ip: &IpAddr| ip.is_ipv6() && !zone.is_empty() && zone.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b':'))),
        None => text.parse().ok(),
    }
}
fn in_ranges(ip: &V, ranges: &V) -> bool {
    // An IPv4 address and the same address in the notation of IPv6 are one address.
    let bits = |ip: IpAddr| match ip {
        IpAddr::V4(ip) => (u128::from(ip.to_ipv6_mapped()), 96),
        IpAddr::V6(ip) => (u128::from(ip), 0),
    };
    let Some((ip, _)) = ip_of(ip.s()).map(bits) else { return false };
    ranges.some(|range| {
        let range = range.text();
        let mut parts = range.split('/');
        let Some((network, before)) = parts.next().and_then(ip_of).map(bits) else { return false };
        let own = parts.next().map_or(128.0 - f64::from(before), text::number);
        if own.fract() != 0.0 || !(0.0..=128.0 - f64::from(before)).contains(&own) {
            return false;
        }
        let size = before + own as u32;
        size == 0 || ip >> (128 - size) == network >> (128 - size)
    })
}
/// The addresses of this machine, as `os.networkInterfaces()` lists them.
fn own_addresses() -> HashSet<String> {
    let (mut out, mut list) = (HashSet::new(), std::ptr::null_mut::<libc::ifaddrs>());
    // SAFETY: getifaddrs fills a list that is valid until freeifaddrs. Each address has the type that its family names, and it is read only when it is there.
    unsafe {
        if libc::getifaddrs(&mut list) != 0 {
            return out;
        }
        let (mut next, up) = (list, (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_uint);
        while let Some(entry) = next.as_ref() {
            next = entry.ifa_next;
            if entry.ifa_flags as libc::c_uint & up != up {
                continue;
            }
            match entry.ifa_addr.as_ref().map(|address| i32::from(address.sa_family)) {
                Some(libc::AF_INET) => out.insert(IpAddr::from(u32::from_be((*entry.ifa_addr.cast::<libc::sockaddr_in>()).sin_addr.s_addr).to_be_bytes()).to_string()),
                Some(libc::AF_INET6) => out.insert(IpAddr::from((*entry.ifa_addr.cast::<libc::sockaddr_in6>()).sin6_addr.s6_addr).to_string()),
                _ => false,
            };
        }
        libc::freeifaddrs(list);
    }
    out
}

/// An open finding with its threat.
struct Entry {
    finding: V,
    key: V,
    /// The id of the threat, or null.
    threat: V,
    working: bool,
    /// The response that waits for a person, or null.
    waiting: V,
}
/// One look at everything, for one request.
struct Look {
    open: HashMap<Rc<str>, Vec<Rc<Entry>>>,
    all: Vec<Rc<Entry>>,
    gates: HashMap<String, V>,
    cover: V,
}
impl Look {
    fn open(&self, threat: &V) -> &[Rc<Entry>] {
        self.open.get(threat.s()).map_or(&[], Vec::as_slice)
    }
    fn covers_something(&self) -> bool {
        CHECKED.iter().any(|kind| self.cover.get(kind).get("total").truthy())
    }
}
/// An open hole in the list of what to do first.
struct Hole {
    key: String,
    threat: V,
    order: usize,
    step: V,
    finding: V,
    exploited: bool,
    exposed: bool,
    count: usize,
    response_id: V,
}
impl Hole {
    fn severity(&self) -> V {
        self.finding.get("severity")
    }
}

pub struct Guide {
    service: Weak<SecurityService>,
    store: Rc<SecurityStore>,
    /// The addresses under which people open this MonitorBot. A gate in front of one of them could never be ended.
    consoles: RefCell<HashSet<String>>,
    probing: Flag,
    last_probe: Cell<f64>,
}
impl Guide {
    pub fn new(service: &Weak<SecurityService>, store: Rc<SecurityStore>) -> Result<Guide> {
        Ok(Guide { service: service.clone(), store, consoles: RefCell::default(), probing: Flag::default(), last_probe: Cell::new(0.0) })
    }
    fn s(&self) -> Rc<SecurityService> {
        self.service.upgrade().expect("the service is there as long as its parts")
    }
    fn main(&self, key: &str) -> V {
        self.store.main.get(key)
    }
    fn log(&self, action: &str, subject: impl Into<V>, principal: &V) {
        self.s().log(action, &subject.into(), principal, &V::Undefined);
    }
    pub fn data(&self) -> V {
        self.main("threats")
    }
    pub fn threat(&self, id: &V) -> Result<V> {
        let threat = threats().find(|threat| threat.get("id") == *id);
        need!(threat.truthy(), "Threat not found.", 404);
        Ok(threat)
    }
    pub fn seen_at(&self, host: &V) -> V {
        let name = re!(r":\d+$").swap(host.text_or_empty().to_lowercase(), "");
        let mut consoles = self.consoles.borrow_mut();
        if !name.is_empty() && consoles.len() < 20 {
            consoles.insert(name);
        }
        V::Undefined
    }

    /// `consoles.has(host)`: whether people open this MonitorBot under this address.
    pub fn is_console(&self, host: &str) -> bool {
        self.consoles.borrow().contains(host)
    }

    // ---------- which threat does a finding belong to ----------
    fn key_of(&self, finding: &V) -> V {
        let id = finding.get("advisory_id");
        rule_key(finding, &if id.truthy() { self.main("advisories").by(&id) } else { V::Null })
    }
    pub fn owner(&self, finding: &V) -> V {
        owners().by(&self.key_of(finding)).or(V::Null)
    }

    // ---------- one look at everything, for one request ----------
    fn look(&self) -> Result<Look> {
        let (s, mut working, mut waiting) = (self.s(), HashSet::new(), HashMap::new());
        for response in s.responses.open().list() {
            working.extend(response.dig("signal.finding_ids").list().iter().map(V::text));
        }
        for response in self.store.responses.all() {
            if ["asking", "blocked", "failed"].contains(&response.get("state").s()) && response.get("seen").falsy() {
                for id in response.dig("signal.finding_ids").list() {
                    working.remove(&id.text());
                    waiting.insert(id.text(), response.get("id"));
                }
            }
        }
        let gates = self.gates();
        let (mut open, mut all): (HashMap<Rc<str>, Vec<Rc<Entry>>>, _) = (HashMap::new(), Vec::new());
        for finding in s.all_findings(&V::Undefined)?.list() {
            if finding.get("state") != "open" {
                continue;
            }
            if finding.dig("asset.type") == "host" {
                let host = self.store.hosts.get(&finding.dig("asset.id"));
                let gate = gates.get(host.get("name").s());
                if host.get("ignored").truthy() || gate.is_some_and(|gate| GATED.contains(&finding.get("rule").s()) && self.proof(&host, gate).0 != Some(false)) {
                    continue;
                }
            }
            let (key, id) = (self.key_of(&finding), finding.get("id").text());
            let entry = Rc::new(Entry { threat: owners().by(&key).or(V::Null), key, working: working.contains(&id), waiting: waiting.get(&id).cloned().unwrap_or(V::Null), finding });
            all.push(entry.clone());
            if let V::Str(threat) = &entry.threat {
                open.entry(threat.clone()).or_default().push(entry.clone());
            }
        }
        Ok(Look { open, all, gates, cover: self.cover() })
    }
    /// What the automatic checks reached: for each kind of asset the oldest last check, and what did not answer.
    fn cover(&self) -> V {
        let (now, out) = (js::now(), V::obj());
        // A row is the name, the last check, and whether the asset did not answer.
        let add = |kind: &str, rows: Vec<(V, V, bool)>| {
            let missed: V = rows.iter().filter(|(_, at, missed)| *missed || at.falsy()).take(20).map(|(name, ..)| name).collect();
            out.set(kind, obj! { "total": rows.iter().filter(|(_, at, _)| at.truthy()).count(), "at": first_of(rows.into_iter().map(|(_, at, _)| at).filter(V::truthy)), "missed": missed });
        };
        add("surface", self.store.hosts.all().iter().filter(|host| host.get("ignored").falsy()).map(|host| (host.get("name"), host.get("checked_at"), host.get("failed_at").truthy())).collect());
        add("server", self.store.servers.all().iter().filter(|server| server.get("paused").falsy()).map(|server| {
            let at = server.get("last_report_at");
            (server.get("name"), at.clone(), at.truthy() && now - date::time_of(&at) > 45.0 * MINUTE)
        }).collect());
        add("repo", self.main("repos").values().iter().map(|repo| {
            let scans = self.store.repo(repo.get("id").s()).get("scans").filter(|scan| scan.get("kind") != "pr" && scan.get("ended_at").truthy());
            let good = scans.filter(|scan| ["done", "partial"].contains(&scan.get("state").s())).at(-1);
            (repo.get("name"), good.get("ended_at").or(V::Null), scans.at(-1).get("state") == "failed")
        }).collect());
        let read_at = self.main("feeds").get("read_at").or_else(|| v(now_iso()));
        add("supplier", self.main("suppliers").values().iter().map(|entry| (entry.get("name"), read_at.clone(), false)).collect());
        add("decoy", self.data().get("decoys").list().iter().map(|entry| (entry.get("name"), entry.get("created_at"), false)).collect());
        out
    }
    /// The kind of asset where a rule looks. None for a rule of a security test.
    fn source(rule: &V) -> Option<&'static str> {
        match rule.s().split(':').next().unwrap_or_default() {
            "surface" => Some("surface"),
            "server" => Some("server"),
            "supplier" => Some("supplier"),
            "decoy" => Some("decoy"),
            "pentest" => None,
            _ => Some("repo"),
        }
    }
    fn covered(rules: &V, cover: &V) -> V {
        let kinds = rules.list().iter().filter_map(Guide::source).collect::<V>().unique().list();
        let rows: Vec<V> = kinds.iter().map(|kind| cover.by(kind)).filter(|row| row.get("total").truthy()).collect();
        obj! {
            "total": rows.iter().map(|row| row.get("total").num()).sum::<f64>(), "at": first_of(rows.iter().map(|row| row.get("at"))), "missed": rows.iter().flat_map(|row| row.get("missed").list()).collect::<V>().unique(),
            "add": kinds.iter().find(|kind| cover.by(kind).get("total").falsy() && **kind != "decoy").cloned()
        }
    }

    // ---------- steps ----------
    fn answer(&self, id: &V) -> V {
        self.data().get("answers").by(id).get("value").or(V::Null)
    }
    fn steps(&self, threat: &V) -> Vec<V> {
        threat.get("steps").filter(|step| step.get("only").entries().iter().all(|(question, values)| values.includes(self.answer(&v(question))))).list()
    }
    /// Some steps for a person leave a trace that cState can see.
    fn trace(&self, step: &V) -> V {
        let data = self.data();
        if step.get("done") == "decoy" {
            return data.get("decoys").idx(0).get("created_at").or(V::Null);
        }
        if step.get("done") == "devices" {
            return data.get("devices").idx(0).get("at").or(V::Null);
        }
        if step.get("done") == "backup" {
            let backup = data.get("backup");
            return if backup.truthy() && self.s().runtime.monitors().some(|monitor| monitor.get("id") == backup.get("id")) { backup.get("at") } else { V::Null };
        }
        if step.get("tested").truthy() {
            let ended = |test: &V| test.get("ended_at").or(test.get("created_at"));
            return last_of(self.store.tests.all().iter().filter(|test| test.get("state") == "done" && step.get("tested").every(|check| test.get("checks").includes(check)) && js::now() - date::time_of(&ended(test)) < KEEP).map(ended));
        }
        V::Null
    }
    fn step(&self, threat: &V, step: &V, look: &Look) -> V {
        if step.get("after").truthy() {
            return obj! { "state": "after" };
        }
        if step.get("check").truthy() {
            let open: Vec<_> = look.open(&threat.get("id")).iter().filter(|entry| step.get("check").includes(&entry.key)).collect();
            if !open.is_empty() {
                return obj! { "state": if open.iter().all(|entry| entry.working) { "working" } else { "open" }, "open": open.len() };
            }
            let found = Guide::covered(&step.get("check"), &look.cover);
            return if found.get("total").truthy() { obj! { "state": "clear", "checked_at": found.get("at"), "missed": found.get("missed") } } else { obj! { "state": "unchecked", "add": found.get("add") } };
        }
        let seen = self.trace(step);
        if seen.truthy() {
            return obj! { "state": "done", "at": seen, "by": V::Null, "seen": true };
        }
        let saved = self.data().get("steps").get(&format!("{}/{}", threat.get("id"), step.get("id")));
        if saved.truthy() && js::now() - date::time_of(&saved.get("at")) < KEEP {
            return obj! { "state": "done", "at": saved.get("at"), "by": saved.get("by"), "seen": false };
        }
        obj! { "state": "todo", "again": saved.truthy() }
    }

    // ---------- one threat ----------
    /// The accepted risk while it counts, or null.
    fn accepted(&self, threat: &V) -> V {
        let entry = self.data().get("accepted").by(&threat.get("id"));
        if date::time_of(&entry.get("until")) > js::now() { entry } else { V::Null }
    }
    fn hidden(&self, threat: &V) -> bool {
        self.data().get("hidden").by(&threat.get("id")).truthy()
    }
    /// None: the answers are missing.
    fn relevant(&self, threat: &V) -> Option<bool> {
        let needs = threat.get("needs");
        if needs.falsy() {
            return Some(true);
        }
        let values = needs.map(|id| self.answer(id));
        if values.some(|value| *value == "yes" || *value == "unsure") {
            Some(true)
        } else if values.every(|value| *value == "no") {
            Some(false)
        } else {
            None
        }
    }
    fn unasked(&self, threat: &V) -> bool {
        threat.get("ask").truthy() && self.answer(&threat.get("ask")).falsy()
    }
    fn summary(&self, threat: &V, look: &Look) -> V {
        let open = look.open(&threat.get("id"));
        let steps: Vec<(V, V)> = self.steps(threat).into_iter().map(|step| { let now = self.step(threat, &step, look); (step, now) }).collect();
        let mine: Vec<&V> = steps.iter().filter(|(step, _)| step.get("check").falsy() && step.get("after").falsy()).map(|(_, now)| now).collect();
        let checks: Vec<&V> = steps.iter().filter(|(step, _)| step.get("check").truthy()).map(|(_, now)| now).collect();
        let todo = mine.iter().filter(|now| now.get("state") == "todo").count();
        let (taken, relevant, found, unasked) = (self.accepted(threat), self.relevant(threat), Guide::covered(&threat.get("rules"), &look.cover), self.unasked(threat));
        let worst = open.iter().map(|entry| entry.finding.get("severity")).min_by(by_severity).unwrap_or(V::Null);
        let (state, line): (&str, String) = if taken.truthy() && open.iter().all(|entry| taken.get("findings").includes(entry.finding.get("id"))) {
            ("accepted", format!("Risk accepted by {}", taken.get("name")))
        } else if !open.is_empty() && open.iter().all(|entry| entry.working) {
            ("working", "cState is on it".into())
        } else if !open.is_empty() {
            ("open", format!("{} open", open.len()))
        } else if relevant == Some(false) || self.hidden(threat) {
            ("hidden", if self.hidden(threat) { "You hid this" } else { "Not for you, by your answers" }.into())
        } else if relevant.is_none() || unasked {
            ("ask", "Your answer is needed".into())
        } else if !checks.is_empty() && checks.iter().all(|now| now.get("state") == "unchecked") {
            let add = match found.get("add").s() {
                "surface" => "Add a domain",
                "server" => "Add a server",
                "repo" => "Add a repository",
                "supplier" => "Add a supplier",
                _ => "Add something to check",
            };
            ("unchecked", format!("Not checked. {add}"))
        } else if todo > 0 {
            ("yours", format!("{}{} for you", if checks.is_empty() { "" } else { "Nothing open, " }, plural(todo, "step")))
        } else if checks.is_empty() {
            ("done", "You said done".into())
        } else {
            ("clear", "Nothing open".into())
        };
        let question = || if unasked { threat.get("ask") } else { threat.get("needs").find(|id| self.answer(id).falsy()) };
        obj! {
            "id": threat.get("id"), "group": threat.get("group"), "icon": threat.get("icon"), "title": threat.get("title"), "state": state, "open": open.len(), "worst": worst, "line": line,
            "checked_at": if checks.is_empty() { V::Null } else { found.get("at") }, "missed": if checks.is_empty() { 0 } else { found.get("missed").len() },
            "until": if state == "accepted" { taken.get("until") } else { V::Null }, "said_at": if state == "done" { first_of(mine.iter().map(|now| now.get("at"))) } else { V::Null }, "question": if state == "ask" { question() } else { V::Null }
        }
    }
    pub fn get(&self, id: &V) -> Result<V> {
        let (s, threat, look) = (self.s(), self.threat(id)?, self.look()?);
        let (open, taken) = (look.open(id), self.accepted(&threat));
        let steps: V = self.steps(&threat).iter().map(|step| obj! {
            "id": step.get("id"), "title": step.get("title"), "minutes": step.get("minutes"), "stops": step.get("stops"), "how": step.get("how").or(V::Null), "commands": step.get("commands").or_else(V::arr), "action": step.get("action").or(V::Null),
            "auto": step.get("check").truthy(), "after": step.get("after").truthy(), "open": 0, ..self.step(&threat, step, &look)
        }).collect();
        let mut rows: Vec<&Rc<Entry>> = open.iter().collect();
        rows.sort_by_cached_key(|entry| (!s.exploited(&entry.finding), place(&entry.finding.get("severity")) as u8));
        let repos = self.main("repos");
        Ok(obj! {
            ..self.summary(&threat, &look), "happens": threat.get("happens"), "proof": proofs().by(&threat.get("proof")), "steps": steps, "avoid": threat.get("avoid"), "sources": threat.get("sources"), "reviewed": reviewed(), "hidden": self.hidden(&threat),
            "accepted": taken.truthy().then(|| obj! { "reason": taken.get("reason"), "until": taken.get("until"), "name": taken.get("name") }),
            "findings": rows.iter().take(50).map(|entry| obj! { ..s.finding_base(&entry.finding, &repos.by(&entry.finding.get("repo_id"))), "response_id": &entry.waiting }).collect::<V>(), "more": rows.len().saturating_sub(50)
        })
    }

    // ---------- what to do first ----------
    /// At most three rows: open holes, then one question, then small holes and steps that only a person can do. And the count of all open holes.
    fn first(&self, look: &Look) -> (Vec<V>, usize) {
        let (s, mut holes, mut known): (_, Vec<Hole>, HashMap<String, usize>) = (self.s(), Vec::new(), HashMap::new());
        for (order, threat) in threats().list().into_iter().enumerate() {
            let (id, taken) = (threat.get("id"), self.accepted(&threat));
            if threat.get("intrusion").truthy() {
                continue;
            }
            for entry in look.open(&id) {
                let (finding, severity) = (&entry.finding, entry.finding.get("severity"));
                if entry.working || severity_rank(&severity) > 3.0 || taken.get("findings").includes(finding.get("id")) {
                    continue;
                }
                let steps = threat.get("steps");
                let step = steps.find(|item| item.get("check").includes(&entry.key)).or_else(|| steps.idx(0));
                let (key, exploited) = (format!("{id}/{}/{}", step.get("id"), finding.get("repo_id")), s.exploited(finding));
                if let Some(at) = known.get(&key) {
                    let hole = &mut holes[*at];
                    hole.count += 1;
                    hole.exploited |= exploited;
                    if severity_rank(&severity) < severity_rank(&hole.severity()) {
                        hole.finding = finding.clone();
                    }
                    hole.response_id = hole.response_id.or(&entry.waiting);
                    continue;
                }
                known.insert(key.clone(), holes.len());
                let exposed = re!("^(surface:(port|admin|file|listing|script-secret)|server:listener)").test(entry.key.s());
                holes.push(Hole { key, threat: threat.clone(), order, step, finding: finding.clone(), exploited, exposed, count: 1, response_id: entry.waiting.clone() });
            }
        }
        holes.sort_by(|a, b| {
            b.exploited.cmp(&a.exploited).then_with(|| b.exposed.cmp(&a.exposed)).then_with(|| by_severity(&a.severity(), &b.severity())).then_with(|| a.order.cmp(&b.order))
                .then_with(|| a.step.get("minutes").num().total_cmp(&b.step.get("minutes").num())).then_with(|| text::locale_compare(&a.key, &b.key))
        });
        let (large, small): (Vec<&Hole>, Vec<&Hole>) = holes.iter().filter(|hole| !severity_rank(&hole.severity()).is_nan()).partition(|hole| severity_rank(&hole.severity()) <= 2.0);
        let mut out: Vec<V> = large.iter().take(3).map(|hole| self.shape(hole)).collect();
        let question = questions().find(|entry| self.answer(&entry.get("id")).falsy());
        if out.is_empty() && !look.covers_something() && self.main("domains").is_empty() {
            out.push(obj! {
                "id": "start", "kind": "start", "threat": V::Null, "step": V::Null, "title": "Let cState look at your domain", "line": "It finds open pages, open ports and old sites. It changes nothing.", "minutes": 2,
                "action": obj! { "kind": "open", "tab": "surface", "label": "Add a domain" }
            });
        }
        let room = if question.truthy() { 2 } else { 3 };
        for hole in small {
            if out.len() < room {
                out.push(self.shape(hole));
            }
        }
        if out.len() < room {
            for (threat, step) in self.own(look).into_iter().take(room - out.len()) {
                out.push(obj! {
                    "id": format!("{}/{}", threat.get("id"), step.get("id")), "kind": "step", "threat": threat.get("id"), "step": step.get("id"), "title": step.get("title"), "line": threat.get("title"), "minutes": step.get("minutes"), "action": step.get("action").or(V::Null)
                });
            }
        }
        if question.truthy() && out.len() < 3 {
            let id = question.get("id");
            out.push(obj! { "id": format!("question/{id}"), "kind": "question", "threat": V::Null, "step": V::Null, "title": question.get("text"), "line": V::Null, "minutes": V::Null, "question": id, "action": V::Null });
        }
        (out, large.len())
    }
    fn shape(&self, hole: &Hole) -> V {
        let Hole { key, threat, step, finding, exploited, count, response_id, .. } = hole;
        let (asset, repo, title) = (finding.get("asset"), finding.get("repo_id"), finding.get("title"));
        let name = asset.get("name").or_else(|| self.main("repos").by(&repo).get("name")).or(&repo);
        let reach = step.dig("action.kind") == "reach";
        let line = format!("{title}{}", if *count > 1 { format!(", and {} more", count - 1) } else { String::new() });
        obj! {
            "id": key, "kind": "hole", "threat": threat.get("id"), "step": step.get("id"), "title": if reach { v(format!("Decide who can reach {name}")) } else { step.get("title") }, "line": if reach || title.includes(&name) { line } else { format!("{name}: {line}") },
            "minutes": step.get("minutes"), "severity": hole.severity(), "exploited": *exploited, "finding": finding.get("id"), "asset": obj! { "type": asset.get("type").or("repo"), "id": asset.get("id").or(&repo), "name": name }, "response_id": response_id,
            "action": if response_id.truthy() { obj! { "kind": "open", "tab": "responses", "label": "Open the response" } } else { step.get("action").or_else(|| obj! { "kind": "finding", "label": "Open the finding" }) }
        }
    }
    /// The steps that only a person can do and that are not done, the most useful ones first.
    fn own(&self, look: &Look) -> Vec<(V, V)> {
        let mut rows = Vec::new();
        for threat in threats().list() {
            if self.relevant(&threat) != Some(true) || self.hidden(&threat) || self.accepted(&threat).truthy() || self.unasked(&threat) {
                continue;
            }
            for step in self.steps(&threat) {
                if step.get("check").falsy() && step.get("after").falsy() && self.step(&threat, &step, look).get("state") == "todo" {
                    rows.push((threat.clone(), step));
                }
            }
        }
        rows.sort_by_key(|(threat, step)| {
            let id = format!("{}/{}", threat.get("id"), step.get("id"));
            PERSONAL.iter().position(|known| *known == id).unwrap_or(PERSONAL.len())
        });
        rows
    }
    /// Signs of a break-in never stand in a list with ordinary work. They come before it.
    fn alarm(&self, look: &Look) -> V {
        let mut rows: Vec<&Rc<Entry>> = look.open(&v("agent-attack")).iter().filter(|entry| severity_rank(&entry.finding.get("severity")) <= 1.0).collect();
        rows.sort_by(|a, b| by_severity(&a.finding.get("severity"), &b.finding.get("severity")));
        let Some(first) = rows.first() else { return V::Null };
        obj! {
            "title": first.finding.get("title"), "place": first.finding.dig("asset.name").or(V::Null), "count": rows.len(), "finding": first.finding.get("id"), "response_id": rows.iter().find(|entry| entry.waiting.truthy()).map(|entry| &entry.waiting)
        }
    }
    /// true: a check ran and nothing serious is open anywhere in Security. null: nothing was checked yet.
    fn clear(look: &Look) -> V {
        if look.covers_something() { v(!look.all.iter().any(|entry| severity_rank(&entry.finding.get("severity")) <= 1.0)) } else { V::Null }
    }

    pub fn overview(&self) -> Result<V> {
        let (rows, holes) = self.first(&self.look()?);
        Ok(obj! { "open": holes, "first": rows.iter().filter(|row| row.get("kind") == "hole").count(), "total": threats().len() })
    }
    pub fn list(&self) -> Result<V> {
        let look = self.look()?;
        let ((rows, holes), data) = (self.first(&look), self.data());
        Ok(obj! {
            "first": rows, "holes": holes, "clear": Guide::clear(&look), "alarm": self.alarm(&look), "reach": self.reach(&look), "threats": threats().map(|threat| self.summary(threat, &look)), "groups": groups(),
            "questions": questions().map(|entry| obj! { ..entry, "answer": self.answer(&entry.get("id")) }), "device_kinds": device_kinds(), "decoys": data.get("decoys").map(Guide::decoy_summary), "break": self.break_summary(&self.current()),
            "backup": data.get("backup").or(V::Null), "reviewed": reviewed()
        })
    }

    // ---------- who can reach what ----------
    /// The name of a host → its gate.
    fn gates(&self) -> HashMap<String, V> {
        let mut out = HashMap::new();
        for response in self.store.responses.all() {
            let host = response.dig("signal.host");
            for step in response.get("steps").list() {
                if step.get("action") == "shield" && step.get("shield") == "ip_gate" && host.truthy() && step.get("undo").truthy() && step.get("lowered").falsy() {
                    out.insert(host.text(), obj! { "response_id": response.get("id"), "until": step.get("undo_at"), "since": step.get("ended_at").or(response.get("created_at")), "connection": step.get("connection") });
                }
            }
        }
        out
    }
    /// true when a stranger was refused, false when the page still opened, None when cState cannot tell. And a line for a person.
    fn proof(&self, host: &V, gate: &V) -> (Option<bool>, &'static str) {
        let (checked, since) = (host.get("checked_at"), gate.get("since"));
        if checked.falsy() || since.is_str() && checked.s() <= since.s() {
            return (None, "The gate is on. cState tests it now");
        }
        if host.dig("http.status") == 403 && host.get("behind") == "Cloudflare" {
            return if self.direct(host) { (Some(false), "The gate is on, but the server also answers past Cloudflare") } else { (Some(true), "Only your addresses") };
        }
        if in_ranges(&self.data().dig("self.ip"), &self.main("connections").by(&gate.get("connection")).dig("config.allow_ips")) {
            return (None, "The gate is on. The address of cState is allowed, so cState cannot test it");
        }
        (Some(false), "The gate is on, but the page still opens. Check that this site belongs to the connected Cloudflare zone")
    }
    fn findings_of(&self, kind: &str, id: &V) -> V {
        self.s().assets.all(&v(Assets::reference(kind, &id.text())))
    }
    fn direct(&self, host: &V) -> bool {
        self.findings_of("host", &host.get("name")).some(|finding| finding.get("rule") == "origin" && finding.get("state") == "open")
    }
    fn reach(&self, look: &Look) -> V {
        let (now, out, mut worst) = (js::now(), V::from_entries(LANES.map(|lane| (lane, V::arr()))), HashMap::<String, V>::new());
        for entry in &look.all {
            let severity = entry.finding.get("severity");
            if entry.finding.get("asset").truthy() && severity_rank(&severity) <= 2.0 {
                let known = worst.entry(entry.finding.get("repo_id").text()).or_insert_with(|| severity.clone());
                if severity_rank(&severity) < severity_rank(known) {
                    *known = severity;
                }
            }
        }
        let put = |lane: &str, row: V| out.get(lane).push(obj! { "said": false, "warn": V::Null, "public": false, "gate": V::Null, "closable": false, "stale": false, ..row });
        for host in self.store.hosts.all() {
            if host.get("ignored").truthy() {
                continue;
            }
            let (name, ports, http) = (host.get("name"), host.get("ports"), host.get("http"));
            let (gate, public) = (look.gates.get(name.s()), host.get("public") == true);
            let row = obj! {
                "type": "host", "id": &name, "name": &name, "warn": worst.get(&Assets::reference("host", name.s())).cloned(), "public": public, "gate": gate.map(|gate| obj! { "response_id": gate.get("response_id"), "until": gate.get("until") }),
                "closable": gate.is_none() && self.why(&host).is_none(), "checked_at": host.get("checked_at").or(V::Null)
            };
            if host.get("state") == "dangling" {
                put("off", obj! { ..row, "note": "Points to a name that is gone", "closable": false });
            } else if let Some(gate) = gate {
                let (ok, note) = self.proof(&host, gate);
                let warn = if ok == Some(false) { row.get("warn").or("high") } else { V::Null };
                put(match ok { Some(true) => "only_you", Some(false) => "everyone", None => "unknown" }, obj! { ..row, "note": note, "warn": warn });
            } else if host.get("state") == "live" || !ports.is_empty() {
                let note = if public {
                    v("Meant to be public")
                } else if host.get("product").truthy() {
                    v(format!("{}{}", host.get("product"), if host.get("sign_in").truthy() { ", with a sign-in" } else { "" }))
                } else if http.truthy() {
                    http.get("title").or("Web page")
                } else {
                    v(format!("Port {}", ports.slice(0, Some(4)).join(", ")))
                };
                put("everyone", obj! { ..row, "note": note, "stale": !public && now - date::time_of(&host.get("needed_at").or(host.get("first_seen"))) > 90.0 * DAY });
            } else {
                let addresses = host.get("addresses");
                put("unknown", obj! { ..row, "note": if !addresses.is_empty() && addresses.every(|ip| is_private(ip.s())) { "Points to a private address" } else { "No answer from outside" } });
            }
        }
        for server in self.store.servers.all() {
            let (id, findings) = (server.get("id"), self.findings_of("server", &server.get("id")));
            for (port, label) in self.listening(&server) {
                let ((lane, note), key) = (Guide::outside(&server, &port), port.text());
                let known = findings.find(|finding| finding.get("rule") == "listener" && finding.get("key") == key && finding.get("state") == "open");
                put(lane, obj! {
                    "type": "port", "id": format!("{id}:{key}"), "server_id": &id, "port": port, "name": format!("{} · {label}", server.get("name")), "note": note,
                    "warn": if known.truthy() && lane == "everyone" { known.get("severity") } else { V::Null }, "checked_at": server.dig("outside.at").or(V::Null)
                });
            }
        }
        for device in self.data().get("devices").list() {
            let (lane, kind) = (device.get("lane"), device_kinds().find(|entry| entry.get("id") == device.get("kind")));
            let note = if lane == kind.get("lane") || lane == "off" { v("Added by hand") } else { kind.get("advice").or("Added by hand") };
            put(lane.s(), obj! { "type": "device", "id": device.get("id"), "name": device.get("name"), "kind": device.get("kind"), "note": note, "said": true, "checked_at": device.get("at") });
        }
        for (name, at) in self.data().get("gone").entries() {
            put("off", obj! { "type": "gone", "id": &name, "name": &name, "note": "No DNS name any more", "checked_at": at });
        }
        let rank = |row: &V| {
            let (warn, public) = (row.get("warn"), row.get("public").truthy());
            (if warn.truthy() { place(&warn) } else { 10.0 }) + (if public { 5.0 } else { 0.0 })
        };
        let counts = V::obj();
        for lane in LANES {
            let rows = out.get(lane).sort_by(|a, b| rank(a).total_cmp(&rank(b)).then_with(|| text::locale_compare(a.get("name").s(), b.get("name").s())));
            counts.set(lane, rows.len());
            out.set(lane, rows.slice(0, Some(200)));
        }
        out.set("counts", counts);
        out
    }
    /// Ports that a server opens for other networks, with a name for each. Web pages stand in the list as hosts.
    fn listening(&self, server: &V) -> Vec<(V, String)> {
        let (s, seen, mut rows) = (self.s(), arr![80, 443], Vec::new());
        for row in server.dig("report.listeners").list() {
            let port = row.get("port");
            if servers::is_private(row.get("address").s()) || row.get("proto") == "udp" || seen.includes(&port) {
                continue;
            }
            seen.push(&port);
            let label = match port.as_num() {
                Some(22.0) => v("SSH"),
                Some(21.0) => v("FTP"),
                Some(25.0) => v("Mail"),
                Some(3389.0) => v("Remote Desktop"),
                _ => s.servers.label(&port),
            };
            rows.push((port.clone(), format!("{} {port}", label.or(row.get("process")).or("Port"))));
        }
        rows.truncate(30);
        rows
    }
    fn outside(server: &V, port: &V) -> (&'static str, &'static str) {
        let seen = server.get("outside");
        if seen.falsy() {
            return ("unknown", if server.get("address").truthy() { "Not tested from outside yet" } else { "No public address in its report" });
        }
        if seen.get("same").truthy() {
            return ("unknown", "cState runs on this server, so it cannot test it from outside");
        }
        if seen.get("open").includes(port) {
            return ("everyone", "Answers from outside");
        }
        if !seen.get("tried").includes(port) {
            return ("unknown", "Not tested from outside yet");
        }
        // When no port at all answers, the way from cState to the server may be the closed part.
        if seen.get("open").is_empty() { ("unknown", "No port of this server answered cState") } else { ("only_you", "Closed from outside") }
    }
    /// Settings of a firewall are no proof: Docker goes around ufw. So cState tries the ports of the report from outside.
    async fn probe(&self, server: &V) -> Result<()> {
        let (s, address) = (self.s(), server.get("address"));
        if address.falsy() || is_private(address.s()) {
            return Ok(());
        }
        let same = own_addresses().contains(address.s()) || self.data().dig("self.ip") == address;
        let (tried, open) = (arr![22, 80, 443].concat(&self.listening(server).into_iter().map(|(port, _)| port).collect()).unique(), V::arr());
        if !same {
            map_limit(tried.list(), 6, |port| {
                let (s, address, open) = (&s, &address, &open);
                async move {
                    if s.surface.connects(address.s(), port.num() as u16).await {
                        open.push(port);
                    }
                    Ok(())
                }
            })
            .await?;
        }
        let exchanges = if open.includes(22) && server.dig("report.ssh.kexalgorithms").falsy() { s.surface.exchanges(address.s()).await } else { V::Null };
        server.set("outside", obj! { "at": now_iso(), "ports": self.digest(server), "same": same, "tried": tried, "open": open, "exchanges": exchanges });
        self.store.servers.touch(server.get("id").s());
        if server.get("report").truthy() {
            s.servers.settle(server, &s.servers.settings(server)?)?;
        }
        Ok(())
    }
    /// "Check again" for one server, for a person who waits for the answer.
    pub async fn try_server(&self, id: &V) -> Result<V> {
        self.s().assert_writable()?;
        let server = self.store.servers.get(id);
        need!(server.truthy(), "Server not found.", 404);
        need!(server.get("address").truthy() && !is_private(server.get("address").s()), "This server has no public address in its report, so cState cannot try it from outside.", 409);
        need!(self.allowed(&server), "Verify a domain that points to this server first.", 409);
        self.probe(&server).await?;
        let seen = server.get("outside");
        need!(seen.get("same").falsy(), "cState runs on this server, so it cannot test it from outside.", 409);
        Ok(obj! { "open": seen.get("open"), "tried": seen.get("tried"), "checked_at": seen.get("at") })
    }
    fn digest(&self, server: &V) -> String {
        format!("{} {}", server.get("address"), self.listening(server).iter().map(|(port, _)| port.text()).collect::<Vec<_>>().join(","))
    }
    /// On a hosted MonitorBot only a verified domain proves the right to test an address.
    fn allowed(&self, server: &V) -> bool {
        self.s().plan.get().falsy() || self.store.hosts.all().iter().any(|host| host.get("addresses").includes(server.get("address")) && self.main("domains").by(&host.get("domain_id")).get("verified").truthy())
    }

    // ---------- the gate: let only your addresses in ----------
    fn zones(&self) -> Vec<V> {
        self.main("connections").values().into_iter().filter(|entry| entry.get("kind") == "cloudflare").collect()
    }
    /// The connection to the zone of this host, else one whose zone is not known, else null.
    fn connection_for(&self, name: &V) -> V {
        let (list, name) = (self.zones(), name.text());
        let fits = |entry: &&V| { let zone = entry.get("zone"); zone.truthy() && (zone == name || name.ends_with(&format!(".{zone}"))) };
        list.iter().find(fits).or_else(|| list.iter().find(|entry| entry.get("zone").falsy())).cloned().unwrap_or(V::Null)
    }
    /// Why cState cannot close this host. None means that it can.
    fn why(&self, host: &V) -> Option<&'static str> {
        if self.is_console(host.get("name").s()) {
            return Some("You open cState at this address. If the gate locked you out, nobody could end it.");
        }
        if host.get("state") != "live" || host.get("http").falsy() {
            return Some("cState saw no web page here, so there is nothing to close.");
        }
        if host.get("behind") != "Cloudflare" {
            return Some("This page does not go through Cloudflare, and cState can close only pages that do.");
        }
        if self.zones().is_empty() {
            return Some("cState needs a connection to your Cloudflare account first.");
        }
        let entry = self.connection_for(&host.get("name"));
        if entry.falsy() {
            return Some("This site does not belong to a Cloudflare zone that cState is connected to.");
        }
        if entry.dig("config.allow_ips").is_empty() {
            return Some("The Cloudflare connection has no addresses yet. Without them the gate would lock you out.");
        }
        self.direct(host).then_some("The server behind Cloudflare also answers directly. Close that way first, or the gate has a hole beside it.")
    }
    pub async fn gate(&self, name: &V) -> Result<V> {
        let s = self.s();
        let host = s.surface.host(name)?;
        for entry in self.zones() {
            if entry.get("zone").falsy() || js::now() - entry.get("zone_at").or(0).num() > DAY {
                let zone = match s.connections.cloudflare(&entry, "GET", "", &V::Undefined).await.map(|zone| zone.get("name")) {
                    Ok(V::Str(name)) => v(name.to_lowercase()).or(V::Null),
                    Ok(name) if name.is_nullish() => V::Null,
                    _ => entry.get("zone").or(V::Null),
                };
                entry.set("zone", zone);
                entry.set("zone_at", js::now());
            }
        }
        let ip = if host.get("behind") == "Cloudflare" { host.get("addresses").find(|address| !is_private(address.s())) } else { V::Null };
        if ip.truthy() {
            let answer = s.surface.get(host.get("name").s(), "/cdn-cgi/trace", Get { ip: ip.text(), timeout: 5000.0, limit: 4096, ..Get::default() }).await.unwrap_or(V::Null);
            let body = answer.get("body").text_or_empty();
            let own = text::trim(body.split(['\n', '\r']).filter_map(|line| line.strip_prefix("ip=")).find(|own| !own.is_empty()).unwrap_or_default());
            if ip_of(own).is_some() {
                self.data().set("self", obj! { "ip": own, "at": now_iso() });
            }
        }
        let (name, own) = (host.get("name"), self.data().dig("self.ip").or(V::Null));
        let (why, entry, up) = (self.why(&host), self.connection_for(&name), self.gates().remove(name.s()));
        self.store.save()?;
        let allowed = entry.dig("config.allow_ips");
        Ok(obj! {
            "host": name, "can": why.is_none() && up.is_none(), "why": why, "public": host.get("public") == true, "up": up.map(|up| obj! { "response_id": up.get("response_id"), "until": up.get("until") }), "connection_id": entry.get("id").or(V::Null),
            "zone": entry.get("zone").or(V::Null), "allow_ips": allowed.or_else(V::arr), "self": &own, "self_allowed": own.truthy().then(|| in_ranges(&own, &allowed))
        })
    }

    // ---------- answers, ticks and accepted risks ----------
    pub fn update(&self, input: &V, principal: &V) -> Result<V> {
        let (s, answers) = (self.s(), input.get("answers"));
        s.assert_writable()?;
        need!(answers.is_obj(), "Send answers, for example {\"team\": \"yes\"}.");
        for (id, value) in answers.entries() {
            need!(questions().some(|entry| entry.get("id") == *id), format!("There is no question {}.", text::cut(&id, 40)));
            need!(value.is_null() || ["yes", "no", "unsure"].contains(&value.s()), "An answer is yes, no, unsure or null.");
        }
        let saved = self.data().get("answers");
        for (id, value) in answers.entries() {
            if value.is_null() {
                saved.delete(&id);
            } else {
                saved.set(&id, obj! { "value": value, "by": s.who(principal), "at": now_iso() });
            }
        }
        self.log("threat question answered", answers.keys().join(", "), principal);
        self.store.save()?;
        self.list()
    }
    pub fn change(&self, id: &V, input: &V, principal: &V) -> Result<V> {
        let s = self.s();
        s.assert_writable()?;
        let (threat, at, look, steps) = (self.threat(id)?, now_iso(), self.look()?, input.get("steps").or_else(V::obj));
        let (open, title, data) = (look.open(id), threat.get("title"), self.data());
        need!(["steps", "accept", "hidden"].iter().any(|key| input.has(key)), "Send steps, accept or hidden.");
        need!(steps.is_obj(), "steps is an object such as {\"passkeys\": \"done\"}.");
        for (key, value) in steps.entries() {
            let step = self.steps(&threat).into_iter().find(|entry| entry.get("id") == *key).unwrap_or_default();
            need!(step.truthy(), "Step not found.", 404);
            need!(value == "done" || value == "todo", "A step is done or todo.");
            need!(step.get("after").falsy(), "This step helps only after a break-in. It has no tick.", 409);
            if step.get("check").truthy() {
                let seen = open.iter().find(|entry| step.get("check").includes(&entry.key));
                return Err(security_error(409, seen.map_or("cState sets this tick itself, when a check finds nothing.".into(), |entry| format!("Not yet. cState still sees this: {}.", entry.finding.get("title")))).code("step_open"));
            }
        }
        let (accept, hidden) = (input.get("accept"), input.get("hidden"));
        let accepted = if accept.truthy() {
            let (until, reason, now) = (time(&accept.get("until")), typed(&accept.get("reason"), 300, "Say why you accept this risk (up to 300 characters).")?, js::now());
            need!(until.is_finite() && until > now && until <= now + KEEP + DAY, "Give an end date in the next 180 days.");
            Some(obj! { "by": principal.get("id").or(V::Null), "name": s.who(principal), "reason": reason, "until": iso(until), "at": &at, "findings": open.iter().map(|entry| entry.finding.get("id")).collect::<V>() })
        } else {
            None
        };
        need!(!input.has("hidden") || hidden.is_bool(), "hidden is true or false.");
        need!(hidden.falsy() || open.is_empty(), "cState sees an open hole here, so this threat is yours. Fix it or accept the risk.", 409);
        for (key, value) in steps.entries() {
            let (place, done) = (format!("{id}/{key}"), value == "done");
            if done {
                data.get("steps").set(place, obj! { "by": s.who(principal), "at": &at });
            } else {
                data.get("steps").delete(&place);
            }
            let step = threat.get("steps").find(|entry| entry.get("id") == *key);
            self.log(if done { "threat step done" } else { "threat step opened again" }, format!("{title}: {}", step.get("title")), principal);
        }
        if let Some(accepted) = accepted {
            data.get("accepted").set(id.s(), accepted);
            self.log("risk accepted", &title, principal);
        } else if accept.is_null() {
            data.get("accepted").delete(id.s());
            self.log("accepted risk ended", &title, principal);
        }
        if hidden == true {
            data.get("hidden").set(id.s(), obj! { "by": s.who(principal), "at": at });
            self.log("threat hidden", &title, principal);
        } else if hidden == false {
            data.get("hidden").delete(id.s());
            self.log("threat shown again", &title, principal);
        }
        self.store.save()?;
        self.get(id)
    }
    /// "Check again" for what this threat looks at. Servers report on their own clock, so they are only tried from outside.
    pub async fn recheck(&self, id: &V, principal: &V) -> Result<V> {
        let s = self.s();
        s.assert_writable()?;
        let (threat, started) = (self.threat(id)?, V::arr());
        let kinds: HashSet<&str> = threat.get("rules").list().iter().filter_map(Guide::source).collect();
        let hosts = self.look()?.open(id).iter().map(|entry| entry.finding.get("asset")).filter(|asset| asset.get("type") == "host").map(|asset| asset.get("id")).collect::<V>().unique();
        if kinds.contains("surface") {
            if (1..=20).contains(&hosts.len()) {
                hosts.list().iter().for_each(|name| started.push(name));
                // Four at a time. An error ends one of the four.
                let queue = Rc::new(RefCell::new(hosts.list().into_iter()));
                for _ in 0..hosts.len().min(4) {
                    let (s, queue) = (s.clone(), queue.clone());
                    spawn(async move {
                        let next = || queue.borrow_mut().next();
                        while let Some(name) = next() {
                            if s.surface.visit(&name).await.is_err() {
                                return;
                            }
                        }
                    });
                }
            } else {
                for domain in self.main("domains").values() {
                    if domain.get("verified").truthy() {
                        s.surface.scan(&domain.get("id"))?;
                        started.push(domain.get("name"));
                    }
                }
            }
        }
        if kinds.contains("server") {
            for server in self.store.servers.all() {
                if server.get("report").truthy() && server.get("paused").falsy() && self.allowed(&server) {
                    started.push(server.get("name"));
                    let s = s.clone();
                    spawn(async move {
                        let _ = s.guide.probe(&server).await;
                    });
                }
            }
        }
        if kinds.contains("repo") {
            for repo in self.main("repos").values() {
                if s.is_running(&repo.get("id").text()) {
                    continue;
                }
                started.push(repo.get("name"));
                let (s, principal) = (s.clone(), principal.clone());
                spawn(async move {
                    if let Err(error) = s.start(&repo.get("id"), "incremental", &principal, &obj! { "ai": false }).await {
                        log_error!("Check of {} failed: {error}", repo.get("name"));
                    }
                });
            }
        }
        need!(!started.is_empty(), "There is nothing that cState can check here. Add a domain, a server or a repository.", 409);
        Ok(obj! { "started": started.slice(0, Some(50)) })
    }

    // ---------- devices: typed by a person, never scanned ----------
    pub fn save_device(&self, id: &V, input: &V, principal: &V) -> Result<V> {
        let (s, devices) = (self.s(), self.data().get("devices"));
        s.assert_writable()?;
        let known = if id.truthy() { devices.find(|entry| entry.get("id") == *id) } else { V::Null };
        need!(id.falsy() || known.truthy(), "Device not found.", 404);
        need!(id.truthy() || devices.len() < 200, "There are 200 devices already.");
        let (next, new) = (if known.truthy() { known.spread() } else { obj! { "id": new_id("dev") } }, known.falsy());
        if new || input.has("name") {
            next.set("name", typed(&input.get("name"), 60, "Name the device, for example Office fridge.")?);
        }
        if new || input.has("kind") {
            let kinds = device_kinds().map(|entry| entry.get("id"));
            need!(kinds.includes(input.get("kind")), format!("kind must be {}.", kinds.join(", ")));
            next.set("kind", input.get("kind"));
        }
        if new || input.has("lane") {
            need!(LANES[..3].contains(&input.get("lane").s()), "lane is everyone, only_you or off.");
            next.set("lane", input.get("lane"));
        }
        next.set("by", s.who(principal));
        next.set("at", now_iso());
        if new {
            devices.push(&next);
        } else {
            known.assign(&next);
        }
        self.log(if new { "device added" } else { "device changed" }, next.get("name"), principal);
        self.store.save()?;
        Ok(next)
    }
    pub fn remove_device(&self, id: &V, principal: &V) -> Result<V> {
        let entry = self.take("devices", id, "Device not found.")?;
        self.log("device removed", entry.get("name"), principal);
        self.store.save()?;
        Ok(obj! { "deleted": true })
    }
    /// Takes an entry out of a list.
    fn take(&self, list: &str, id: &V, message: &str) -> Result<V> {
        let list = self.data().get(list);
        let at = list.find_index(|entry| entry.get("id") == *id);
        need!(at.is_some(), message, 404);
        Ok(at.and_then(|at| list.splice(at, 1, Vec::new()).pop()).unwrap_or_default())
    }

    // ---------- decoys ----------
    fn decoy_summary(entry: &V) -> V {
        let mut hits = entry.get("hits").slice(-10, None).list();
        hits.reverse();
        obj! { ..entry.without(&["token"]), "hits": hits, "count": entry.get("count").or(0) }
    }
    /// The token is shown once. Only its hash stays here.
    pub fn create_decoy(&self, input: &V, principal: &V) -> Result<V> {
        self.s().assert_writable()?;
        let decoys = self.data().get("decoys");
        need!(decoys.len() < 50, "There are 50 decoys already.");
        let (name, token) = (typed(&input.get("name"), 60, "Say where you put it, for example Notes on web-1.")?, crypto::random_base64url(18));
        let entry = obj! { "id": new_id("dcy"), "name": &name, "token": crypto::sha256_hex(&token), "created_at": now_iso(), "count": 0, "hits": arr![] };
        decoys.push(&entry);
        self.log("decoy added", name, principal);
        self.store.save()?;
        Ok(obj! {
            "decoy": Guide::decoy_summary(&entry), "path": format!("/d/{token}"),
            "lines": arr!["# Old admin access", format!("ADMIN_URL={{origin}}/d/{token}"), format!("ADMIN_TOKEN={}", crypto::random_hex(20))]
        })
    }
    pub fn remove_decoy(&self, id: &V, principal: &V) -> Result<V> {
        let entry = self.take("decoys", id, "Decoy not found.")?;
        self.s().assets.drop(&v(Assets::reference("decoy", &id.text())))?;
        self.log("decoy removed", entry.get("name"), principal);
        self.store.save()?;
        Ok(obj! { "deleted": true })
    }
    /// Someone opened a decoy. The answer of the server is the same as for a wrong address.
    /// `from`: `ip`, `forwarded` and `agent`.
    pub fn opened(&self, token: &str, from: &V) -> Result<()> {
        let (s, ip, agent) = (self.s(), from.get("ip").text_or_empty(), from.get("agent").text_or_empty());
        let (mut ip, forwarded) = (ip.strip_prefix("::ffff:").unwrap_or(&ip).to_string(), from.get("forwarded").text_or_empty());
        // Behind a proxy on this machine or network, the proxy knows the address. It adds the address at the end of the list.
        let told = text::trim(forwarded.rsplit(',').next().unwrap_or_default());
        if ip_of(told).is_some() && is_private(&ip) {
            ip = told.into();
        }
        let digest = crypto::sha256_hex(token);
        let entry = self.data().get("decoys").find(|item| crypto::same(item.get("token").s(), &digest));
        // Programs that make a preview of a link, and search engines.
        let preview = re!("(slackbot|facebookexternalhit|twitterbot|whatsapp|telegrambot|discordbot|linkedinbot|skypeuripreview|googlebot|bingbot|applebot|redditbot|iframely|embedly)", "i");
        if entry.falsy() || preview.test(&agent) {
            return Ok(());
        }
        let last = entry.get("hits").at(-1);
        entry.set("count", entry.get("count").or(0).num() + 1.0);
        // A tool that asks a thousand times makes one line and one alert.
        if last.truthy() && last.get("ip") == ip && js::now() - date::time_of(&last.get("at")) < HOUR {
            return Ok(());
        }
        let agent: String = agent.chars().filter(|c| matches!(c, ' '..='~')).take(120).collect();
        entry.get("hits").push(obj! { "at": now_iso(), "ip": v(text::cut(&ip, 60)).or(V::Null), "agent": v(agent).or(V::Null) });
        entry.set("hits", entry.get("hits").slice(-50, None));
        let line = |hit: &V| {
            let agent = hit.get("agent");
            format!("{} UTC from {}{}", text::cut(hit.get("at").s(), 16).replacen('T', " ", 1), hit.get("ip").or("an unknown address"), if agent.truthy() { format!(", {agent}") } else { String::new() })
        };
        let (id, name) = (entry.get("id"), entry.get("name"));
        let outcome = s.assets.reconcile(&obj! { "type": "decoy", "id": id, "name": &name, "kind": "decoy" }, &arr![], &arr![obj! {
            "rule": "hit", "key": "hit", "severity": "high", "title": format!("Someone opened the decoy “{name}”"), "detail": entry.get("hits").slice(-5, None).map(|hit| v(line(hit))).join("\n"),
            "fix": "Nobody has a reason to open this address. Ask your team first. If it was nobody of yours, look at the place where the decoy lies: who can read it, and what else is there. Dismiss this when you know the answer."
        }])?;
        let opened = outcome.get("opened");
        if !opened.is_empty() {
            spawn(async move {
                let _ = s.alert_asset(&name.text(), &opened, &opened.idx(0), false, false).await;
            });
        }
        self.store.save()
    }

    // ---------- a backup job that reports in ----------
    pub async fn watch_backup(&self, input: &V, principal: &V) -> Result<V> {
        let s = self.s();
        s.assert_writable()?;
        let (hours, name) = (input.get("hours").nullish(24), typed(&input.get("name").nullish("Backup"), 60, "Name the job.")?);
        need!(hours.is_integer() && (1.0..=720.0).contains(&hours.num()), "hours is 1 to 720.");
        if let Some(cap) = s.plan.cap("monitors") {
            need!((s.runtime.monitors().len() as f64) < cap, format!("Your plan includes {cap} monitors."), 409, "limit_monitors");
        }
        let (id, secret, period) = (format!("backup-{}", crypto::random_hex(3)), crypto::random_hex(24), hours.num());
        let monitor = obj! { "id": &id, "type": "heartbeat", "name": &name, "period": period * 3600.0, "grace": text::round(period * 360.0).min(6.0 * 3600.0), "secret": &secret };
        s.runtime.add_monitors(&arr![monitor], &V::Undefined).await?;
        self.data().set("backup", obj! { "id": &id, "name": &name, "at": now_iso() });
        self.log("monitor added", name, principal);
        self.store.save()?;
        Ok(obj! { "monitor_id": &id, "path": format!("/v1/heartbeats/{id}/{secret}"), "hours": hours })
    }

    // ---------- close for a break ----------
    /// The break that runs now, or null.
    pub fn current(&self) -> V {
        self.data().get("breaks").filter(|entry| entry.get("state") != "open").at(-1).or(V::Null)
    }
    fn response_of(&self, row: &V) -> V {
        let id = row.get("response_id");
        if id.truthy() { self.store.responses.get(&id) } else { V::Null }
    }
    fn break_summary(&self, entry: &V) -> V {
        if entry.falsy() {
            return V::Null;
        }
        let gates = self.gates();
        let hosts = entry.get("hosts").map(|row| {
            let (response, up, error) = (self.response_of(row), gates.get(row.get("name").s()), row.get("error"));
            let failed = response.get("steps").find(|step| ["failed", "blocked"].contains(&step.get("state").s()));
            let state = if up.is_some_and(|up| up.get("response_id") == row.get("response_id")) {
                "closed"
            } else if error.truthy() || failed.truthy() {
                "failed"
            } else if ["running", "asking"].contains(&response.get("state").s()) {
                "closing"
            } else {
                "open"
            };
            obj! { ..row, "state": state, "error": error.or(failed.get("note")).or(V::Null) }
        });
        obj! { "id": entry.get("id"), "state": entry.get("state"), "until": entry.get("until"), "duty": entry.get("duty"), "by": entry.get("by"), "created_at": entry.get("created_at"), "hosts": hosts }
    }
    pub fn start_break(&self, input: &V, principal: &V) -> Result<V> {
        let (s, now, data) = (self.s(), js::now(), self.data());
        s.assert_writable()?;
        need!(self.current().falsy(), "A break is running already. Open it again first.", 409);
        let (until, names, duty) = (time(&input.get("until")), input.get("hosts").list().into_iter().collect::<V>().unique(), input.get("duty"));
        let duty = if duty.truthy() { Some(typed(&duty, 120, "Say who is on duty in up to 120 characters.")?) } else { None };
        need!(until.is_finite() && until > now + HOUR && until <= now + 60.0 * DAY, "Give an end date in the next 60 days.");
        need!(names.len() <= 50, "Close up to 50 sites at once.");
        // Look at every host before the first one closes, so a mistake in the list changes nothing.
        let (gates, mut hosts) = (self.gates(), Vec::new());
        for name in names.list() {
            let host = s.surface.host(&name)?;
            need!(host.get("public") != true, format!("{name} is meant to be public. It stays open."), 409);
            need!(!gates.contains_key(&name.text()), format!("{name} is closed already."), 409);
            let why = self.why(&host);
            need!(why.is_none(), format!("{name}: {}", why.unwrap_or_default()), 409);
            hosts.push(host.get("name"));
        }
        let rows = V::arr();
        let entry = obj! { "id": new_id("brk"), "state": "closed", "until": iso(until), "duty": duty, "by": s.who(principal), "created_at": now_iso(), "asked_at": V::Null, "ask_id": V::Null, "hosts": &rows };
        for name in hosts {
            let step = obj! { "action": "shield", "shield": "ip_gate", "connection": self.connection_for(&name).get("id"), "minutes": V::Null };
            rows.push(match s.responses.start(&obj! { "title": format!("Closed for a break: {name}"), "host": &name, "steps": arr![step] }, principal) {
                Ok(response) => obj! { "name": name, "response_id": response.get("id") },
                Err(error) => obj! { "name": name, "response_id": V::Null, "error": text::cut(&error.message, 200) },
            });
        }
        data.get("breaks").push(&entry);
        data.set("breaks", data.get("breaks").slice(-20, None));
        self.log("closed for a break", plural(rows.len(), "site"), principal);
        self.store.save()?;
        Ok(self.break_summary(&entry))
    }
    /// Runs without a plan too: it takes something away.
    pub fn end_break(&self, id: &V, principal: &V) -> Result<V> {
        let (s, entry, mut left) = (self.s(), self.data().get("breaks").find(|item| item.get("id") == *id), Vec::new());
        need!(entry.truthy(), "Break not found.", 404);
        for row in entry.get("hosts").list() {
            let response = self.response_of(&row);
            if response.falsy() {
                continue;
            }
            let done = if s.responses.can_undo(&response).truthy() {
                s.responses.undo(&response.get("id"), principal)
            } else if ["running", "asking", "blocked"].contains(&response.get("state").s()) {
                s.responses.stop(&response.get("id"), principal)
            } else {
                continue;
            };
            if let Err(error) = done {
                left.push(format!("{}: {error}", row.get("name")));
            }
        }
        need!(left.is_empty(), text::cut(&format!("Could not open: {}", left.join(" ")), 400), 502);
        entry.set("state", "open");
        entry.set("ended_at", now_iso());
        self.log("opened after a break", plural(entry.get("hosts").len(), "site"), principal);
        self.store.save()?;
        Ok(self.break_summary(&entry))
    }
    pub fn answered_ask(&self, ask: &V) -> Result<()> {
        let entry = self.data().get("breaks").find(|item| item.get("ask_id") == ask.get("id"));
        if entry.falsy() {
            return Ok(());
        }
        entry.set("ask_id", V::Null);
        if ask.get("state") == "approved" {
            if let Err(error) = self.end_break(&entry.get("id"), &obj! { "id": ask.get("answeredBy") }) {
                log_error!("Opening after a break failed: {error}");
            }
        }
        self.store.save()
    }

    // ---------- background work, every 30 seconds ----------
    pub fn tick(&self, now: f64) -> Result<()> {
        let (s, entry) = (self.s(), self.current());
        // Nothing opens by itself. On the end date cState asks, and asks again each day.
        let asked = entry.get("asked_at");
        if date::time_of(&entry.get("until")) <= now && entry.get("ask_id").falsy() && (asked.falsy() || now - date::time_of(&asked) > DAY) {
            entry.set("asked_at", now_iso());
            entry.set("ask_id", "none");
            let (s, hosts) = (s.clone(), entry.get("hosts"));
            let question = obj! {
                "title": format!("Your break has ended. Open {} again?", plural(hosts.len(), "site")), "detail": v(text::cut(&hosts.map(|row| row.get("name")).join("\n"), 2000)).or(V::Null), "agent": "cState Security", "expiresIn": 86400
            };
            spawn(async move {
                match s.asks.create(&question, &obj! { "id": "cstate-security", "scopes": arr!["agent"] }).await {
                    Ok(ask) => {
                        entry.set("ask_id", ask.get("id"));
                        if let Err(error) = s.store.save() {
                            log_error!("Saving the question about a break failed: {error}");
                        }
                    }
                    Err(_) => entry.set("ask_id", V::Null),
                }
            });
        }
        if self.probing.get() || now - self.last_probe.get() < MINUTE {
            return Ok(());
        }
        let due = self.store.servers.all().into_iter().find(|server| {
            let seen = server.get("outside");
            server.get("report").truthy() && server.get("paused").falsy() && server.get("address").truthy() && self.allowed(server) && (seen.falsy() || seen.get("ports") != self.digest(server) || now - date::time_of(&seen.get("at")) > 6.0 * HOUR)
        });
        let Some(due) = due else { return Ok(()) };
        self.probing.set(true);
        self.last_probe.set(now);
        spawn(async move {
            let _probing = s.guide.probing.hold();
            if let Err(error) = s.guide.probe(&due).await {
                log_error!("Outside check of {} failed: {error}", due.get("name"));
            }
        });
        Ok(())
    }
    /// The surface tells what it saw, so a host that left stays known for 90 days.
    pub fn host_gone(&self, name: &str) {
        let (gone, old) = (self.data().get("gone"), js::now() - 90.0 * DAY);
        gone.set(name, now_iso());
        for (key, at) in gone.entries() {
            if date::time_of(&at) < old {
                gone.delete(&key);
            }
        }
    }
    pub fn host_back(&self, name: &str) {
        self.data().get("gone").delete(name);
    }
}
