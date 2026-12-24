//! Keeps packages current without a person. A fix for a known bug goes now; an ordinary release waits, because bad releases are found in days.
use std::{cmp::Ordering, collections::HashSet, rc::Weak};

use crate::{
    fetch,
    prelude::*,
    security::{
        connections::{read, rows},
        runners::one_of,
        service::SecurityService,
        store::SecurityStore,
        util::{compare_versions, is_prerelease, severity_rank, sha},
    },
};

const DAY: f64 = 86_400_000.0;
const HOUR: f64 = 3_600_000.0;
/// How large a step may be: the place in this list counts.
const LEVELS: [&str; 3] = ["patch", "minor", "major"];
const REASONS: [&str; 4] = ["malicious", "exploited", "advisory", "normal"];
const STATES: [&str; 4] = ["held", "ready", "running", "waiting"];

pub fn autopilot_defaults() -> V {
    obj! { "enabled": false, "level": "minor", "wait_days": 7, "deliver": "push", "monitors": arr![] }
}
fn rank(level: &V) -> Option<usize> {
    LEVELS.iter().position(|known| level == known)
}
/// "patch", "minor" or "major". In 0.x every minor release may break, so it counts as a major one.
pub fn step(from: &V, to: &V) -> &'static str {
    let parts = |version: &V| -> Vec<f64> { re!("[.+-]").split(re!("^v").swap(version.text(), "")).iter().map(|part| text::number(part)).collect() };
    let (a, b) = (parts(from), parts(to));
    if a[0] != b[0] {
        "major"
    } else if a.get(1) != b.get(1) {
        if a[0] == 0.0 { "major" } else { "minor" }
    } else {
        "patch"
    }
}
fn compare(a: &V, b: &V) -> Ordering {
    compare_versions(&a.text(), &b.text()).cmp(&0)
}
/// "s" for more than one.
fn plural(count: usize) -> &'static str {
    if count > 1 { "s" } else { "" }
}
/// The first three names, and how many more there are.
fn names(packages: &V) -> String {
    let (count, first) = (packages.len(), packages.slice(0, Some(3)).map(|item| item.get("name")).join(", "));
    if count > 3 { format!("{first} and {} more", count - 3) } else { first }
}

pub struct Autopilot {
    service: Weak<SecurityService>,
    store: Rc<SecurityStore>,
    /// The way to the package registry. A check puts another one here.
    pub fetch: Fetch,
    busy: RefCell<HashSet<String>>,
    last_tick: Cell<f64>,
}
impl Autopilot {
    pub fn new(service: &Weak<SecurityService>, store: Rc<SecurityStore>) -> Result<Autopilot> {
        Ok(Autopilot { service: service.clone(), store, fetch: fetch::net(), busy: RefCell::default(), last_tick: Cell::new(0.0) })
    }
    fn s(&self) -> Rc<SecurityService> {
        self.service.upgrade().expect("the service lives as long as its parts")
    }
    pub fn settings(&self, repo: &V) -> V {
        autopilot_defaults().with(&repo.get("autopilot"))
    }
    /// `value`: undefined keeps the current settings.
    pub fn parse(&self, value: &V, current: &V) -> Result<V> {
        let next = autopilot_defaults().with(current);
        if value.is_undefined() {
            return Ok(next);
        }
        need!(value.is_obj(), "autopilot must be an object.");
        for key in value.keys() {
            need!(autopilot_defaults().has(&key), format!("autopilot has no field {key}."));
        }
        let given = |key: &str| value.has(key).then(|| value.get(key));
        if let Some(enabled) = given("enabled") {
            need!(enabled.is_bool(), "autopilot.enabled must be true or false.");
            next.set("enabled", enabled);
        }
        if let Some(level) = given("level") {
            need!(rank(&level).is_some(), "autopilot.level must be patch, minor or major.");
            next.set("level", level);
        }
        if let Some(days) = given("wait_days") {
            need!(days.is_integer() && (1.0..=60.0).contains(&days.num()), "autopilot.wait_days is 1 to 60.");
            next.set("wait_days", days);
        }
        if let Some(deliver) = given("deliver") {
            need!(one_of(&deliver, &["push", "pr", "patch"]), "autopilot.deliver must be push, pr or patch.");
            next.set("deliver", deliver);
        }
        if let Some(monitors) = given("monitors") {
            let known = self.s().runtime.monitors().map(|monitor| monitor.get("id"));
            need!(monitors.is_arr() && monitors.len() <= 50 && monitors.every(|id| id.is_str() && known.includes(id)), "autopilot.monitors lists monitor ids.");
            next.set("monitors", monitors);
        }
        Ok(next)
    }

    /// What npm says about one version. Three things often change when an attacker publishes: an install script, the publisher, the provenance.
    pub async fn record(&self, name: &str, version: &str) -> Result<V> {
        let (cache, key) = (&self.store.os, format!("npm:{name}@{version}"));
        if cache.get(&key).truthy() {
            return Ok(cache.get(&key));
        }
        let url = format!("https://registry.npmjs.org/{}/{}", name.replacen('/', "%2f", 1), text::encode_component(version));
        let response = (self.fetch)(url, Init::get().timeout(15_000.0).header("Accept", "application/json")).await?;
        if !response.ok() {
            throw!("npm answered {}", response.status);
        }
        let data = response.json().await?;
        let scripts = read(&data, "scripts")?;
        let maintainers: Vec<V> = rows(&data.get("maintainers"), "(data.maintainers || [])", "map")?.iter().map(|entry| read(entry, "name")).collect::<Result<_>>()?;
        let value = obj! {
            "at": js::now(), "script": ["preinstall", "install", "postinstall"].iter().any(|name| scripts.get(name).truthy()) || data.get("hasInstallScript").truthy(),
            "publisher": data.dig("_npmUser.name").or(V::Null), "maintainers": V::from_list(maintainers).slice(0, Some(30)), "provenance": data.dig("dist.attestations").truthy()
        };
        cache.set(&key, &value);
        Ok(value)
    }
    /// The reasons to look at a release before it goes in. None is an empty list.
    pub async fn signs(&self, ecosystem: &V, name: &V, from: &V, to: &V) -> Result<V> {
        if ecosystem != "npm" {
            return Ok(arr![]);
        }
        let (name, from, to) = (name.text(), from.text(), to.text());
        let (Ok(before), Ok(after)) = futures_util::future::join(self.record(&name, &from), self.record(&name, &to)).await else {
            return Ok(arr!["npm did not answer, so the release could not be checked"]);
        };
        let (out, publisher, old) = (arr![], after.get("publisher"), before.get("publisher"));
        if after.get("script").truthy() && before.get("script").falsy() {
            out.push("New install script");
        }
        if before.get("provenance").truthy() && after.get("provenance").falsy() {
            out.push("Lost its provenance record");
        }
        if after.get("provenance").falsy() && old.truthy() && publisher.truthy() && old != publisher && !before.get("maintainers").includes(&publisher) {
            out.push(format!("New publisher: {publisher}"));
        }
        Ok(out)
    }

    /// Works out again which packages of a repository can be raised, and starts what is ready.
    pub async fn refresh(&self, repo_id: &V) -> Result<V> {
        let (repo, id) = (self.store.main.get("repos").by(repo_id), repo_id.text());
        if repo.falsy() || !self.busy.borrow_mut().insert(id.clone()) {
            return Ok(V::Undefined);
        }
        let _busy = OnDrop(|| {
            self.busy.borrow_mut().remove(&id);
        });
        let (data, settings, now, main) = (self.store.repo(&id), self.settings(&repo), js::now(), &self.store.main);
        let (level, wait) = (rank(&settings.get("level")), settings.get("wait_days").num() * DAY);
        let rows = V::obj();
        let key = |ecosystem: &V, name: &V, file: &V| format!("{ecosystem} {name} {file}");
        for finding in data.get("findings").values() {
            let (component, file) = (finding.get("component"), finding.get("file"));
            if finding.get("kind") != "advisory" || finding.get("state") != "open" || component.falsy() {
                continue;
            }
            let (ecosystem, name, fixed) = (component.get("ecosystem"), component.get("name"), component.get("fixed_version"));
            let advisory = main.get("advisories").by(&finding.get("advisory_id"));
            let row = rows.or_set(&key(&ecosystem, &name, &file), || {
                obj! {
                    "package": &name, "ecosystem": &ecosystem, "file": &file, "direct": component.get("direct").truthy(), "from": component.get("version"), "to": V::Null,
                    "reason": "advisory", "removes": arr![], "severity": "info", "ready_at": V::Null
                }
            });
            row.get("removes").push(finding.get("advisory_id"));
            if severity_rank(&finding.get("severity")) < severity_rank(&row.get("severity")) {
                row.set("severity", finding.get("severity"));
            }
            if advisory.get("malicious").truthy() {
                row.set("reason", "malicious");
            } else if advisory.get("kev").truthy() && row.get("reason") != "malicious" {
                row.set("reason", "exploited");
            }
            if fixed.truthy() && (row.get("to").falsy() || compare(&fixed, &row.get("to")).is_gt()) {
                row.set("to", fixed);
            }
        }
        for update in data.dig("updates.rows").list() {
            let (package, ecosystem, current) = (update.get("package"), update.get("ecosystem"), update.get("current"));
            let component = data.get("components").find(|entry| entry.get("direct").truthy() && entry.get("name") == package && entry.get("ecosystem") == ecosystem && entry.get("version") == current);
            let place = key(&ecosystem, &package, &component.get("manifest_path"));
            if component.falsy() || rows.has(&place) {
                continue;
            }
            let fits = |entry: &V| {
                let version = entry.get("version");
                !is_prerelease(&version.text()) && compare(&version, &current).is_gt() && rank(&step(&current, &version).into()) <= level
            };
            let releases = main.get("versions").get(&format!("{ecosystem}\0{package}")).get("releases").filter(fits).sort_by(|a, b| compare(&a.get("version"), &b.get("version")));
            let dated = releases.filter(|entry| entry.get("published_at").truthy());
            let old = dated.filter(|entry| now - date::time_of(&entry.get("published_at")) >= wait).at(-1);
            let pick = old.or(dated.at(-1));
            if pick.falsy() {
                continue;
            }
            let published = pick.get("published_at");
            let ready = if old.truthy() { V::Null } else { iso(date::time_of(&published) + wait).into() };
            if ready == "Invalid Date" {
                return Err(Error::named("RangeError", "Invalid time value"));
            }
            rows.set(
                place,
                obj! {
                    "package": package, "ecosystem": ecosystem, "file": component.get("manifest_path"), "direct": true, "from": current, "to": pick.get("version"),
                    "reason": "normal", "removes": arr![], "severity": "info", "ready_at": ready, "published_at": published
                },
            );
        }
        let list = rows.values();
        map_limit(list.clone(), 6, |row| async move {
            let look = row.get("to").truthy() && row.get("ready_at").falsy();
            row.set("signs", if look { self.signs(&row.get("ecosystem"), &row.get("package"), &row.get("from"), &row.get("to")).await? } else { arr![] });
            Ok(())
        })
        .await?;
        data.set("autopilot", obj! { "at": now, "rows": list });
        self.store.touch(&id);
        self.act(&repo)?;
        self.store.save()?;
        Ok(V::Undefined)
    }
    /// The saved rows of a repository.
    fn rows(&self, repo: &V) -> V {
        self.store.repo(repo.get("id").s()).dig("autopilot.rows").or_else(V::arr)
    }
    fn shape(&self, repo: &V, row: &V) -> V {
        let (package, to, ready_at, reason, removes) = (row.get("package"), row.get("to"), row.get("ready_at"), row.get("reason"), row.get("removes").len());
        let (signs, published) = (if row.get("signs").is_undefined() { arr![] } else { row.get("signs") }, row.get("published_at"));
        let on_it = |entry: &V| entry.dig("signal.repo_id") == repo.get("id") && entry.dig("signal.packages").some(|item| item.get("name") == package && item.get("to") == to);
        let working = self.s().responses.open().some(on_it);
        let approved = self.store.repo(repo.get("id").s()).get("cleared").includes(format!("{package}@{to}"));
        let state = if working {
            "running"
        } else if to.falsy() {
            "held"
        } else if ready_at.truthy() && date::time_of(&ready_at) > js::now() {
            "waiting"
        } else if !signs.is_empty() && !approved {
            "held"
        } else {
            "ready"
        };
        let note = if working {
            "A response is working on it".into()
        } else if to.falsy() {
            "No fixed version yet".into()
        } else if state == "waiting" {
            let days = ((js::now() - date::time_of(&published)) / DAY).floor();
            let released = if days == 0.0 { "today".into() } else if days == 1.0 { "yesterday".into() } else { format!("{days} days ago") };
            format!("Waits {} days: released {released}", self.settings(repo).get("wait_days"))
        } else if state == "held" {
            "Look at it first".into()
        } else {
            match reason.s() {
                "exploited" => "Attackers use this bug".into(),
                "malicious" => "The installed version is malicious".into(),
                "advisory" => format!("Fixes {removes} known bug{}", plural(removes)),
                _ => "Ready".into(),
            }
        };
        obj! {
            "repo_id": repo.get("id"), "repo_name": repo.get("name"), ..row.without(&["signs", "severity", "published_at"]),
            "kind": if to.truthy() { v(step(&row.get("from"), &to)) } else { V::Null }, "state": state, "note": note, "signs": signs
        }
    }
    /// `repo_id`: undefined is every repository.
    pub fn list(&self, repo_id: &V) -> Result<V> {
        let repos = if repo_id.truthy() { vec![self.s().repo(repo_id)?] } else { self.store.main.get("repos").values() };
        Ok(obj! { "updates": self.updates(repos) })
    }
    fn updates(&self, repos: Vec<V>) -> V {
        let place = |of: &[&str], value: V| of.iter().position(|known| value == *known).map_or(-1, |at| at as i32);
        let all: V = repos.iter().flat_map(|repo| self.rows(repo).list().into_iter().map(|row| self.shape(repo, &row)).collect::<Vec<_>>()).collect();
        all.sort_by(|a, b| {
            let by = |of: &[&str], field: &str| place(of, a.get(field)).cmp(&place(of, b.get(field)));
            by(&REASONS, "reason").then_with(|| by(&STATES, "state")).then_with(|| text::locale_compare(a.get("package").s(), b.get("package").s()))
        })
    }
    pub fn counts(&self) -> V {
        let out = obj! { "ready": 0, "waiting": 0, "held": 0 };
        for row in self.updates(self.store.main.get("repos").values()).list() {
            if out.has(row.get("state").s()) {
                out.bump(row.get("state").s(), 1.0);
            }
        }
        out
    }
    pub fn packages(&self, rows: &V) -> V {
        let one = |row: &V| obj! { "ecosystem": row.get("ecosystem"), "name": row.get("package"), "from": row.get("from"), "to": row.get("to"), "file": row.get("file"), "direct": row.get("direct") };
        rows.map(one)
    }

    /// One signal for everything that is ready, so a repository gets one commit and one round of checks.
    fn act(&self, repo: &V) -> Result<()> {
        let (settings, id, name) = (self.settings(repo), repo.get("id"), repo.get("name"));
        if settings.get("enabled").falsy() {
            return Ok(());
        }
        let small = |row: &V| row.get("reason") != "normal" || rank(&row.get("kind")) <= rank(&settings.get("level"));
        let ready = self.rows(repo).map(|row| self.shape(repo, row)).filter(|row| row.get("state") == "ready" && small(row)).slice(0, Some(40));
        if ready.is_empty() {
            return Ok(());
        }
        let responses = &self.s().responses;
        // An ordinary update can wait for the open one; two at once would touch the same lockfile.
        if responses.open().some(|entry| entry.dig("signal.repo_id") == id && entry.dig("signal.packages").truthy()) {
            return Ok(());
        }
        let (packages, urgent) = (self.packages(&ready), ready.some(|row| one_of(&row.get("reason"), &["exploited", "malicious"])));
        let mut versions = Autopilot::versions(&packages);
        versions.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
        responses.signal(&obj! {
            "kind": "update", "key": Autopilot::key(&id, &versions), "severity": if urgent { "critical" } else { "info" }, "exploited": urgent, "repo_id": &id, "deliver": settings.get("deliver"), "packages": &packages,
            "title": format!("{} update{} ready in {name}", packages.len(), plural(packages.len())), "action": format!("Update {} in {name}", names(&packages))
        })?;
        Ok(())
    }
    fn versions(packages: &V) -> Vec<String> {
        packages.list().iter().map(|item| format!("{}@{}", item.get("name"), item.get("to"))).collect()
    }
    /// The key of a response for these versions, so the same set does not start twice.
    fn key(repo_id: &V, versions: &[String]) -> String {
        format!("update:{repo_id}:{}", &sha(&versions.iter().map(String::as_str).collect::<Vec<_>>())[..16])
    }
    /// A person picks updates. That also clears a held one.
    pub fn run(&self, repo_id: &V, input: &V, principal: &V) -> Result<V> {
        let s = self.s();
        s.assert_writable()?;
        let repo = s.repo(repo_id)?;
        let (all, picked, name) = (self.list(repo_id)?.get("updates"), input.get("packages"), repo.get("name"));
        let rows = if picked.is_undefined() {
            all.filter(|row| row.get("state") == "ready")
        } else {
            need!(picked.is_arr() && !picked.is_empty() && picked.len() <= 100 && picked.every(V::is_str), "packages lists package names.");
            all.filter(|row| picked.includes(row.get("package")) && row.get("to").truthy() && row.get("state") != "running")
        };
        need!(!rows.is_empty(), "There is nothing to update.", 409);
        let data = self.store.repo(repo_id.s());
        let cleared: V = rows.list().iter().filter(|row| !row.get("signs").is_empty()).map(|row| format!("{}@{}", row.get("package"), row.get("to"))).collect();
        data.set("cleared", data.get("cleared").or_else(V::arr).concat(&cleared).unique().slice(-500, None));
        self.store.touch(repo_id.s());
        let packages = self.packages(&rows);
        let response = s.responses.begin(&obj! {
            "key": Autopilot::key(repo_id, &Autopilot::versions(&packages)), "title": format!("Update {} in {name}", names(&packages)), "rule": V::Null, "by": s.who(principal), "principal": principal,
            "signal": obj! {
                "kind": "update", "severity": "info", "exploited": false, "title": format!("{} update{} in {name}", packages.len(), plural(packages.len())), "detail": V::Null, "repo_id": repo_id,
                "server_id": V::Null, "host": V::Null, "supplier": V::Null, "finding_ids": arr![], "packages": &packages
            },
            "steps": arr![s.responses.parse_step(&obj! { "action": "update", "deliver": self.settings(&repo).get("deliver") }, &V::Undefined)?]
        })?;
        Ok(s.responses.summary(&response, &V::Undefined))
    }
    pub fn tick(&self, now: f64) -> Result<()> {
        if now - self.last_tick.get() < HOUR {
            return Ok(());
        }
        self.last_tick.set(now);
        for id in self.store.main.get("repos").keys() {
            let s = self.s();
            spawn(async move {
                if let Err(error) = s.autopilot.refresh(&v(&id)).await {
                    log_error!("Update check failed: {error}");
                }
            });
        }
        Ok(())
    }
}
