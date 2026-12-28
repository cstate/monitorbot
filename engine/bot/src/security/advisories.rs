use super::{
    lockfiles::{items, iterate, read},
    store::SecurityStore,
    util::compare_versions,
};
use crate::{fetch::net, prelude::*};

const OSV: &str = "https://api.osv.dev";
const EPSS: &str = "https://api.first.org/data/v1/epss";
const KEV: &str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
pub(super) const DAY: f64 = 86_400_000.0;

/// `mapLimit(items, limit, work)` for work that cannot fail.
pub(super) async fn each<I, T>(items: Vec<I>, limit: usize, work: impl AsyncFn(I) -> T) -> Vec<T> {
    let work = &work;
    map_limit(items, limit, |item| async move { Ok(work(item).await) }).await.unwrap_or_default()
}
/// The JSON of an answer. An answer that is not 2xx is an error with the name of the host.
pub(super) async fn get_json(fetch: &Fetch, url: String, init: Init) -> Result<V> {
    let host = url::Url::parse(&url).ok().and_then(|url| url.host_str().map(ToString::to_string)).unwrap_or_default();
    let response = fetch(url, init).await?;
    if !response.ok() {
        throw!("{host} answered {}", response.status);
    }
    response.json().await
}
fn json_init(init: Init, timeout: f64) -> Init {
    init.header("Content-Type", "application/json").timeout(timeout)
}

/// CVSS v3 base score from a vector string. Answers null for other versions.
pub fn cvss3(vector: &V) -> V {
    if !re!(r"^CVSS:3\.[01]\/").test(vector.s()) {
        return V::Null;
    }
    let part = |name: &str| vector.s().split('/').skip(1).filter_map(|part| part.split_once(':').or(Some((part, "")))).filter(|(known, _)| *known == name).last().map_or("", |(_, value)| value.split(':').next().unwrap_or_default());
    let of = |name: &str, values: &[(&str, f64)]| values.iter().find(|(known, _)| *known == part(name)).map(|(_, value)| *value);
    let changed = part("S") == "C";
    let (Some(av), Some(ac), Some(ui), Some(pr)) = (
        of("AV", &[("N", 0.85), ("A", 0.62), ("L", 0.55), ("P", 0.2)]),
        of("AC", &[("L", 0.77), ("H", 0.44)]),
        of("UI", &[("N", 0.85), ("R", 0.62)]),
        of("PR", if changed { &[("N", 0.85), ("L", 0.68), ("H", 0.5)] } else { &[("N", 0.85), ("L", 0.62), ("H", 0.27)] }),
    ) else {
        return V::Null;
    };
    // A part that is missing gives NaN, as on Node.
    let weight = |name: &str| of(name, &[("H", 0.56), ("L", 0.22), ("N", 0.0)]).unwrap_or(f64::NAN);
    let iss = 1.0 - (1.0 - weight("C")) * (1.0 - weight("I")) * (1.0 - weight("A"));
    let impact = if changed { 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powf(15.0) } else { 6.42 * iss };
    if impact <= 0.0 {
        return V::Num(0.0);
    }
    let raw = (if changed { 1.08 } else { 1.0 }) * (impact + 8.22 * av * ac * pr * ui);
    V::Num(if raw.is_nan() { f64::NAN } else { (raw.min(10.0) * 10.0 - 1e-9).ceil() / 10.0 })
}
pub fn severity_from_score(score: f64) -> &'static str {
    if score >= 9.0 {
        "critical"
    } else if score >= 7.0 {
        "high"
    } else if score >= 4.0 {
        "medium"
    } else if score > 0.0 {
        "low"
    } else {
        "info"
    }
}

/// A fix in a Git range is a commit, not a version that a package manager can install.
fn is_commit(version: &V) -> bool {
    re!("^[0-9a-f]{40}$", "i").test(version.text())
}
/// PyPI reads PyYAML, pyyaml and py_yaml style names as the same package.
fn package_name(ecosystem: &V, name: &V) -> V {
    if re!("^PyPI", "i").test(ecosystem.text_or_empty()) { re!("[-_.]+", "g").swap(name.text().to_lowercase(), "-").into() } else { name.clone() }
}
pub fn fixes_package(fix: &V, component: &V) -> bool {
    let (of, name, ecosystem) = (fix.get("ecosystem"), fix.get("name"), component.get("ecosystem"));
    (of.falsy() || of == ecosystem) && !is_commit(&fix.get("version")) && (name.falsy() || package_name(&ecosystem, &name) == package_name(&ecosystem, &component.get("name")))
}

/// Reduce an OSV record to what MonitorBot stores.
fn summarize(vuln: &V) -> Result<V> {
    let list = |value: V| iterate(&value.or_else(V::arr));
    let mut vector = V::Undefined;
    for entry in items(&read(vuln, "severity")?, "(vuln.severity || []).find")? {
        if read(&entry, "type")?.text().contains("CVSS_V3") {
            vector = entry.get("score");
            break;
        }
    }
    let (score, id, details) = (cvss3(&vector), vuln.get("id"), vuln.get("details").text_or_empty());
    let label = match vuln.dig("database_specific.severity").text_or_empty().to_uppercase().as_str() {
        "CRITICAL" => "critical",
        "HIGH" => "high",
        "LOW" => "low",
        _ => "medium",
    };
    let malicious = id.text().starts_with("MAL-");
    let severity = if malicious { "critical" } else { score.as_num().map_or(label, severity_from_score) };
    let fixed = V::arr();
    for affected in list(vuln.get("affected"))? {
        for range in list(read(&affected, "ranges")?)? {
            for event in list(read(&range, "events")?)? {
                let version = read(&event, "fixed")?;
                if version.truthy() && range.get("type") != "GIT" {
                    fixed.push(obj! { "ecosystem": affected.dig("package.ecosystem"), "name": affected.dig("package.name"), "version": version });
                }
            }
        }
    }
    let first = text::cut(details.split('\n').next().unwrap_or_default(), 200);
    Ok(obj! {
        "id": &id, "aliases": vuln.get("aliases").or_else(V::arr), "summary": vuln.get("summary").or(first).or(&id), "details": text::cut(&details, 1500),
        "severity": severity, "cvss": score, "cwe": vuln.dig("database_specific.cwe_ids").idx(0).or(V::Null), "fixed": fixed, "malicious": malicious, "published_at": vuln.get("published").or(V::Null), "fetched_at": js::now()
    })
}

/// `list.sort(compare)`. Version numbers can stand in a circle (9 < 10 < 1a < 9). The sort of Rust can panic then, so this is the
/// sort of V8: exactly the same up to 63 items, and above that the same for every order without a circle.
pub(super) fn sort<T>(items: Vec<T>, compare: &dyn Fn(&T, &T) -> i32) -> Vec<T> {
    if items.len() > 63 {
        let (mut left, half) = (items, |items: &Vec<T>| items.len() / 2);
        let right = sort(left.split_off(half(&left)), compare);
        let (left, mut right, mut out) = (sort(left, compare), right.into_iter().peekable(), Vec::new());
        for item in left {
            while let Some(before) = right.next_if(|next| compare(next, &item) < 0) {
                out.push(before);
            }
            out.push(item);
        }
        out.extend(right);
        return out;
    }
    let mut items = items;
    if items.len() < 2 {
        return items;
    }
    // V8 looks for a run that is in order already only from 8 items on.
    let mut run = 1;
    if items.len() > 7 {
        let falls = compare(&items[1], &items[0]) < 0;
        run = 2;
        while run < items.len() && (compare(&items[run], &items[run - 1]) < 0) == falls {
            run += 1;
        }
        if falls {
            items[..run].reverse();
        }
    }
    for start in run..items.len() {
        let (mut left, mut right) = (0, start);
        while left < right {
            let middle = left + (right - left) / 2;
            if compare(&items[start], &items[middle]) < 0 { right = middle } else { left = middle + 1 }
        }
        items[left..=start].rotate_right(1);
    }
    items
}

pub struct Advisories {
    store: Rc<SecurityStore>,
    fetch: Fetch,
}
impl Advisories {
    pub fn new(store: Rc<SecurityStore>) -> Advisories {
        Advisories::with_fetch(store, net())
    }
    /// With another way to the network, for a check.
    #[doc(hidden)]
    pub fn with_fetch(store: Rc<SecurityStore>, fetch: Fetch) -> Advisories {
        Advisories { store, fetch }
    }

    /// Ask OSV which stored components have advisories.
    /// An object: the key of a component → the list of its advisory ids. Only components with advisories are in it.
    pub async fn match_(&self, components: &V) -> Result<V> {
        self.match_changed(components, &V::obj()).await
    }
    /// The same. `changed` gets the time of the last change of each advisory.
    pub async fn match_changed(&self, components: &V, changed: &V) -> Result<V> {
        let hits = V::obj();
        let mut queue: Vec<(V, V)> = components.list().into_iter().map(|component| {
            let (ecosystem, version) = (component.get("ecosystem"), component.get("version"));
            let version = if ecosystem == "Go" { version.text().strip_prefix('v').map_or(version, V::from) } else { version };
            let query = obj! { "package": obj! { "name": component.get("name"), "ecosystem": ecosystem }, "version": version };
            (component, query)
        }).collect();
        while !queue.is_empty() {
            let part: Vec<(V, V)> = queue.drain(..queue.len().min(1000)).collect();
            let body = obj! { "queries": part.iter().map(|(_, query)| query.clone()).collect::<V>() };
            let data = get_json(&self.fetch, format!("{OSV}/v1/querybatch"), json_init(Init::post(body.json()), 60_000.0)).await?;
            for (at, result) in items(&read(&data, "results")?, "(data.results || []).forEach")?.iter().enumerate() {
                let (component, query) = part.get(at).cloned().unwrap_or_default();
                let mut ids = Vec::new();
                for vuln in items(&read(result, "vulns")?, "(result.vulns || []).map")? {
                    let id = read(&vuln, "id")?;
                    changed.set(id.text(), vuln.get("modified").or(V::Null));
                    ids.push(id);
                }
                if !ids.is_empty() {
                    read(&component, "ecosystem")?;
                    let (id, known) = (key(&component), V::arr());
                    for one in hits.get(&id).list().into_iter().chain(ids) {
                        known.push(one);
                    }
                    hits.set(id, known.unique());
                }
                // A long answer comes in parts. A kernel can have ten thousand advisories; its finding needs no more than the first ones.
                let next = result.get("next_page_token");
                if next.truthy() && hits.get(&key(&component)).len() < 2000 && next != query.get("page_token") {
                    queue.push((component, obj! { ..&query, "page_token": next }));
                }
            }
        }
        Ok(hits)
    }

    /// Reads the advisories that are new or older than a week. Answers all that are known: id → advisory.
    pub async fn details(&self, ids: &V) -> Result<V> {
        let (cache, stale) = (self.store.main.get("advisories"), js::now() - 7.0 * DAY);
        let wanted = ids.unique().list().into_iter().map(|id| id.text()).filter(|id| {
            let known = cache.get(id);
            known.falsy() || known.get("fetched_at").num() < stale
        });
        each(wanted.collect(), 8, async |id: String| {
            let known = cache.get(&id);
            let vuln = get_json(&self.fetch, format!("{OSV}/v1/vulns/{}", text::encode_component(&id)), json_init(Init::get(), 20_000.0)).await;
            match vuln.and_then(|vuln| summarize(&vuln)) {
                Ok(vuln) => cache.set(&id, known.with(&vuln)),
                Err(error) => log_error!("Advisory {id} could not be read: {}", error.message),
            }
        })
        .await;
        Ok(cache)
    }

    /// Adds the chance of an attack (EPSS) and the known attacks (KEV) to the advisories.
    pub async fn enrich(&self, ids: &V) -> Result<()> {
        let cache = self.store.main.get("advisories");
        let cves = V::arr();
        for id in ids.list() {
            for name in std::iter::once(id.clone()).chain(iterate(&cache.by(&id).get("aliases").or_else(V::arr))?).filter(|name| name.text().starts_with("CVE-")) {
                cves.push(name);
            }
        }
        let kev = match self.kev().await {
            Ok(kev) => kev,
            Err(error) => {
                log_error!("KEV feed failed: {}", error.message);
                members(&self.store.main.dig("kev.ids"))
            }
        };
        for part in cves.unique().list().chunks(40) {
            let row = async {
                let data = get_json(&self.fetch, format!("{EPSS}?cve={}", V::from_list(part.to_vec()).join(",")), json_init(Init::get(), 20_000.0)).await?;
                for row in iterate(&read(&data, "data")?.or_else(V::arr))? {
                    let cve = read(&row, "cve")?;
                    for id in ids.list() {
                        let advisory = cache.by(&id);
                        if advisory.truthy() && (id == cve || advisory.get("aliases").includes(&cve)) {
                            let (known, next) = (advisory.get("epss").or(0).num(), row.get("epss").num());
                            advisory.set("epss", if known.is_nan() || next.is_nan() { f64::NAN } else { known.max(next) });
                        }
                    }
                }
                Ok::<(), Error>(())
            };
            if let Err(error) = row.await {
                log_error!("EPSS lookup failed: {}", error.message);
                break;
            }
        }
        for id in ids.list() {
            let advisory = cache.by(&id);
            if advisory.falsy() {
                continue;
            }
            let attacked = std::iter::once(id).chain(iterate(&advisory.get("aliases"))?).any(|name| kev.has(&name.text()));
            advisory.set("kev", attacked);
            if attacked && matches!(advisory.get("severity").s(), "high" | "medium" | "low" | "info") {
                advisory.set("severity", "critical");
            }
        }
        Ok(())
    }

    /// The ids of the known exploited vulnerabilities, as an object with the ids as keys (a Set on Node).
    pub async fn kev(&self) -> Result<V> {
        let saved = self.store.main.get("kev");
        let ids = saved.get("ids");
        if js::now() - saved.get("at").num() < 6.0 * 3_600_000.0 && !ids.is_empty() {
            return Ok(members(&ids));
        }
        let data = get_json(&self.fetch, KEV.into(), json_init(Init::get(), 20_000.0)).await?;
        let ids: V = items(&read(&data, "vulnerabilities")?, "(data.vulnerabilities || []).map")?.iter().map(|entry| read(entry, "cveID")).collect::<Result<Vec<V>>>()?.into();
        self.store.main.set("kev", obj! { "at": js::now(), "ids": &ids });
        Ok(members(&ids))
    }

    /// The lowest fixed version above the installed one, or null. Advisories list one fix per release branch.
    pub fn fixed_for(&self, advisory: &V, component: &V) -> V {
        let installed = component.get("version").text();
        let options = advisory.get("fixed").list().into_iter().filter(|fix| fixes_package(fix, component)).map(|fix| fix.get("version")).collect();
        let options = sort(options, &|a: &V, b: &V| compare_versions(&a.text(), &b.text()));
        options.into_iter().find(|version| compare_versions(&version.text(), &installed) > 0).unwrap_or_default().or(V::Null)
    }
}
fn members(ids: &V) -> V {
    V::from_entries(ids.list().iter().map(|id| (id.text(), V::Bool(true))))
}
pub fn key(component: &V) -> String {
    ["ecosystem", "name", "version", "manifest_path"].map(|name| component.get(name).text_or_nullish()).join("\0")
}
