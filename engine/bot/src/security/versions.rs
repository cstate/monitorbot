use super::{
    advisories::{DAY, each, get_json, sort},
    lockfiles::{items, read},
    store::SecurityStore,
    util::{compare_versions, is_prerelease},
};
use crate::{fetch::net, prelude::*};

/// Release lists come from deps.dev (npm, PyPI, Go, Cargo, RubyGems) and the Packagist API (Composer).
/// Each answer is cached for a day. A package with no source gets no update row.
pub struct Versions {
    store: Rc<SecurityStore>,
    fetch: Fetch,
}
impl Versions {
    pub fn new(store: Rc<SecurityStore>) -> Versions {
        Versions::with_fetch(store, net())
    }
    /// With another way to the network, for a check.
    #[doc(hidden)]
    pub fn with_fetch(store: Rc<SecurityStore>, fetch: Fetch) -> Versions {
        Versions { store, fetch }
    }

    /// `[{ version, published_at }]`, or null for a package with no source.
    async fn releases(&self, component: &V) -> Result<V> {
        let (ecosystem, name, cache) = (component.get("ecosystem").text(), component.get("name").text(), self.store.main.get("versions"));
        let key = format!("{ecosystem}\0{name}");
        let known = cache.get(&key);
        if known.truthy() && js::now() - known.get("at").num() < DAY {
            return Ok(known.get("releases"));
        }
        let ask = async |url: String| get_json(&self.fetch, url, Init::get().header("Accept", "application/json").timeout(20_000.0)).await;
        let system = match &*ecosystem {
            "Packagist" => "",
            "npm" => "npm",
            "PyPI" => "pypi",
            "Go" => "go",
            "crates.io" => "cargo",
            "RubyGems" => "rubygems",
            _ => return Ok(V::Null),
        };
        let releases = V::arr();
        if system.is_empty() {
            let data = ask(format!("https://repo.packagist.org/p2/{name}.json")).await?;
            for entry in items(&read(&data, "packages")?.get(&name), "(data.packages?.[component.name] || []).map")? {
                let version = read(&entry, "version")?.text();
                releases.push(obj! { "version": version.strip_prefix('v').unwrap_or(&version), "published_at": entry.get("time").or(V::Null) });
            }
        } else {
            let data = ask(format!("https://api.deps.dev/v3/systems/{system}/packages/{}", text::encode_component(&name))).await?;
            for entry in items(&read(&data, "versions")?, "(data.versions || []).map")? {
                releases.push(obj! { "version": read(&read(&entry, "versionKey")?, "version")?, "published_at": entry.get("publishedAt").or(V::Null) });
            }
        }
        cache.set(key, obj! { "at": js::now(), "releases": &releases });
        Ok(releases)
    }

    /// One row per direct component that is behind.
    /// `advisories_for(component)` gives the advisories that the caller knows: `[{ id, fixed_version }]`, those that affect the installed version.
    pub async fn updates(&self, components: &V, advisories_for: &dyn Fn(&V) -> V) -> Result<V> {
        let direct = components.filter(|component| component.get("direct").truthy()).list();
        let rows = each(direct, 6, async |component: V| match self.releases(&component).await {
            Ok(releases) => row(&component, &releases, advisories_for),
            Err(error) => {
                log_error!("Release list for {} failed: {}", component.get("name"), error.message);
                None
            }
        });
        let rows: V = rows.await.into_iter().flatten().collect();
        Ok(rows.sort_by(|a, b| b.get("removes").len().cmp(&a.get("removes").len()).then_with(|| text::locale_compare(a.get("package").s(), b.get("package").s()))))
    }
}
fn row(component: &V, releases: &V, advisories_for: &dyn Fn(&V) -> V) -> Option<V> {
    let version_of = |entry: &V| entry.get("version").text();
    let current = version_of(component);
    let newer = releases.list().into_iter().filter(|entry| !is_prerelease(&version_of(entry)) && compare_versions(&version_of(entry), &current) > 0).collect();
    let stable = sort(newer, &|a: &V, b: &V| compare_versions(&version_of(a), &version_of(b)));
    let major = |version: &str| version.strip_prefix('v').unwrap_or(version).split('.').next().unwrap_or_default().to_string();
    let (newest, in_range) = (stable.last()?, stable.iter().rfind(|entry| major(&version_of(entry)) == major(&current)));
    let removes: V = advisories_for(component).list().into_iter().filter(|entry| entry.get("fixed_version").truthy() && compare_versions(&version_of(newest), &entry.get("fixed_version").text()) >= 0).map(|entry| entry.get("id")).collect();
    let published = newest.get("published_at");
    Some(obj! {
        "repo_id": component.get("repo_id"), "package": component.get("name"), "ecosystem": component.get("ecosystem"), "current": component.get("version"),
        "newest_in_range": in_range.map(|entry| entry.get("version")).unwrap_or_default().or(V::Null), "newest": newest.get("version"), "removes": removes,
        "too_new": published.truthy() && js::now() - date::time_of(&published) < 7.0 * DAY, "direct": true
    })
}
