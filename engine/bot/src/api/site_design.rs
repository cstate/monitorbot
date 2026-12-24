use crate::{api::store::StateStore, prelude::*, utils::deployer::Deployer};

/// Hugo merges a configuration directory over the site's own config.yml, key by key.
/// So the design set here wins, and every key left out keeps the value in config.yml.
pub const SITE_DESIGN_PATH: &str = "config/_default/hugo.json";

enum Kind {
    Text(usize),
    Choice(&'static [&'static str]),
    Flag,
    Color,
    Address,
    Count(f64, f64),
    Locale,
    Links,
}
/// Top-level Hugo keys. Everything else is under params, as in the cState wiki.
const ROOT_FIELDS: [&str; 2] = ["title", "locale"];
const FIELDS: [(&str, Kind); 32] = [
    ("title", Kind::Text(200)),
    ("locale", Kind::Locale),
    ("description", Kind::Text(1000)),
    ("useLogo", Kind::Flag),
    ("logo", Kind::Address),
    ("favicon", Kind::Address),
    ("skin", Kind::Choice(&["modern", "classic"])),
    ("useLargeHeaderDesign", Kind::Flag),
    ("headerTextColor", Kind::Choice(&["white", "black"])),
    ("brand", Kind::Color),
    ("ok", Kind::Color),
    ("disrupted", Kind::Color),
    ("down", Kind::Color),
    ("notice", Kind::Color),
    ("alwaysKeepBrandColor", Kind::Flag),
    ("disableDarkMode", Kind::Flag),
    ("customTabs", Kind::Links),
    ("footerLinks", Kind::Links),
    ("dateFormat", Kind::Text(100)),
    ("shortDateFormat", Kind::Text(100)),
    ("useRelativeTime", Kind::Flag),
    ("skipSeconds", Kind::Flag),
    ("enableLastMod", Kind::Flag),
    ("enableUptimeHistogram", Kind::Flag),
    ("hideComponentUptimePercent", Kind::Flag),
    ("disableComplexCalculations", Kind::Flag),
    ("incidentPostsPerPage", Kind::Count(1.0, 100.0)),
    ("incidentHistoryFormat", Kind::Choice(&["yearly", "monthly"])),
    ("disableIncidentHistory", Kind::Flag),
    ("incidentMaxAgeYears", Kind::Count(1.0, 100.0)),
    ("homepageHistoryMode", Kind::Choice(&["combined", "separate"])),
    ("googleAnalytics", Kind::Text(100)),
];

/// A logo, a favicon or a link: an HTTP(S) address, or a path on the status page itself. Never a file upload.
fn clean_address(value: &V, name: &str) -> Result<V> {
    need!(value.is_str() && value.len() <= 2048 && !re!(r#"[\s<>"']"#).test(value.s()), format!("{name} must be an address without spaces."));
    if value.s().starts_with('/') {
        need!(!value.s().starts_with("//") && !value.s().split('/').any(|part| part == ".."), format!("{name} must stay on the status page."));
        return Ok(value.clone());
    }
    let url = url::Url::parse(value.s()).ok().filter(|url| matches!(url.scheme(), "http" | "https") && url.username().is_empty() && url.password().is_none_or(str::is_empty));
    url.map(|url| url.as_str().into()).ok_or_else(|| Error::api(400, format!("{name} must start with https:// or /.")))
}
fn clean(name: &str, kind: &Kind, value: &V) -> Result<V> {
    Ok(match kind {
        Kind::Text(max) => {
            need!(value.is_str() && value.len() <= *max && !re!(r"[\u0000-\u0008\u000b\u000c\u000e-\u001f]").test(value.s()), format!("{name} is text of up to {max} characters."));
            text::trim(value.s()).into()
        }
        Kind::Choice(values) => {
            need!(value.is_str() && values.contains(&value.s()), format!("{name} is one of: {}.", values.join(", ")));
            value.clone()
        }
        Kind::Flag => {
            need!(value.is_bool(), format!("{name} is true or false."));
            value.clone()
        }
        Kind::Color => {
            need!(value.is_str() && re!("^#(?:[0-9a-f]{3}|[0-9a-f]{6})$", "i").test(value.s()), format!("{name} is a colour such as #F36B32."));
            value.s().to_uppercase().into()
        }
        Kind::Count(min, max) => {
            need!(value.is_integer() && (*min..=*max).contains(&value.num()), format!("{name} is a whole number from {min} to {max}."));
            value.clone()
        }
        Kind::Locale => {
            need!(value.is_str() && re!("^[a-z]{2,3}(?:-[A-Za-z0-9]{2,8})*$").test(value.s()), format!("{name} is a language tag such as en or lt."));
            value.clone()
        }
        Kind::Address => clean_address(value, name)?,
        Kind::Links => {
            need!(value.is_arr() && value.len() <= 20, format!("{name} holds up to 20 links."));
            let links = V::arr();
            for (index, entry) in value.list().iter().enumerate() {
                let (label, name) = (entry.get("name"), format!("{name} {}", index + 1));
                need!(label.is_str() && !text::trim(label.s()).is_empty() && label.len() <= 80, format!("{name} needs a name of up to 80 characters."));
                links.push(obj! { "name": text::trim(label.s()), "link": clean_address(&entry.get("link"), &name)? });
            }
            links
        }
    })
}

/// Checks a design. A key that is missing, null or empty text is left out, so config.yml decides it.
pub fn normalize_site_design(input: &V) -> Result<V> {
    need!(input.is_obj(), "Expected a design object.");
    let unknown: Vec<_> = input.keys().into_iter().filter(|key| !FIELDS.iter().any(|(name, _)| *name == &**key)).collect();
    need!(unknown.is_empty(), format!("Unknown design settings: {}.", unknown.join(", ")));
    let design = V::obj();
    for (name, kind) in &FIELDS {
        let value = input.get(name);
        if value.is_nullish() || value.is_str() && text::trim(value.s()).is_empty() {
            continue;
        }
        design.set(name, clean(name, kind, &value)?);
    }
    Ok(design)
}
/// The Hugo configuration file for a design.
pub fn site_design_config(design: &V) -> V {
    let (root, params) = (V::obj(), V::obj());
    for (name, value) in design.entries() {
        (if ROOT_FIELDS.contains(&&*name) { &root } else { &params }).set(name, value);
    }
    root.set("params", params);
    root
}

pub struct SiteDesignService {
    store: Rc<StateStore>,
    deployer: Rc<Deployer>,
    dry_run: bool,
}
impl SiteDesignService {
    pub fn new(store: Rc<StateStore>, deployer: Rc<Deployer>, dry_run: bool) -> Rc<SiteDesignService> {
        Rc::new(SiteDesignService { store, deployer, dry_run })
    }
    pub fn get(&self) -> V {
        let saved = self.store.get("siteDesign");
        obj! { "design": saved.get("design").or_else(V::obj), "publishedAt": saved.get("publishedAt").or(V::Null), "filePath": SITE_DESIGN_PATH, "dryRun": self.dry_run }
    }
    /// Replaces the whole design and publishes it to the status page.
    pub async fn update(&self, input: &V) -> Result<V> {
        let design = normalize_site_design(input)?;
        self.store
            .exclusive(async {
                if !self.dry_run {
                    self.deployer.deploy(&(site_design_config(&design).json_pretty() + "\n"), SITE_DESIGN_PATH, false).await?;
                }
                let previous = self.store.get("siteDesign");
                let published = if self.dry_run { previous.get("publishedAt").or(V::Null) } else { now_iso().into() };
                self.store.set("siteDesign", obj! { "design": &design, "publishedAt": published });
                self.store.save().inspect_err(|_| self.store.set("siteDesign", previous))?;
                Ok(self.get())
            })
            .await
    }
}
