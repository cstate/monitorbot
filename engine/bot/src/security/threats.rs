//! Suppliers, and the security news that names something you use.
use std::{
    collections::{HashMap, HashSet},
    rc::Weak,
};

use crate::{
    prelude::*,
    security::{service::SecurityService, store::SecurityStore, surface_data},
};

const HOUR: f64 = 3_600_000.0;
const DAY: f64 = 86_400_000.0;
type Feed = (&'static str, &'static str, f64);
/// Feeds with short headlines: name, address, and the minutes between two reads. An item counts only when it names something you use.
const FEEDS: [Feed; 5] = [
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/", 5.0),
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews", 5.0),
    ("Security Affairs", "https://securityaffairs.com/feed", 5.0),
    ("SANS ISC", "https://isc.sans.edu/rssfeed_full.xml", 5.0),
    ("CISA", "https://www.cisa.gov/cybersecurity-advisories/all.xml", 15.0),
];
fn breach() -> &'static Re {
    re!(r"\b(breach(es|ed)?|hacked|data theft|stolen|steal|leak(s|ed)?|compromised?|intrusion|ransomware|unauthori[sz]ed access|supply[- ]chain attack)\b", "i")
}
fn exploited() -> &'static Re {
    re!(r"\b(exploit(s|ed|ing|ation)?|zero[- ]?days?|0[- ]?days?|in the wild|under attack|mass[- ]scanning|backdoor(s|ed)?|trojani[sz]ed|malicious (code|versions?|releases?|updates?))\b", "i")
}
/// The name is only a tool or a lure in these headlines.
fn lure() -> &'static Re {
    re!(r"\b(fake|phishing|impersonat\w*|lure[sd]?|abus(e|es|ed|ing)|spoof\w*|disguised|posing|typosquat\w*|webinar|how to|best practices|patch tuesday|guide)\b", "i")
}
fn package_words() -> &'static Re {
    re!(r"\b(npm|pypi|packagist|composer|crates?|rubygems|package|library|maintainer|supply[- ]chain)\b", "i")
}
/// Packages of a Linux system. A headline must also speak of Linux or packages, and names that are ordinary words do not count.
fn system_words() -> &'static Re {
    re!(r"\b(linux|debian|ubuntu|kali|fedora|red hat|distributions?|distros?|open[- ]source|packages?|librar(y|ies)|maintainers?|upstream|supply[- ]chain)\b", "i")
}
const ORDINARY: &str = "apport audit automat base bash blinker cairo constantly dash file flite highway incremental lame less linux mesa nettle newt norm opus parted patch pollinate rich screen shadow shine snappy snowball sphinx supervisor tiff time twisted wheel yarl";
fn slug(text: &str) -> String {
    text::cut(&re!("^-|-$", "g").swap(re!("[^a-z0-9]+", "g").swap(text.to_lowercase(), "-"), ""), 60).into()
}
/// `&#233;` as its character. The two halves of an emoji can stand as two numbers.
fn numbered(text: &str) -> String {
    let found = re!(r"&#(\d+);", "g").all(text);
    if found.is_empty() {
        return text.into();
    }
    let (mut units, mut from): (Vec<u16>, usize) = (Vec::new(), 0);
    for one in &found {
        units.extend(text[from..one.start].encode_utf16());
        let code = text::number(one.s(1)).min(1_114_111.0) as u32;
        match char::from_u32(code) {
            Some(c) => units.extend(c.encode_utf16(&mut [0; 2]).iter()),
            None => units.push(code as u16),
        }
        from = one.end;
    }
    units.extend(text[from..].encode_utf16());
    String::from_utf16_lossy(&units)
}
fn plain(value: &V) -> String {
    let text = re!(r"<!\[CDATA\[|\]\]>", "g").swap(value.get("#text").nullish(value).text_or_nullish(), "");
    let text = numbered(&re!("<[^>]+>", "g").swap(text, " "));
    let text = re!("&(amp|lt|gt|quot|apos|nbsp);", "g").replace(text, |found| {
        match found.s(1) {
            "amp" => "&",
            "lt" => "<",
            "gt" => ">",
            "quot" => "\"",
            "apos" => "'",
            _ => " ",
        }
        .into()
    });
    text::trim(&re!(r"\s+", "g").swap(text, " ")).into()
}

/// A headline that is ready to look for many names in it.
struct Headline<'a> {
    text: &'a str,
    /// Each character, the same without its case, and its place in bytes.
    chars: Vec<(char, char, usize)>,
}
/// The character that a regular expression with the flag i compares.
fn fold(c: char) -> char {
    let mut large = c.to_uppercase();
    match (large.next(), large.next()) {
        (Some(one), None) if c.len_utf16() == 1 && (c.is_ascii() || !one.is_ascii()) => one,
        _ => c,
    }
}
impl Headline<'_> {
    fn new(text: &str) -> Headline<'_> {
        Headline { text, chars: text.char_indices().map(|(at, c)| (c, fold(c), at)).collect() }
    }
}
/// A name as a whole word: `(?<![\w-])name(?![\w-])`. Short names in capitals keep their case.
/// It is no regular expression, because every headline is compared with the names of all packages.
struct Word {
    name: Vec<char>,
    exact: bool,
}
impl Word {
    fn new(name: &str) -> Word {
        let exact = re!("^[A-Z0-9]{2,4}$").test(name);
        Word { name: name.chars().map(|c| if exact { c } else { fold(c) }).collect(), exact }
    }
    /// The place of the first match, in bytes.
    fn find(&self, headline: &Headline) -> Option<usize> {
        let (chars, size) = (&headline.chars, self.name.len());
        let part = |at: usize| chars.get(at).is_some_and(|(c, ..)| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'));
        let same = |at: usize| self.name.iter().zip(&chars[at..]).all(|(name, (c, folded, _))| name == if self.exact { c } else { folded });
        (0..(chars.len() + 1).saturating_sub(size)).find(|at| same(*at) && (*at == 0 || !part(at - 1)) && !part(at + size)).map(|at| chars.get(at).map_or(headline.text.len(), |(.., place)| *place))
    }
}
/// Something you use, with the words that name it.
struct Used {
    kind: &'static str,
    /// A package of a Linux system.
    system: bool,
    name: V,
    /// Only for a supplier.
    id: V,
    /// Where you use it. Undefined for a supplier.
    places: V,
    words: Vec<Word>,
    /// For a supplier in the headline that was judged last: the breach is at this supplier.
    hit: Cell<Option<bool>>,
}
/// Names with the places where they are used, in the order of the first use.
#[derive(Default)]
struct Places {
    rows: Vec<(V, V)>,
    index: HashMap<String, usize>,
}
impl Places {
    fn add(&mut self, name: V, place: V) {
        let at = *self.index.entry(name.text()).or_insert_with(|| {
            self.rows.push((name, V::arr()));
            self.rows.len() - 1
        });
        let places = &self.rows[at].1;
        if !places.includes(&place) {
            places.push(place);
        }
    }
}
struct Verdict {
    matches: Vec<Rc<Used>>,
    breach: bool,
    exploited: bool,
}

/// A row of the table of suppliers: the pattern, the name, and the words for headlines or undefined.
type Known = Rc<Vec<(Re, V, V)>>;
/// `suppliers[kind]` of surface-data.js, with patterns that are ready.
fn known(kind: &'static str) -> Known {
    thread_local!(static KNOWN: RefCell<HashMap<&'static str, Known>> = RefCell::default());
    if let Some(table) = KNOWN.with_borrow(|known| known.get(kind).cloned()) {
        return table;
    }
    let table: Known = Rc::new(surface_data::suppliers().get(kind).list().iter().filter_map(|row| Some((Re::parse(row.idx(0).s(), "")?, row.idx(1), row.idx(2)))).collect());
    KNOWN.with_borrow_mut(|known| known.insert(kind, table.clone()));
    table
}

pub struct News {
    service: Weak<SecurityService>,
    store: Rc<SecurityStore>,
    reading: Flag,
}
impl News {
    pub fn new(service: &Weak<SecurityService>, store: Rc<SecurityStore>) -> Result<News> {
        Ok(News { service: service.clone(), store, reading: Flag::default() })
    }
    fn s(&self) -> Rc<SecurityService> {
        self.service.upgrade().expect("the service is there as long as its parts")
    }
    pub fn data(&self) -> V {
        self.store.main.get("suppliers")
    }
    pub fn items(&self) -> V {
        self.store.main.get("news")
    }

    // ---------- suppliers ----------
    pub fn list(&self) -> V {
        let (now, items) = (js::now(), self.items().list());
        let recent: Vec<&V> = items.iter().filter(|item| item.get("breach").truthy() && now - date::time_of(&item.get("at")) < 30.0 * DAY).collect();
        let rows: V = self.data().values().into_iter().map(|entry| {
            let news = recent.iter().filter(|item| names(item, &entry.get("name"))).count();
            obj! { ..&entry, "news": news }
        }).collect();
        obj! { "suppliers": rows.sort_by(|a, b| b.get("news").num().total_cmp(&a.get("news").num()).then_with(|| text::locale_compare(a.get("name").s(), b.get("name").s()))) }
    }
    pub fn create(&self, input: &V, principal: &V) -> Result<V> {
        let (s, name) = (self.s(), input.get("name"));
        s.assert_writable()?;
        need!(name.is_str() && text::len(text::trim(name.s())) >= 2 && name.len() <= 60, "Name the supplier, for example Stripe.");
        let trimmed = v(text::trim(name.s()));
        let words = if input.get("words").is_undefined() { arr![&trimmed] } else { input.get("words") };
        need!(words.is_arr() && !words.is_empty() && words.len() <= 10 && words.every(|word| word.is_str() && text::len(text::trim(word.s())) >= 2 && word.len() <= 60), "words lists 1 to 10 names that headlines use.");
        let id = slug(name.s());
        need!(!id.is_empty(), "Name the supplier, for example Stripe.");
        need!(self.data().len() < 300, "There are 300 suppliers already.");
        self.store.main.set("hidden_suppliers", self.store.main.get("hidden_suppliers").filter(|value| *value != id));
        self.data().set(&id, obj! { "id": &id, "name": &trimmed, "why": "Added by you", "words": words.map(|word| v(text::trim(word.s()))), "confirmed": true, "added_at": now_iso() });
        s.log("supplier added", &trimmed, principal, &V::Undefined);
        self.store.save()?;
        Ok(self.list().get("suppliers").find(|entry| entry.get("id") == id))
    }
    /// A removed supplier stays away, also when a DNS record names it again.
    pub fn remove(&self, id: &V, principal: &V) -> Result<V> {
        let (s, entry) = (self.s(), self.data().by(id));
        need!(entry.truthy(), "Supplier not found.", 404);
        self.data().delete(&id.text());
        self.store.main.get("hidden_suppliers").push(id);
        s.assets.drop(&v(format!("supplier:{id}")))?;
        s.log("supplier removed", &entry.get("name"), principal, &V::Undefined);
        self.store.save()?;
        Ok(obj! { "deleted": true })
    }
    fn found(&self, name: &V, words: &V, why: String) {
        let id = slug(name.s());
        if self.data().get(&id).falsy() && !self.store.main.get("hidden_suppliers").includes(&id) {
            self.data().set(&id, obj! { "id": &id, "name": name, "why": why, "words": words.or_else(|| arr![name]), "confirmed": false, "added_at": now_iso() });
        }
    }
    pub fn detect(&self) -> Result<()> {
        let look = |kind: &'static str, value: &V, why: &dyn Fn() -> String| {
            if let Some((_, name, words)) = known(kind).iter().find(|(pattern, ..)| pattern.test(value.text())) {
                self.found(name, words, why());
            }
        };
        for domain in self.store.main.get("domains").values() {
            let (records, name) = (domain.get("records"), domain.get("name"));
            for value in records.get("mx").list() {
                look("mx", &value, &|| format!("MX record of {name}"));
            }
            for value in records.get("ns").list() {
                look("ns", &value, &|| format!("Name server of {name}"));
            }
            for value in re!(r"\s+").split(records.get("spf").text_or_empty()) {
                if re!("^include:", "i").test(&value) {
                    look("spf", &v(value), &|| format!("SPF record of {name}"));
                }
            }
        }
        for host in self.store.hosts.all() {
            if host.get("cname").truthy() {
                look("cname", &host.get("cname"), &|| format!("DNS record {}", host.get("name")));
            }
        }
        for repo in self.store.main.get("repos").values() {
            if re!(r"github\.com[/:]").test(repo.get("url").text()) {
                self.found(&v("GitHub"), &V::Undefined, format!("Repository {}", repo.get("name")));
            }
            for component in self.store.repo(repo.get("id").s()).get("components").list() {
                if component.get("direct").truthy() {
                    look("packages", &component.get("name"), &|| format!("Package {} in {}", component.get("name"), repo.get("name")));
                }
            }
        }
        Ok(())
    }

    // ---------- news ----------
    /// Keys: `{ limit = 50 }`
    pub fn news(&self, input: &V) -> V {
        let limit = input.get("limit").num();
        let limit = if limit.is_nan() || limit == 0.0 { 50.0 } else { limit }.clamp(1.0, 200.0);
        obj! { "news": self.items().spread().sort_by(|a, b| text::locale_compare(b.get("at").s(), a.get("at").s())).slice(0, Some(limit as isize)) }
    }
    fn parse(source: &str, text: &str) -> Result<Vec<V>> {
        let document = xml::parse(text)?;
        let rows = document.dig("rss.channel.item").or_else(|| document.dig("feed.entry")).or_else(|| document.dig("RDF.item")).or_else(V::arr);
        let mut out = Vec::new();
        for row in if rows.is_arr() { rows.slice(0, Some(60)) } else { arr![rows] }.list() {
            let at = date::parse(&plain(&row.get("pubDate").or_else(|| row.get("published")).or_else(|| row.get("updated")).or_else(|| row.get("date"))));
            let link = row.get("link");
            // Atom can have several links. The one without `rel`, or with `alternate`, is the page.
            let link = if link.is_arr() { link.list().into_iter().find(|one| matches!(one.get("@_rel").s(), "" | "alternate")).unwrap_or_else(|| link.at(0)) } else { link };
            let link = if link.is_object() { link.get("@_href").text_or_empty() } else { plain(&link) };
            if at.is_finite() && re!("^https?://").test(&link) {
                let text = plain(&row.get("description").or_else(|| row.get("summary")).or_else(|| row.get("encoded")));
                out.push(obj! { "source": source, "title": text::cut(&plain(&row.get("title")), 240), "text": text::cut(&text, 600), "url": text::cut(&link, 500), "at": iso(at) });
            }
        }
        Ok(out)
    }
    /// What you use, with the words that name it.
    fn using(&self) -> Vec<Rc<Used>> {
        let mut list: Vec<Rc<Used>> = Vec::new();
        for entry in self.data().values() {
            let words = entry.get("words").list().iter().map(|word| Word::new(&word.text())).collect();
            list.push(Rc::new(Used { kind: "supplier", system: false, name: entry.get("name"), id: entry.get("id"), places: V::Undefined, words, hit: Cell::new(None) }));
        }
        let (mut software, mut packages) = (Places::default(), Places::default());
        for server in self.store.servers.all() {
            for item in server.get("software").list() {
                software.add(item.get("name"), v(format!("{} on {}", item.get("version"), server.get("name"))));
            }
        }
        for host in self.store.hosts.all() {
            if host.get("product").truthy() {
                software.add(host.get("product"), host.get("name"));
            }
        }
        for repo in self.store.main.get("repos").values() {
            for component in self.store.repo(repo.get("id").s()).get("components").list() {
                if component.get("direct").truthy() && component.get("name").len() >= 4 {
                    packages.add(component.get("name"), repo.get("name"));
                }
            }
        }
        let (mut system, shown) = (Places::default(), software.rows.iter().map(|(name, _)| name.text().to_lowercase()).collect::<HashSet<String>>());
        for server in self.store.servers.all() {
            for item in server.dig("report.packages").list() {
                let name = item.get("name");
                if name.len() >= 4 && !ORDINARY.split(' ').any(|word| name == word) && !shown.contains(&name.text().to_lowercase()) {
                    system.add(name, v(format!("{} on {}", item.get("version"), server.get("name"))));
                }
            }
        }
        for (kind, system, places) in [("software", false, software), ("software", true, system), ("package", false, packages)] {
            list.extend(places.rows.into_iter().map(|(name, places)| Rc::new(Used { kind, system, words: vec![Word::new(&name.text())], name, id: V::Undefined, places, hit: Cell::new(None) })));
        }
        list
    }
    fn judge(item: &V, using: &[Rc<Used>]) -> Verdict {
        let (title, text) = (item.get("title"), item.get("text"));
        let (title, headline) = (title.s(), Headline::new(title.s()));
        let (packaged, linux) = (package_words().test(format!("{title} {text}")), system_words().test(format!("{title} {text}")));
        let matches: Vec<Rc<Used>> = using.iter().filter(|entry| (entry.kind != "package" || packaged) && (!entry.system || linux) && entry.words.iter().any(|word| word.find(&headline).is_some())).cloned().collect();
        let lured = lure().test(title);
        // "Attackers use stolen credentials to access X" is not a breach at X. The name comes first, or right after the breach word.
        let at = breach().exec(title).map(|found| found.start);
        for one in matches.iter().filter(|one| one.kind == "supplier") {
            one.hit.set(Some(at.is_some_and(|at| {
                one.words.iter().filter_map(|word| word.find(&headline)).any(|place| place < at || re!(r"\b(at|of|hits?|hacks?|breach(es)?|breached|compromised?s?)\s+$", "i").test(&title[..place]))
            })));
        }
        Verdict { matches, breach: !lured && at.is_some(), exploited: !lured && exploited().test(title) }
    }
    pub async fn read(&self) -> Result<()> {
        self.read_feeds(&FEEDS).await
    }
    async fn read_feeds(&self, feeds: &[Feed]) -> Result<()> {
        if self.reading.get() {
            return Ok(());
        }
        let _reading = self.reading.hold();
        let (cache, fresh) = (self.store.main.get("feeds"), RefCell::new(Vec::new()));
        map_limit(feeds, 5, |(source, url, every)| {
            let (cache, fresh) = (&cache, &fresh);
            async move {
                let state = cache.or_set(&format!("news:{source}"), || obj! { "at": 0 });
                if js::now() - state.get("at").num() < every * 60000.0 - 5000.0 {
                    return Ok(());
                }
                state.set("at", js::now());
                if let Err(error) = News::read_feed(source, url, &state, fresh).await {
                    state.set("error", text::cut(&error.message, 160));
                }
                Ok(())
            }
        })
        .await?;
        self.take(fresh.into_inner())
    }
    async fn read_feed(source: &str, url: &str, state: &V, fresh: &RefCell<Vec<V>>) -> Result<()> {
        let mut init = Init::get().timeout(20000.0).header("User-Agent", "cState-MonitorBot").header("Accept", "application/rss+xml, application/xml, text/xml");
        for (header, key) in [("If-None-Match", "etag"), ("If-Modified-Since", "modified")] {
            if state.get(key).truthy() {
                init = init.header(header, state.get(key).text());
            }
        }
        let response = fetch(url, init).await?;
        if response.status == 304 {
            return Ok(());
        }
        if !response.ok() {
            throw!("answered {}", response.status);
        }
        let (etag, modified) = (V::from(response.headers.get("etag")), V::from(response.headers.get("last-modified")));
        // Only a feed that was read counts as read.
        let rows = News::parse(source, &response.text().await?)?;
        fresh.borrow_mut().extend(rows);
        state.set("etag", etag);
        state.set("modified", modified);
        state.set("error", V::Null);
        Ok(())
    }
    fn take(&self, rows: Vec<V>) -> Result<()> {
        let (using, mut seen, mut changed) = (self.using(), self.items().list().iter().map(|item| item.get("url").text()).collect::<HashSet<String>>(), false);
        for row in rows {
            let (url, at) = (row.get("url").text(), row.get("at"));
            if seen.contains(&url) || js::now() - date::time_of(&at) > 72.0 * HOUR {
                continue;
            }
            seen.insert(url.clone());
            let verdict = News::judge(&row, &using);
            if verdict.matches.is_empty() || !verdict.breach && !verdict.exploited {
                continue;
            }
            let sum = url.chars().fold(7i32, |sum, c| sum.wrapping_mul(31).wrapping_add(i32::from(c.encode_utf16(&mut [0; 2])[0])));
            let item = obj! {
                "id": format!("news-{}-{}", slug(row.get("source").s()), base36(sum.unsigned_abs())), "title": row.get("title"), "url": url, "source": row.get("source"), "at": at, "breach": verdict.breach, "exploited": verdict.exploited,
                "matches": verdict.matches.iter().map(|one| obj! {
                    "type": one.kind, "name": &one.name, ..one.hit.get().map(|hit| obj! { "hit": hit }), ..one.places.truthy().then(|| obj! { "where": one.places.slice(0, Some(5)) })
                }).collect::<V>()
            };
            self.items().push(&item);
            changed = true;
            self.react(&item, &verdict.matches)?;
        }
        if !changed {
            return Ok(());
        }
        let now = js::now();
        self.store.main.set("news", self.items().filter(|item| now - date::time_of(&item.get("at")) < 60.0 * DAY).slice(-500, None));
        self.store.save()
    }
    /// The alert tells what is known now: the next headline can change the finding before the alert is on its way.
    fn alert(&self, name: &V, finding: &V) {
        let (s, name, finding) = (self.s(), name.text(), finding.spread());
        spawn(async move {
            let _ = s.alert_asset(&name, &arr![&finding], &finding, false, true).await;
        });
    }
    fn react(&self, item: &V, matches: &[Rc<Used>]) -> Result<()> {
        let (s, title) = (self.s(), item.get("title"));
        for one in matches.iter().filter(|one| one.kind == "supplier") {
            if item.get("breach").falsy() || one.hit.get() != Some(true) {
                continue;
            }
            let (name, asset, at) = (&one.name, format!("supplier:{}", one.id), date::time_of(&item.get("at")));
            // One headline can be wrong. Two independent sources, or CISA, make it a signal.
            let reports = self.items().filter(|other| other.get("breach").truthy() && names(other, name) && (date::time_of(&other.get("at")) - at).abs() < 7.0 * DAY).list();
            let sources = reports.iter().map(|other| other.get("source")).collect::<V>().unique();
            let sure = sources.len() > 1 || sources.includes("CISA");
            let first = reports.iter().map(|other| other.get("at").text()).min().unwrap_or_default();
            let first = text::cut(&first, 10);
            let outcome = s.assets.reconcile(&obj! { "type": "supplier", "id": &one.id, "name": name, "kind": "supplier" }, &arr![], &arr![obj! {
                "rule": "breach", "key": text::cut(first, 7), "severity": "high", "verdict": if sure { "confirmed" } else { "plausible" }, "title": text::cut(&format!("{name} may have a breach: {title}"), 200),
                "detail": reports[reports.len().saturating_sub(5)..].iter().map(|other| format!("{}: {}\n{}", other.get("source"), other.get("title"), other.get("url"))).collect::<Vec<_>>().join("\n"),
                "fix": format!("Read the notice from {name}. Then change every key, token and password you share with it, and check that the old ones fail. Remove app access you do not need. Look at sign-ins and API calls since {first}.")
            }])?;
            let finding = s.assets.all(&v(&asset)).filter(|entry| entry.get("state") == "open").at(-1);
            if finding.falsy() {
                continue;
            }
            if !sure {
                if !outcome.get("opened").is_empty() {
                    self.alert(name, &finding);
                }
                continue;
            }
            finding.set("verdict", "confirmed");
            let response = s.responses.signal(&obj! {
                "kind": "supplier", "key": format!("{asset}:{}", finding.get("id")), "supplier": &one.id, "severity": "high", "title": format!("{name}: breach reported by {}", sources.join(" and ")),
                "detail": format!("{}\n\n{}", finding.get("detail"), finding.get("fix")), "finding_ids": arr![finding.get("id")]
            })?;
            if response.falsy() {
                self.alert(name, &finding);
            }
        }
        // Software and packages: the version decides, so look at once and do not wait for the next round.
        let used: Vec<&Rc<Used>> = matches.iter().filter(|one| one.kind != "supplier").collect();
        let (Some(first), true) = (used.first(), item.get("exploited").truthy()) else { return Ok(()) };
        self.store.main.get("watch").set("last_at", V::Null);
        let (title, repo) = (v(text::cut(&format!("In the news: {title}"), 180)), first.places.idx(0).or(&first.name));
        let (events, data) = (s.events.clone(), obj! { "severity": "info", "repo": &repo, "count": used.len(), "title": &title });
        spawn(async move {
            let _ = events.enqueue("security.finding", &data).await;
        });
        (s.notify)("security.finding", &obj! { "id": format!("news:{}", item.get("id")), "title": title, "severity": "info", "repo": repo }, &V::Undefined);
        Ok(())
    }
}
/// Whether a news item is about a breach at this supplier.
fn names(item: &V, supplier: &V) -> bool {
    item.get("matches").some(|one| one.get("type") == "supplier" && one.get("name") == *supplier && one.get("hit") != false)
}
/// `number.toString(36)`
fn base36(mut number: u32) -> String {
    let mut digits = Vec::new();
    loop {
        digits.push(char::from_digit(number % 36, 36).unwrap_or('0'));
        number /= 36;
        if number == 0 {
            return digits.iter().rev().collect();
        }
    }
}

/// XML as objects, with the results and the errors of fast-xml-parser 5 for `{ ignoreAttributes: false, removeNSPrefix: true, processEntities: false }`:
/// it reads damaged texts too, attributes are `@_name`, a text beside them is `#text`, and a text that looks like a number becomes one.
/// It works on UTF-16 units, because the library counts them.
pub mod xml {
    use crate::prelude::*;

    enum Part {
        Text(V),
        Tag(Tag),
    }
    struct Tag {
        name: String,
        /// Undefined when there are none.
        attributes: V,
        parts: Vec<Part>,
    }
    impl Tag {
        fn new(name: String, attributes: V) -> Tag {
            Tag { name, attributes, parts: Vec::new() }
        }
        /// Takes the text that was collected before the next tag.
        fn take_text(&mut self, text: &mut Vec<u16>) {
            let value = value(text::trim(&string(text)));
            if value != "" {
                self.parts.push(Part::Text(value));
            }
            text.clear();
        }
    }

    fn string(units: &[u16]) -> String {
        String::from_utf16_lossy(units)
    }
    fn is_space(c: char) -> bool {
        text::trim(c.encode_utf8(&mut [0; 4])).is_empty()
    }
    fn space_at(data: &[u16], at: usize) -> bool {
        data.get(at).is_some_and(|unit| char::from_u32(u32::from(*unit)).is_some_and(is_space))
    }
    fn is(data: &[u16], at: usize, c: u8) -> bool {
        data.get(at) == Some(&u16::from(c))
    }
    fn starts(data: &[u16], at: usize, text: &str) -> bool {
        text.bytes().enumerate().all(|(next, c)| is(data, at + next, c))
    }
    /// The place of the last unit of `text`, from `from` on.
    fn find(data: &[u16], text: &str, from: usize, message: &str) -> Result<usize> {
        (from..data.len()).find(|at| starts(data, *at, text)).map(|at| at + text.len() - 1).ok_or_else(|| Error::new(message))
    }
    /// `data.substring(from, to)`, which changes the two ends when they are the wrong way round.
    fn substring(data: &[u16], from: usize, to: usize) -> String {
        let (from, to) = (from.min(data.len()), to.min(data.len()));
        string(&data[from.min(to)..from.max(to)])
    }

    /// The names that could change an object of JavaScript.
    fn safe(name: String) -> Result<String> {
        match name.as_str() {
            "__proto__" | "constructor" | "prototype" => throw!("[SECURITY] Invalid name: \"{name}\" is a reserved JavaScript keyword that could cause prototype pollution"),
            "hasOwnProperty" | "toString" | "valueOf" | "__defineGetter__" | "__defineSetter__" | "__lookupGetter__" | "__lookupSetter__" => Ok(format!("__{name}")),
            _ => Ok(name),
        }
    }
    fn local(name: &str) -> &str {
        name.split_once(':').map_or(name, |(_, local)| local)
    }
    fn attributes(text: &str) -> V {
        let out = V::obj();
        for found in re!(r#"([^\s=]+)\s*(=\s*(?:"([^"]*)"|'([^']*)'))?"#, "g").all(text) {
            let Some(value) = found.get(3).or(found.get(4)) else { continue };
            let parts: Vec<&str> = found.s(1).split(':').collect();
            let name = match parts[..] {
                ["xmlns", ..] => continue,
                [space, name] => format!("{}{name}", if space.starts_with('/') { "/" } else { "" }),
                _ => found.s(1).into(),
            };
            if !name.is_empty() {
                out.set(format!("@_{name}"), text::trim(value));
            }
        }
        if out.is_empty() { V::Undefined } else { out }
    }

    /// What stands between `<` and its end, and the place of the end. An end inside quotes does not count.
    fn inside(data: &[u16], from: usize, end: &str) -> Option<(String, usize)> {
        let (mut out, mut at) = (Vec::new(), from);
        while at < data.len() {
            if is(data, at, b'"') || is(data, at, b'\'') {
                let close = (at + 1..data.len()).find(|next| data[*next] == data[at])?;
                out.extend_from_slice(&data[at..=close]);
                at = close + 1;
                continue;
            }
            if starts(data, at, end) {
                return Some((string(&out), at));
            }
            out.push(if is(data, at, b'\t') { u16::from(b' ') } else { data[at] });
            at += 1;
        }
        None
    }
    struct Open {
        name: String,
        /// The text after the name, or all of it when there is only a name.
        rest: String,
        end: usize,
        attributes: bool,
    }
    fn open(data: &[u16], at: usize, namespaces: bool, end: &str) -> Option<Open> {
        let (all, end) = inside(data, at + 1, end)?;
        let (mut name, rest) = match all.find(is_space) {
            Some(space) => (&all[..space], text::trim_start(&all[space..])),
            None => (all.as_str(), all.as_str()),
        };
        let mut attributes = true;
        if namespaces && name.contains(':') {
            name = local(name);
            attributes = name != local(&all);
        }
        Some(Open { name: name.into(), rest: rest.into(), end, attributes })
    }

    pub fn parse(text: &str) -> Result<V> {
        let data: Vec<u16> = text.replace("\r\n", "\n").replace('\r', "\n").encode_utf16().collect();
        // The open tags. The first one is the document, and it is never closed.
        let (mut root, mut above): (Tag, Vec<Tag>) = (Tag::new("!xml".into(), V::Undefined), Vec::new());
        let (mut text, mut doctype, mut at): (Vec<u16>, bool, usize) = (Vec::new(), false, 0);
        while at < data.len() {
            if !is(&data, at, b'<') {
                text.push(data[at]);
                at += 1;
                continue;
            }
            if is(&data, at + 1, b'/') {
                let end = find(&data, ">", at, "Closing Tag is not closed.")?;
                safe(local(text::trim(&substring(&data, at + 2, end))).into())?;
                root.take_text(&mut text);
                // A closing tag closes the tag that is open, also when it has another name.
                if let Some(parent) = above.pop() {
                    let done = std::mem::replace(&mut root, parent);
                    root.parts.push(Part::Tag(done));
                }
                at = end;
            } else if is(&data, at + 1, b'?') {
                let tag = open(&data, at, false, "?>").ok_or_else(|| Error::new("Pi Tag is not closed."))?;
                root.take_text(&mut text);
                let found = if tag.name == tag.rest { V::Undefined } else { attributes(&tag.rest) };
                root.parts.push(Part::Tag(Tag { parts: vec![Part::Text(v(""))], ..Tag::new(tag.name, found) }));
                at = tag.end + 1;
            } else if starts(&data, at + 1, "!--") {
                at = find(&data, "-->", at + 4, "Comment is not closed.")?;
            } else if starts(&data, at + 1, "!D") {
                if std::mem::replace(&mut doctype, true) {
                    throw!("Multiple DOCTYPE declarations found.");
                }
                at = doctype_end(&data, at)?;
            } else if starts(&data, at + 1, "![") {
                let end = find(&data, "]]>", at, "CDATA is not closed.")? - 2;
                root.take_text(&mut text);
                root.parts.push(Part::Text(value(&substring(&data, at + 9, end))));
                at = end + 2;
            } else {
                let Some(tag) = open(&data, at, true, ">") else {
                    throw!("readTagExp returned undefined at position {at}. Context: \"{}\"", substring(&data, at.saturating_sub(50), at + 50));
                };
                let (mut name, mut rest, mut has) = (safe(tag.name)?, tag.rest, tag.attributes);
                if name == "#text" {
                    throw!("Invalid tag name: {name}");
                }
                if root.name != "!xml" {
                    root.take_text(&mut text);
                }
                let single = rest.ends_with('/');
                if single {
                    if name.ends_with('/') {
                        name.pop();
                        rest = name.clone();
                    } else {
                        rest.pop();
                    }
                    has = name != rest;
                }
                let found = if has && name != rest { attributes(&rest) } else { V::Undefined };
                if single {
                    root.parts.push(Part::Tag(Tag::new(safe(name)?, found)));
                } else {
                    if above.len() > 100 {
                        throw!("Maximum nested tags exceeded");
                    }
                    let parent = std::mem::replace(&mut root, Tag::new(name, found));
                    above.push(parent);
                }
                text.clear();
                at = tag.end;
            }
            at += 1;
        }
        while let Some(parent) = above.pop() {
            let done = std::mem::replace(&mut root, parent);
            root.parts.push(Part::Tag(done));
        }
        Ok(object(root.parts))
    }
    fn object(parts: Vec<Part>) -> V {
        let (out, mut text) = (V::obj(), V::Undefined);
        let mut add = |value: V| text = if text.is_undefined() { value } else { v(format!("{text}{value}")) };
        for part in parts {
            let tag = match part {
                Part::Text(value) => {
                    add(value);
                    continue;
                }
                // `<#text/>` has the name of a text.
                Part::Tag(tag) if tag.name == "#text" => {
                    add(V::arr());
                    continue;
                }
                Part::Tag(tag) if tag.name == ":@" => continue,
                Part::Tag(tag) => tag,
            };
            let mut value = object(tag.parts);
            if tag.attributes.is_obj() {
                value.assign(&tag.attributes);
            } else if value.is_empty() {
                value = v("");
            } else if value.len() == 1 && value.has("#text") {
                value = value.get("#text");
            }
            let known = out.get(&tag.name);
            if known.is_undefined() {
                out.set(&tag.name, value);
            } else if known.is_arr() {
                known.push(value);
            } else {
                out.set(&tag.name, arr![known, value]);
            }
        }
        if !text.is_undefined() && text != "" {
            out.set("#text", text);
        }
        out
    }

    /// A text as true, false, a number, or the text itself.
    fn value(text: &str) -> V {
        let trimmed = text::trim(text);
        match trimmed {
            "" => return v(text),
            "true" => return v(true),
            "false" => return v(false),
            "0" => return v(0),
            _ => {}
        }
        if let Some(found) = re!("^([-+])?0x([a-fA-F0-9]+)$").exec(trimmed) {
            let number = hexadecimal(found.s(2));
            return v(if found.s(1) == "-" { -number } else { number });
        }
        let number = text::number(trimmed);
        if !number.is_finite() {
            return v(text);
        }
        if trimmed.contains(['e', 'E']) {
            let Some(found) = re!(r"^([-+])?(0*)(\d*(\.\d*)?[eE][-\+]?\d+)$").exec(trimmed) else { return v(text) };
            // 00e5 stays a text, and 0e5 is a number.
            return if found.s(2).len() > 1 && found.s(3).starts_with(['e', 'E']) { v(text) } else { v(number) };
        }
        let Some(found) = re!(r"^([-+])?(0*)([0-9]*(\.[0-9]*)?)$").exec(trimmed) else { return v(text) };
        let (sign, zeros, shown) = (found.s(1), found.s(2), js::json::number(number));
        if number == 0.0 || shown.contains('e') {
            return v(number);
        }
        // Only a number that gives the same text again counts, so a long one keeps all of its digits.
        let mut digits = found.s(3).to_string();
        if digits.contains('.') {
            digits.truncate(digits.trim_end_matches('0').len());
            if digits == "." {
                digits = "0".into();
            } else if digits.starts_with('.') {
                digits.insert(0, '0');
            } else if digits.ends_with('.') {
                digits.pop();
            }
        }
        let same = if trimmed.contains('.') || !zeros.is_empty() { shown == digits || shown == format!("{sign}{digits}") } else { trimmed == shown || trimmed == format!("{sign}{shown}") };
        if same { v(number) } else { v(text) }
    }
    /// `parseInt(digits, 16)`, also for more digits than a number can hold.
    fn hexadecimal(digits: &str) -> f64 {
        let digits = digits.trim_start_matches('0');
        let (head, tail) = digits.split_at(digits.len().min(30));
        let head = u128::from_str_radix(head, 16).unwrap_or(0) << 4 | u128::from(tail.bytes().any(|digit| digit != b'0'));
        head as f64 * 2f64.powi(4 * (tail.len() as i32).min(300) - 4)
    }

    // ---------- <!DOCTYPE …> ----------
    fn skip_space(data: &[u16], mut at: usize) -> usize {
        while space_at(data, at) {
            at += 1;
        }
        at
    }
    /// A name that ends at a space (or at a quote), and the place after it.
    fn word(data: &[u16], from: usize, quotes: bool) -> (String, usize) {
        let mut at = from;
        while at < data.len() && !space_at(data, at) && !(quotes && (is(data, at, b'"') || is(data, at, b'\''))) {
            at += 1;
        }
        (string(&data[from.min(at)..at]), at)
    }
    fn is_name(name: &str) -> bool {
        let first = |c: char| matches!(c, 'A'..='Z' | 'a'..='z' | '_' | '\u{C0}'..='\u{D6}' | '\u{D8}'..='\u{F6}' | '\u{F8}'..='\u{2FF}' | '\u{370}'..='\u{37D}' | '\u{37F}'..='\u{486}' | '\u{488}'..='\u{1FFF}' | '\u{200C}'..='\u{200D}' | '\u{2070}'..='\u{218F}' | '\u{2C00}'..='\u{2FEF}' | '\u{3001}'..='\u{D7FF}' | '\u{F900}'..='\u{FDCF}' | '\u{FDF0}'..='\u{FFFD}');
        let next = |c: char| first(c) || matches!(c, '-' | '.' | '0'..='9' | '\u{B7}' | '\u{300}'..='\u{36F}' | '\u{203F}'..='\u{2040}');
        let parts: Vec<&str> = name.split(':').collect();
        parts.len() <= 2 && parts.iter().all(|part| part.starts_with(first) && part.chars().all(next))
    }
    fn need_name(name: &str) -> Result<()> {
        if is_name(name) { Ok(()) } else { throw!("Invalid entity name {name}") }
    }
    fn shown(data: &[u16], at: usize) -> String {
        data.get(at).map_or("undefined".into(), |unit| string(&[*unit]))
    }
    /// The text in quotes, and the place after it.
    fn quoted(data: &[u16], at: usize, kind: &str) -> Result<(String, usize)> {
        if !is(data, at, b'"') && !is(data, at, b'\'') {
            throw!("Expected quoted string, found \"{}\"", shown(data, at));
        }
        match (at + 1..data.len()).find(|next| data[*next] == data[at]) {
            Some(end) => Ok((string(&data[at + 1..end]), end + 1)),
            None => throw!("Unterminated {kind} value"),
        }
    }
    fn entity(data: &[u16], at: usize) -> Result<usize> {
        let (name, at) = word(data, skip_space(data, at), true);
        need_name(&name)?;
        let at = skip_space(data, at);
        if substring(data, at, at + 6).to_uppercase() == "SYSTEM" {
            throw!("External entities are not supported");
        }
        if is(data, at, b'%') {
            throw!("Parameter entities are not supported");
        }
        Ok(quoted(data, at, "entity")?.1 - 1)
    }
    fn element(data: &[u16], at: usize) -> Result<usize> {
        let (name, at) = word(data, skip_space(data, at), false);
        if !is_name(&name) {
            throw!("Invalid element name: \"{name}\"");
        }
        let at = skip_space(data, at);
        if starts(data, at, "EMPTY") {
            Ok(at + 4)
        } else if starts(data, at, "ANY") {
            Ok(at + 2)
        } else if is(data, at, b'(') {
            find(data, ")", at + 1, "Unterminated content model")
        } else {
            throw!("Invalid Element Expression, found \"{}\"", shown(data, at))
        }
    }
    fn notation(data: &[u16], at: usize) -> Result<usize> {
        let (name, at) = word(data, skip_space(data, at), false);
        need_name(&name)?;
        let at = skip_space(data, at);
        let kind = substring(data, at, at + 6).to_uppercase();
        if kind != "SYSTEM" && kind != "PUBLIC" {
            throw!("Expected SYSTEM or PUBLIC, found \"{kind}\"");
        }
        let mut at = skip_space(data, at + 6);
        if kind == "PUBLIC" {
            at = skip_space(data, quoted(data, at, "publicIdentifier")?.1);
            if is(data, at, b'"') || is(data, at, b'\'') {
                at = quoted(data, at, "systemIdentifier")?.1;
            }
        } else {
            let (address, end) = quoted(data, at, "systemIdentifier")?;
            if address.is_empty() {
                throw!("Missing mandatory system identifier for SYSTEM notation");
            }
            at = end;
        }
        Ok(at - 1)
    }
    /// The place of the last `>` of the declaration. Its entities are read only for the errors in them, because no entity is replaced.
    fn doctype_end(data: &[u16], from: usize) -> Result<usize> {
        if !starts(data, from + 3, "OCTYPE") {
            throw!("Invalid Tag instead of DOCTYPE");
        }
        let (mut at, mut depth, mut body, mut comment, mut quote) = (from + 9, 1, false, false, None);
        while at < data.len() {
            let unit = data[at];
            if quote.is_some() {
                if quote == Some(unit) {
                    quote = None;
                }
            } else if !body && !comment && (is(data, at, b'"') || is(data, at, b'\'')) {
                quote = Some(unit);
            } else if is(data, at, b'<') && !comment {
                if body && starts(data, at + 1, "!ENTITY") {
                    at = entity(data, at + 8)?;
                } else if body && starts(data, at + 1, "!ELEMENT") {
                    at = element(data, at + 9)?;
                } else if body && starts(data, at + 1, "!ATTLIST") {
                    at += 8;
                } else if body && starts(data, at + 1, "!NOTATION") {
                    at = notation(data, at + 10)?;
                } else if starts(data, at + 1, "!--") {
                    comment = true;
                } else {
                    throw!("Invalid DOCTYPE");
                }
                depth += 1;
            } else if is(data, at, b'>') {
                if !comment {
                    depth -= 1;
                } else if is(data, at - 1, b'-') && is(data, at - 2, b'-') {
                    comment = false;
                    depth -= 1;
                }
                if depth == 0 {
                    return Ok(at);
                }
            } else if is(data, at, b'[') {
                body = true;
            }
            at += 1;
        }
        throw!("Unclosed DOCTYPE")
    }
}
