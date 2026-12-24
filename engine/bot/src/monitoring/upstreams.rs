//! The state of services that this one depends on: sent by a person, or read from their status pages and feeds.
use url::Url;

use crate::{
    api::store::StateStore,
    imports::providers::parse_json,
    integrations::providers::{field, to_iso},
    prelude::*,
    utils::deployer::Deployer,
};

const STATUSES: [&str; 5] = ["ok", "notice", "disrupted", "down", "unknown"];

fn known(status: &V) -> bool {
    status.as_str().is_some_and(|status| STATUSES.contains(&status))
}
fn parse_url(address: &V) -> Result<Url> {
    Url::parse(&address.text()).map_err(|_| Error::named("TypeError", "Invalid URL").code("ERR_INVALID_URL"))
}
fn has_login(url: &Url) -> bool {
    !url.username().is_empty() || url.password().is_some_and(|password| !password.is_empty())
}
fn array(value: V) -> Vec<V> {
    if value.is_arr() || value.falsy() { value.list() } else { vec![value] }
}
fn normalize_upstream(input: &V) -> Result<V> {
    let get = |key: &str| input.get(key);
    let name = get("name");
    need!(
        input.truthy() && re!(r"^[a-z0-9][a-z0-9-]{0,79}$").test(get("id").text()) && !text::trim(name.s()).is_empty() && name.len() <= 200,
        "Upstream needs an id and name."
    );
    let url = parse_url(&get("url"))?;
    need!(matches!(url.scheme(), "https" | "http") && !has_login(&url), "Upstream link needs a public HTTP(S) URL without credentials.");
    let observed = date::parse(&get("observedAt").text());
    need!(observed.is_finite(), "Upstream needs an observation timestamp.");
    need!(known(&get("status")), "Unknown upstream status.");
    let age = get("maxAgeSeconds").nullish(900);
    need!(age.is_finite() && age.num() >= 60.0, "Upstream freshness must be at least 60 seconds.");
    let title = get("title");
    Ok(obj! {
        "id": get("id"), "name": text::trim(name.s()), "url": url.as_str(), "source": text::cut(&get("source").or("manual").text(), 100), "status": get("status"),
        "observedAt": to_iso(observed)?, "maxAgeSeconds": age, "public": get("public") == true, ..title.is_str().then(|| obj! { "title": text::cut(title.s(), 300) })
    })
}
/// The first of a list that satisfies `fits`. A null in front of it is an error, as on Node.
fn find(list: &V, key: &str, fits: impl Fn(&V) -> bool) -> Result<V> {
    for one in list.list() {
        field(&one, key)?;
        if fits(&one) {
            return Ok(one);
        }
    }
    Ok(V::Undefined)
}
pub(crate) fn parse_upstream(source: &V, body: &str) -> Result<V> {
    let get = |key: &str| source.get(key);
    let base = obj! {
        "id": get("id"), "name": get("name"), "url": get("publicURL").or(get("url")), "source": get("label").or(get("kind")),
        "maxAgeSeconds": get("maxAgeSeconds"), "public": get("public") == true, "observedAt": now_iso()
    };
    let kind = get("kind");
    if kind == "cstate" {
        let data = parse_json(body)?;
        need!(field(&data, "apiVersion")?.truthy() && data.get("systems").is_arr(), "Expected public cState JSON.");
        let chosen = get("component").truthy();
        let selected = if chosen { find(&data.get("systems"), "name", |one| one.get("name") == get("component"))? } else { V::Null };
        need!(!chosen || selected.truthy(), "Upstream cState component not found.");
        base.set("status", selected.get("status").or(data.get("summaryStatus")));
        return normalize_upstream(&base);
    }
    if kind == "statuspage" {
        if get("whole").truthy() {
            let word = parse_json(body)?.dig("status.indicator");
            let status = match word.s() { "none" => "ok", "minor" => "disrupted", "major" | "critical" => "down", "maintenance" => "notice", _ => "unknown" };
            base.set("status", status);
            return normalize_upstream(&base);
        }
        let components = field(&parse_json(body)?, "components")?;
        if !components.is_nullish() && !components.is_arr() {
            return Err(Error::named("TypeError", "data.components?.find is not a function"));
        }
        let component = find(&components, "id", |one| get("componentId").truthy() && one.get("id") == get("componentId") || get("component").truthy() && one.get("name") == get("component"))?;
        need!(component.truthy(), "Choose a Statuspage component.");
        let status = match component.get("status").s() {
            "operational" => "ok",
            "degraded_performance" | "partial_outage" => "disrupted",
            "major_outage" => "down",
            "under_maintenance" => "notice",
            _ => "unknown",
        };
        base.set("status", status);
        return normalize_upstream(&base);
    }
    need!(matches!(kind.s(), "rss" | "atom"), "Use cstate, statuspage, rss or atom.");
    need!(xml::valid(body), "Invalid upstream XML.");
    let (document, rss) = (xml::parse(body)?, kind == "rss");
    let feed = if rss { document.dig("rss.channel") } else { document.get("feed") };
    need!(feed.truthy(), "Wrong upstream feed format.");
    let item = newest(array(feed.get(if rss { "item" } else { "entry" })));
    let mut status = "unknown".into();
    for category in array(item.get("category")) {
        let name = if category.is_object() { category.get("@_term").or(category.get("#text")) } else { category };
        let meaning = get("statusMap").by(&name);
        if known(&meaning) {
            status = meaning;
            break;
        }
    }
    base.set("status", status);
    base.set("title", if item.get("title").is_str() { item.get("title") } else { V::Undefined });
    let at = item.get("updated").or(item.get("pubDate")).or(item.get("published")).or(feed.get("updated")).or(feed.get("lastBuildDate"));
    if at.truthy() {
        base.set("observedAt", to_iso(date::parse(&at.text()))?);
    }
    normalize_upstream(&base)
}
pub(crate) async fn read_source(source: &V) -> Result<String> {
    let url = parse_url(&source.get("url"))?;
    need!(url.scheme() == "https" || url.scheme() == "http" && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")), "Use HTTPS upstreams or a loopback fixture.");
    need!(!has_login(&url), "Do not use account credentials in upstream URLs.");
    let accept = if matches!(source.get("kind").s(), "rss" | "atom") { "application/xml" } else { "application/json" };
    let response = fetch(url.as_str(), Init::get().header("Accept", accept).redirect(Redirect::Error).timeout(10_000.0)).await?;
    need!(response.ok(), "Upstream request failed.", 502);
    let text = response.text().await?;
    need!(text.len() <= 1024 * 1024, "Upstream response exceeds 1 MiB.", 502);
    Ok(text.to_string())
}
/// The item with the last date. An item without one counts as the year 2000, and an unreadable date equals every other date.
fn newest(items: Vec<V>) -> V {
    let time = |item: &V| date::parse(&item.get("updated").or(item.get("pubDate")).or(item.get("published")).or("2000-01-01T00:00:00").text());
    sort_by_time(items, time, |a, b| b - a < 0.0).into_iter().next().unwrap_or_default()
}
/// `items.sort((a, b) => time(a) - time(b))`, where `before(a, b)` tells if that is less than zero.
pub(crate) fn sort_by_time(items: Vec<V>, time: impl Fn(&V) -> f64, before: impl Fn(f64, f64) -> bool) -> Vec<V> {
    let mut items: Vec<(f64, V)> = items.into_iter().map(|item| (time(&item), item)).collect();
    if items.len() >= 64 {
        items.sort_by(|a, b| a.0.is_nan().cmp(&b.0.is_nan()).then_with(|| before(b.0, a.0).cmp(&before(a.0, b.0))));
    } else if items.len() > 1 {
        // The steps of `Array.sort` on Node: with unreadable dates the result depends on them.
        let falling = before(items[1].0, items[0].0);
        let run = 1 + (1..items.len()).take_while(|at| before(items[*at].0, items[at - 1].0) == falling).count();
        if falling {
            items[..run].reverse();
        }
        for at in run..items.len() {
            let (mut left, mut right) = (0, at);
            while left < right {
                let middle = (left + right) / 2;
                if before(items[at].0, items[middle].0) { right = middle } else { left = middle + 1 }
            }
            items[left..=at].rotate_right(1);
        }
    }
    items.into_iter().map(|(_, item)| item).collect()
}

pub struct Upstreams {
    pub sources: V,
    pub running: Flag,
    pub stopping: Flag,
    store: Rc<StateStore>,
    deployer: Rc<Deployer>,
    dry_run: bool,
    poll_seconds: f64,
    auto_publish: bool,
    next_at: Cell<f64>,
}
impl Upstreams {
    pub fn new(store: Rc<StateStore>, deployer: Rc<Deployer>, dry_run: bool, sources: V, poll_seconds: f64, auto_publish: bool) -> Result<Rc<Upstreams>> {
        store.data().or_set("upstreams", V::obj);
        let few = sources.is_arr() && sources.len() <= 100;
        let ids = if few { sources.list().iter().map(|source| field(source, "id")).collect::<Result<V>>()? } else { V::arr() };
        need!(few && ids.unique().len() == sources.len(), "Upstream sources need unique ids.");
        need!(poll_seconds == 0.0 || poll_seconds.is_finite() && poll_seconds >= 60.0, "Upstream polling is disabled or at least 60 seconds.");
        Ok(Rc::new(Upstreams { sources, running: Flag::default(), stopping: Flag::default(), store, deployer, dry_run, poll_seconds, auto_publish, next_at: Cell::new(0.0) }))
    }
    pub fn list(&self) -> V {
        self.store.get("upstreams").values().into()
    }
    fn document(&self) -> V {
        obj! { "schemaVersion": 1, "components": self.list().filter(|one| one.get("public").truthy()).map(|one| {
            // Our own check next to the word of the vendor, while the outage lasts.
            let open = self.store.get("vendorOutages").or_else(V::arr).find(|outage| outage.get("vendor") == one.get("id") && outage.get("endedAt").falsy());
            let made = one.spread();
            for key in ["seenAt", "postedAt"].iter().filter(|key| open.get(key).truthy()) {
                made.set(*key, open.get(key));
            }
            made
        }) }
    }
    pub async fn ingest(&self, input: &V) -> Result<V> {
        let values = field(input, "components")?.or_else(|| arr![input]);
        need!(values.is_arr() && values.len() <= 100, "Import up to 100 upstream components.");
        let normalized = values.list().iter().map(normalize_upstream).collect::<Result<V>>()?;
        self.store
            .exclusive(async {
                let previous = self.store.get("upstreams");
                let next = previous.spread();
                normalized.list().iter().for_each(|one| next.set(one.get("id").text(), one));
                need!(next.len() <= 100, "Upstream capacity reached.");
                self.store.set("upstreams", next);
                self.store.save().inspect_err(|_| self.store.set("upstreams", previous))?;
                Ok(obj! { "components": &normalized })
            })
            .await
    }
    pub async fn collect(&self, id: &V) -> Result<V> {
        let selected = if id.truthy() { self.sources.filter(|source| source.get("id") == *id) } else { self.sources.clone() };
        need!(!selected.is_empty(), "Upstream source not found.", 404);
        let components = V::arr();
        for source in selected.list() {
            components.push(parse_upstream(&source, &read_source(&source).await?)?);
        }
        self.ingest(&obj! { "components": components }).await
    }
    pub async fn publish(&self) -> Result<V> {
        let document = self.document();
        if !self.dry_run {
            self.deployer.deploy(&(document.json_pretty() + "\n"), "data/monitorbot/upstreams.json", false).await?;
        }
        Ok(obj! { "document": document, "dryRun": self.dry_run })
    }
    pub async fn tick(&self) -> Result<()> {
        if self.running.get() || self.poll_seconds == 0.0 || js::now() < self.next_at.get() {
            return Ok(());
        }
        let _running = self.running.hold();
        let _next = OnDrop(|| self.next_at.set(js::now() + self.poll_seconds * 1000.0));
        self.collect(&V::Undefined).await?;
        if self.auto_publish {
            self.publish().await?;
        }
        Ok(())
    }
}

/// XML with the results of the package fast-xml-parser: attributes as `@_name`, no namespaces, entities as they are written, and
/// texts that look like a number or a boolean as one. A stricter reader would refuse feeds that work today.
mod xml {
    use std::collections::HashSet;

    use crate::prelude::*;

    fn blank(byte: u8) -> bool {
        matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
    }
    /// `\s` of JavaScript.
    fn is_space(letter: char) -> bool {
        letter == '\u{feff}' || letter.is_whitespace() && letter != '\u{85}'
    }
    fn starts_name(letter: char) -> bool {
        matches!(letter, ':' | '_' | 'A'..='Z' | 'a'..='z' | '\u{c0}'..='\u{d6}' | '\u{d8}'..='\u{f6}' | '\u{f8}'..='\u{2ff}' | '\u{370}'..='\u{37d}' | '\u{37f}'..='\u{1fff}'
            | '\u{200c}'..='\u{200d}' | '\u{2070}'..='\u{218f}' | '\u{2c00}'..='\u{2fef}' | '\u{3001}'..='\u{d7ff}' | '\u{f900}'..='\u{fdcf}' | '\u{fdf0}'..='\u{fffd}')
    }
    fn is_name(name: &str) -> bool {
        name.starts_with(starts_name) && name.chars().all(|letter| starts_name(letter) || matches!(letter, '-' | '.' | '0'..='9' | '\u{b7}' | '\u{300}'..='\u{36f}' | '\u{203f}'..='\u{2040}'))
    }

    /// The document as UTF-16. An answer of None is a mistake in it.
    struct Check(Vec<u16>);
    pub fn valid(source: &str) -> bool {
        Check(source.strip_prefix('\u{feff}').unwrap_or(source).encode_utf16().collect()).run().is_some()
    }
    impl Check {
        /// 0 after the end, 255 for a letter that is not ASCII.
        fn at(&self, at: usize) -> u8 {
            self.0.get(at).map_or(0, |unit| u8::try_from(*unit).map_or(255, |byte| byte.max(1)))
        }
        fn part(&self, from: usize, to: usize) -> String {
            String::from_utf16_lossy(&self.0[from..to])
        }
        fn has(&self, at: usize, text: &str) -> bool {
            text.bytes().enumerate().all(|(index, byte)| self.at(at + index) == byte)
        }
        fn run(&self) -> Option<()> {
            let end = self.0.len();
            let (mut open, mut found, mut closed, mut i) = (Vec::new(), false, false, 0);
            while i < end {
                if self.at(i) != b'<' {
                    if !blank(self.at(i)) {
                        return None;
                    }
                } else if self.at(i + 1) == b'?' {
                    i = self.instruction(i + 2)?;
                } else if self.at(i + 1) == b'!' {
                    i = self.comment(i + 1);
                } else {
                    let closing = self.at(i + 1) == b'/';
                    i += if closing { 2 } else { 1 };
                    let from = i;
                    while i < end && self.at(i) != b'>' && !blank(self.at(i)) {
                        i += 1;
                    }
                    let mut name = text::trim(&self.part(from, i)).to_string();
                    if name.ends_with('/') {
                        name.pop();
                        i -= 1;
                    }
                    if !is_name(&name) {
                        return None;
                    }
                    let (from, mut quote) = (i, 0);
                    while i < end && (quote != 0 || self.at(i) != b'>') {
                        match self.at(i) {
                            byte @ (b'"' | b'\'') if quote == 0 => quote = byte,
                            byte if byte == quote => quote = 0,
                            _ => {}
                        }
                        i += 1;
                    }
                    if quote != 0 {
                        return None;
                    }
                    if i > from && self.at(i - 1) == b'/' {
                        self.attributes(from, i - 1)?;
                        found = true;
                    } else if closing {
                        if i >= end || !text::trim(&self.part(from, i)).is_empty() || open.pop()? != name {
                            return None;
                        }
                        closed |= open.is_empty();
                    } else {
                        self.attributes(from, i)?;
                        if closed {
                            return None;
                        }
                        open.push(name);
                        found = true;
                    }
                    i += 1;
                    while i < end {
                        match self.at(i) {
                            b'<' if self.at(i + 1) == b'!' => i = self.comment(i + 1),
                            b'<' if self.at(i + 1) == b'?' => i = self.instruction(i + 1)?,
                            b'<' => break,
                            b'&' => i = self.entity(i + 1)?,
                            byte if closed && !blank(byte) => return None,
                            _ => {}
                        }
                        i += 1;
                    }
                    continue;
                }
                i += 1;
            }
            (found && open.is_empty()).then_some(())
        }
        fn instruction(&self, from: usize) -> Option<usize> {
            for i in from..self.0.len() {
                if matches!(self.at(i), b'?' | b' ') {
                    if i > 5 && i - from == 3 && self.has(from, "xml") {
                        return None;
                    }
                    if self.has(i, "?>") {
                        return Some(i + 1);
                    }
                }
            }
            Some(from.max(self.0.len()))
        }
        /// `i` is the place of the exclamation mark. The answer is the last letter of the comment, CDATA or DOCTYPE.
        fn comment(&self, i: usize) -> usize {
            let end = self.0.len();
            let until = |from: usize, mark: &str| (from..end).find(|at| self.has(*at, mark)).map_or(from.max(end), |at| at + 2);
            if end > i + 5 && self.has(i + 1, "--") {
                return until(i + 3, "-->");
            }
            if end > i + 8 && self.has(i + 1, "DOCTYPE") {
                let mut depth = 1;
                return (i + 8..end)
                    .find(|at| {
                        depth += match self.at(*at) {
                            b'<' => 1,
                            b'>' => -1,
                            _ => 0,
                        };
                        depth == 0
                    })
                    .unwrap_or(end);
            }
            if end > i + 9 && self.has(i + 1, "[CDATA[") { until(i + 8, "]]>") } else { i }
        }
        fn entity(&self, mut i: usize) -> Option<usize> {
            if self.at(i) == b'#' {
                let hex = self.at(i + 1) == b'x';
                i += if hex { 2 } else { 1 };
                while if hex { self.at(i).is_ascii_hexdigit() } else { self.at(i).is_ascii_digit() } {
                    i += 1;
                }
                return (self.at(i) == b';').then_some(i);
            }
            let from = i;
            while i - from < 20 && (self.at(i).is_ascii_alphanumeric() || self.at(i) == b'_') {
                i += 1;
            }
            (i >= self.0.len() || self.at(i) == b';' && i > from).then_some(i)
        }
        fn attributes(&self, mut i: usize, end: usize) -> Option<()> {
            let mut names = HashSet::new();
            let at = |i: usize| if i < end { self.at(i) } else { 0 };
            let skip = |mut i: usize| {
                while blank(at(i)) {
                    i += 1;
                }
                i
            };
            while i < end {
                let start = i;
                i = skip(i);
                if at(i) == b'=' {
                    i += 1;
                    continue;
                }
                if i >= end {
                    break;
                }
                let from = i;
                while i < end && !blank(at(i)) && at(i) != b'=' {
                    i += 1;
                }
                let name = self.part(from, i);
                let quote = skip(skip(i) + 1);
                if from == start || at(skip(i)) != b'=' || !matches!(at(quote), b'"' | b'\'') || !is_name(&name) || !names.insert(name) {
                    return None;
                }
                i = (quote + 1..end).find(|place| at(*place) == at(quote))? + 1;
            }
            Some(())
        }
    }

    #[derive(Default)]
    struct Node {
        name: String,
        attributes: Option<V>,
        children: Vec<Child>,
    }
    enum Child {
        Text(V),
        Node(usize),
    }
    /// All nodes, the root first. A node knows its children by their places here.
    struct Tree(Vec<Node>);
    impl Tree {
        fn add(&mut self, parent: usize, node: Node) -> usize {
            self.0.push(node);
            let at = self.0.len() - 1;
            self.0[parent].children.push(Child::Node(at));
            at
        }
        /// Adds the text that was read so far and forgets it.
        fn save(&mut self, node: usize, text: &mut String) {
            let read = std::mem::take(text);
            if !text::trim(&read).is_empty() {
                self.0[node].children.push(Child::Text(value(text::trim(&read))));
            }
        }
        fn object(&self, node: usize) -> V {
            let (out, mut text) = (V::obj(), V::Undefined);
            for child in &self.0[node].children {
                match child {
                    Child::Text(more) => text = if text.is_undefined() { more.clone() } else { format!("{text}{more}").into() },
                    Child::Node(at) => {
                        let (name, mut made) = (&self.0[*at].name, self.object(*at));
                        if let Some(attributes) = &self.0[*at].attributes {
                            made.assign(attributes);
                        } else if made.is_empty() {
                            made = "".into();
                        } else if made.len() == 1 && made.has("#text") {
                            made = made.get("#text");
                        }
                        match out.get(name) {
                            V::Undefined => out.set(name, made),
                            all @ V::Arr(_) => all.push(made),
                            one => out.set(name, arr![one, made]),
                        }
                    }
                }
            }
            if !text.is_undefined() && text != "" {
                out.set("#text", text);
            }
            out
        }
    }
    fn place(source: &str, mark: &str, from: usize, message: &str) -> Result<usize> {
        source.get(from..).and_then(|rest| rest.find(mark)).map(|at| from + at).ok_or_else(|| Error::new(message))
    }
    /// A tag without its brackets, and the place of its end. The end may not stand in quotes.
    fn tag(source: &str, from: usize, end: &str) -> Option<(String, usize)> {
        let (bytes, mut out, mut start, mut i) = (source.as_bytes(), String::new(), from, from);
        while i < bytes.len() {
            match bytes[i] {
                quote @ (b'"' | b'\'') => i += 1 + source[i + 1..].find(quote as char)?,
                b'\t' => {
                    out += &source[start..i];
                    out.push(' ');
                    start = i + 1;
                }
                _ if source[i..].starts_with(end) => return Some((out + &source[start..i], i)),
                _ => {}
            }
            i += 1;
            while !source.is_char_boundary(i) {
                i += 1;
            }
        }
        None
    }
    fn split(tag: &str) -> (&str, &str) {
        tag.split_once(is_space).map_or((tag, tag), |(name, rest)| (name, text::trim_start(rest)))
    }
    fn attributes(text: &str) -> Option<V> {
        let out = V::obj();
        for found in re!(r#"([^\s=]+)\s*(=\s*(?:"([^"]*)"|'([^']*)'))?"#, "g").all(text) {
            let parts: Vec<&str> = found.s(1).split(':').collect();
            let name = match parts[..] {
                ["xmlns", ..] => String::new(),
                [first, second] => format!("{}{second}", if first.starts_with('/') { "/" } else { "" }),
                _ => found.s(1).into(),
            };
            if let Some(value) = found.get(3).or(found.get(4)).filter(|_| !name.is_empty()) {
                out.set(format!("@_{name}"), text::trim(value));
            }
        }
        (!out.is_empty()).then_some(out)
    }
    pub fn parse(source: &str) -> Result<V> {
        let source = &source.replace("\r\n", "\n").replace('\r', "\n");
        let mut tree = Tree(vec![Node::default()]);
        let (mut open, mut current, mut text, mut i, mut doctype) = (Vec::new(), 0, String::new(), 0, false);
        while i < source.len() {
            let rest = &source[i..];
            if !rest.starts_with('<') {
                let next = rest.find('<').unwrap_or(rest.len());
                text += &rest[..next];
                i += next;
            } else if rest.starts_with("</") {
                let end = place(source, ">", i, "Closing Tag is not closed.")?;
                tree.save(current, &mut text);
                current = open.pop().unwrap_or(0);
                i = end + 1;
            } else if rest.starts_with("<?") {
                let Some((data, end)) = tag(source, i + 1, "?>") else { throw!("Pi Tag is not closed.") };
                tree.save(current, &mut text);
                let (name, more) = split(&data);
                let node = Node { name: name.into(), attributes: if name == more { None } else { attributes(more) }, ..Node::default() };
                tree.add(current, node);
                i = end + 2;
            } else if rest.starts_with("<!--") {
                i = place(source, "-->", i + 4, "Comment is not closed.")? + 3;
            } else if rest.starts_with("<!D") {
                if std::mem::replace(&mut doctype, true) {
                    throw!("Multiple DOCTYPE declarations found.");
                }
                i = skip_doctype(source, i)? + 1;
            } else if rest.starts_with("<![") {
                let end = place(source, "]]>", i, "CDATA is not closed.")?;
                // "<![CDATA[" has 9 letters. A shorter mark gives the letters between, as `substring` does.
                let from = i + rest.char_indices().nth(9).map_or(rest.len(), |(at, _)| at);
                tree.save(current, &mut text);
                tree.0[current].children.push(Child::Text(value(&source[from.min(end)..from.max(end)])));
                i = end + 3;
            } else {
                let Some((data, end)) = tag(source, i + 1, ">") else {
                    let at = text::len(&source[..i]) as isize;
                    throw!("readTagExp returned undefined at position {at}. Context: \"{}\"", text::slice(source, (at - 50).max(0), Some(at + 50)));
                };
                let (raw, mut more) = split(&data);
                let mut name = raw.split_once(':').map_or(raw, |(_, name)| name);
                // Whether something stands after the name.
                let mut full = raw == name || data.split_once(':').is_some_and(|(_, rest)| rest != name);
                name = safe(name)?;
                if name == "#text" {
                    throw!("Invalid tag name: #text");
                }
                if current != 0 {
                    tree.save(current, &mut text);
                }
                text.clear();
                let closed = more.ends_with('/');
                if closed {
                    if name.ends_with('/') {
                        name = &name[..name.len() - 1];
                        more = name;
                    } else {
                        more = &more[..more.len() - 1];
                    }
                    full = name != more;
                }
                let name = if RESERVED.contains(&safe(name)?) { format!("__{name}") } else { name.to_string() };
                let attributes = if full && name != more { attributes(more) } else { None };
                if !closed && open.len() > 100 {
                    throw!("Maximum nested tags exceeded");
                }
                let node = tree.add(current, Node { name, attributes, ..Node::default() });
                if !closed {
                    open.push(current);
                    current = node;
                }
                i = end + 1;
            }
        }
        Ok(tree.object(0))
    }
    const RESERVED: [&str; 7] = ["hasOwnProperty", "toString", "valueOf", "__defineGetter__", "__defineSetter__", "__lookupGetter__", "__lookupSetter__"];
    fn safe(name: &str) -> Result<&str> {
        if matches!(name, "__proto__" | "constructor" | "prototype") {
            throw!("[SECURITY] Invalid name: \"{name}\" is a reserved JavaScript keyword that could cause prototype pollution");
        }
        Ok(name)
    }

    /// The place of the last bracket of `<!DOCTYPE …>` at `i`. Its entities are not used, but what Node refuses is an error here too.
    fn skip_doctype(source: &str, mut i: usize) -> Result<usize> {
        let bytes = source.as_bytes();
        let has = |at: usize, text: &str| bytes.get(at..).is_some_and(|rest| rest.starts_with(text.as_bytes()));
        let word = |at: usize, text: &str| bytes.get(at..at + text.len()).is_some_and(|part| part.eq_ignore_ascii_case(text.as_bytes()));
        let skip = |at: usize| source.len() - text::trim_start(&source[at..]).len();
        let name = |at: usize, quotes: bool| {
            let from = skip(at);
            let end = source[from..].find(|letter: char| is_space(letter) || quotes && matches!(letter, '"' | '\'')).map_or(source.len(), |length| from + length);
            (&source[from..end], skip(end))
        };
        let quoted = |at: usize, what: &str| -> Result<usize> {
            let first = source[at..].chars().next();
            let Some(quote) = first.filter(|letter| matches!(letter, '"' | '\'')) else { throw!("Expected quoted string, found \"{}\"", first.map_or("undefined".into(), String::from)) };
            Ok(place(source, quote.encode_utf8(&mut [0; 4]), at + 1, &format!("Unterminated {what} value"))? + 1)
        };
        // One colon at most, and one letter less than in the names of tags.
        let good = |name: &str| name.split(':').count() <= 2 && name.split(':').all(|part| is_name(part) && !part.contains('\u{487}'));
        if !has(i, "<!DOCTYPE") {
            throw!("Invalid Tag instead of DOCTYPE");
        }
        i += 9;
        let (mut depth, mut body, mut comment, mut quote) = (1, false, false, 0);
        while i < bytes.len() {
            match bytes[i] {
                byte if quote != 0 => {
                    if byte == quote {
                        quote = 0;
                    }
                }
                byte @ (b'"' | b'\'') if !body && !comment => quote = byte,
                b'<' if !comment => {
                    if body && has(i, "<!ENTITY") {
                        let (name, at) = name(i + 8, true);
                        if !good(name) {
                            throw!("Invalid entity name {name}");
                        }
                        if word(at, "SYSTEM") {
                            throw!("External entities are not supported");
                        }
                        if has(at, "%") {
                            throw!("Parameter entities are not supported");
                        }
                        i = quoted(at, "entity")? - 1;
                    } else if body && has(i, "<!ELEMENT") {
                        let (name, at) = name(i + 9, false);
                        if !good(name) {
                            throw!("Invalid element name: \"{name}\"");
                        }
                        i = match () {
                            () if has(at, "EMPTY") => at + 4,
                            () if has(at, "ANY") => at + 2,
                            () if has(at, "(") => place(source, ")", at, "Unterminated content model")?,
                            () => throw!("Invalid Element Expression, found \"{}\"", source[at..].chars().next().map_or("undefined".into(), String::from)),
                        };
                    } else if body && has(i, "<!ATTLIST") {
                        i += 8;
                    } else if body && has(i, "<!NOTATION") {
                        let (name, at) = name(i + 10, false);
                        if !good(name) {
                            throw!("Invalid entity name {name}");
                        }
                        let public = word(at, "PUBLIC");
                        if !public && !word(at, "SYSTEM") {
                            throw!("Expected SYSTEM or PUBLIC, found \"{}\"", text::cut(&source[at..], 6).to_uppercase());
                        }
                        let from = skip(at + 6);
                        let mut end = quoted(from, if public { "publicIdentifier" } else { "systemIdentifier" })?;
                        if !public && end == from + 2 {
                            throw!("Missing mandatory system identifier for SYSTEM notation");
                        }
                        if public {
                            end = skip(end);
                            if has(end, "\"") || has(end, "'") {
                                end = quoted(end, "systemIdentifier")?;
                            }
                        }
                        i = end - 1;
                    } else if has(i, "<!--") {
                        comment = true;
                    } else {
                        throw!("Invalid DOCTYPE");
                    }
                    depth += 1;
                }
                b'>' => {
                    if !comment || source[..i].ends_with("--") {
                        comment = false;
                        depth -= 1;
                    }
                    if depth == 0 {
                        return Ok(i);
                    }
                }
                b'[' => body = true,
                _ => {}
            }
            i += 1;
        }
        throw!("Unclosed DOCTYPE")
    }

    /// `true`, `false`, a number, or the text itself.
    fn value(text: &str) -> V {
        match text::trim(text) {
            "true" => true.into(),
            "false" => false.into(),
            number => as_number(number).map_or_else(|| text.into(), V::Num),
        }
    }
    /// Only a text that a number gives back is one: "1.50" is 1.5, but "1.2.3" and "12345678901234567890" stay texts.
    fn as_number(text: &str) -> Option<f64> {
        if let Some(hex) = re!("^([-+]?)0x([a-fA-F0-9]+)$").exec(text) {
            let number = hex.s(2).chars().fold(0.0, |sum, digit| sum * 16.0 + f64::from(digit.to_digit(16).unwrap_or(0)));
            return Some(if hex.s(1) == "-" { -number } else { number });
        }
        let number = text::number(text);
        if text.is_empty() || !number.is_finite() {
            return None;
        }
        if text.contains(['e', 'E']) {
            let found = re!(r"^([-+])?(0*)(\d*(\.\d*)?[eE][-\+]?\d+)$").exec(text)?;
            // "00e1" and "0" before nothing else than an exponent.
            return (found.s(2).len() < 2 || !found.s(3).starts_with(['e', 'E'])).then_some(number);
        }
        let found = re!(r"^([\-\+])?(0*)([0-9]*(\.[0-9]*)?)$").exec(text)?;
        let written = v(number).text();
        if number == 0.0 || written.contains('e') {
            return Some(number);
        }
        let (sign, mut digits) = (found.s(1), found.s(3).to_string());
        if digits.contains('.') {
            let short = digits.trim_end_matches('0');
            digits = if short == "." { "0".into() } else if short.starts_with('.') { format!("0{short}") } else { short.trim_end_matches('.').into() };
        } else if found.s(2).is_empty() {
            return (text == written || text == format!("{sign}{written}")).then_some(number);
        }
        (digits == written || format!("{sign}{digits}") == written).then_some(number)
    }
}
