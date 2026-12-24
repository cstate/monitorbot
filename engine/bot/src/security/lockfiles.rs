//! Lockfiles are parsed as text. Nothing is installed, built or run.
//! They are untrusted: match one line at a time, never the whole text, so a long file cannot hold up the service.
//! Ecosystem names are OSV's names, so they go straight into advisory queries.
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
};

use yaml_rust2::{
    parser::{Event, Parser},
    scanner::TScalarStyle,
};

use crate::prelude::*;

// ---------- values that a stranger wrote ----------
/// `value.key` where null and undefined are a TypeError.
pub(super) fn read(value: &V, key: &str) -> Result<V> {
    if value.is_nullish() {
        return Err(Error::named("TypeError", format!("Cannot read properties of {} (reading '{key}')", value.text())));
    }
    Ok(value.get(key))
}
/// The items of `for (const item of value)` and `[...value]`. A text gives its characters.
pub(super) fn iterate(value: &V) -> Result<Vec<V>> {
    match value {
        V::Arr(_) => Ok(value.list()),
        V::Str(text) => Ok(text.chars().map(|c| V::from(c.to_string())).collect()),
        _ => {
            let shown = if value.is_obj() { "object".into() } else { format!("{} {}", value.type_of(), value.text()) };
            Err(Error::named("TypeError", format!("{shown} is not iterable (cannot read property Symbol(Symbol.iterator))")))
        }
    }
}
/// The items of `(value || [])` for an array method. `call` is the call in Node, for the error text.
pub(super) fn items(value: &V, call: &str) -> Result<Vec<V>> {
    match value {
        V::Arr(_) => Ok(value.list()),
        _ if value.falsy() => Ok(Vec::new()),
        _ => Err(Error::named("TypeError", format!("{call} is not a function"))),
    }
}
/// `Object.keys(value || {})`: a text has the numbers of its characters as keys.
fn keys(value: &V) -> Vec<Rc<str>> {
    match value {
        V::Str(text) => (0..text::len(text)).map(|at| Rc::from(at.to_string())).collect(),
        _ => value.keys(),
    }
}

fn lock(ecosystem: &str, name: impl Into<V>, version: impl Into<V>, direct: bool, manifest: &str) -> V {
    obj! { "ecosystem": ecosystem, "name": name, "version": version, "direct": direct, "manifest_path": manifest }
}
/// The manifests next to a lockfile.
struct Siblings<'a> {
    files: &'a V,
    directory: &'a str,
}
impl Siblings<'_> {
    fn get(&self, name: &str) -> V {
        if self.directory == "." { self.files.get(name) } else { self.files.get(&format!("{}/{name}", self.directory)) }
    }
    /// The names in some groups of a JSON manifest. A broken manifest has none.
    fn names(&self, manifest: &str, groups: &[&str]) -> HashSet<Rc<str>> {
        let text = self.get(manifest);
        let package = if text.truthy() { V::parse(text.s()).unwrap_or_default() } else { V::Undefined };
        groups.iter().flat_map(|group| keys(&package.get(group))).collect()
    }
}
fn has(names: &HashSet<Rc<str>>, name: &V) -> bool {
    name.as_str().is_some_and(|name| names.contains(name))
}

fn npm_lock(text: &str, file: &str, siblings: &Siblings) -> Result<Vec<V>> {
    let (data, mut out) = (V::parse(text)?, Vec::new());
    let packages = read(&data, "packages")?;
    let mut roots = siblings.names("package.json", &["dependencies", "devDependencies", "optionalDependencies"]);
    let root = packages.get("");
    roots.extend(keys(&root.get("dependencies")).into_iter().chain(keys(&root.get("devDependencies"))));
    if packages.truthy() {
        for (key, entry) in packages.entries() {
            if key.is_empty() || read(&entry, "link")?.truthy() || entry.get("version").falsy() {
                continue;
            }
            let nested = key.split("node_modules/").count() > 2;
            let name = entry.get("name").or(key.rsplit("node_modules/").next().unwrap_or_default());
            let direct = !nested && has(&roots, &name);
            out.push(lock("npm", name, entry.get("version"), direct, file));
        }
        return Ok(out);
    }
    fn walk(packages: &V, top: bool, roots: &HashSet<Rc<str>>, file: &str, out: &mut Vec<V>) -> Result<()> {
        for (name, entry) in packages.entries() {
            let version = read(&entry, "version")?;
            if version.truthy() {
                out.push(lock("npm", &name, version, top && roots.contains(&name), file));
            }
            walk(&entry.get("dependencies"), false, roots, file, out)?;
        }
        Ok(())
    }
    walk(&data.get("dependencies"), true, &roots, file, &mut out)?;
    Ok(out)
}

fn pnpm_lock(text: &str, file: &str, _: &Siblings) -> Result<Vec<V>> {
    let (data, mut out, mut direct) = (yaml(text)?, Vec::new(), HashSet::new());
    for importer in std::iter::once(data.clone()).chain(read(&data, "importers")?.values()) {
        for group in ["dependencies", "devDependencies", "optionalDependencies"] {
            direct.extend(keys(&importer.get(group)));
        }
    }
    for key in keys(&data.get("packages")) {
        // v6+: "/name@1.2.3" or "name@1.2.3"; v5: "/name/1.2.3". Strip peer suffixes "(react@18)".
        let clean = key.split('(').next().unwrap_or_default();
        let clean = clean.strip_prefix('/').unwrap_or(clean);
        // Version 5 with peers: "/name/1.2.3_react@18.0.0".
        let old = re!(r"^((?:@[^/@]+\/)?[^/@]+)\/(\d[^/_]*)(?:_|$)").exec(clean);
        let (name, version) = match (&old, clean.rfind('@')) {
            (Some(old), _) => (old.s(1), old.s(2)),
            (None, Some(at)) if at > 0 => (&clean[..at], &clean[at + 1..]),
            // Without a slash the name is the text without its last character, as `slice(0, -1)` gives it.
            _ => clean.rsplit_once('/').unwrap_or_else(|| (&clean[..clean.char_indices().next_back().map_or(0, |(at, _)| at)], clean)),
        };
        if !name.is_empty() && version.starts_with(|c: char| c.is_ascii_digit()) {
            out.push(lock("npm", name, version, direct.contains(name), file));
        }
    }
    Ok(out)
}

fn yarn_lock(text: &str, file: &str, siblings: &Siblings) -> Result<Vec<V>> {
    let (direct, mut out) = (siblings.names("package.json", &["dependencies", "devDependencies"]), Vec::new());
    for block in re!(r"\n{2,}").split(text) {
        let head = block.split('\n').find(|line| !line.is_empty() && !line.starts_with(['#', ' ']));
        let row = block.split('\n').find(|line| line.contains("version") && re!(r"^\s+version:?\s").test(line));
        let version = row.and_then(|row| re!(r#"^version:?\s+"?([^"\s]+)"#).exec(text::trim(row)));
        let (Some(head), Some(version)) = (head, version) else { continue };
        if head.starts_with("__metadata") {
            continue;
        }
        let first = text::trim(head.strip_suffix(':').unwrap_or(head).split(',').next().unwrap_or_default());
        let first = first.strip_prefix('"').unwrap_or(first);
        let first = first.strip_suffix('"').unwrap_or(first);
        let name = first.char_indices().skip(1).find(|(_, c)| *c == '@').map_or(first, |(at, _)| &first[..at]);
        out.push(lock("npm", name, version.s(1), direct.contains(name), file));
    }
    Ok(out)
}

fn composer_lock(text: &str, file: &str, siblings: &Siblings) -> Result<Vec<V>> {
    let (data, direct) = (V::parse(text)?, siblings.names("composer.json", &["require", "require-dev"]));
    let mut packages = iterate(&read(&data, "packages")?.or_else(V::arr))?;
    packages.extend(iterate(&data.get("packages-dev").or_else(V::arr))?);
    let mut out = Vec::new();
    for package in packages {
        let (name, version) = (read(&package, "name")?, package.get("version"));
        if name.truthy() && version.truthy() {
            let version = version.text();
            let direct = has(&direct, &name);
            out.push(lock("Packagist", name, version.strip_prefix('v').unwrap_or(&version), direct, file));
        }
    }
    Ok(out)
}

fn gemfile_lock(text: &str, file: &str, _: &Siblings) -> Result<Vec<V>> {
    let dependencies = text.split("\nDEPENDENCIES\n").nth(1).and_then(|rest| rest.split("\n\n").next()).unwrap_or_default();
    let direct: HashSet<String> = dependencies.split('\n').filter_map(|line| Some(re!(r"^([\w.-]+)").exec(text::trim(line))?.s(1).to_string())).collect();
    let (mut specs, mut out) = (false, Vec::new());
    for line in text.split('\n') {
        if line == "  specs:" {
            specs = true;
            continue;
        }
        specs &= line.starts_with("    ");
        if !specs || text::len(line) >= 400 {
            continue;
        }
        if let Some(found) = re!(r"^ {4}([\w.-]+) \(([^)]+)\)$").exec(line) {
            out.push(lock("RubyGems", found.v(1), re!(r"-(?:x86_64|arm64|java|universal|x64|aarch64)[\w-]*$").swap(found.s(2), ""), direct.contains(found.s(1)), file));
        }
    }
    Ok(out)
}

struct Package {
    name: String,
    version: String,
    source: bool,
}
/// A small TOML reader: `[[package]]` tables with name and version keys. poetry.lock, uv.lock and Cargo.lock use this shape.
fn toml_packages(text: &str) -> Vec<Package> {
    let (mut rows, mut current): (Vec<Package>, bool) = (Vec::new(), false);
    for raw in text.split('\n') {
        let line = text::trim(raw);
        if line == "[[package]]" {
            rows.push(Package { name: String::new(), version: String::new(), source: false });
            current = true;
        } else if line.starts_with('[') {
            current = false;
        } else if let (true, Some(row)) = (current && line.starts_with(['n', 'v', 's']), rows.last_mut()) {
            let Some(found) = re!(r#"^(name|version|source)\s*=\s*(?:"([^"]*)"|\{[^}]*\})"#).exec(line) else { continue };
            let value = found.get(2).unwrap_or("table").to_string();
            match found.s(1) {
                "name" => row.name = value,
                "version" => row.version = value,
                _ => row.source = true,
            }
        }
    }
    rows.retain(|row| !row.name.is_empty() && !row.version.is_empty());
    rows
}
fn py_name(name: &str) -> String {
    re!("[-_.]+", "g").swap(name.to_lowercase(), "-")
}
fn poetry_lock(text: &str, file: &str, siblings: &Siblings) -> Result<Vec<V>> {
    let manifest = siblings.get("pyproject.toml");
    let direct: HashSet<String> = manifest.s().split('\n').filter_map(|line| Some(py_name(re!(r#"^([A-Za-z0-9_.-]+)\s*=\s*["{]"#).exec(text::trim(line))?.s(1)))).collect();
    Ok(toml_packages(text).into_iter().map(|p| lock("PyPI", &p.name, p.version, direct.contains(&py_name(&p.name)), file)).collect())
}
fn uv_lock(text: &str, file: &str, _: &Siblings) -> Result<Vec<V>> {
    Ok(toml_packages(text).into_iter().map(|p| lock("PyPI", p.name, p.version, false, file)).collect())
}
fn cargo_lock(text: &str, file: &str, _: &Siblings) -> Result<Vec<V>> {
    Ok(toml_packages(text).into_iter().filter(|p| p.source).map(|p| lock("crates.io", p.name, p.version, false, file)).collect())
}
fn requirements(text: &str, file: &str, _: &Siblings) -> Result<Vec<V>> {
    let row = re!(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9._!+-]+)");
    Ok(text.split('\n').filter_map(|line| row.exec(text::trim(line))).map(|found| lock("PyPI", found.v(1), found.v(2), true, file)).collect())
}

fn go_mod(text: &str, file: &str, _: &Siblings) -> Result<Vec<V>> {
    let (mut out, mut block) = (Vec::new(), false);
    for raw in text.split('\n') {
        let line = text::trim(raw);
        if re!(r"^require\s*\(").test(line) {
            block = true;
            continue;
        }
        if block && line.starts_with(')') {
            block = false;
            continue;
        }
        if !block && !re!(r"^require\s").test(line) {
            continue;
        }
        if let Some(found) = re!(r"^(\S+)\s+(v[\w.+-]+)(\s*\/\/\s*indirect)?").exec(if block { line } else { text::trim(&line[7..]) }) {
            out.push(lock("Go", found.v(1), found.v(2), !found.has(3), file));
        }
    }
    Ok(out)
}
fn go_sum(text: &str, file: &str, siblings: &Siblings) -> Result<Vec<V>> {
    // go.mod is the better source.
    if !siblings.get("go.mod").is_undefined() {
        return Ok(Vec::new());
    }
    let (mut seen, mut out) = (HashSet::new(), Vec::new());
    for line in text.split('\n') {
        let Some(found) = re!(r"^(\S+)\s+(v[^\s/]+)(\/go\.mod)?\s").exec(line) else { continue };
        if !found.has(3) && seen.insert(format!("{}@{}", found.s(1), found.s(2))) {
            out.push(lock("Go", found.v(1), found.v(2), false, file));
        }
    }
    Ok(out)
}
fn package_resolved(text: &str, file: &str, _: &Siblings) -> Result<Vec<V>> {
    let data = V::parse(text)?;
    let pins = read(&data, "pins")?.or_else(|| data.dig("object.pins").or_else(V::arr));
    if !pins.is_arr() {
        return Err(Error::named("TypeError", "pins.map is not a function"));
    }
    let mut out = Vec::new();
    for pin in pins.list() {
        let (url, version) = (read(&pin, "location")?.or_else(|| pin.get("repositoryURL")), pin.dig("state.version"));
        if url.falsy() || version.falsy() {
            continue;
        }
        let Some(address) = url.as_str() else { return Err(Error::named("TypeError", "url.replace is not a function")) };
        out.push(lock("SwiftURL", address.strip_suffix(".git").unwrap_or(address), version, true, file));
    }
    Ok(out)
}

// ---------- YAML ----------
/// More levels than this are an attack. Node stops there too, when its stack is full.
const DEPTH: usize = 1000;
/// `yaml` counts how often one anchor is used, so a short text cannot grow without end. Its limit is 100.
const ALIASES: usize = 100;
struct Anchor {
    value: V,
    uses: usize,
    weight: usize,
}
struct Open {
    value: V,
    anchor: usize,
    /// The largest number of values that one item stands for.
    weight: usize,
    /// The key that waits for its value.
    key: Option<String>,
    /// The keys of a map with their types: `1` and `"1"` are two keys, but the same key twice is an error.
    seen: HashSet<(&'static str, String)>,
    /// Marked with `!!set`.
    set: bool,
}
/// A plain text with the rules of the core schema.
fn plain(text: &str) -> V {
    if re!("^(?:~|[Nn]ull|NULL)?$").test(text) {
        V::Null
    } else if re!("^(?:[Tt]rue|TRUE|[Ff]alse|FALSE)$").test(text) {
        V::Bool(text.starts_with(['t', 'T']))
    } else if re!(r"^0(?:o[0-7]+|x[0-9a-fA-F]+)$").test(text) || re!(r"^[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?$").test(text) {
        V::Num(text::number(text))
    } else if re!(r"^(?:[-+]?\.(?:inf|Inf|INF)|\.nan|\.NaN|\.NAN)$").test(text) {
        V::Num(if text.to_lowercase().ends_with("nan") { f64::NAN } else if text.starts_with('-') { f64::NEG_INFINITY } else { f64::INFINITY })
    } else {
        V::from(text)
    }
}
/// Stand for a `\r` in the middle of a line and for a `\0`.
const RETURN: char = '\u{e00d}';
const ZERO: char = '\u{e000}';
/// The parser here ends a line at a `\r` without a `\n`, and the whole text at a `\0`. For `yaml` both are letters, or a `\r` is a space
/// after a sign and in an empty row.
fn as_letters(text: &str) -> Cow<'_, str> {
    if !text.contains(['\r', '\0']) || !text.replace("\r\n", "\n").contains(['\r', '\0']) {
        return Cow::Borrowed(text);
    }
    let (mut out, mut before, mut rest) = (String::with_capacity(text.len()), '\n', text.chars().peekable());
    while let Some(letter) = rest.next() {
        before = match (letter, rest.peek()) {
            ('\0', _) => ZERO,
            ('\r', Some('\n')) => letter,
            ('\r', next) if matches!(before, ':' | '-' | '?' | ' ' | '\t') || before == '\n' && matches!(next, Some('\r') | None) => ' ',
            ('\r', _) => RETURN,
            _ => letter,
        };
        out.push(before);
    }
    Cow::Owned(out)
}
/// `YAML.parse(text)`: one document. An alias is the same value again, not a copy of it.
fn yaml(text: &str) -> Result<V> {
    let wrong = |text: &str| Error::named("YAMLParseError", text);
    let text = as_letters(text.strip_prefix('\u{feff}').unwrap_or(text));
    let mut parser = Parser::new_from_str(&text);
    let (mut open, mut anchors): (Vec<Open>, HashMap<usize, Anchor>) = (Vec::new(), HashMap::new());
    let (mut result, mut documents) = (V::Null, 0);
    loop {
        let (event, _) = parser.next_token().map_err(|error| wrong(&error.to_string()))?;
        let (value, anchor, weight, scalar) = match event {
            Event::StreamEnd => return Ok(result),
            Event::DocumentStart if documents == 1 => return Err(wrong("Source contains multiple documents; please use YAML.parseAllDocuments()")),
            Event::DocumentStart => {
                documents = 1;
                continue;
            }
            Event::Nothing | Event::StreamStart | Event::DocumentEnd => continue,
            Event::SequenceStart(anchor, _) | Event::MappingStart(anchor, _) if open.len() >= DEPTH => return Err(wrong(&format!("Maximum call stack size exceeded at {anchor}"))),
            Event::SequenceStart(anchor, _) => {
                open.push(Open { value: V::arr(), anchor, weight: 0, key: None, seen: HashSet::new(), set: false });
                continue;
            }
            Event::MappingStart(anchor, tag) => {
                open.push(Open { value: V::obj(), anchor, weight: 0, key: None, seen: HashSet::new(), set: tag.is_some_and(|tag| tag.suffix == "set") });
                continue;
            }
            Event::SequenceEnd | Event::MappingEnd => match open.pop() {
                // A Set of Node has no keys of its own.
                Some(done) => (if done.set { V::obj() } else { done.value }, done.anchor, done.weight, false),
                None => return Err(wrong("Unexpected end")),
            },
            Event::Alias(id) => {
                let Some(known) = anchors.get_mut(&id) else { return Err(wrong("Unresolved alias (the anchor must be set before the alias)")) };
                known.uses += 1;
                if known.uses * known.weight > ALIASES {
                    return Err(Error::named("ReferenceError", "Excessive alias count indicates a resource exhaustion attack"));
                }
                (known.value.clone(), 0, known.uses * known.weight, false)
            }
            Event::Scalar(text, style, anchor, tag) => {
                let text = text.replace(RETURN, "\r").replace(ZERO, "\0");
                (if style == TScalarStyle::Plain && tag.is_none() { plain(&text) } else { V::from(text) }, anchor, 1, true)
            }
        };
        if anchor > 0 {
            anchors.insert(anchor, Anchor { value: value.clone(), uses: 1, weight });
        }
        let Some(parent) = open.last_mut() else {
            result = value;
            continue;
        };
        parent.weight = parent.weight.max(weight);
        if parent.value.is_arr() {
            parent.value.push(value);
        } else if let Some(key) = parent.key.take() {
            parent.value.set(key, value);
        } else {
            let key = if value.is_null() { String::new() } else if value.is_object() { value.json() } else { value.text() };
            if scalar && !parent.seen.insert((value.type_of(), key.clone())) {
                return Err(wrong("Map keys must be unique"));
            }
            parent.key = Some(key);
        }
    }
}

type Reader = fn(&str, &str, &Siblings) -> Result<Vec<V>>;
fn reader(name: &str) -> Option<Reader> {
    Some(match name {
        "package-lock.json" | "npm-shrinkwrap.json" => npm_lock,
        "pnpm-lock.yaml" => pnpm_lock,
        "yarn.lock" => yarn_lock,
        "composer.lock" => composer_lock,
        "Gemfile.lock" => gemfile_lock,
        "poetry.lock" => poetry_lock,
        "uv.lock" => uv_lock,
        "Cargo.lock" => cargo_lock,
        "go.mod" => go_mod,
        "go.sum" => go_sum,
        "Package.resolved" => package_resolved,
        _ if name.starts_with("requirements") && re!(r"^requirements[\w.-]*\.txt$").test(name) => requirements,
        _ => return None,
    })
}
pub fn is_lockfile(name: &str) -> bool {
    reader(name).is_some()
}

/// `files`: an object, the path in the repository → the text. Answers `{ components, problems }` without the same component twice.
pub fn parse_components(files: &V) -> V {
    let (mut found, problems) = (Vec::new(), V::arr());
    for (file, text) in files.entries() {
        let (directory, name) = file.rsplit_once('/').map_or((".", &*file), |(directory, name)| (if directory.is_empty() { "/" } else { directory }, name));
        let Some(reader) = reader(name) else { continue };
        match reader(text.s(), &file, &Siblings { files, directory }) {
            Ok(components) => found.extend(components),
            Err(error) => problems.push(obj! { "file": &file, "error": error.message }),
        }
    }
    let (mut unique, components): (HashMap<String, V>, V) = (HashMap::new(), V::arr());
    for component in found {
        let key = arr![component.get("ecosystem"), component.get("name"), component.get("version"), component.get("manifest_path")].join("\0");
        match unique.get(&key) {
            Some(known) => {
                known.or_set("direct", || component.get("direct"));
            }
            None => {
                components.push(&component);
                unique.insert(key, component);
            }
        }
    }
    obj! { "components": components, "problems": problems }
}
