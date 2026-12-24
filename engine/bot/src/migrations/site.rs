//! Reads the records of a cState site from its Markdown files, for a move into MonitorBot.
use std::{
    fs,
    path::{Path, PathBuf},
};

use yaml_rust2::{
    parser::{Event, MarkedEventReceiver, Parser, Tag},
    scanner::{Marker, TScalarStyle},
};

use crate::{api::records::RECORD_SECTIONS, integrations::providers::field, prelude::*};

const KNOWN: [&str; 17] =
    ["id", "title", "date", "affected", "severity", "pin", "summary", "recordType", "recordKind", "state", "section", "resolved", "resolvedWhen", "informational", "automated", "lastmod", "scheduledStart"];

fn time(value: &V) -> Result<String> {
    let at = date::parse(&value.text());
    if !at.is_finite() {
        throw!("A record date is missing or invalid.");
    }
    Ok(iso(at))
}
pub fn export_site(directory: &Path) -> Result<V> {
    let directory = files::resolve([directory]);
    let (records, warnings) = (V::arr(), V::arr());
    for (kind, section) in RECORD_SECTIONS {
        let root = directory.join("content").join(section);
        if !root.exists() {
            continue;
        }
        let mut found = Vec::new();
        collect(&root, &mut found)?;
        for file in found {
            let name = file.strip_prefix(&directory).unwrap_or(&file).display().to_string();
            let raw = String::from_utf8_lossy(&fs::read(&file)?).into_owned();
            let Some(parts) = re!(r"^---\r?\n([\s\S]*?)\r?\n---\r?\n?([\s\S]*)$").exec(&raw) else {
                warnings.push(format!("{name}: unsupported frontmatter; skipped."));
                continue;
            };
            let data = parse_yaml(parts.s(1))?;
            let old = field(&data, "id")?.text_or_empty();
            let id = if re!("^[a-z0-9][a-z0-9-]{0,79}$").test(&old) {
                old
            } else {
                let inside = file.strip_prefix(&root).unwrap_or(&file).to_string_lossy();
                format!("site-{}", &crypto::sha256_hex(format!("{inside}{kind}"))[..32])
            };
            let extra: Vec<Rc<str>> = data.keys().into_iter().filter(|key| !KNOWN.contains(&&**key) && &**key != "scheduledEnd").collect();
            if !extra.is_empty() {
                warnings.push(format!("{name}: unsupported fields {}.", extra.join(", ")));
            }
            if data.get("recordType").truthy() && data.get("recordType") != kind {
                warnings.push(format!("{name}: section/type mismatch; skipped."));
                continue;
            }
            let get = |key: &str| data.get(key);
            let incident = kind == "incident";
            let state = match kind {
                "incident" => if get("resolved") == true { "completed" } else { "active" }.into(),
                "experiment" | "roadmap" => get("state").or("active"),
                _ => get("state").or("completed"),
            };
            records.push(obj! {
                "id": id, "recordType": kind, "kind": get("recordKind").or(if incident && get("informational").truthy() { "announcement" } else { kind }), "title": get("title"), "date": time(&get("date"))?,
                "state": state, "severity": get("severity").or(if incident { "notice" } else { "none" }), "pin": get("pin") == true, "affected": get("affected").or_else(V::arr), "summary": get("summary").or(""),
                "body": re!(r"\r?\n$").swap(re!(r"^\r?\n").swap(parts.s(2), ""), ""),
                ..if get("resolvedWhen").truthy() { obj! { "resolvedAt": time(&get("resolvedWhen"))? } } else { V::obj() },
                ..if get("scheduledStart").truthy() { obj! { "scheduledStart": time(&get("scheduledStart"))?, "scheduledEnd": time(&get("scheduledEnd"))? } } else { V::obj() }
            });
        }
    }
    Ok(obj! { "schemaVersion": 1, "kind": "cstate-export", "records": records, "warnings": warnings })
}
/// The Markdown files of a folder and the folders in it, by name. Links are not followed.
fn collect(folder: &Path, found: &mut Vec<PathBuf>) -> Result<()> {
    let mut entries = fs::read_dir(folder)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(fs::DirEntry::file_name);
    for entry in entries {
        let (kind, name) = (entry.file_type()?, entry.file_name());
        let name = name.to_string_lossy();
        if kind.is_dir() {
            collect(&entry.path(), found)?;
        } else if kind.is_file() && name.ends_with(".md") && !name.starts_with("_index") {
            found.push(entry.path());
        }
    }
    Ok(())
}

/// The value of a YAML document by the core rules of YAML 1.2: a date stays a text, and `yes` and `no` too.
fn parse_yaml(text: &str) -> Result<V> {
    let mut document = Document::default();
    if let Err(error) = Parser::new_from_str(text).load(&mut document, true) {
        // JSON writes a letter outside of the first 65536 as two halves, which the reader refuses.
        let whole = re!(r"\\u[dD][89abAB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2}", "g").replace(text, |found| V::parse(&format!("\"{}\"", found.s(0))).unwrap_or_default().text());
        if whole != text {
            return parse_yaml(&whole);
        }
        return Err(Error::named("YAMLParseError", error.to_string()));
    }
    match document.problem {
        Some(problem) => Err(Error::named("YAMLParseError", problem)),
        None => Ok(document.root.unwrap_or(V::Null)),
    }
}
#[derive(Default)]
struct Document {
    root: Option<V>,
    /// The lists and objects that are open, each with its anchor and the key that waits for its value.
    open: Vec<(V, usize, Option<String>)>,
    anchors: std::collections::HashMap<usize, V>,
    problem: Option<String>,
}
impl Document {
    fn add(&mut self, value: V, anchor: usize) {
        if anchor > 0 {
            self.anchors.insert(anchor, value.clone());
        }
        match self.open.last_mut() {
            None if self.root.is_some() => self.problem = Some("Source contains multiple documents; please use YAML.parseAllDocuments()".into()),
            None => self.root = Some(value),
            Some((V::Arr(items), ..)) => items.borrow_mut().push(value),
            Some((map, _, key)) => match key.take() {
                Some(key) => map.set(key, value),
                None => {
                    let name = if value.is_null() { String::new() } else if value.is_object() { value.json() } else { value.text() };
                    if map.has(&name) {
                        self.problem.get_or_insert_with(|| "Map keys must be unique".into());
                    }
                    *key = Some(name);
                }
            },
        }
    }
}
impl MarkedEventReceiver for Document {
    fn on_event(&mut self, event: Event, _: Marker) {
        match event {
            Event::Scalar(text, style, anchor, tag) => self.add(scalar(text, style, tag.as_ref()), anchor),
            Event::SequenceStart(anchor, _) => self.open.push((V::arr(), anchor, None)),
            Event::MappingStart(anchor, _) => self.open.push((V::obj(), anchor, None)),
            Event::SequenceEnd | Event::MappingEnd => {
                if let Some((value, anchor, _)) = self.open.pop() {
                    self.add(value, anchor);
                }
            }
            Event::Alias(anchor) => {
                let value = self.anchors.get(&anchor).cloned().unwrap_or(V::Null);
                self.add(value, 0);
            }
            _ => {}
        }
    }
}
fn scalar(text: String, style: TScalarStyle, tag: Option<&Tag>) -> V {
    let core = tag.filter(|tag| tag.handle == "tag:yaml.org,2002:").map(|tag| tag.suffix.as_str());
    if tag.is_some() && !matches!(core, Some("null" | "bool" | "int" | "float")) || tag.is_none() && style != TScalarStyle::Plain {
        return text.into();
    }
    let digits = |from: usize, radix: u32| text[from..].chars().fold(0.0, |all, digit| all * f64::from(radix) + f64::from(digit.to_digit(radix).unwrap_or(0)));
    match text.as_str() {
        "" | "~" | "null" | "Null" | "NULL" => V::Null,
        "true" | "True" | "TRUE" => true.into(),
        "false" | "False" | "FALSE" => false.into(),
        ".nan" | ".NaN" | ".NAN" => f64::NAN.into(),
        ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" => f64::INFINITY.into(),
        "-.inf" | "-.Inf" | "-.INF" => f64::NEG_INFINITY.into(),
        _ if re!("^0o[0-7]+$").test(&text) => digits(2, 8).into(),
        _ if re!("^0x[0-9a-fA-F]+$").test(&text) => digits(2, 16).into(),
        _ if re!(r"^[-+]?(?:[0-9]+|(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?)$").test(&text) => text::parse_float(&text).into(),
        _ => text.into(),
    }
}
