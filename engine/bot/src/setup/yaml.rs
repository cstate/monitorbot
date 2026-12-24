//! `YAML.parse(text)` of the npm package `yaml` 2: YAML 1.2 with the core rules, so `yes` and `2024-01-02` are texts.
use std::collections::HashMap;

use yaml_rust2::{
    Event,
    parser::{Parser, Tag},
    scanner::{ScanError, TScalarStyle as Style},
};

use crate::prelude::*;

/// Deeper than any real file. Node stops at the end of its stack.
const MAX_DEPTH: usize = 1000;
/// `maxAliasCount`: a short text must not grow to gigabytes.
const MAX_ALIASES: usize = 100;
const MAX_REPAIRS: usize = 1000;

fn wrong(message: impl Into<String>) -> Error {
    Error::named("YAMLParseError", message)
}
/// The value of a text without quotes.
fn plain(text: &str) -> V {
    if text.is_empty() || re!(r"^(?:~|[Nn]ull|NULL)$").test(text) {
        V::Null
    } else if re!(r"^(?:[Tt]rue|TRUE|[Ff]alse|FALSE)$").test(text) {
        V::Bool(text.starts_with(['t', 'T']))
    } else if re!(r"^(?:0o[0-7]+|0x[0-9a-fA-F]+)$").test(text) {
        text::number(text).into()
    } else if re!(r"^(?:[-+]?\.(?:inf|Inf|INF)|\.nan|\.NaN|\.NAN)$").test(text) {
        if text.to_ascii_lowercase().ends_with("nan") { f64::NAN } else if text.starts_with('-') { f64::NEG_INFINITY } else { f64::INFINITY }.into()
    } else if re!(r"^[-+]?(?:[0-9]+|(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)[eE][-+]?[0-9]+|\.[0-9]+|[0-9]+\.[0-9]*)$").test(text) {
        text::number(text).into()
    } else {
        text.into()
    }
}
fn scalar(text: &str, style: Style, tag: Option<&Tag>) -> V {
    match tag {
        None if style == Style::Plain => plain(text),
        None => text.into(),
        Some(tag) => {
            let value = plain(text);
            let fits = tag.handle == "tag:yaml.org,2002:"
                && match tag.suffix.as_str() {
                    "null" => value.is_null(),
                    "bool" => value.is_bool(),
                    "int" => value.is_num() && !text.contains(['.', 'e', 'E']) || text.starts_with("0x"),
                    "float" => value.is_num() && text.contains(['.', 'e', 'E']) && !text.starts_with("0x"),
                    _ => false,
                };
            if fits { value } else { text.into() }
        }
    }
}
/// The name of a key in an object. A list or an object as a key becomes its YAML text.
fn name(key: &V) -> String {
    match key {
        V::Null => String::new(),
        V::Arr(items) if items.borrow().is_empty() => "[]".into(),
        V::Arr(_) => format!("[ {} ]", key.list().iter().map(flow).collect::<Vec<_>>().join(", ")),
        V::Obj(map) if map.borrow().is_empty() => "{}".into(),
        V::Obj(_) => format!("{{ {} }}", key.entries().iter().map(|(name, value)| if value.is_null() { name.to_string() } else { format!("{name}: {}", flow(value)) }).collect::<Vec<_>>().join(", ")),
        other => other.text(),
    }
}
fn flow(value: &V) -> String {
    if value.is_null() { "null".into() } else { name(value) }
}

struct Open {
    value: V,
    /// The keys of an object as they were read: `1` and `"1"` are not the same key.
    keys: Vec<V>,
    key: Option<V>,
    anchor: usize,
    aliases: usize,
}
struct Anchor {
    value: V,
    /// How often it was used, and how many uses are inside of it.
    count: usize,
    aliases: usize,
}
#[derive(Default)]
struct Loader {
    open: Vec<Open>,
    anchors: HashMap<usize, Anchor>,
    done: Option<V>,
}
impl Loader {
    fn start(&mut self, value: V, anchor: usize) -> Result<()> {
        if self.open.len() >= MAX_DEPTH {
            return Err(wrong("Maximum call stack size exceeded"));
        }
        self.open.push(Open { value, keys: Vec::new(), key: None, anchor, aliases: 0 });
        Ok(())
    }
    /// A finished value goes into the list or object around it.
    fn put(&mut self, value: V, anchor: usize, aliases: usize) -> Result<()> {
        if anchor > 0 {
            self.anchors.insert(anchor, Anchor { value: value.clone(), count: 1, aliases });
        }
        let Some(around) = self.open.last_mut() else {
            self.done = Some(value);
            return Ok(());
        };
        around.aliases = around.aliases.max(aliases);
        if around.value.is_arr() {
            around.value.push(value);
        } else if let Some(key) = around.key.take() {
            around.value.set(name(&key), value);
        } else {
            if !value.is_object() && around.value.has(&name(&value)) && around.keys.contains(&value) {
                return Err(wrong("Map keys must be unique"));
            }
            around.keys.push(value.clone());
            around.key = Some(value);
        }
        Ok(())
    }
    fn take(&mut self, event: Event) -> Result<()> {
        match event {
            Event::Scalar(text, style, anchor, tag) => self.put(scalar(&text, style, tag.as_ref()), anchor, 1),
            Event::SequenceStart(anchor, _) => self.start(V::arr(), anchor),
            Event::MappingStart(anchor, _) => self.start(V::obj(), anchor),
            Event::SequenceEnd | Event::MappingEnd => match self.open.pop() {
                Some(Open { value, anchor, aliases, .. }) => self.put(value, anchor, aliases),
                None => Ok(()),
            },
            Event::Alias(id) => {
                let Some(anchor) = self.anchors.get_mut(&id) else { return Err(wrong("Unresolved alias (the anchor must be set before the alias)")) };
                anchor.count += 1;
                let aliases = anchor.count * anchor.aliases;
                if aliases > MAX_ALIASES {
                    return Err(wrong("Excessive alias count indicates a resource exhaustion attack"));
                }
                let value = anchor.value.clone();
                self.put(value, 0, aliases)
            }
            _ => Ok(()),
        }
    }
}

/// Two things that the scanner refuses and that are valid YAML: a tab after `key:`, and an emoji as two `\uXXXX`, as JSON has it.
/// Changes the text at the place of the error. False when the error is another one.
fn repair(text: &mut Vec<char>, error: &ScanError) -> bool {
    let at = error.marker().index();
    if error.info() == "':' must be followed by a valid YAML whitespace" && at > 0 && text.get(at - 1) == Some(&'\t') {
        text[at - 1] = ' ';
        return true;
    }
    if !error.info().ends_with("found invalid Unicode character escape code") || text.get(at) != Some(&'"') {
        return false;
    }
    let unit = |text: &[char], at: usize| (text.get(at..at + 2)? == ['\\', 'u']).then(|| u32::from_str_radix(&text.get(at + 2..at + 6)?.iter().collect::<String>(), 16).ok()).flatten();
    let (mut from, mut changed) = (at + 1, false);
    while from < text.len() && text[from] != '"' {
        match unit(text, from) {
            Some(half @ 0xd800..0xe000) => {
                let low = unit(text, from + 6).filter(|low| half < 0xdc00 && (0xdc00..0xe000).contains(low));
                let (code, used) = low.map_or((0xfffd, 6), |low| (0x10000 + ((half - 0xd800) << 10) + (low - 0xdc00), 12));
                text.splice(from..from + used, format!("\\U{code:08x}").chars());
                changed = true;
                from += 10;
            }
            _ if text[from] == '\\' => from += 2,
            _ => from += 1,
        }
    }
    changed
}
fn read(text: &str, back: impl Fn(String) -> String) -> std::result::Result<Result<V>, ScanError> {
    let (mut parser, mut loader, mut documents) = (Parser::new_from_str(text), Loader::default(), 0);
    loop {
        let taken = match parser.next_token()?.0 {
            Event::StreamEnd => return Ok(Ok(loader.done.unwrap_or(V::Null))),
            Event::DocumentStart => {
                documents += 1;
                if documents > 1 { Err(wrong("Source contains multiple documents; please use YAML.parseAllDocuments()")) } else { Ok(()) }
            }
            Event::Scalar(value, Style::Plain, ..) if value.starts_with(['|', '>']) => Err(wrong("A block scalar cannot stand in a flow collection")),
            Event::Scalar(value, style, anchor, tag) => loader.take(Event::Scalar(back(value), style, anchor, tag)),
            other => loader.take(other),
        };
        if let Err(error) = taken {
            return Ok(Err(error));
        }
    }
}

/// The value of a text with one document. An empty text is null.
pub fn parse(text: &str) -> Result<V> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text).replace("\r\n", "\n");
    // Inside a text these two are characters as any other. The scanner would see an end there.
    let mut free = ('\u{f0000}'..='\u{f1000}').filter(|c| !text.contains(*c));
    let marks: Vec<(char, char)> = ['\0', '\r'].into_iter().filter(|c| text.contains(*c)).filter_map(|c| Some((c, free.next()?))).collect();
    let mut text = marks.iter().fold(text, |text, (from, to)| text.replace(*from, &to.to_string()));
    let back = |text: String| marks.iter().fold(text, |text, (from, to)| text.replace(*to, &from.to_string()));
    for _ in 0..MAX_REPAIRS {
        // The library must not end the program over a strange file.
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| read(&text, back))) {
            Ok(Ok(done)) => return done,
            Ok(Err(error)) => {
                let mut chars = text.chars().collect();
                if !repair(&mut chars, &error) {
                    return Err(wrong(error.to_string()));
                }
                text = chars.into_iter().collect();
            }
            Err(_) => break,
        }
    }
    Err(wrong("This YAML cannot be read."))
}
