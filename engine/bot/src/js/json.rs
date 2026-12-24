//! JSON as JavaScript reads and writes it: the same numbers, the same order of keys, the same escapes.
use std::fmt::Write;

use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};

use super::V;
use crate::error::{Error, Result};

struct Reader;
impl<'de> Visitor<'de> for Reader {
    type Value = V;
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("JSON")
    }
    fn visit_bool<E>(self, value: bool) -> std::result::Result<V, E> {
        Ok(V::Bool(value))
    }
    fn visit_i64<E>(self, value: i64) -> std::result::Result<V, E> {
        Ok(V::Num(value as f64))
    }
    fn visit_u64<E>(self, value: u64) -> std::result::Result<V, E> {
        Ok(V::Num(value as f64))
    }
    fn visit_f64<E>(self, value: f64) -> std::result::Result<V, E> {
        Ok(V::Num(value))
    }
    fn visit_str<E>(self, value: &str) -> std::result::Result<V, E> {
        Ok(V::from(value))
    }
    fn visit_unit<E>(self) -> std::result::Result<V, E> {
        Ok(V::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> std::result::Result<V, A::Error> {
        let mut out = Vec::new();
        while let Some(item) = items.next_element::<V>()? {
            out.push(item);
        }
        Ok(V::from_list(out))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> std::result::Result<V, A::Error> {
        let out = V::obj();
        while let Some((key, value)) = entries.next_entry::<std::borrow::Cow<'de, str>, V>()? {
            out.set(&*key, value);
        }
        Ok(out)
    }
}
impl<'de> Deserialize<'de> for V {
    fn deserialize<D: Deserializer<'de>>(source: D) -> std::result::Result<V, D::Error> {
        source.deserialize_any(Reader)
    }
}

pub fn parse(text: &str) -> Result<V> {
    let read = |text: &str| serde_json::from_str(text).map_err(|error| Error::named("SyntaxError", format!("The JSON is not valid: {error}")));
    read(text).or_else(|error| {
        // Node cuts texts between the two halves of an emoji and writes the half that is left. Rust has no such text.
        let whole = halves(text);
        if whole == text { Err(error) } else { read(&whole) }
    })
}
fn halves(text: &str) -> String {
    crate::re!(r"(\\\\)|\\u[dD][89abAB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2}|\\u[dD][89a-fA-F][0-9a-fA-F]{2}", "g").replace(text, |found| if found.end - found.start == 6 { "\\ufffd".into() } else { found.s(0).into() })
}

pub fn number(value: f64) -> String {
    if value.is_nan() {
        return "NaN".into();
    }
    if value.is_infinite() {
        return if value > 0.0 { "Infinity" } else { "-Infinity" }.into();
    }
    if value.fract() == 0.0 && value.abs() < 1e15 {
        return (value as i64).to_string();
    }
    ryu_js::Buffer::new().format_finite(value).to_string()
}
fn write_text(out: &mut String, text: &str) {
    out.push('"');
    let mut from = 0;
    for (at, byte) in text.bytes().enumerate() {
        let escape = match byte {
            b'"' => "\\\"",
            b'\\' => "\\\\",
            b'\n' => "\\n",
            b'\r' => "\\r",
            b'\t' => "\\t",
            8 => "\\b",
            12 => "\\f",
            0..=31 => "",
            _ => continue,
        };
        out.push_str(&text[from..at]);
        if escape.is_empty() {
            let _ = write!(out, "\\u{byte:04x}");
        } else {
            out.push_str(escape);
        }
        from = at + 1;
    }
    out.push_str(&text[from..]);
    out.push('"');
}
fn write(out: &mut String, value: &V, indent: Option<usize>) {
    let line = |out: &mut String, depth: usize| {
        out.push('\n');
        out.extend(std::iter::repeat_n(' ', depth * 2));
    };
    match value {
        V::Undefined | V::Null => out.push_str("null"),
        V::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        V::Num(n) if n.is_finite() => {
            if n.fract() == 0.0 && n.abs() < 1e15 {
                let _ = write!(out, "{}", *n as i64);
            } else {
                out.push_str(ryu_js::Buffer::new().format_finite(*n));
            }
        }
        V::Num(_) => out.push_str("null"),
        V::Str(s) => write_text(out, s),
        V::Arr(items) => {
            let items = items.borrow();
            out.push('[');
            for (at, item) in items.iter().enumerate() {
                if at > 0 {
                    out.push(',');
                }
                if let Some(depth) = indent {
                    line(out, depth + 1);
                }
                write(out, item, indent.map(|depth| depth + 1));
            }
            if let (Some(depth), false) = (indent, items.is_empty()) {
                line(out, depth);
            }
            out.push(']');
        }
        V::Obj(map) => {
            out.push('{');
            let mut first = true;
            for (key, value) in map.borrow().iter().filter(|(_, value)| !value.is_undefined()) {
                if !first {
                    out.push(',');
                }
                first = false;
                if let Some(depth) = indent {
                    line(out, depth + 1);
                }
                write_text(out, key);
                out.push_str(if indent.is_some() { ": " } else { ":" });
                write(out, value, indent.map(|depth| depth + 1));
            }
            if let (Some(depth), false) = (indent, first) {
                line(out, depth);
            }
            out.push('}');
        }
    }
}
pub fn stringify(value: &V) -> String {
    let mut out = String::new();
    write(&mut out, value, None);
    out
}
/// Adds the JSON of a value to a text, so a large state needs one buffer only.
pub fn stringify_into(out: &mut String, value: &V) {
    write(out, value, None);
}
pub fn pretty(value: &V) -> String {
    let mut out = String::new();
    write(&mut out, value, Some(0));
    out
}
