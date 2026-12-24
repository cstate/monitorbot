//! Texts with the rules of JavaScript: lengths and places count UTF-16 units.
use std::cmp::Ordering;

pub fn len(text: &str) -> usize {
    if text.is_ascii() { text.len() } else { text.chars().map(char::len_utf16).sum() }
}
/// The bounds of `slice(from, to)` in something with `len` items.
pub fn range(len: usize, from: isize, to: Option<isize>) -> (usize, usize) {
    let place = |at: isize| if at < 0 { (len as isize + at).max(0) as usize } else { (at as usize).min(len) };
    let (from, to) = (place(from), place(to.unwrap_or(len as isize)));
    (from, to.max(from))
}
/// `text.slice(from, to)`. Half of a character outside of the basic plane is left out.
pub fn slice(text: &str, from: isize, to: Option<isize>) -> &str {
    let (from, to) = range(len(text), from, to);
    if text.is_ascii() {
        return &text[from..to];
    }
    let (mut unit, mut start, mut end) = (0, text.len(), text.len());
    for (at, c) in text.char_indices() {
        if unit >= from && start == text.len() {
            start = at;
        }
        if unit + c.len_utf16() > to {
            end = at;
            break;
        }
        unit += c.len_utf16();
    }
    if start >= end { "" } else { &text[start..end] }
}
/// `text.slice(0, max)`
pub fn cut(text: &str, max: usize) -> &str {
    slice(text, 0, Some(max as isize))
}
fn is_space(c: char) -> bool {
    c.is_whitespace() && c != '\u{85}' || c == '\u{feff}'
}
/// `text.trim()`
pub fn trim(text: &str) -> &str {
    text.trim_matches(is_space)
}
pub fn trim_start(text: &str) -> &str {
    text.trim_start_matches(is_space)
}
pub fn trim_end(text: &str) -> &str {
    text.trim_end_matches(is_space)
}
/// `Number(text)`
pub fn number(text: &str) -> f64 {
    let text = trim(text);
    if text.is_empty() {
        return 0.0;
    }
    for (prefix, base) in [("0x", 16), ("0X", 16), ("0b", 2), ("0B", 2), ("0o", 8), ("0O", 8)] {
        if let Some(digits) = text.strip_prefix(prefix) {
            return if digits.is_empty() || !digits.chars().all(|c| c.is_digit(base)) { f64::NAN } else { digits.chars().fold(0.0, |sum, c| sum * f64::from(base) + f64::from(c.to_digit(base).unwrap_or(0))) };
        }
    }
    match text.trim_start_matches(['+', '-']) {
        "Infinity" if text.len() <= 9 => return if text.starts_with('-') { f64::NEG_INFINITY } else { f64::INFINITY },
        rest if rest.starts_with(|c: char| c.is_ascii_digit() || c == '.') && text.len() - rest.len() <= 1 => {}
        _ => return f64::NAN,
    }
    text.parse().unwrap_or(f64::NAN)
}
/// `parseInt(text, 10)`
pub fn parse_int(text: &str) -> f64 {
    let text = trim(text);
    let (sign, digits) = match text.strip_prefix('-') {
        Some(rest) => (-1.0, rest),
        None => (1.0, text.strip_prefix('+').unwrap_or(text)),
    };
    let end = digits.find(|c: char| !c.is_ascii_digit()).unwrap_or(digits.len());
    if end == 0 { f64::NAN } else { sign * digits[..end].parse::<f64>().unwrap_or(f64::NAN) }
}
/// `parseFloat(text)`
pub fn parse_float(text: &str) -> f64 {
    crate::re!(r"^\s*[+-]?(?:\d+\.?\d*(?:[eE][+-]?\d+)?|\.\d+(?:[eE][+-]?\d+)?)").exec(text).map_or(f64::NAN, |found| number(found.s(0)))
}
/// `Math.round(value)`: a half goes up, also for negative numbers.
pub fn round(value: f64) -> f64 {
    (value + 0.5).floor()
}
/// `value.toFixed(digits)`
pub fn fixed(value: f64, digits: usize) -> String {
    format!("{value:.digits$}")
}
/// `encodeURIComponent(text)`
pub fn encode_component(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&byte) { out.push(byte as char) } else { out.push_str(&format!("%{byte:02X}")) }
    }
    out
}
/// `decodeURIComponent(text)`. None where JavaScript throws a URIError.
pub fn decode_component(text: &str) -> Option<String> {
    let (bytes, mut out, mut at) = (text.as_bytes(), Vec::with_capacity(text.len()), 0);
    while at < bytes.len() {
        if bytes[at] == b'%' {
            out.push(u8::from_str_radix(text.get(at + 1..at + 3)?, 16).ok()?);
            at += 3;
        } else {
            out.push(bytes[at]);
            at += 1;
        }
    }
    String::from_utf8(out).ok()
}
/// `a.localeCompare(b)` for the texts here: letters without accent and case first, then accents, then small before large letters.
pub fn locale_compare(a: &str, b: &str) -> Ordering {
    fn base(c: char) -> (u8, char) {
        let c = match c {
            'à'..='å' | 'À'..='Å' | 'ą' | 'Ą' | 'ā' | 'Ā' => 'a',
            'ç' | 'Ç' | 'č' | 'Č' | 'ć' | 'Ć' => 'c',
            'è'..='ë' | 'È'..='Ë' | 'ę' | 'Ę' | 'ė' | 'Ė' | 'ē' | 'Ē' => 'e',
            'ì'..='ï' | 'Ì'..='Ï' | 'į' | 'Į' | 'ī' | 'Ī' => 'i',
            'ñ' | 'Ñ' => 'n',
            'ò'..='ö' | 'Ò'..='Ö' => 'o',
            'š' | 'Š' | 'ś' | 'Ś' => 's',
            'ù'..='ü' | 'Ù'..='Ü' | 'ų' | 'Ų' | 'ū' | 'Ū' => 'u',
            'ž' | 'Ž' | 'ź' | 'Ź' | 'ż' | 'Ż' => 'z',
            other => other.to_lowercase().next().unwrap_or(other),
        };
        const MARKS: &str = "_-,;:!?.'\"()[]{}@*/\\&#%`^+<=>|~$";
        match MARKS.find(c) {
            _ if c.is_whitespace() => (0, c),
            Some(at) => (1, char::from(at as u8)),
            None if c.is_numeric() => (2, c),
            None if c.is_alphabetic() => (3, c),
            None => (1, c),
        }
    }
    a.chars().map(base).cmp(b.chars().map(base)).then_with(|| a.to_lowercase().cmp(&b.to_lowercase())).then_with(|| b.cmp(a))
}
/// `new URLSearchParams(entries).toString()`
pub fn form(entries: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new()).extend_pairs(entries).finish()
}
