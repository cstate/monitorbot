//! Regular expressions in the notation of JavaScript, so a pattern is the same text in both programs.
use std::sync::OnceLock;

use fancy_regex::{Regex, RegexBuilder};

use super::V;

pub struct Re {
    /// Right for ASCII texts, where the word borders of Unicode and of JavaScript are the same.
    regex: Regex,
    /// Right for every text, but slower. Made for the first text that needs it.
    exact: OnceLock<Regex>,
    /// The pattern and the flags i, m and s, when it has a word border.
    border: Option<(String, [bool; 3])>,
    names: Names,
    global: bool,
}
type Names = std::sync::Arc<Vec<(String, usize)>>;
/// One match. `s(1)` is the text of group 1, or "" when it took no part.
#[derive(Clone, Debug)]
pub struct Found {
    groups: Vec<Option<String>>,
    names: Names,
    /// Where the match starts and ends, in bytes.
    pub start: usize,
    pub end: usize,
}
impl Found {
    pub fn get(&self, group: usize) -> Option<&str> {
        self.groups.get(group).and_then(|text| text.as_deref())
    }
    pub fn s(&self, group: usize) -> &str {
        self.get(group).unwrap_or("")
    }
    /// The group as a value: undefined when it took no part.
    pub fn v(&self, group: usize) -> V {
        self.get(group).map_or(V::Undefined, V::from)
    }
    pub fn name(&self, name: &str) -> Option<&str> {
        self.names.iter().find(|(known, _)| known == name).and_then(|(_, group)| self.get(*group))
    }
    pub fn has(&self, group: usize) -> bool {
        self.get(group).is_some()
    }
}

/// `\s` of JavaScript: that of Rust also has U+0085 and lacks U+FEFF.
const SPACE: &str = r"\x09-\x0D \x{A0}\x{1680}\x{2000}-\x{200A}\x{2028}\x{2029}\x{202F}\x{205F}\x{3000}\x{FEFF}";
const NOT_SPACE: &str = r"[^\x09-\x0D \x{A0}\x{1680}\x{2000}-\x{200A}\x{2028}\x{2029}\x{202F}\x{205F}\x{3000}\x{FEFF}]";
/// The pattern in the notation of the Rust library. Only the notation differs: `\d` and `\w` are ASCII, `.` stops at every
/// line end of JavaScript, and `[`, `{` and `&&` can stand for themselves.
fn translate(pattern: &str, dot_all: bool, exact: bool) -> String {
    let chars: Vec<char> = pattern.chars().collect();
    let (mut out, mut at, mut class) = (String::with_capacity(pattern.len() + 16), 0, false);
    while at < chars.len() {
        let c = chars[at];
        let next = chars.get(at + 1).copied();
        match c {
            '\\' => {
                at += 1;
                match next {
                    Some('d') => out.push_str(if class { "0-9" } else { "[0-9]" }),
                    Some('D') => out.push_str("[^0-9]"),
                    Some('w') => out.push_str(if class { "0-9A-Za-z_" } else { "[0-9A-Za-z_]" }),
                    Some('W') => out.push_str("[^0-9A-Za-z_]"),
                    Some('s') if class => out.push_str(SPACE),
                    Some('s') => out.push_str(&format!("[{SPACE}]")),
                    Some('S') => out.push_str(if class { "\\S" } else { NOT_SPACE }),
                    Some('b') if class => out.push_str("\\x08"),
                    Some(border @ ('b' | 'B')) => out.push_str(match (border, exact) {
                        ('b', false) => "\\b",
                        ('b', true) => "(?:(?<=[0-9A-Za-z_])(?![0-9A-Za-z_])|(?<![0-9A-Za-z_])(?=[0-9A-Za-z_]))",
                        (_, false) => "\\B",
                        (_, true) => "(?:(?<=[0-9A-Za-z_])(?=[0-9A-Za-z_])|(?<![0-9A-Za-z_])(?![0-9A-Za-z_]))",
                    }),
                    Some('0') => out.push_str("\\x00"),
                    Some('u') => {
                        if chars.get(at + 1) == Some(&'{') {
                            out.push_str("\\x");
                        } else {
                            let code: String = chars[at + 1..(at + 5).min(chars.len())].iter().collect();
                            out.push_str(&format!("\\x{{{code}}}"));
                            at += 4;
                        }
                    }
                    Some('/') => out.push('/'),
                    Some('k') => out.push_str("\\k"),
                    Some(other) if other.is_ascii_punctuation() || other.is_ascii_alphanumeric() => {
                        out.push('\\');
                        out.push(other);
                    }
                    Some(other) => out.push(other),
                    None => out.push_str("\\\\"),
                }
            }
            '[' if !class => {
                class = true;
                if next == Some('^') && chars.get(at + 2) == Some(&']') {
                    out.push_str("(?s:.)");
                    at += 2;
                    class = false;
                } else if next == Some(']') {
                    out.push_str("[^\\s\\S]");
                    at += 1;
                    class = false;
                } else {
                    out.push('[');
                    if next == Some('^') {
                        out.push('^');
                        at += 1;
                    }
                }
            }
            ']' if class => {
                class = false;
                out.push(']');
            }
            '[' => out.push_str("\\["),
            '&' | '~' if class => {
                out.push('\\');
                out.push(c);
            }
            '-' if class && next == Some('-') => out.push_str("\\-"),
            '.' if !class && !dot_all => out.push_str("[^\\n\\r\\x{2028}\\x{2029}]"),
            '{' if !class => {
                let rest: String = chars[at + 1..].iter().take_while(|c| **c != '}').collect();
                let count = chars.get(at + 1 + rest.chars().count()) == Some(&'}') && !rest.is_empty() && rest.starts_with(|c: char| c.is_ascii_digit()) && rest.chars().all(|c| c.is_ascii_digit() || c == ',') && rest.matches(',').count() < 2;
                out.push_str(if count { "{" } else { "\\{" });
                if count {
                    out.push_str(&rest);
                    out.push('}');
                    at += rest.chars().count() + 1;
                }
            }
            '}' if !class => out.push_str("\\}"),
            other => out.push(other),
        }
        at += 1;
    }
    out
}

fn build(pattern: &str, [any_case, lines, dot_all]: [bool; 3], exact: bool) -> Option<Regex> {
    RegexBuilder::new(&translate(pattern, dot_all, exact)).case_insensitive(any_case).multi_line(lines).crlf(lines).dot_matches_new_line(true).build().ok()
}

impl Re {
    /// `new RegExp(pattern, flags)`. None when the pattern is not valid.
    pub fn parse(pattern: &str, flags: &str) -> Option<Re> {
        let has = |flag| flags.contains(flag);
        let kinds = [has('i'), has('m'), has('s')];
        let border = (pattern.contains("\\b") || pattern.contains("\\B")).then(|| (pattern.to_string(), kinds));
        let regex = build(pattern, kinds, false)?;
        let names = regex.capture_names().enumerate().filter_map(|(group, name)| name.map(|name| (name.to_string(), group))).collect();
        Some(Re { regex, exact: OnceLock::new(), border, names: Names::new(names), global: has('g') })
    }
    fn of(&self, text: &str) -> &Regex {
        match &self.border {
            Some((pattern, kinds)) if !text.is_ascii() => self.exact.get_or_init(|| build(pattern, *kinds, true).unwrap_or_else(|| self.regex.clone())),
            _ => &self.regex,
        }
    }
    /// For a pattern in the program. `re!("pattern", "gi")` keeps the result.
    #[track_caller]
    pub fn new(pattern: &str, flags: &str) -> Re {
        Re::parse(pattern, flags).unwrap_or_else(|| panic!("the pattern is not valid: {pattern} -> {}", translate(pattern, flags.contains('s'), false)))
    }
    pub fn test(&self, text: impl AsRef<str>) -> bool {
        self.of(text.as_ref()).is_match(text.as_ref()).unwrap_or(false)
    }
    /// `regex.exec(text)` for the first match, or `text.match(regex)` without the g flag.
    pub fn exec(&self, text: impl AsRef<str>) -> Option<Found> {
        self.exec_from(text.as_ref(), 0)
    }
    /// The first match that starts at `from` (bytes) or later.
    pub fn exec_from(&self, text: &str, from: usize) -> Option<Found> {
        if from > text.len() {
            return None;
        }
        let found = self.of(text).captures_from_pos(text, from).ok()??;
        let whole = found.get(0)?;
        Some(Found {
            start: whole.start(),
            end: whole.end(),
            groups: (0..found.len()).map(|group| found.get(group).map(|m| m.as_str().to_string())).collect(),
            names: self.names.clone(),
        })
    }
    /// `[...text.matchAll(regex)]`
    pub fn all(&self, text: impl AsRef<str>) -> Vec<Found> {
        let (text, mut out, mut from) = (text.as_ref(), Vec::new(), 0);
        while let Some(found) = self.exec_from(text, from) {
            from = if found.end > found.start { found.end } else { found.end + text[found.end..].chars().next().map_or(1, char::len_utf8) };
            out.push(found);
        }
        out
    }
    /// `text.replace(regex, make)`: every match with the g flag, else the first one.
    pub fn replace(&self, text: impl AsRef<str>, mut make: impl FnMut(&Found) -> String) -> String {
        let text = text.as_ref();
        let found = if self.global { self.all(text) } else { self.exec(text).into_iter().collect() };
        let (mut out, mut from) = (String::with_capacity(text.len()), 0);
        for one in &found {
            out.push_str(&text[from..one.start]);
            out.push_str(&make(one));
            from = one.end;
        }
        out.push_str(&text[from..]);
        out
    }
    /// `text.replace(regex, 'text with $1 and $&')`
    pub fn swap(&self, text: impl AsRef<str>, with: &str) -> String {
        self.replace(text, |found| {
            let (mut out, mut rest) = (String::new(), with);
            while let Some(at) = rest.find('$') {
                out.push_str(&rest[..at]);
                rest = &rest[at + 1..];
                let digits = rest.bytes().take_while(u8::is_ascii_digit).take(2).count();
                if rest.starts_with('&') {
                    out.push_str(found.s(0));
                    rest = &rest[1..];
                } else if rest.starts_with('$') {
                    out.push('$');
                    rest = &rest[1..];
                } else if digits > 0 {
                    let count = found.groups.len();
                    let used = if digits == 2 && rest[..2].parse::<usize>().is_ok_and(|n| n > 0 && n < count) { 2 } else { 1 };
                    match rest[..used].parse::<usize>() {
                        Ok(group) if group > 0 && group < count => out.push_str(found.s(group)),
                        _ => {
                            out.push('$');
                            out.push_str(&rest[..used]);
                        }
                    }
                    rest = &rest[used..];
                } else {
                    out.push('$');
                }
            }
            out.push_str(rest);
            out
        })
    }
    /// `text.split(regex)`, without the groups.
    pub fn split(&self, text: impl AsRef<str>) -> Vec<String> {
        let (text, mut out, mut from) = (text.as_ref(), Vec::new(), 0);
        for found in self.all(text) {
            if found.end == found.start && (found.start == 0 || found.start >= text.len()) {
                continue;
            }
            out.push(text[from..found.start].to_string());
            from = found.end;
        }
        out.push(text[from..].to_string());
        out
    }
}

/// `re!("pattern")` or `re!("pattern", "gi")`: a pattern in the notation of JavaScript, made once.
#[macro_export]
macro_rules! re {
    ($pattern:expr) => {
        $crate::re!($pattern, "")
    };
    ($pattern:expr, $flags:expr) => {{
        static RE: std::sync::LazyLock<$crate::js::Re> = std::sync::LazyLock::new(|| $crate::js::Re::new($pattern, $flags));
        &*RE
    }};
}
