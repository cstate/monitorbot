//! A value with the rules of a JavaScript value. MonitorBot exists twice, on Node and here, and both read and write the
//! same state files. Objects and arrays are shared and changed in place, exactly as there, so each function can be compared line by line.
use std::{cell::RefCell, cmp::Ordering, collections::HashMap, fmt, rc::Rc};

use super::{json, text};

#[derive(Clone, Default)]
pub enum V {
    #[default]
    Undefined,
    Null,
    Bool(bool),
    Num(f64),
    Str(Rc<str>),
    Arr(Rc<RefCell<Vec<V>>>),
    Obj(Rc<RefCell<Map>>),
}

/// The keys and values of an object in the order of JavaScript: whole numbers first, then the order of insertion.
#[derive(Default, Clone)]
pub struct Map {
    entries: Vec<Option<(Rc<str>, V)>>,
    live: usize,
    index: Option<HashMap<Rc<str>, u32>>,
    numbers: bool,
}
const INDEX_FROM: usize = 16;
thread_local!(static KEYS: RefCell<HashMap<Box<str>, Rc<str>>> = RefCell::new(HashMap::new()));
/// Objects of one kind share the text of their keys, so ten thousand records do not hold "severity" ten thousand times.
pub fn key(text: &str) -> Rc<str> {
    if text.len() > 40 {
        return Rc::from(text);
    }
    KEYS.with_borrow_mut(|known| {
        if let Some(found) = known.get(text) {
            return found.clone();
        }
        let made: Rc<str> = Rc::from(text);
        if known.len() < 8192 {
            known.insert(Box::from(text), made.clone());
        }
        made
    })
}
fn whole(key: &str) -> Option<u32> {
    let bytes = key.as_bytes();
    if bytes.is_empty() || bytes.len() > 10 || !bytes.iter().all(u8::is_ascii_digit) || bytes[0] == b'0' && bytes.len() > 1 {
        return None;
    }
    key.parse().ok().filter(|n| *n != u32::MAX)
}
impl Map {
    fn position(&self, key: &str) -> Option<usize> {
        match &self.index {
            Some(index) => index.get(key).map(|at| *at as usize),
            None => self.entries.iter().position(|entry| entry.as_ref().is_some_and(|(name, _)| &**name == key)),
        }
    }
    pub fn len(&self) -> usize {
        self.live
    }
    pub fn is_empty(&self) -> bool {
        self.live == 0
    }
    pub fn get(&self, key: &str) -> Option<&V> {
        self.position(key).and_then(|at| self.entries[at].as_ref()).map(|(_, value)| value)
    }
    pub fn insert(&mut self, name: &str, value: V) {
        if let Some(at) = self.position(name) {
            if let Some(entry) = &mut self.entries[at] {
                entry.1 = value;
            }
            return;
        }
        let name = key(name);
        self.numbers |= whole(&name).is_some();
        if let Some(index) = &mut self.index {
            index.insert(name.clone(), self.entries.len() as u32);
        }
        self.entries.push(Some((name, value)));
        self.live += 1;
        if self.index.is_none() && self.live > INDEX_FROM {
            self.reindex();
        }
    }
    fn reindex(&mut self) {
        self.entries.retain(Option::is_some);
        self.index = (self.live > INDEX_FROM).then(|| self.entries.iter().enumerate().filter_map(|(at, entry)| entry.as_ref().map(|(name, _)| (name.clone(), at as u32))).collect());
    }
    pub fn remove(&mut self, key: &str) -> Option<V> {
        let at = self.position(key)?;
        let (name, value) = self.entries[at].take()?;
        self.live -= 1;
        if let Some(index) = &mut self.index {
            index.remove(&name);
        }
        if self.index.is_none() || self.entries.len() > 2 * self.live + 32 {
            self.reindex();
        }
        Some(value)
    }
    pub fn iter(&self) -> Box<dyn Iterator<Item = (&Rc<str>, &V)> + '_> {
        let all = self.entries.iter().flatten().map(|(name, value)| (name, value));
        if !self.numbers {
            return Box::new(all);
        }
        let mut sorted: Vec<_> = all.collect();
        sorted.sort_by(|(a, _), (b, _)| match (whole(a), whole(b)) {
            (Some(a), Some(b)) => a.cmp(&b),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        });
        Box::new(sorted.into_iter())
    }
}

/// `v("text")`, `v(5)`, `v(true)`: a value from a Rust value.
pub fn v(value: impl Into<V>) -> V {
    value.into()
}

impl V {
    pub fn obj() -> V {
        V::Obj(Rc::default())
    }
    pub fn arr() -> V {
        V::Arr(Rc::default())
    }
    pub fn from_list(list: Vec<V>) -> V {
        V::Arr(Rc::new(RefCell::new(list)))
    }

    // ---------- kinds ----------
    pub fn is_undefined(&self) -> bool {
        matches!(self, V::Undefined)
    }
    /// `value == null`: null or undefined.
    pub fn is_nullish(&self) -> bool {
        matches!(self, V::Undefined | V::Null)
    }
    pub fn is_null(&self) -> bool {
        matches!(self, V::Null)
    }
    pub fn is_str(&self) -> bool {
        matches!(self, V::Str(_))
    }
    /// `typeof value === 'number'`, so NaN counts too.
    pub fn is_num(&self) -> bool {
        matches!(self, V::Num(_))
    }
    pub fn is_bool(&self) -> bool {
        matches!(self, V::Bool(_))
    }
    pub fn is_arr(&self) -> bool {
        matches!(self, V::Arr(_))
    }
    /// `value && typeof value === 'object' && !Array.isArray(value)`
    pub fn is_obj(&self) -> bool {
        matches!(self, V::Obj(_))
    }
    /// `value && typeof value === 'object'`: an object or an array.
    pub fn is_object(&self) -> bool {
        matches!(self, V::Obj(_) | V::Arr(_))
    }
    /// `Number.isInteger(value)`
    pub fn is_integer(&self) -> bool {
        matches!(self, V::Num(n) if n.is_finite() && n.fract() == 0.0)
    }
    /// `Number.isFinite(value)`
    pub fn is_finite(&self) -> bool {
        matches!(self, V::Num(n) if n.is_finite())
    }
    pub fn type_of(&self) -> &'static str {
        match self {
            V::Undefined => "undefined",
            V::Bool(_) => "boolean",
            V::Num(_) => "number",
            V::Str(_) => "string",
            V::Null | V::Arr(_) | V::Obj(_) => "object",
        }
    }

    // ---------- conversions ----------
    pub fn truthy(&self) -> bool {
        match self {
            V::Undefined | V::Null => false,
            V::Bool(b) => *b,
            V::Num(n) => *n != 0.0 && !n.is_nan(),
            V::Str(s) => !s.is_empty(),
            V::Arr(_) | V::Obj(_) => true,
        }
    }
    pub fn falsy(&self) -> bool {
        !self.truthy()
    }
    /// The text when this is a string.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            V::Str(s) => Some(s),
            _ => None,
        }
    }
    /// The text of a string, and "" for everything else.
    pub fn s(&self) -> &str {
        self.as_str().unwrap_or("")
    }
    /// `String(value)`
    pub fn text(&self) -> String {
        match self {
            V::Undefined => "undefined".into(),
            V::Null => "null".into(),
            V::Bool(b) => b.to_string(),
            V::Num(n) => json::number(*n),
            V::Str(s) => s.to_string(),
            V::Arr(items) => items.borrow().iter().map(|item| if item.is_nullish() { String::new() } else { item.text() }).collect::<Vec<_>>().join(","),
            V::Obj(_) => "[object Object]".into(),
        }
    }
    /// `String(value || '')`
    pub fn text_or_empty(&self) -> String {
        if self.truthy() { self.text() } else { String::new() }
    }
    /// `String(value ?? '')`
    pub fn text_or_nullish(&self) -> String {
        if self.is_nullish() { String::new() } else { self.text() }
    }
    /// `Number(value)`
    pub fn num(&self) -> f64 {
        match self {
            V::Undefined | V::Obj(_) => f64::NAN,
            V::Null => 0.0,
            V::Bool(b) => f64::from(u8::from(*b)),
            V::Num(n) => *n,
            V::Str(s) => text::number(s),
            V::Arr(_) => text::number(&self.text()),
        }
    }
    pub fn as_num(&self) -> Option<f64> {
        match self {
            V::Num(n) => Some(*n),
            _ => None,
        }
    }
    /// The number, or `other` when this is not a finite number.
    pub fn num_or(&self, other: f64) -> f64 {
        self.as_num().filter(|n| n.is_finite()).unwrap_or(other)
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            V::Bool(b) => Some(*b),
            _ => None,
        }
    }
    /// `value || other`
    pub fn or(&self, other: impl Into<V>) -> V {
        if self.truthy() { self.clone() } else { other.into() }
    }
    pub fn or_else(&self, other: impl FnOnce() -> V) -> V {
        if self.truthy() { self.clone() } else { other() }
    }
    /// `value ?? other`
    pub fn nullish(&self, other: impl Into<V>) -> V {
        if self.is_nullish() { other.into() } else { self.clone() }
    }
    pub fn nullish_else(&self, other: impl FnOnce() -> V) -> V {
        if self.is_nullish() { other() } else { self.clone() }
    }
    /// `value ?? null`
    pub fn or_null(&self) -> V {
        self.nullish(V::Null)
    }

    // ---------- objects ----------
    /// `value.key` or `value?.key`. Undefined when there is no such key. It also answers `length` and the numbers of a list.
    pub fn get(&self, key: &str) -> V {
        match self {
            V::Obj(map) => map.borrow().get(key).cloned().unwrap_or_default(),
            V::Arr(items) if key == "length" => V::Num(items.borrow().len() as f64),
            V::Arr(items) => whole(key).and_then(|at| items.borrow().get(at as usize).cloned()).unwrap_or_default(),
            V::Str(s) if key == "length" => V::Num(text::len(s) as f64),
            _ => V::Undefined,
        }
    }
    /// `value?.a?.b?.c` as `value.dig("a.b.c")`
    pub fn dig(&self, path: &str) -> V {
        path.split('.').fold(self.clone(), |at, key| at.get(key))
    }
    /// The same as `get`, for a key that is a value.
    pub fn by(&self, key: &V) -> V {
        match key {
            V::Str(s) => self.get(s),
            V::Num(n) if n.fract() == 0.0 && *n >= 0.0 => match self {
                V::Arr(items) => items.borrow().get(*n as usize).cloned().unwrap_or_default(),
                _ => self.get(&key.text()),
            },
            _ => self.get(&key.text()),
        }
    }
    /// `value.key = other`. A value that cannot hold keys is a mistake in the program, as the TypeError on Node.
    #[track_caller]
    pub fn set(&self, key: impl AsRef<str>, value: impl Into<V>) {
        let (key, value) = (key.as_ref(), value.into());
        match self {
            V::Obj(map) => map.borrow_mut().insert(key, value),
            V::Arr(items) => {
                let at = whole(key).expect("a list has numbers as keys") as usize;
                let mut items = items.borrow_mut();
                if items.len() <= at {
                    items.resize(at + 1, V::Undefined);
                }
                items[at] = value;
            }
            _ => panic!("Cannot set properties of {} (setting '{key}')", self.type_of()),
        }
    }
    /// `delete value.key`
    pub fn delete(&self, key: &str) -> V {
        match self {
            V::Obj(map) => map.borrow_mut().remove(key).unwrap_or_default(),
            _ => V::Undefined,
        }
    }
    /// `Object.hasOwn(value, key)` and `key in value`
    pub fn has(&self, key: &str) -> bool {
        match self {
            V::Obj(map) => map.borrow().get(key).is_some(),
            V::Arr(items) => whole(key).is_some_and(|at| (at as usize) < items.borrow().len()),
            _ => false,
        }
    }
    /// `value.key ||= made`. Answers the value that is there now.
    pub fn or_set(&self, key: &str, made: impl FnOnce() -> V) -> V {
        let now = self.get(key);
        if now.truthy() {
            return now;
        }
        let made = made();
        self.set(key, made.clone());
        made
    }
    /// `value.key ??= made`
    pub fn nullish_set(&self, key: &str, made: impl FnOnce() -> V) -> V {
        let now = self.get(key);
        if !now.is_nullish() {
            return now;
        }
        let made = made();
        self.set(key, made.clone());
        made
    }
    /// `value.key += by`. Answers the new number.
    pub fn bump(&self, key: &str, by: f64) -> f64 {
        let next = self.get(key).num() + by;
        self.set(key, next);
        next
    }
    /// `Object.keys(value)`
    pub fn keys(&self) -> Vec<Rc<str>> {
        match self {
            V::Obj(map) => map.borrow().iter().map(|(key, _)| key.clone()).collect(),
            V::Arr(items) => (0..items.borrow().len()).map(|at| Rc::from(at.to_string())).collect(),
            _ => Vec::new(),
        }
    }
    /// `Object.values(value)`
    pub fn values(&self) -> Vec<V> {
        match self {
            V::Obj(map) => map.borrow().iter().map(|(_, value)| value.clone()).collect(),
            V::Arr(items) => items.borrow().clone(),
            _ => Vec::new(),
        }
    }
    /// `Object.entries(value)`
    pub fn entries(&self) -> Vec<(Rc<str>, V)> {
        match self {
            V::Obj(map) => map.borrow().iter().map(|(key, value)| (key.clone(), value.clone())).collect(),
            V::Arr(items) => items.borrow().iter().enumerate().map(|(at, value)| (Rc::from(at.to_string()), value.clone())).collect(),
            _ => Vec::new(),
        }
    }
    /// `Object.fromEntries(entries)`
    pub fn from_entries<K: AsRef<str>>(entries: impl IntoIterator<Item = (K, V)>) -> V {
        let out = V::obj();
        for (key, value) in entries {
            out.set(key, value);
        }
        out
    }
    /// `Object.assign(value, other)`
    pub fn assign(&self, other: &V) {
        for (key, value) in other.entries() {
            self.set(key, value);
        }
    }
    /// `{ ...value }` or `[...value]`: a new object with the same values in it.
    pub fn spread(&self) -> V {
        match self {
            V::Obj(map) => V::Obj(Rc::new(RefCell::new(map.borrow().clone()))),
            V::Arr(items) => V::from_list(items.borrow().clone()),
            _ => V::obj(),
        }
    }
    /// `{ ...value, ...other }`
    pub fn with(&self, other: &V) -> V {
        let out = if self.is_obj() { self.spread() } else { V::obj() };
        out.assign(other);
        out
    }
    /// The rest of `const { a, b, ...rest } = value`
    pub fn without(&self, keys: &[&str]) -> V {
        let out = self.spread();
        for key in keys {
            out.delete(key);
        }
        out
    }
    /// `structuredClone(value)`
    pub fn deep(&self) -> V {
        match self {
            V::Arr(items) => V::from_list(items.borrow().iter().map(V::deep).collect()),
            V::Obj(map) => {
                let map = map.borrow();
                let mut copy = map.clone();
                for entry in copy.entries.iter_mut().flatten() {
                    entry.1 = entry.1.deep();
                }
                V::Obj(Rc::new(RefCell::new(copy)))
            }
            other => other.clone(),
        }
    }

    // ---------- lists ----------
    /// `value.length` of a list or a text, and the count of keys of an object.
    pub fn len(&self) -> usize {
        match self {
            V::Arr(items) => items.borrow().len(),
            V::Str(s) => text::len(s),
            V::Obj(map) => map.borrow().len(),
            _ => 0,
        }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// The items of a list now. A change to the list while you walk through them does not disturb you. Empty for everything else.
    pub fn list(&self) -> Vec<V> {
        match self {
            V::Arr(items) => items.borrow().clone(),
            _ => Vec::new(),
        }
    }
    /// `list[at]`
    pub fn idx(&self, at: usize) -> V {
        match self {
            V::Arr(items) => items.borrow().get(at).cloned().unwrap_or_default(),
            _ => V::Undefined,
        }
    }
    /// `list.at(at)`: -1 is the last item.
    pub fn at(&self, at: isize) -> V {
        let at = if at < 0 { self.len() as isize + at } else { at };
        if at < 0 { V::Undefined } else { self.idx(at as usize) }
    }
    #[track_caller]
    fn items(&self) -> &Rc<RefCell<Vec<V>>> {
        match self {
            V::Arr(items) => items,
            _ => panic!("this {} is not a list", self.type_of()),
        }
    }
    #[track_caller]
    pub fn push(&self, value: impl Into<V>) {
        self.items().borrow_mut().push(value.into());
    }
    #[track_caller]
    pub fn unshift(&self, value: impl Into<V>) {
        self.items().borrow_mut().insert(0, value.into());
    }
    pub fn pop(&self) -> V {
        self.items().borrow_mut().pop().unwrap_or_default()
    }
    pub fn shift(&self) -> V {
        let mut items = self.items().borrow_mut();
        if items.is_empty() { V::Undefined } else { items.remove(0) }
    }
    /// `list.splice(start, count, ...more)`. Answers the items that left.
    pub fn splice(&self, start: usize, count: usize, more: Vec<V>) -> Vec<V> {
        let mut items = self.items().borrow_mut();
        let start = start.min(items.len());
        let end = start.saturating_add(count).min(items.len());
        items.splice(start..end, more).collect()
    }
    /// `list.length = 0; list.push(...items)`: the same list with other items.
    pub fn refill(&self, list: Vec<V>) {
        *self.items().borrow_mut() = list;
    }
    /// `value.slice(from, to)` of a list or a text. Negative numbers count from the end.
    pub fn slice(&self, from: isize, to: Option<isize>) -> V {
        match self {
            V::Arr(items) => {
                let items = items.borrow();
                let (from, to) = text::range(items.len(), from, to);
                V::from_list(items[from..to].to_vec())
            }
            V::Str(s) => V::from(text::slice(s, from, to)),
            _ => V::Undefined,
        }
    }
    /// `[...value, ...other]`
    pub fn concat(&self, other: &V) -> V {
        let mut all = self.list();
        all.extend(other.list());
        V::from_list(all)
    }
    pub fn map(&self, make: impl FnMut(&V) -> V) -> V {
        V::from_list(self.list().iter().map(make).collect())
    }
    pub fn filter(&self, mut keep: impl FnMut(&V) -> bool) -> V {
        V::from_list(self.list().into_iter().filter(|item| keep(item)).collect())
    }
    /// The first item that fits, or undefined.
    pub fn find(&self, mut fits: impl FnMut(&V) -> bool) -> V {
        self.list().into_iter().find(|item| fits(item)).unwrap_or_default()
    }
    pub fn find_index(&self, fits: impl FnMut(&V) -> bool) -> Option<usize> {
        self.list().iter().position(fits)
    }
    pub fn some(&self, fits: impl FnMut(&V) -> bool) -> bool {
        self.list().iter().any(fits)
    }
    pub fn every(&self, fits: impl FnMut(&V) -> bool) -> bool {
        self.list().iter().all(fits)
    }
    /// `list.includes(value)`, or `text.includes(value)`
    pub fn includes(&self, value: impl Into<V>) -> bool {
        let value = value.into();
        match self {
            V::Arr(items) => items.borrow().iter().any(|item| *item == value || matches!((item, &value), (V::Num(a), V::Num(b)) if a.is_nan() && b.is_nan())),
            V::Str(s) => s.contains(&*value.text()),
            _ => false,
        }
    }
    /// `list.join(between)`
    pub fn join(&self, between: &str) -> String {
        self.list().iter().map(|item| if item.is_nullish() { String::new() } else { item.text() }).collect::<Vec<_>>().join(between)
    }
    /// `list.sort(compare)`: the same list in a new order. Equal items keep their places.
    pub fn sort_by(&self, compare: impl FnMut(&V, &V) -> Ordering) -> V {
        let mut items = self.list();
        items.sort_by(compare);
        self.refill(items);
        self.clone()
    }
    /// `[...new Set(list)]`
    pub fn unique(&self) -> V {
        let mut seen = std::collections::HashSet::new();
        let mut out: Vec<V> = Vec::new();
        for item in self.list() {
            let new = match &item {
                V::Str(s) => seen.insert(s.clone()),
                other => !out.contains(other),
            };
            if new {
                out.push(item);
            }
        }
        V::from_list(out)
    }

    // ---------- comparisons ----------
    /// `util.isDeepStrictEqual(a, b)`. The order of keys does not matter.
    pub fn deep_eq(&self, other: &V) -> bool {
        match (self, other) {
            (V::Num(a), V::Num(b)) => a == b || a.is_nan() && b.is_nan(),
            (V::Arr(a), V::Arr(b)) => Rc::ptr_eq(a, b) || a.borrow().len() == b.borrow().len() && a.borrow().iter().zip(b.borrow().iter()).all(|(a, b)| a.deep_eq(b)),
            (V::Obj(a), V::Obj(b)) => Rc::ptr_eq(a, b) || a.borrow().len() == b.borrow().len() && a.borrow().iter().all(|(key, value)| b.borrow().get(key).is_some_and(|other| value.deep_eq(other))),
            _ => self == other,
        }
    }

    // ---------- JSON ----------
    /// `JSON.stringify(value)`
    pub fn json(&self) -> String {
        json::stringify(self)
    }
    /// `JSON.stringify(value, null, 2)`
    pub fn json_pretty(&self) -> String {
        json::pretty(self)
    }
    /// `JSON.parse(text)`
    pub fn parse(text: &str) -> crate::error::Result<V> {
        json::parse(text)
    }
    pub fn parse_bytes(raw: &[u8]) -> crate::error::Result<V> {
        json::parse(&String::from_utf8_lossy(raw))
    }
}

/// `a === b`: texts and numbers by value, objects and lists only when they are the same one.
impl PartialEq for V {
    fn eq(&self, other: &V) -> bool {
        match (self, other) {
            (V::Undefined, V::Undefined) | (V::Null, V::Null) => true,
            (V::Bool(a), V::Bool(b)) => a == b,
            (V::Num(a), V::Num(b)) => a == b,
            (V::Str(a), V::Str(b)) => a == b,
            (V::Arr(a), V::Arr(b)) => Rc::ptr_eq(a, b),
            (V::Obj(a), V::Obj(b)) => Rc::ptr_eq(a, b),
            _ => false,
        }
    }
}
impl PartialEq<str> for V {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == Some(other)
    }
}
impl PartialEq<&str> for V {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == Some(*other)
    }
}
impl PartialEq<String> for V {
    fn eq(&self, other: &String) -> bool {
        self.as_str() == Some(other.as_str())
    }
}
impl PartialEq<bool> for V {
    fn eq(&self, other: &bool) -> bool {
        self.as_bool() == Some(*other)
    }
}
macro_rules! numbers {
    ($($kind:ty),*) => { $(
        impl PartialEq<$kind> for V { fn eq(&self, other: &$kind) -> bool { self.as_num() == Some(*other as f64) } }
        impl From<$kind> for V { fn from(value: $kind) -> V { V::Num(value as f64) } }
    )* };
}
numbers!(f64, i32, i64, u16, u32, u64, usize, isize);
impl From<bool> for V {
    fn from(value: bool) -> V {
        V::Bool(value)
    }
}
impl From<&str> for V {
    fn from(value: &str) -> V {
        V::Str(Rc::from(value))
    }
}
impl From<String> for V {
    fn from(value: String) -> V {
        V::Str(Rc::from(value))
    }
}
impl From<&String> for V {
    fn from(value: &String) -> V {
        V::Str(Rc::from(value.as_str()))
    }
}
impl From<Rc<str>> for V {
    fn from(value: Rc<str>) -> V {
        V::Str(value)
    }
}
impl From<&Rc<str>> for V {
    fn from(value: &Rc<str>) -> V {
        V::Str(value.clone())
    }
}
impl From<std::borrow::Cow<'_, str>> for V {
    fn from(value: std::borrow::Cow<'_, str>) -> V {
        V::Str(Rc::from(&*value))
    }
}
impl From<&V> for V {
    fn from(value: &V) -> V {
        value.clone()
    }
}
/// None is null. Use `V::Undefined` for a key that must not show in JSON.
impl<T: Into<V>> From<Option<T>> for V {
    fn from(value: Option<T>) -> V {
        value.map_or(V::Null, Into::into)
    }
}
impl<T: Into<V>> From<Vec<T>> for V {
    fn from(value: Vec<T>) -> V {
        value.into_iter().collect()
    }
}
impl<T: Into<V>> FromIterator<T> for V {
    fn from_iter<I: IntoIterator<Item = T>>(items: I) -> V {
        V::from_list(items.into_iter().map(Into::into).collect())
    }
}
impl fmt::Display for V {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text())
    }
}
impl fmt::Debug for V {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&if self.is_undefined() { "undefined".into() } else { self.json() })
    }
}

/// What may stand after `..` in `obj!`: an object, or an option. Nothing, null and undefined add no keys.
pub trait Spread {
    fn keys_into(self, out: &V);
}
impl Spread for V {
    fn keys_into(self, out: &V) {
        out.assign(&self);
    }
}
impl Spread for &V {
    fn keys_into(self, out: &V) {
        out.assign(self);
    }
}
impl<T: Spread> Spread for Option<T> {
    fn keys_into(self, out: &V) {
        if let Some(value) = self {
            value.keys_into(out);
        }
    }
}

/// `obj! { "id": 5, "name": name, ..more, [key]: value }`, as `{ id: 5, name, ...more, [key]: value }`.
/// `...(yes ? { a: 1 } : {})` is `..yes.then(|| obj! { "a": 1 })`.
#[macro_export]
macro_rules! obj {
    ($($rest:tt)*) => {{
        let object = $crate::js::V::obj();
        $crate::obj_fill!(object; $($rest)*);
        object
    }};
}
#[doc(hidden)]
#[macro_export]
macro_rules! obj_fill {
    ($o:ident;) => {};
    ($o:ident; .. $e:expr $(, $($rest:tt)*)?) => { $crate::js::Spread::keys_into($e, &$o); $crate::obj_fill!($o; $($($rest)*)?) };
    ($o:ident; [$k:expr] : $e:expr $(, $($rest:tt)*)?) => { $o.set($k, $e); $crate::obj_fill!($o; $($($rest)*)?) };
    ($o:ident; $k:literal : $e:expr $(, $($rest:tt)*)?) => { $o.set($k, $e); $crate::obj_fill!($o; $($($rest)*)?) };
}
/// `arr![1, "two", three]`
#[macro_export]
macro_rules! arr {
    ($($e:expr),* $(,)?) => { $crate::js::V::from_list(vec![$($crate::js::V::from($e)),*]) };
}
