//! Times as milliseconds since 1970, as `Date.now()` gives them.
use chrono::{DateTime, Datelike, Utc};

use super::V;

/// `Date.now()`
pub fn now() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0.0, |since| since.as_millis() as f64)
}
/// `new Date(at).toISOString()`. A time that is not valid gives "Invalid Date"; Node throws there.
pub fn iso(at: f64) -> String {
    if !at.is_finite() {
        return "Invalid Date".into();
    }
    let at = at.trunc() as i64;
    match DateTime::<Utc>::from_timestamp_millis(at) {
        Some(time) if (0..=9999).contains(&time.year()) => time.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
        Some(time) => format!("{}{:06}{}", if time.year() < 0 { '-' } else { '+' }, time.year().abs(), time.format("-%m-%dT%H:%M:%S%.3fZ")),
        None => "Invalid Date".into(),
    }
}
/// `new Date().toISOString()`
pub fn now_iso() -> String {
    iso(now())
}
/// `Date.parse(text)`
pub fn parse(text: &str) -> f64 {
    super::date_text::parse(text)
}
/// `Date.parse(value)`, or the number itself when the value is one.
pub fn time_of(value: &V) -> f64 {
    match value {
        V::Num(at) => *at,
        V::Str(text) => parse(text),
        _ => f64::NAN,
    }
}
