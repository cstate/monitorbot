//! Times as text, without a date library. The apps, Cloud and the engine all use `2026-12-24T09:30:00Z`.

use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

/// Milliseconds since 1970 as an ISO time in UTC, to the second.
pub fn iso(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let (days, rest) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Howard Hinnant's days-to-civil algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z", rest / 3600, rest % 3600 / 60, rest % 60)
}

/// Accepts `YYYY-MM-DDTHH:MM:SS[.fff]Z` and drops the fraction. The result sorts as text.
pub fn normal(value: &str) -> Option<String> {
    let b = value.as_bytes();
    let shape = b.len() >= 20 && b.is_ascii() && b[b.len() - 1] == b'Z'
        && b[..19].iter().enumerate().all(|(i, c)| match i { 4 | 7 => *c == b'-', 10 => *c == b'T', 13 | 16 => *c == b':', _ => c.is_ascii_digit() })
        && (b.len() == 20 || b[19] == b'.' && b.len() <= 27 && b.len() > 21 && b[20..b.len() - 1].iter().all(u8::is_ascii_digit));
    if !shape { return None; }
    let num = |from: usize, to: usize| value[from..to].parse::<u32>().unwrap_or(99);
    ((1..=12).contains(&num(5, 7)) && (1..=31).contains(&num(8, 10)) && num(11, 13) < 24 && num(14, 16) < 60 && num(17, 19) < 60).then(|| format!("{}Z", &value[..19]))
}
