use crate::prelude::*;

pub const SEVERITIES: [&str; 5] = ["critical", "high", "medium", "low", "info"];
/// `severityRank[severity]`: 0 is critical. A severity that is not known gives NaN, so every comparison with it is false, as on Node.
pub fn severity_rank(severity: &V) -> f64 {
    severity.as_str().and_then(|name| SEVERITIES.iter().position(|known| *known == name)).map_or(f64::NAN, |at| at as f64)
}
/// `sha(...parts)`
pub fn sha(parts: &[&str]) -> String {
    crypto::sha256_hex(parts.join("\0"))
}
pub fn new_id(prefix: &str) -> String {
    format!("{prefix}-{}", crypto::random_hex(6))
}
pub fn cents(value: f64) -> f64 {
    text::round(value * 100.0) / 100.0
}
/// Mask a secret for storage, prompts and answers: keep the first four characters.
pub fn mask(value: &str) -> String {
    let length = text::len(value);
    if length <= 8 { "*".repeat(length) } else { format!("{}{}", text::cut(value, 4), "*".repeat((length - 4).min(24))) }
}

/// Compare dotted versions the way package managers do, closely enough to order releases. Answers -1, 0 or 1.
/// A pre-release (1.0.0-rc.1, and 1.0rc1 or 1.0.beta2 without a dash) sorts before the release (1.0.0). 1.0.post1 sorts after 1.0.
pub fn compare_versions(a: &str, b: &str) -> i32 {
    struct Version {
        post: f64,
        core: Vec<String>,
        pre: Vec<String>,
    }
    fn split(value: &str) -> Version {
        let value = re!(r"\+.*$").swap(re!("^[vV=]").swap(value, ""), "");
        let (mut core, mut pre) = match re!("-(.+)").exec(&value) {
            Some(found) => (value[..found.start].to_string(), found.s(1).to_string()),
            None => (value, String::new()),
        };
        let mut post = 0.0;
        core = re!(r"\.post(\d+)", "i").replace(&core, |found| {
            post = text::number(found.s(1));
            String::new()
        });
        if pre.is_empty() {
            if let Some(found) = re!(r"^(\d+(?:\.\d+)*)[._]?(?:(a|b|c|rc|alpha|beta|pre|preview|dev)[._]?(\d+)|(alpha|beta|pre|preview|dev))((?:\.[\w.]*)?)$", "i").exec(&core) {
                let rank = match found.get(2).unwrap_or(found.s(4)).to_lowercase().as_str() {
                    "dev" => '0',
                    "a" | "alpha" => '1',
                    "b" | "beta" => '2',
                    _ => '3',
                };
                pre = format!("{rank}.{}", found.get(3).unwrap_or("0"));
                core = found.s(1).to_string();
            }
        }
        Version { post, core: core.split('.').map(Into::into).collect(), pre: if pre.is_empty() { Vec::new() } else { pre.split(['.', '-']).map(Into::into).collect() } }
    }
    fn number(part: &str) -> Option<f64> {
        (!part.is_empty() && part.bytes().all(|b| b.is_ascii_digit())).then(|| text::number(part))
    }
    let units = |a: &str, b: &str| if a.encode_utf16().lt(b.encode_utf16()) { -1 } else { 1 };
    let (x, y) = (split(a), split(b));
    let sign = |difference: f64| if difference > 0.0 { 1 } else if difference < 0.0 { -1 } else { 0 };
    for at in 0..x.core.len().max(y.core.len()) {
        let (left, right) = (x.core.get(at).map_or("0", |part| part), y.core.get(at).map_or("0", |part| part));
        match (number(left), number(right)) {
            (Some(a), Some(b)) if a == b => {}
            (Some(a), Some(b)) => return sign(a - b),
            (None, None) if left == right => {}
            (a, b) => return units(&a.map_or(left.into(), js::json::number), &b.map_or(right.into(), js::json::number)),
        }
    }
    match (x.pre.is_empty(), y.pre.is_empty()) {
        (true, true) => return sign(x.post - y.post),
        (true, false) => return 1,
        (false, true) => return -1,
        (false, false) => {}
    }
    for at in 0..x.pre.len().max(y.pre.len()) {
        let (left, right) = match (x.pre.get(at), y.pre.get(at)) {
            (None, _) => return -1,
            (_, None) => return 1,
            (Some(left), Some(right)) => (left, right),
        };
        if left != right {
            return match (number(left), number(right)) {
                (Some(a), Some(b)) => if a < b { -1 } else { 1 },
                _ => units(left, right),
            };
        }
    }
    sign(x.post - y.post)
}
pub fn is_prerelease(version: &str) -> bool {
    re!("[.-](?:alpha|beta|rc|pre|dev|canary|next|snapshot)", "i").test(version) || re!(r"\d(?:a|b|rc)\d*$", "i").test(version)
}
/// Whole days since an ISO time.
pub fn age(from: &V) -> f64 {
    ((js::now() - date::time_of(from)) / 86_400_000.0).floor().max(0.0)
}
/// `new SecurityError(status, message, code)`
pub fn security_error(status: u16, message: impl Into<String>) -> Error {
    Error::named("SecurityError", message).status(status)
}

/// A scan reads thousands of files in one go. Call `breathe` between files, so the API answers while a scan runs.
pub struct Breather(std::time::Instant);
impl Breather {
    pub fn new() -> Breather {
        Breather(std::time::Instant::now())
    }
    pub async fn breathe(&mut self) {
        if self.0.elapsed().as_millis() >= 25 {
            js::yield_now().await;
            self.0 = std::time::Instant::now();
        }
    }
}
impl Default for Breather {
    fn default() -> Breather {
        Breather::new()
    }
}
