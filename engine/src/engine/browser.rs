//! A browser of the owner. It can only look, and only at what `may` names.
//!
//! cState Cloud delivers the page, so a browser is trusted less than an app: a changed page could use the key of the browser.
//! That is why it changes nothing, reads no secrets, commands, prompts or files, and loses its access after a time.
//! To let a browser do more: add the route to `may`, the scope in `Caller::scopes`, and a confirmation on a device that runs an app
//! for everything that changes something. The steps are in `cstate-pages/plans/043-browser-as-a-device.md`.

pub const ROLE: &str = "browser";
/// The longest time without a new word from the account.
pub const LONGEST: i64 = 30 * 24 * 3_600_000;

/// Everything that a browser can call. A new route is closed to browsers until it is in this list.
pub fn may(method: &str, parts: &[&str]) -> bool {
    matches!((method, parts), ("GET", ["status" | "monitors" | "alerts" | "quiet"] | ["monitors", _, "metrics"]))
}

/// A browser is no person on call and not the owner.
pub fn person(id: &str) -> String { format!("browser-{}", id.get(..16).unwrap_or(id)) }
