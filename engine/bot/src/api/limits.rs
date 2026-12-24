//! Plan limits that cState Cloud sends to a hosted MonitorBot (`PUT /api/limits`).
//! A MonitorBot that never got a PUT has no limits: self-hosted installs are never limited.
use std::{cell::RefCell, fs, path::PathBuf};

use crate::prelude::*;

pub const PLAN_STATES: [&str; 3] = ["active", "read_only", "stopped"];
const COUNTS: [&str; 5] = ["seats", "pages", "monitors", "history_days", "security_repos"];
fn iso_time(value: &V) -> bool {
    value.as_str().is_some_and(|text| re!(r"^\d{4}-\d{2}-\d{2}(?:T[\d:.]+(?:Z|[+-]\d{2}:?\d{2}))?$").test(text) && js::date::parse(text).is_finite())
}

pub struct PlanLimits {
    file: PathBuf,
    value: RefCell<V>,
}
impl PlanLimits {
    pub fn new(directory: &std::path::Path) -> Result<Rc<PlanLimits>> {
        let file = directory.join("limits.json");
        if is_symlink(&file) {
            throw!("limits.json must not be a symlink.");
        }
        let value = if file.exists() { V::parse_bytes(&fs::read(&file)?)? } else { V::Null };
        Ok(Rc::new(PlanLimits { file, value: RefCell::new(value) }))
    }
    pub fn get(&self) -> V {
        let value = self.value.borrow();
        if value.truthy() { value.spread() } else { V::Null }
    }
    /// No limits stored means no limits, and the workspace is active.
    pub fn state(&self) -> String {
        self.value.borrow().get("state").or("active").text()
    }
    /// The number a plan allows, or None when there is no limit.
    pub fn cap(&self, name: &str) -> Option<f64> {
        let value = self.value.borrow().get(name);
        value.is_integer().then(|| value.num())
    }
    /// Validate a body from Cloud. The error names the field.
    pub fn parse(body: &V) -> Result<V> {
        need!(body.is_obj(), "Expected a JSON object.");
        let out = V::obj();
        for name in COUNTS {
            let value = body.get(name);
            need!(value.is_null() || value.is_integer() && (0.0..=1_000_000.0).contains(&value.num()), format!("{name} must be a whole number of 0 or more, or null for no limit."));
            out.set(name, value);
        }
        need!(PLAN_STATES.contains(&body.get("state").s()), format!("state must be {}.", PLAN_STATES.join(", ")));
        out.set("state", body.get("state"));
        need!(body.get("until").is_nullish() || iso_time(&body.get("until")), "until must be an ISO 8601 time or null.");
        out.set("until", body.get("until").or_null());
        need!(iso_time(&body.get("issued_at")), "issued_at must be an ISO 8601 time.");
        let issued = js::date::time_of(&body.get("issued_at"));
        need!(issued <= js::now() + 10.0 * 60000.0, "issued_at is in the future.");
        out.set("issued_at", iso(issued));
        Ok(out)
    }
    /// Store the limits. An update older than the stored one is refused; a repeat of the same one is accepted.
    pub fn put(&self, body: &V) -> Result<V> {
        let next = PlanLimits::parse(body)?;
        let stored = self.value.borrow().get("issued_at");
        need!(stored.falsy() || js::date::time_of(&next.get("issued_at")) >= js::date::time_of(&stored), "These limits are older than the ones stored.", 409, "limits_stale");
        next.set("received_at", now_iso());
        write_atomic(&self.file, next.json().as_bytes(), false)?;
        self.value.replace(next);
        Ok(self.get())
    }
}
