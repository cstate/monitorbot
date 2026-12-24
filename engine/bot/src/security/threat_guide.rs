//! The 26 threats of the Threats tab: texts, steps and the rules that belong to them. guide.rs adds the state.
//! The texts are data without code, so they stand in `threat_guide.json`: the exports of threat-guide.js, which explains the fields
//! and checks when it loads that each rule belongs to one threat. After a change there, write this file again from those exports.
use crate::prelude::*;

struct Texts {
    all: V,
    owners: V,
}
thread_local!(static TEXTS: Texts = {
    let all = V::parse(include_str!("threat_guide.json")).expect("threat_guide.json is JSON");
    let owners = V::obj();
    for threat in all.get("threats").list() {
        for rule in threat.get("rules").list() {
            owners.set(rule.s(), threat.get("id"));
        }
    }
    Texts { all, owners }
});
fn part(name: &str) -> V {
    TEXTS.with(|texts| texts.all.get(name))
}

pub fn reviewed() -> V {
    part("reviewed")
}
pub fn groups() -> V {
    part("groups")
}
/// cState asks only what it cannot see. "Not sure" counts as yes.
pub fn questions() -> V {
    part("questions")
}
/// How sure are we that this happens? The words stand beside the source.
pub fn proofs() -> V {
    part("proofs")
}
pub fn threats() -> V {
    part("threats")
}
/// The device list: what a person can type, where it belongs, and what stops. `lane` is the advice. `leave` means: ask who runs it first.
pub fn device_kinds() -> V {
    part("device_kinds")
}
/// The key of a rule → the id of its threat.
pub fn owners() -> V {
    TEXTS.with(|texts| texts.owners.clone())
}

/// One key for each finding, for example "surface:admin:ai". The catalogue gives each key one owner.
pub fn rule_key(finding: &V, advisory: &V) -> V {
    let (kind, key, rule) = (finding.get("kind").text(), finding.get("key").nullish(""), finding.get("rule").text_or_empty());
    let rule = rule.strip_prefix("pentest-").unwrap_or(&rule);
    let ai_port = || part("ai_ports").by(&key).truthy();
    v(match (kind.as_str(), rule) {
        ("advisory", _) => if advisory.get("malicious").truthy() { "advisory:malicious" } else { "advisory:bug" },
        ("secret", _) => "secret:any",
        ("ai", _) => "ai:code",
        ("import", _) => "import:code",
        ("pattern", rule) => if rule.starts_with("ai-tool") { "pattern:ai-tool" } else { "pattern:code" },
        ("pentest", rule) => return v(format!("pentest:{}", if owners().has(&format!("pentest:{rule}")) { rule } else { "other" })),
        ("surface", "admin") => if part("ai_products").includes(&key) { "surface:admin:ai" } else if part("edge_products").includes(&key) { "surface:admin:edge" } else { "surface:admin" },
        ("surface", "port") => if ai_port() { "surface:port:ai" } else { "surface:port" },
        ("server", "listener") => if ai_port() { "server:listener:ai" } else { "server:listener" },
        ("surface", "file") => if finding.get("severity") == "critical" { "surface:file:keys" } else { "surface:file" },
        ("surface", "script-secret") => if key.s().starts_with("db:") { "surface:script-secret:db" } else { "surface:script-secret" },
        (kind, rule) => return v(format!("{kind}:{rule}")),
    })
}
