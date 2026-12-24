use crate::prelude::*;

/// The rights of each role. `monitors`: add, change, run and archive checks. It is a part of control, without on-call, channels and exports with secrets.
pub fn role_scopes(role: &str) -> Option<&'static [&'static str]> {
    Some(match role {
        "owner" => &["read", "write", "respond", "control", "admin", "security"],
        "editor" => &["read", "write", "monitors", "respond"],
        "responder" => &["read", "respond"],
        "viewer" => &["read"],
        "agent" => &["agent"],
        _ => return None,
    })
}
/// `Object.keys(roles)`
pub const ROLES: [&str; 5] = ["owner", "editor", "responder", "viewer", "agent"];

/// A signed-in user of any role can hold the extra "security" permission (set by an admin on the user).
pub fn capabilities(principal: &V) -> V {
    let role = principal.get("role");
    if role.falsy() {
        return principal.get("scopes").or_else(V::arr);
    }
    let mut base = role.as_str().and_then(role_scopes).unwrap_or(&[]).to_vec();
    if principal.get("security").truthy() && !base.contains(&"security") {
        base.push("security");
    }
    base.into_iter().collect()
}
pub fn allowed(principal: &V, scope: &str) -> bool {
    let scopes = capabilities(principal);
    scopes.includes(scope) || scope == "respond" && (scopes.includes("write") || scopes.includes("control")) || scope == "monitors" && scopes.includes("control") || scope == "agent" && allowed(principal, "respond")
}
pub fn authorize(principal: &V, scope: &str) -> Result<()> {
    need!(principal.truthy() && allowed(principal, scope), "Principal cannot perform this action.", 403);
    Ok(())
}
/// Internal schedulers and local setup call services without an HTTP principal.
pub fn service_access(principal: &V, scope: &str) -> Result<()> {
    if principal.is_object() { authorize(principal, scope) } else { Ok(()) }
}
