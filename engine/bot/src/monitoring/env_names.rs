use crate::{api::access::allowed, prelude::*};

// A check or a push topic can name an environment variable (tokenEnv, passwordEnv) and MonitorBot sends its value.
// The environment also holds MonitorBot's own secrets, so a definition from the API may not name every variable.
// Allowed: an admin's choice, a name that starts with CHECK_, a name in MONITORBOT_CHECK_ENV,
// and a variable that MonitorBot sends to the same address already.
fn matches(pattern: &str, name: &str) -> bool {
    // A wildcard never covers MonitorBot's own settings. Name those one by one.
    pattern == name || pattern.strip_suffix('*').is_some_and(|start| !name.starts_with("MONITORBOT_") && name.starts_with(start))
}
pub fn env_names(definition: &V) -> Vec<String> {
    fn walk(value: &V, names: &mut Vec<String>) {
        for (key, child) in value.entries() {
            match child.as_str().filter(|name| key.ends_with("Env") && !name.is_empty()) {
                Some(name) if !names.iter().any(|known| known == name) => names.push(name.into()),
                Some(_) => {}
                None => walk(&child, names),
            }
        }
    }
    let mut names = Vec::new();
    walk(definition, &mut names);
    names
}
fn origin(url: &V) -> Option<String> {
    url::Url::parse(&url.text()).ok().map(|url| url.origin().ascii_serialization())
}
/// `in_use`: the definitions that MonitorBot has now, as `[definition, url]`.
pub fn assert_env_names(definition: &V, url: &V, principal: &V, in_use: &V, list: &V) -> Result<()> {
    if !principal.is_object() || allowed(principal, "admin") {
        return Ok(());
    }
    let target = origin(url);
    for name in env_names(definition) {
        if matches("CHECK_*", &name) || list.some(|pattern| matches(pattern.s(), &name)) {
            continue;
        }
        if target.is_some() && in_use.some(|pair| origin(&pair.idx(1)) == target && env_names(&pair.idx(0)).contains(&name)) {
            continue;
        }
        let (name, address) = (text::cut(&name, 80), target.as_deref().unwrap_or("this address"));
        let message = format!("This access may not send the environment variable {name} to {address}. Add the name to MONITORBOT_CHECK_ENV, use a name that starts with CHECK_, or save it with an owner account.");
        return Err(Error::api(403, message).code("env_not_allowed"));
    }
    Ok(())
}
