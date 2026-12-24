//! The settings from the environment. `.env` in the current folder adds what the environment does not have, as dotenv does.
use std::{collections::HashMap, sync::RwLock};

use crate::re;

static SETTINGS: RwLock<Option<HashMap<String, String>>> = RwLock::new(None);

fn with<T>(work: impl FnOnce(&mut HashMap<String, String>) -> T) -> T {
    let mut settings = SETTINGS.write().unwrap_or_else(std::sync::PoisonError::into_inner);
    work(settings.get_or_insert_with(|| std::env::vars_os().filter_map(|(name, value)| Some((name.into_string().ok()?, value.into_string().ok()?))).collect()))
}
/// `process.env[name]`
pub fn get(name: &str) -> Option<String> {
    with(|settings| settings.get(name).cloned())
}
/// `process.env[name] || ''`
pub fn text(name: &str) -> String {
    get(name).unwrap_or_default()
}
/// `(process.env[name] || '').trim()`
pub fn setting(name: &str) -> String {
    text(name).trim().to_string()
}
/// `process.env[name] = value`. Only this program sees it; programs that it starts get it through `all`.
pub fn set(name: &str, value: &str) {
    with(|settings| settings.insert(name.into(), value.into()));
}
pub fn remove(name: &str) {
    with(|settings| settings.remove(name));
}
pub fn all() -> HashMap<String, String> {
    with(|settings| settings.clone())
}
/// `dotenv.config()`
pub fn load(file: &str) {
    if let Ok(text) = std::fs::read_to_string(file) {
        // The last of two lines with the same name counts.
        for (name, value) in parse(&text).into_iter().collect::<HashMap<_, _>>() {
            with(|settings| {
                settings.entry(name).or_insert(value);
            });
        }
    }
}
/// The lines of a `.env` file with the rules of dotenv: quotes keep `#` and line ends, and only double quotes know `\n`.
pub fn parse(text: &str) -> Vec<(String, String)> {
    let line = re!(r#"^\s*(?:export\s+)?([\w.-]+)(?:\s*=\s*?|:\s+?)(\s*'(?:\\'|[^'])*'|\s*"(?:\\"|[^"])*"|\s*`(?:\\`|[^`])*`|[^#\r\n]+)?\s*(?:#.*)?$"#, "gm");
    line.all(re!(r"\r\n?", "gm").replace(text, |_| "\n".into()))
        .into_iter()
        .map(|found| {
            let raw = found.s(2).trim();
            let value = re!(r#"^(['"`])([\s\S]*)\1$"#, "gm").replace(raw, |found| found.s(2).into());
            (found.s(1).to_string(), if raw.starts_with('"') { value.replace("\\n", "\n").replace("\\r", "\r") } else { value })
        })
        .collect()
}
/// Where a value of the environment comes from. A channel that a person added brings its own secrets.
pub type Env = std::rc::Rc<dyn Fn(&str) -> Option<String>>;
pub fn process() -> Env {
    std::rc::Rc::new(get)
}
