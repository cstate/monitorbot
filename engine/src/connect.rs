//! `cstate-monitor connect claude-code`: adds the MCP server of this program to an AI app on this computer, without Node.
//! It prints the same JSON as `cstate connect`, and each of the two knows the entries of the other.
//! The settings of the app hold only the name of the agent, never a token.

use anyhow::{Context, Result, anyhow, bail};
use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::ser::{Serialize, SerializeMap, SerializeSeq, Serializer};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

/// JSON that keeps the order of its keys, because the file belongs to the person.
#[derive(Clone)]
enum Kept { Map(Vec<(String, Kept)>), List(Vec<Kept>), Plain(Value) }
impl<'de> Deserialize<'de> for Kept {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Kept;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { f.write_str("JSON") }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Kept, A::Error> { let mut all = vec![]; while let Some(one) = a.next_entry()? { all.push(one); } Ok(Kept::Map(all)) }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Kept, A::Error> { let mut all = vec![]; while let Some(one) = a.next_element()? { all.push(one); } Ok(Kept::List(all)) }
            fn visit_bool<E>(self, v: bool) -> Result<Kept, E> { Ok(Kept::Plain(v.into())) }
            fn visit_i64<E>(self, v: i64) -> Result<Kept, E> { Ok(Kept::Plain(v.into())) }
            fn visit_u64<E>(self, v: u64) -> Result<Kept, E> { Ok(Kept::Plain(v.into())) }
            fn visit_f64<E>(self, v: f64) -> Result<Kept, E> { Ok(Kept::Plain(v.into())) }
            fn visit_str<E>(self, v: &str) -> Result<Kept, E> { Ok(Kept::Plain(v.into())) }
            fn visit_unit<E>(self) -> Result<Kept, E> { Ok(Kept::Plain(Value::Null)) }
        }
        d.deserialize_any(V)
    }
}
impl Serialize for Kept {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Kept::Map(all) => { let mut m = s.serialize_map(Some(all.len()))?; for (k, v) in all { m.serialize_entry(k, v)?; } m.end() }
            Kept::List(all) => { let mut l = s.serialize_seq(Some(all.len()))?; for v in all { l.serialize_element(v)?; } l.end() }
            Kept::Plain(v) => v.serialize(s),
        }
    }
}
impl Kept {
    fn get(&self, key: &str) -> Option<&Kept> { match self { Kept::Map(all) => all.iter().find(|(k, _)| k == key).map(|(_, v)| v), _ => None } }
    /// Puts a value in the place of the old one, or at the end.
    fn set(&mut self, key: &str, value: Kept) { if let Kept::Map(all) = self { match all.iter_mut().find(|(k, _)| k == key) { Some(one) => one.1 = value, None => all.push((key.into(), value)) } } }
    fn remove(&mut self, key: &str) { if let Kept::Map(all) = self { all.retain(|(k, _)| k != key); } }
}

enum Way {
    /// The app has its own command for this. `file` is where it keeps the answer.
    Program { program: &'static str, add: &'static [&'static str], remove: &'static [&'static str], file: PathBuf },
    /// The app reads a JSON file. `present` tells that the app is here.
    File { file: PathBuf, at: &'static str, present: Option<PathBuf>, program: Option<&'static str> },
}
pub struct App { pub id: &'static str, pub name: &'static str, way: Way, pub restart: bool }

fn home() -> PathBuf { std::env::var_os("HOME").unwrap_or_default().into() }
fn folder(name: &str, or: PathBuf) -> PathBuf { std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from).unwrap_or(or) }
pub fn apps() -> Vec<App> {
    let h = home();
    let open = folder("XDG_CONFIG_HOME", h.join(".config")).join("opencode");
    let claude = if cfg!(target_os = "macos") { h.join("Library/Application Support/Claude") } else { h.join(".config/Claude") };
    vec![
        App { id: "claude-code", name: "Claude Code", restart: false, way: Way::Program { program: "claude", add: &["mcp", "add", "--scope", "user", "cstate", "--"], remove: &["mcp", "remove", "--scope", "user", "cstate"], file: h.join(".claude.json") } },
        App { id: "codex", name: "Codex", restart: false, way: Way::Program { program: "codex", add: &["mcp", "add", "cstate", "--"], remove: &["mcp", "remove", "cstate"], file: folder("CODEX_HOME", h.join(".codex")).join("config.toml") } },
        App { id: "opencode", name: "OpenCode", restart: false, way: Way::File { file: ["opencode.json", "opencode.jsonc"].iter().map(|n| open.join(n)).find(|f| f.exists()).unwrap_or_else(|| open.join("opencode.json")), at: "mcp", present: None, program: Some("opencode") } },
        App { id: "claude", name: "Claude", restart: true, way: Way::File { file: claude.join("claude_desktop_config.json"), at: "mcpServers", present: Some(claude), program: None } },
        App { id: "cursor", name: "Cursor", restart: false, way: Way::File { file: h.join(".cursor/mcp.json"), at: "mcpServers", present: Some(h.join(".cursor")), program: None } },
    ]
}
/// An app by its id or its name. Every other word is the name of an agent.
pub fn listed(id: &str) -> Option<App> { apps().into_iter().find(|a| [a.id, a.name].iter().any(|n| n.eq_ignore_ascii_case(id.trim()))) }
pub fn find(id: &str) -> Result<App> { listed(id).ok_or_else(|| anyhow!("cState can connect: {}.", apps().iter().map(|a| a.id).collect::<Vec<_>>().join(", "))) }

fn program(name: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?).map(|f| f.join(name)).find(|f| f.metadata().is_ok_and(|m| { #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; m.is_file() && m.permissions().mode() & 0o111 != 0 } #[cfg(not(unix))] { m.is_file() } }))
}
fn read(file: &Path) -> Result<Option<String>> { match std::fs::read_to_string(file) { Ok(t) => Ok(Some(t)), Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None), Err(e) => bail!("Cannot read {}: {e}.", file.display()) } }
fn this() -> Result<String> { Ok(std::env::current_exe()?.to_string_lossy().into_owned()) }

impl App {
    /// Apps from the Dock have a short PATH, so the full path of this program goes in.
    fn words(&self) -> Result<Vec<String>> { Ok(vec![this()?, "mcp".into(), "--agent".into(), self.name.into()]) }
    fn shape(&self) -> Result<Kept> {
        let words = self.words()?;
        let text = |s: &str| Kept::Plain(s.into());
        let list = |w: &[String]| Kept::List(w.iter().map(|w| text(w)).collect());
        Ok(Kept::Map(if self.id == "opencode" { vec![("type".into(), text("local")), ("command".into(), list(&words)), ("enabled".into(), Kept::Plain(true.into()))] } else { vec![("command".into(), text(&words[0])), ("args".into(), list(&words[1..]))] }))
    }
    pub fn present(&self) -> bool { match &self.way { Way::Program { program: p, .. } | Way::File { program: Some(p), .. } => program(p).is_some(), Way::File { present, .. } => present.as_ref().is_some_and(|f| f.exists()) } }
    fn settings(&self, file: &Path, at: &str) -> Result<Kept> {
        let text = read(file)?.unwrap_or_default();
        if text.trim().is_empty() { return Ok(Kept::Map(vec![])); }
        let hint = || -> Result<String> { Ok(serde_json::to_string(&Kept::Map(vec![("cstate".into(), self.shape()?)]))?) };
        match serde_json::from_str::<Kept>(&text) { Ok(v @ Kept::Map(_)) => Ok(v), Ok(_) => bail!("{} is not a settings file.", file.display()), Err(_) => bail!("{} has comments or is not valid JSON, so cState did not change it. Add this to \"{at}\" yourself: {}", file.display(), hint()?) }
    }
    /// The entry with the name cstate in the settings of the app, as text.
    fn current(&self) -> Option<String> {
        match &self.way {
            Way::Program { file, .. } if file.extension().is_some_and(|e| e == "toml") => {
                let text = read(file).ok()??;
                let mut lines = text.lines().skip_while(|l| !["[mcp_servers.cstate]", "[mcp_servers.\"cstate\"]"].contains(&l.trim()));
                lines.next()?;
                Some(lines.take_while(|l| !l.trim_start().starts_with('[')).collect::<Vec<_>>().join("\n"))
            }
            Way::Program { file, .. } => self.entry(file, "mcpServers"),
            Way::File { file, at, .. } => self.entry(file, at),
        }
    }
    fn entry(&self, file: &Path, at: &str) -> Option<String> { serde_json::to_string(self.settings(file, at).ok()?.get(at)?.get("cstate")?).ok() }
    /// `other`: an entry with this name that starts something else. An entry of `cstate mcp` counts as connected when its Node and its command are still there.
    pub fn state(&self) -> &'static str {
        let Some(entry) = self.current() else { return "none" };
        let mine = this().ok().and_then(|p| serde_json::to_string(&p).ok()).is_some_and(|p| entry.contains(p.trim_matches('"')));
        if mine || entry.contains("bin/cstate.js") && entry.split('"').filter(|w| w.starts_with('/')).all(|w| Path::new(w).exists()) { "connected" } else { "other" }
    }
    /// What `connect` changes, for a person to read first.
    pub fn plan(&self, remove: bool) -> Result<String> {
        let quote = |w: &str| if w.chars().all(|c| c.is_alphanumeric() || "_@%+=:,./-".contains(c)) { w.to_owned() } else { format!("'{}'", w.replace('\'', "'\\''")) };
        Ok(match &self.way {
            Way::Program { program, add, remove: gone, .. } => {
                let mut words: Vec<String> = vec![(*program).into()];
                if remove { words.extend(gone.iter().map(|w| w.to_string())); } else { words.extend(add.iter().map(|w| quote(w))); words.extend(self.words()?.iter().map(|w| quote(w))); }
                words.join(" ")
            }
            Way::File { file, at, .. } if remove => format!("{}: remove \"cstate\" from \"{at}\"", file.display()),
            Way::File { file, at, .. } => format!("{}: add to \"{at}\": {}", file.display(), serde_json::to_string(&Kept::Map(vec![("cstate".into(), self.shape()?)]))?),
        })
    }
    fn start(&self, name: &str, words: Vec<String>) -> Result<()> {
        let path = program(name).ok_or_else(|| anyhow!("{} is not on this computer.", self.name))?;
        let mut child = Command::new(path).args(words).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::piped()).spawn()?;
        let errors = child.stderr.take().map(|mut e| std::thread::spawn(move || { let mut t = String::new(); let _ = std::io::Read::read_to_string(&mut e, &mut t); t }));
        let end = Instant::now() + Duration::from_secs(60);
        let status = loop { if let Some(s) = child.try_wait()? { break s; } if Instant::now() > end { let _ = child.kill(); bail!("{} did not answer.", self.name); } std::thread::sleep(Duration::from_millis(30)); };
        if !status.success() { let text = errors.and_then(|e| e.join().ok()).unwrap_or_default(); bail!("{} did not take the change: {}", self.name, text.trim().lines().last().unwrap_or("")); }
        Ok(())
    }
    pub fn add(&self) -> Result<()> {
        match &self.way {
            Way::Program { program, add, .. } => {
                if self.state() != "none" { self.drop()?; }
                self.start(program, add.iter().map(|w| w.to_string()).chain(self.words()?).collect())
            }
            Way::File { file, at, .. } => {
                let mut all = self.settings(file, at)?;
                let mut group = all.get(at).filter(|g| matches!(g, Kept::Map(_))).cloned().unwrap_or(Kept::Map(vec![]));
                group.set("cstate", self.shape()?);
                all.set(at, group);
                write(file, &all)
            }
        }
    }
    pub fn drop(&self) -> Result<()> {
        match &self.way {
            Way::Program { program, remove, .. } => self.start(program, remove.iter().map(|w| w.to_string()).collect()),
            Way::File { file, at, .. } => {
                let mut all = self.settings(file, at)?;
                if let Some(mut group) = all.get(at).cloned() { group.remove("cstate"); all.set(at, group); }
                write(file, &all)
            }
        }
    }
    /// One app of `connect --json`.
    pub fn row(&self, agents: &[Value]) -> Result<Value> {
        let agent = agents.iter().find(|a| a["name"].as_str().is_some_and(|n| n.eq_ignore_ascii_case(self.name)));
        let mut row = json!({ "id": self.id, "name": self.name, "state": self.state(), "change": self.plan(false)? });
        if let Some(a) = agent { row["agent"] = json!({ "id": a["id"], "monitors": a["monitors"], "seenAt": a["seenAt"], "ended": !a["endedAt"].is_null() }); }
        Ok(row)
    }
}
fn write(file: &Path, value: &Kept) -> Result<()> {
    // A link to a folder of dotfiles stays a link.
    let target = match file.canonicalize() { Ok(t) => t, Err(_) => { if let Some(f) = file.parent() { std::fs::create_dir_all(f)?; } file.to_owned() } };
    let old = read(&target)?.unwrap_or_default();
    let indent = old.lines().find_map(|l| { let rest = l.trim_start_matches([' ', '\t']); (rest.len() < l.len() && rest.starts_with('"')).then(|| l[..l.len() - rest.len()].to_owned()) }).unwrap_or_else(|| "  ".into());
    let mut out = vec![];
    value.serialize(&mut serde_json::Serializer::with_formatter(&mut out, serde_json::ser::PrettyFormatter::with_indent(indent.as_bytes())))?;
    out.push(b'\n');
    let draft = target.with_file_name(format!("{}.cstate-{}", target.file_name().and_then(|n| n.to_str()).unwrap_or("settings"), std::process::id()));
    let done = (|| -> std::io::Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)] { use std::os::unix::fs::OpenOptionsExt; options.mode(0o600); }
        std::io::Write::write_all(&mut options.open(&draft)?, &out)?;
        if let Ok(m) = target.metadata() { std::fs::set_permissions(&draft, m.permissions())?; }
        std::fs::rename(&draft, &target)
    })();
    if done.is_err() { let _ = std::fs::remove_file(&draft); }
    done.with_context(|| format!("Cannot write {}", file.display()))
}
