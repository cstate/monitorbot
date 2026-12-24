//! A status site that exists already, in a folder with git. Monitor reads its systems and its posts, so the apps show them
//! and can change them. A post that somebody wrote by hand keeps its file, its date and the settings that Monitor does not know.
use std::{
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use tokio::io::AsyncReadExt;

use super::yaml;
use crate::{
    api::{components::ComponentService, records::RecordService, records::normalize_record, store::StateStore},
    prelude::*,
};

/// `date` is not here: a post keeps its date as the person wrote it.
const KNOWN: [&str; 15] = ["title", "id", "affected", "severity", "pin", "summary", "recordKind", "automated", "lastmod", "section", "resolved", "resolvedWhen", "informational", "scheduledStart", "scheduledEnd"];
const CONFIGS: [&str; 10] = ["config.yml", "config.yaml", "config.json", "hugo.yml", "hugo.yaml", "hugo.json", "config.toml", "hugo.toml", "config/_default/config.yml", "config/_default/hugo.yml"];
const MAX_POSTS: usize = 1000;
const MAX_BYTES: u64 = 512 * 1024;
/// A git command that says nothing for so long has stopped.
const SILENT: Duration = Duration::from_secs(60);

/// A cState date has often no timezone. Hugo reads that as UTC. Null when it is no date.
pub fn site_date(value: &V) -> V {
    let raw = re!(r"^(\d{4}-\d\d-\d\d) (\d\d:\d\d)").swap(text::trim(&value.text_or_nullish()), "$1T$2");
    let raw = re!(r" ([+-]\d\d:?\d\d|Z)$").swap(raw, "$1");
    if raw.is_empty() {
        return V::Null;
    }
    let time = crate::js::date::parse(&if re!(r"^\d{4}-\d\d-\d\dT[\d:.]+$").test(&raw) { raw + "Z" } else { raw });
    if time.is_finite() { iso(time).into() } else { V::Null }
}
/// The table of a Hugo config in TOML that cState needs: title, baseURL and [[params.systems]].
fn read_toml(source: &str) -> Result<V> {
    let strange = || Error::named("TypeError", "This TOML has params of another kind.");
    let out = obj! { "params": obj! { "systems": arr![] } };
    let mut place = out.clone();
    for line in source.split('\n') {
        let row = text::trim(line);
        if row.starts_with("[[params.systems]]") {
            let systems = out.dig("params.systems");
            if !systems.is_arr() {
                return Err(strange());
            }
            place = V::obj();
            systems.push(&place);
        } else if row.starts_with('[') {
            place = if row.starts_with("[params]") { out.get("params") } else { V::obj() };
        } else if let Some(pair) = re!(r#"^([\w-]+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|'([^']*)')"#).exec(row) {
            if !place.is_obj() {
                return Err(strange());
            }
            place.set(pair.s(1), if pair.has(2) { pair.v(2) } else { pair.v(3) });
        }
    }
    Ok(out)
}
/// What the site says about itself: { file, title, url, systems }. Null when the folder has no cState site.
pub fn read_site(folder: &Path) -> Result<V> {
    for name in CONFIGS {
        let file = folder.join(name);
        if !file.exists() {
            continue;
        }
        let source = read_text(&file)?;
        let value = if name.ends_with(".toml") { read_toml(&source) } else { yaml::parse(&source) };
        let value = value.map_err(|_| Error::new(format!("{name} of this site cannot be read. Check it with Hugo.")))?;
        if !value.is_object() {
            continue;
        }
        let web = |address: &str| re!(r"^https?:\/\/").test(address);
        let address = value.get("baseURL").nullish_else(|| value.get("baseurl")).text_or_nullish();
        let (systems, mut names) = (V::arr(), Vec::new());
        for item in value.dig("params.systems").list() {
            let title = text::cut(text::trim(&item.get("name").text_or_nullish()), 200).to_string();
            if title.is_empty() || names.contains(&title) {
                continue;
            }
            let (category, link) = (item.get("category").text_or_nullish(), item.get("link").text_or_nullish());
            systems.push(obj! { "name": &title, "category": v(text::cut(&category, 200)).or("Systems"), ..web(&link).then(|| obj! { "link": link }) });
            names.push(title);
        }
        let title = v(value.get("title").text_or_nullish()).or_else(|| folder.file_name().unwrap_or_default().to_string_lossy().into());
        return Ok(obj! { "file": name, "title": title, "url": Some(address).filter(|address| web(address)), "systems": systems });
    }
    Ok(V::Null)
}
/// `fs.readFileSync(file, 'utf8')`
fn read_text(file: &Path) -> Result<String> {
    if file.is_dir() {
        return Err(Error::new("EISDIR: illegal operation on a directory, read").code("EISDIR"));
    }
    let raw = fs::read(file).map_err(|error| on_file(error, "open", file))?;
    Ok(String::from_utf8_lossy(&raw).into_owned())
}
/// The error of a file with the text of Node: `ENOENT: no such file or directory, open '/a/b'`.
pub fn on_file(error: std::io::Error, action: &str, file: &Path) -> Error {
    let mut error = Error::from(error);
    error.message = format!("{}, {action} '{}'", error.message, file.display());
    error
}
/// One post of content/issues as a record, or null when it is no post.
pub fn read_post(source: &str, name: &str) -> Result<V> {
    let Some(parts) = re!(r"^---\r?\n([\s\S]*?)\r?\n---[ \t]*(?:\r?\n|$)([\s\S]*)$").exec(source.strip_prefix('\u{feff}').unwrap_or(source)) else { return Ok(V::Null) };
    let Ok(front) = yaml::parse(parts.s(1)) else { return Ok(V::Null) };
    let words = |key: &str| front.get(key).text_or_nullish();
    if !front.is_object() || text::trim(&words("title")).is_empty() || front.get("draft") == true {
        return Ok(V::Null);
    }
    let day = |key: &str| site_date(&front.get(key));
    let date = day("date");
    if date.is_null() {
        return Ok(V::Null);
    }
    let base = name.rsplit('/').next().unwrap_or_default();
    let base = base.strip_suffix(".md").filter(|rest| !rest.is_empty()).unwrap_or(base).to_lowercase();
    let base = re!(r"^-+|-+$", "g").swap(re!(r"[^a-z0-9]+", "g").swap(base, "-"), "");
    let id = match base.len() {
        0 => crypto::sha1_hex(name)[..12].to_string(),
        1..=70 => base,
        _ => format!("{}-{}", &base[..61], &crypto::sha1_hex(name)[..8]),
    };
    let (resolved_at, quiet) = (day("resolvedWhen"), front.get("informational") == true);
    let resolved = front.get("resolved") == true || quiet;
    let (start, end) = (day("scheduledStart"), day("scheduledEnd"));
    let window = quiet && start.truthy() && end.s() > start.s();
    let kind = if window { "maintenance".into() } else { v(text::cut(&words("recordKind"), 80)).or(if quiet { "announcement" } else { "incident" }) };
    let affected = front.get("affected");
    let affected = if affected.is_arr() { affected.list() } else { Some(affected).filter(V::truthy).into_iter().collect() };
    let affected: Vec<V> = affected.iter().map(|item| v(text::cut(&item.text_or_nullish(), 200))).filter(V::truthy).take(100).collect();
    let body = re!(r"^\r?\n").swap(parts.s(2), "");
    let record = normalize_record(
        &obj! {
            "id": id, "recordType": "incident", "kind": kind, "title": text::cut(text::trim(&words("title")), 300), "date": &date,
            "state": if resolved { "completed" } else { "active" }, "severity": if matches!(front.get("severity").s(), "notice" | "disrupted" | "down") { front.get("severity") } else { "notice".into() },
            "pin": front.get("pin") == true, "affected": affected, "summary": text::cut(&words("summary"), 2000), "body": text::cut(text::trim_end(&body), 100_000),
            ..window.then(|| obj! { "scheduledStart": start, "scheduledEnd": end }),
            ..(resolved && resolved_at.truthy() && resolved_at.s() >= date.s()).then(|| obj! { "resolvedAt": &resolved_at })
        },
        &V::Undefined,
        &V::Undefined,
    )?;
    // Without a time of its own the end of an old incident is not known. "Now" would be wrong.
    if record.get("resolvedAt").truthy() && resolved_at.falsy() {
        record.set("resolvedAt", V::Null);
    }
    record.set("updatedAt", day("lastmod").or(resolved_at).or(date));
    record.set("file", name);
    record.set("front", V::from_entries(front.entries().into_iter().filter(|(key, _)| !KNOWN.contains(&&**key))));
    Ok(record)
}

/// What a person can see of a record. Two records with the same text need no new version.
fn same(record: &V) -> String {
    let all = V::from_iter(["title", "date", "state", "severity", "kind", "pin", "affected", "summary", "scheduledStart", "scheduledEnd", "front"].map(|key| record.get(key).or_null()));
    all.push(text::trim(&record.get("body").text()));
    all.json()
}
/// `stat.mtimeMs`
fn changed(state: &fs::Metadata) -> f64 {
    state.mtime() as f64 * 1000.0 + state.mtime_nsec() as f64 / 1_000_000.0
}
struct Post {
    name: String,
    file: PathBuf,
    stamp: String,
}

pub struct Site {
    folder: PathBuf,
    store: Rc<StateStore>,
    pull: bool,
    remote: String,
    branch: String,
    pub running: Flag,
    pub stopping: Flag,
    seen: RefCell<String>,
    next: Cell<f64>,
    next_pull: Cell<f64>,
}
impl Site {
    pub fn new(folder: PathBuf, store: Rc<StateStore>, _records: Rc<RecordService>, _components: Rc<ComponentService>, pull: bool, remote: String, branch: String) -> Rc<Site> {
        Site::of(folder, store, pull, remote, branch)
    }
    /// The site needs nothing of the services today.
    pub fn of(folder: PathBuf, store: Rc<StateStore>, pull: bool, remote: String, branch: String) -> Rc<Site> {
        Rc::new(Site { folder, store, pull, remote, branch, running: Flag::default(), stopping: Flag::default(), seen: RefCell::default(), next: Cell::new(0.0), next_pull: Cell::new(0.0) })
    }
    fn files(&self) -> Result<Vec<Post>> {
        let root = self.folder.join("content").join("issues");
        let Ok(entries) = fs::read_dir(&root) else { return Ok(Vec::new()) };
        let mut posts = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !entry.file_type().is_ok_and(|kind| kind.is_file()) || !name.ends_with(".md") || name.starts_with('_') || name.starts_with("monitorbot-") {
                continue;
            }
            let file = root.join(&name);
            let state = fs::metadata(&file).map_err(|error| on_file(error, "stat", &file))?;
            if state.len() <= MAX_BYTES {
                posts.push(Post { stamp: format!("{}:{}", V::from(changed(&state)), state.len()), name: format!("content/issues/{name}"), file });
            }
        }
        // The newest names first, in the order of UTF-16 units.
        posts.sort_by(|a, b| if a.name.is_ascii() && b.name.is_ascii() { b.name.cmp(&a.name) } else { b.name.encode_utf16().cmp(a.name.encode_utf16()) });
        posts.truncate(MAX_POSTS);
        Ok(posts)
    }
    /// Takes in what changed in the folder since the last look.
    pub async fn read(&self) -> Result<()> {
        let files = self.files()?;
        let config: Vec<String> = CONFIGS.iter().map(|name| fs::metadata(self.folder.join(name)).map(|state| format!("{name}:{}", changed(&state))).unwrap_or_default()).collect();
        let seen = config.join("|") + "\n" + &files.iter().map(|entry| format!("{}{}", entry.name, entry.stamp)).collect::<Vec<_>>().join("\n");
        if seen == *self.seen.borrow() {
            return Ok(());
        }
        self.store.exclusive(async { self.take_in(&files) }).await?;
        self.seen.replace(seen);
        Ok(())
    }
    fn take_in(&self, files: &[Post]) -> Result<()> {
        let data = self.store.data();
        let (old, next, records) = (data.get("siteFiles").or_else(V::obj), V::obj(), data.get("records").spread());
        for entry in files {
            let before = old.get(&entry.name);
            if before.get("stamp") == entry.stamp && records.by(&before.get("id")).truthy() {
                next.set(&entry.name, before);
                continue;
            }
            let record = read_post(&read_text(&entry.file)?, &entry.name)?;
            if record.falsy() {
                continue;
            }
            let id = record.get("id");
            let (mine, known) = (records.by(&id), obj! { "id": &id, "stamp": &entry.stamp });
            if mine.truthy() {
                if mine.get("file") != entry.name.as_str() {
                    continue;
                }
                // The apps ask with the number of the version they know. Only a change by hand gets a new one, not the write of Monitor itself.
                if same(&mine) == same(&record) {
                    next.set(&entry.name, known);
                    continue;
                }
                record.set("revision", mine.get("revision").num() + 1.0);
            }
            records.set(id.s(), record);
            next.set(&entry.name, known);
        }
        for (name, entry) in old.entries() {
            let id = entry.get("id").text();
            if next.get(&name).falsy() && records.get(&id).get("file") == V::from(&name) && !self.folder.join(&*name).exists() {
                records.delete(&id);
            }
        }
        let site = read_site(&self.folder)?;
        let previous = self.store.data();
        let systems = site.get("systems");
        self.store.set_data(obj! { ..data, "records": records, "siteFiles": next, ..(!systems.is_empty()).then(|| obj! { "components": systems }) });
        self.store.save().inspect_err(|_| self.store.set_data(previous))
    }
    async fn take(&self) -> Result<()> {
        if !self.folder.is_dir() {
            throw!("Cannot use simple-git on a directory that does not exist");
        }
        self.git(&["fetch", "--quiet", "--no-tags", &self.remote, &self.branch]).await?;
        // Posts can wait for their push, which takes the other changes in.
        let _ = self.git(&["merge", "--ff-only", "--quiet", "FETCH_HEAD"]).await;
        Ok(())
    }
    /// One git command. What it says is the text of the error. It never asks for a password.
    async fn git(&self, args: &[&str]) -> Result<()> {
        let mut command = tokio::process::Command::new("git");
        command.args(args).current_dir(&self.folder).env_clear().envs(git_environment());
        let mut child = command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true).spawn().map_err(|error| if error.kind() == std::io::ErrorKind::NotFound { Error::new("Error: spawn git ENOENT") } else { error.into() })?;
        let (Some(mut out), Some(mut err)) = (child.stdout.take(), child.stderr.take()) else { throw!("git gave no output.") };
        let (mut said, mut complaint, mut a, mut b) = (Vec::new(), Vec::new(), [0; 4096], [0; 4096]);
        let (mut out_open, mut err_open) = (true, true);
        while out_open || err_open {
            let next = async {
                tokio::select! {
                    read = out.read(&mut a), if out_open => (true, read),
                    read = err.read(&mut b), if err_open => (false, read),
                }
            };
            let Ok((from_out, read)) = tokio::time::timeout(SILENT, next).await else {
                let _ = child.start_kill();
                throw!("block timeout reached");
            };
            match (from_out, read.unwrap_or(0)) {
                (true, 0) => out_open = false,
                (false, 0) => err_open = false,
                (true, count) => said.extend_from_slice(&a[..count]),
                (false, count) => complaint.extend_from_slice(&b[..count]),
            }
        }
        let state = child.wait().await?;
        // git that ends with an error and without a word counts as done.
        if state.code().unwrap_or(0) != 0 && !complaint.is_empty() {
            said.extend(complaint);
            throw!("{}", String::from_utf8_lossy(&said));
        }
        Ok(())
    }
    /// The main loop calls this every second.
    pub async fn tick(&self) -> Result<()> {
        if self.running.get() || self.stopping.get() || js::now() < self.next.get() {
            return Ok(());
        }
        let _running = self.running.hold();
        let _next = OnDrop(|| self.next.set(js::now() + 10_000.0));
        if self.pull && js::now() >= self.next_pull.get() && self.store.get("pending").falsy() {
            self.next_pull.set(js::now() + 120_000.0);
            if let Err(error) = self.store.exclusive(self.take()).await {
                let message = re!(r#"(\w:\/\/)[^/@\s'"]+@"#, "g").swap(&error.message, "$1***@");
                log_error!("The status repository did not answer: {}", text::cut(&message, 200));
            }
        }
        self.read().await
    }
}
/// The environment without the settings that can change what git does: `simple-git` takes them out too.
fn git_environment() -> impl Iterator<Item = (String, String)> {
    let kept = env::all().into_iter().filter(|(name, _)| {
        let name = name.trim().to_lowercase();
        !name.starts_with("git_") && !matches!(name.as_str(), "editor" | "pager" | "prefix" | "ssh_askpass" | "visual")
    });
    kept.chain([("GIT_TERMINAL_PROMPT".to_string(), "0".to_string())])
}
