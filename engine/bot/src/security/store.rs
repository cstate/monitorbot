use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
};

use crate::prelude::*;

fn empty_main() -> V {
    obj! {
        "repos": obj! {}, "providers": obj! {}, "usage": arr![], "advisories": obj! {}, "versions": obj! {}, "kev": obj! { "at": 0, "ids": arr![] }, "watch": obj! { "last_at": V::Null, "remote_at": obj! {}, "digest_at": V::Null },
        // The repositories the GitHub App can see (from cState Cloud and from relayed events), and the recent event deliveries.
        "github": obj! { "installations": obj! {}, "synced_at": V::Null, "deliveries": obj! {} },
        "settings": obj! {
            "budgets": obj! { "scan_cents": 200, "repo_month_cents": 2000, "workspace_month_cents": 10000 },
            "alerts": obj! { "critical_push": true, "secret_push": true, "page_oncall": false, "scan_failed_inbox": true, "digest": "weekly" },
            "watch_minutes": 5, "full_scan": "weekly", "prices": obj! {},
            // learning: every step asks first. Seven days after the first runner or connection it changes to auto.
            "autonomy": obj! { "mode": "learning", "acts_from": V::Null }
        },
        // Rules are null until the first start writes the built-in ones. handled remembers which signal had a response, and when.
        "rules": V::Null, "handled": obj! {}, "jobs": obj! {}, "runners": obj! {}, "connections": obj! {}, "domains": obj! {}, "suppliers": obj! {}, "hidden_suppliers": arr![], "news": arr![], "feeds": obj! {}, "asset_findings": obj! {}, "log": arr![],
        // The Threats tab (guide.rs): answers, ticks, accepted risks, devices, decoys and breaks. gone holds hosts that left DNS. self is the address of this MonitorBot as others see it.
        "threats": obj! { "answers": obj! {}, "steps": obj! {}, "accepted": obj! {}, "hidden": obj! {}, "gone": obj! {}, "devices": arr![], "decoys": arr![], "breaks": arr![], "backup": V::Null, "self": V::Null }
    }
}
fn empty_repo() -> V {
    obj! { "findings": obj! {}, "components": arr![], "scans": arr![], "inventory": obj! { "hashes": obj! {}, "structure": V::Null }, "events": arr![] }
}
/// None when there is no file.
fn read_json(file: &Path) -> Result<Option<V>> {
    if is_symlink(file) {
        throw!("Security state files must not be symlinks.");
    }
    if !file.exists() {
        return Ok(None);
    }
    V::parse_bytes(&fs::read(file)?).map(Some)
}
fn write_json(file: &Path, value: &V) -> Result<()> {
    write_atomic(file, value.json().as_bytes(), false)
}

/// One JSON file for each record of a kind, for records that change often or are large. All of them are in memory.
/// After a change to a record in place, call `touch(id)`, so the next save writes it.
pub struct Collection {
    directory: PathBuf,
    items: V,
    dirty: RefCell<HashSet<String>>,
}
impl Collection {
    fn new(directory: PathBuf) -> Result<Collection> {
        make_private_directory(&directory)?;
        let items = V::obj();
        let mut names: Vec<String> = fs::read_dir(&directory)?.filter_map(|entry| Some(entry.ok()?.file_name().to_string_lossy().strip_suffix(".json")?.to_string())).collect();
        names.sort();
        for name in names {
            items.set(&name, read_json(&directory.join(format!("{name}.json")))?.unwrap_or_else(V::obj));
        }
        Ok(Collection { directory, items, dirty: RefCell::default() })
    }
    /// The record, or null.
    pub fn get(&self, id: &V) -> V {
        self.items.by(id).or(V::Null)
    }
    pub fn all(&self) -> Vec<V> {
        self.items.values()
    }
    /// `size`
    pub fn len(&self) -> usize {
        self.items.len()
    }
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
    pub fn put(&self, id: &str, value: &V) -> Result<V> {
        if !re!(r"^[a-z0-9_][a-z0-9_.-]{0,253}$").test(id) || id.contains("..") {
            throw!("Unsafe record id.");
        }
        self.items.set(id, value);
        self.touch(id);
        Ok(value.clone())
    }
    pub fn touch(&self, id: &str) {
        self.dirty.borrow_mut().insert(id.into());
    }
    pub fn delete(&self, id: &str) -> Result<()> {
        self.items.delete(id);
        self.dirty.borrow_mut().remove(id);
        if re!(r"^[a-z0-9_][a-z0-9_.-]{0,253}$").test(id) {
            remove_file(&self.directory.join(format!("{id}.json")))?;
        }
        Ok(())
    }
    fn save(&self) -> Result<()> {
        for id in self.dirty.borrow().iter() {
            let item = self.items.get(id);
            if !item.is_undefined() {
                write_json(&self.directory.join(format!("{id}.json")), &item)?;
            }
        }
        self.dirty.borrow_mut().clear();
        Ok(())
    }
}

/// A lookup cache in one file. Losing it costs time, not data.
pub struct Cache {
    file: PathBuf,
    items: V,
    dirty: Cell<bool>,
}
impl Cache {
    fn new(file: PathBuf) -> Cache {
        let items = read_json(&file).ok().flatten().filter(V::is_obj).unwrap_or_else(V::obj);
        Cache { file, items, dirty: Cell::new(false) }
    }
    /// Undefined when the key is not in the cache.
    pub fn get(&self, key: &str) -> V {
        self.items.get(key)
    }
    pub fn has(&self, key: &str) -> bool {
        self.items.has(key)
    }
    pub fn set(&self, key: &str, value: impl Into<V>) {
        self.dirty.set(true);
        self.items.set(key, value);
    }
    pub fn delete(&self, key: &str) {
        self.items.delete(key);
    }
    pub fn entries(&self) -> Vec<(Rc<str>, V)> {
        self.items.entries()
    }
    pub fn len(&self) -> usize {
        self.items.len()
    }
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
    fn save(&self) -> Result<()> {
        if !self.dirty.get() {
            return Ok(());
        }
        if self.len() > 30000 {
            for key in self.items.keys().iter().take(self.len() - 25000) {
                self.items.delete(key);
            }
        }
        write_json(&self.file, &self.items)?;
        self.dirty.set(false);
        Ok(())
    }
}

/// Plain JSON files with atomic replacement. One MonitorBot process owns the directory.
/// `security.json` holds repositories, providers, settings and caches: that is `main`, one object that everybody changes in place.
/// Each repository has its own file for findings, components and scans, so a large repository does not slow the others.
pub struct SecurityStore {
    pub directory: PathBuf,
    file: PathBuf,
    /// `store.main`
    pub main: V,
    pub responses: Collection,
    pub servers: Collection,
    pub hosts: Collection,
    pub tests: Collection,
    /// `os-advisories.json`
    pub os: Cache,
    repo_cache: RefCell<HashMap<String, V>>,
    dirty: RefCell<HashSet<String>>,
    tail: tokio::sync::Mutex<()>,
}
impl SecurityStore {
    pub fn new(directory: &Path) -> Result<Rc<SecurityStore>> {
        let directory = files::resolve([directory]);
        make_private_directory(&directory.join("repos"))?;
        make_private_directory(&directory.join("checkouts"))?;
        let file = directory.join("security.json");
        let base = empty_main();
        let main = match read_json(&file)? {
            Some(saved) if saved.truthy() => {
                let both = |path: &str| base.dig(path).with(&saved.dig(path));
                obj! {
                    ..&base, ..&saved, "settings": obj! { ..both("settings"), "budgets": both("settings.budgets"), "alerts": both("settings.alerts"), "autonomy": both("settings.autonomy") },
                    "watch": both("watch"), "github": both("github"), "threats": both("threats")
                }
            }
            _ => base,
        };
        let collection = |kind: &str| Collection::new(directory.join(kind));
        let mut repos = HashMap::new();
        for id in main.get("repos").keys() {
            repos.insert(id.to_string(), empty_repo().with(&read_json(&directory.join("repos").join(format!("{id}.json")))?.unwrap_or_default()));
        }
        Ok(Rc::new(SecurityStore {
            file,
            main,
            responses: collection("responses")?,
            servers: collection("servers")?,
            hosts: collection("hosts")?,
            tests: collection("tests")?,
            os: Cache::new(directory.join("os-advisories.json")),
            repo_cache: RefCell::new(repos),
            dirty: RefCell::default(),
            tail: tokio::sync::Mutex::new(()),
            directory,
        }))
    }
    fn repo_file(&self, id: &str) -> PathBuf {
        self.directory.join("repos").join(format!("{id}.json"))
    }
    pub fn checkout(&self, id: &str) -> PathBuf {
        self.directory.join("checkouts").join(id)
    }
    /// Pull request checks keep their own folders. Repository ids hold no dots, so these names never clash with a checkout.
    pub fn pr_objects(&self, id: &str) -> PathBuf {
        self.directory.join("checkouts").join(format!("{id}.pr"))
    }
    pub fn pr_files(&self, id: &str, side: &str) -> PathBuf {
        self.directory.join("checkouts").join(format!("{id}.pr-{side}"))
    }
    /// Findings, components, scans, inventory and events of one repository. The same object each time.
    pub fn repo(&self, id: &str) -> V {
        if let Some(known) = self.repo_cache.borrow().get(id) {
            return known.clone();
        }
        // `new` read the files of all known repositories. This is a new one; a file that is there belongs to an old one with this id.
        let repo = empty_repo().with(&read_json(&self.repo_file(id)).ok().flatten().unwrap_or_default());
        self.repo_cache.borrow_mut().insert(id.into(), repo.clone());
        repo
    }
    pub fn touch(&self, id: &str) {
        self.dirty.borrow_mut().insert(id.into());
    }
    pub fn save(&self) -> Result<()> {
        write_json(&self.file, &self.main)?;
        let repos = self.main.get("repos");
        for id in self.dirty.borrow().iter() {
            if let Some(repo) = self.repo_cache.borrow().get(id).filter(|_| repos.get(id).truthy()) {
                write_json(&self.repo_file(id), repo)?;
            }
        }
        self.dirty.borrow_mut().clear();
        for kind in [&self.responses, &self.servers, &self.hosts, &self.tests] {
            kind.save()?;
        }
        self.os.save()
    }
    pub fn drop_repo(&self, id: &str) -> Result<()> {
        self.repo_cache.borrow_mut().remove(id);
        self.dirty.borrow_mut().remove(id);
        remove_file(&self.repo_file(id))?;
        for folder in [self.checkout(id), self.pr_objects(id), self.pr_files(id, "head"), self.pr_files(id, "base")] {
            remove_all(&folder)?;
        }
        Ok(())
    }
    /// Serialize writes that must read, change and save together.
    pub async fn exclusive<T>(&self, work: impl Future<Output = Result<T>>) -> Result<T> {
        let _turn = self.tail.lock().await;
        work.await
    }
}
