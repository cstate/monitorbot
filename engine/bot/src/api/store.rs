use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    fs,
    path::PathBuf,
};

use super::samples::{Sample, SampleFiles, Samples};
use crate::prelude::*;

const MAX_DELIVERIES: usize = 10_000;
const WARN_EVERY: f64 = 60_000.0;

/// A single process owns this directory. Atomic replacement preserves the last valid state.
///
/// `data()` is the object of `api-state.json`. The samples of the checks are not in it: they are in `samples()` and `samples_of(id)`.
pub struct StateStore {
    pub directory: PathBuf,
    file: PathBuf,
    data: RefCell<V>,
    samples: RefCell<BTreeMap<String, Samples>>,
    /// None keeps the check history inside `api-state.json`. A CI job that stores only this file between runs needs that.
    sample_files: Option<SampleFiles>,
    moving: Cell<bool>,
    written: RefCell<Vec<u8>>,
    /// Waiting and running actions of `exclusive`, first come first served.
    tail: tokio::sync::Mutex<()>,
    queued: Cell<usize>,
    dropped_deliveries: Cell<usize>,
    last_delivery_warning: Cell<f64>,
}
impl StateStore {
    pub fn new(directory: impl AsRef<std::path::Path>, inline_samples: bool) -> Result<Rc<StateStore>> {
        let directory = files::resolve([directory.as_ref()]);
        make_private_directory(&directory)?;
        if is_symlink(&directory) {
            throw!("State directory must not be a symlink.");
        }
        let file = directory.join("api-state.json");
        if is_symlink(&file) {
            throw!("State file must not be a symlink.");
        }
        let data = Self::read(&file)?;
        // Older versions kept the samples in api-state.json. The next save moves them.
        let stored = data.delete("samples");
        let mut samples: BTreeMap<String, Samples> = stored.entries().into_iter().map(|(id, list)| (id.to_string(), Rc::new(list.list().iter().map(Sample::from_v).collect()))).collect();
        let folder = directory.join("samples");
        let sample_files = (!inline_samples || folder.exists()).then(|| SampleFiles::new(folder));
        let moving = sample_files.is_some() && stored.is_obj();
        if let Some(files) = &sample_files {
            samples.extend(files.load()?);
        }
        Ok(Rc::new(StateStore {
            directory,
            file,
            data: RefCell::new(data),
            samples: RefCell::new(samples),
            sample_files,
            moving: Cell::new(moving),
            written: RefCell::default(),
            tail: tokio::sync::Mutex::new(()),
            queued: Cell::new(0),
            dropped_deliveries: Cell::new(0),
            last_delivery_warning: Cell::new(f64::NEG_INFINITY),
        }))
    }
    /// A hard stop during a write leaves `api-state.json.tmp`. `api-state.json` is then still the last complete state,
    /// because only a finished file replaces it. The next save removes the unfinished file. Reading changes nothing on disk.
    fn read(file: &std::path::Path) -> Result<V> {
        let temp = file.with_extension("json.tmp");
        let left = fs::symlink_metadata(&temp).ok();
        if left.is_some() {
            log_warn!("The last state write did not finish. MonitorBot continues with the last complete state.");
        }
        if file.exists() {
            return V::parse_bytes(&fs::read(file)?);
        }
        // The very first write was cut off just before it got its name. Use it when it is complete.
        if left.is_some_and(|state| state.is_file()) {
            if let Some(whole) = fs::read(&temp).ok().and_then(|raw| V::parse_bytes(&raw).ok()) {
                return Ok(whole);
            }
        }
        Ok(obj! { "records": obj! {}, "deliveries": obj! {}, "paused": arr![], "events": arr![], "pending": V::Null })
    }

    /// `store.data`
    pub fn data(&self) -> V {
        self.data.borrow().clone()
    }
    /// `store.data = data`
    pub fn set_data(&self, data: V) {
        self.data.replace(data);
    }
    /// `store.data[key]`
    pub fn get(&self, key: &str) -> V {
        self.data.borrow().get(key)
    }
    /// `store.data[key] = value`
    pub fn set(&self, key: &str, value: impl Into<V>) {
        self.data.borrow().set(key, value);
    }

    // ---------- samples ----------
    /// `store.data.samples[id] || []`. The list never changes; a new sample makes a new list.
    pub fn samples_of(&self, id: &str) -> Samples {
        self.samples.borrow().get(id).cloned().unwrap_or_default()
    }
    pub fn has_samples(&self, id: &str) -> bool {
        self.samples.borrow().contains_key(id)
    }
    /// `store.data.samples`: every monitor with its list. Cheap: the lists are shared.
    pub fn samples(&self) -> BTreeMap<String, Samples> {
        self.samples.borrow().clone()
    }
    /// `store.data.samples[id] = list`, or `delete store.data.samples[id]` for None.
    pub fn set_samples(&self, id: &str, list: Option<Samples>) {
        let mut samples = self.samples.borrow_mut();
        match list {
            Some(list) => samples.insert(id.into(), list),
            None => samples.remove(id),
        };
    }
    /// `store.data.samples = all`
    pub fn replace_samples(&self, all: BTreeMap<String, Samples>) {
        self.samples.replace(all);
    }

    // ---------- writes ----------
    pub fn save(&self) -> Result<()> {
        let mut text = String::new();
        let Some(files) = &self.sample_files else {
            let samples = V::from_entries(self.samples.borrow().iter().map(|(id, list)| (id.clone(), list.iter().map(Sample::to_v).collect())));
            js::json::stringify_into(&mut text, &self.data().with(&obj! { "samples": samples }));
            return self.replace(&text);
        };
        js::json::stringify_into(&mut text, &self.data());
        // The first save after an update moves the history out of api-state.json. It must be safe before the old copy goes.
        if self.moving.get() {
            files.save(&self.samples.borrow())?;
            self.moving.set(false);
        }
        self.replace(&text)?;
        files.save(&self.samples.borrow())
    }
    fn replace(&self, text: &str) -> Result<()> {
        // Nothing new is the common case: a healthy check changes only its own sample file.
        let mark = crypto::sha256(text);
        if *self.written.borrow() != mark {
            write_atomic(&self.file, text.as_bytes(), true)?;
            self.written.replace(mark);
        }
        Ok(())
    }
    /// For a check that added only a sample. It does not write the rest of the state, which did not change.
    pub fn save_samples(&self) -> Result<()> {
        match &self.sample_files {
            Some(files) if !self.moving.get() => files.save(&self.samples.borrow()),
            _ => self.save(),
        }
    }
    /// Runs the work alone, after the work that asked before. Do not call it inside of itself.
    pub async fn exclusive<T>(&self, work: impl Future<Output = Result<T>>) -> Result<T> {
        if self.queued.get() >= 100 {
            return Err(Error::new("Write queue is full.").status(503));
        }
        self.queued.set(self.queued.get() + 1);
        let _done = OnDrop(|| self.queued.set(self.queued.get() - 1));
        let _turn = self.tail.lock().await;
        work.await
    }
    /// `await store.tail`: waits for the work that was asked for until now.
    pub async fn idle(&self) {
        drop(self.tail.lock().await);
    }

    // ---------- the journal of requests ----------
    pub fn prune_deliveries(&self) {
        let (now, deliveries) = (js::now(), self.get("deliveries"));
        for (key, entry) in deliveries.entries() {
            if entry.get("expires").num() < now {
                deliveries.delete(&key);
            }
        }
    }
    /// A full journal never refuses work. Expired entries go first (`prune_deliveries`), then the oldest ones.
    /// A webhook run that is still unfinished is dropped last, because dropping it could repeat a started check.
    pub fn make_delivery_room(&self) {
        let (now, deliveries) = (js::now(), self.get("deliveries"));
        let Some(over) = (deliveries.len() + 1).checked_sub(MAX_DELIVERIES).filter(|over| *over > 0) else { return };
        let mut entries: Vec<_> = deliveries.entries().into_iter().map(|(key, entry)| (entry.get("progress").truthy() && entry.dig("progress.finished").falsy(), entry.get("expires").num(), key)).collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.total_cmp(&b.1)));
        for (_, _, key) in entries.iter().take(over) {
            deliveries.delete(key);
        }
        self.dropped_deliveries.set(self.dropped_deliveries.get() + over);
        if now - self.last_delivery_warning.get() >= WARN_EVERY {
            self.last_delivery_warning.set(now);
            log_warn!(
                "The idempotency journal is full ({MAX_DELIVERIES} entries). Dropped {} of the oldest to make room. A retry that reuses a dropped key counts as a new request.",
                self.dropped_deliveries.replace(0)
            );
        }
    }
}
