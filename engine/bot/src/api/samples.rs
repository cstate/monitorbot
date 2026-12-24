//! Monitor samples are the bulk of the state. Each monitor has its own file with one JSON line per sample.
//! A new sample is one short append, so a check never rewrites the history of every monitor.
use std::{
    cell::RefCell,
    collections::{BTreeMap, HashMap},
    fs,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
    rc::Rc,
};

use crate::prelude::*;

/// One result of a check. Most samples hold only the time, the answer and the latency, so they take 40 bytes and not an object.
#[derive(Clone, Debug)]
pub struct Sample {
    pub at: f64,
    pub ok: bool,
    /// NaN is null: no latency was measured.
    pub latency: f64,
    /// The whole sample as an object, when it has more fields: `reason`, `diagnostics`, `imported`, `workerId`, `maxGapMs`…
    pub more: Option<V>,
}
pub type Samples = Rc<Vec<Sample>>;
impl Sample {
    pub fn from_v(sample: &V) -> Sample {
        let plain = sample.keys().iter().all(|key| matches!(&**key, "at" | "ok" | "latencyMs"));
        Sample { at: sample.get("at").num(), ok: sample.get("ok").truthy(), latency: sample.get("latencyMs").as_num().unwrap_or(f64::NAN), more: (!plain).then(|| sample.clone()) }
    }
    pub fn to_v(&self) -> V {
        match &self.more {
            Some(more) => more.clone(),
            None => obj! { "at": self.at, "ok": self.ok, "latencyMs": if self.latency.is_nan() { V::Null } else { v(self.latency) } },
        }
    }
    /// A field besides the time, the answer and the latency. Undefined when the sample does not have it.
    pub fn get(&self, key: &str) -> V {
        self.more.as_ref().map_or(V::Undefined, |more| more.get(key))
    }
    fn same(&self, other: &Sample) -> bool {
        self.at == other.at && self.ok == other.ok && (self.latency == other.latency || self.latency.is_nan() && other.latency.is_nan()) && self.more == other.more
    }
    fn line(&self) -> String {
        match &self.more {
            Some(more) => more.json() + "\n",
            None if self.latency.is_nan() => format!("{{\"at\":{},\"ok\":{},\"latencyMs\":null}}\n", js::json::number(self.at), self.ok),
            None => format!("{{\"at\":{},\"ok\":{},\"latencyMs\":{}}}\n", js::json::number(self.at), self.ok, js::json::number(self.latency)),
        }
    }
}

fn file_of(id: &str) -> String {
    if re!(r"^[a-z0-9][a-z0-9-]{0,79}$").test(id) { id.into() } else { format!("x_{}", crypto::base64url(id)) }
}
fn id_of(name: &str) -> String {
    name.strip_prefix("x_").map_or_else(|| name.into(), |hidden| String::from_utf8_lossy(&crypto::from_base64(hidden)).into())
}
const SPARE_LINES: f64 = 1000.0;
const CLEAN_EVERY: f64 = 3_600_000.0;

struct Known {
    /// None when the file has a broken line, so the next save writes it again.
    samples: Option<Samples>,
    lines: usize,
    cleaned_at: f64,
    stale: bool,
}
pub struct SampleFiles {
    directory: PathBuf,
    known: RefCell<HashMap<String, Known>>,
}
fn detailed(samples: &[Sample]) -> bool {
    samples.iter().any(|sample| sample.get("diagnostics").truthy())
}
impl SampleFiles {
    pub fn new(directory: PathBuf) -> SampleFiles {
        SampleFiles { directory, known: RefCell::default() }
    }
    fn file(&self, id: &str) -> PathBuf {
        self.directory.join(file_of(id) + ".jsonl")
    }
    pub fn load(&self) -> Result<BTreeMap<String, Samples>> {
        let mut out = BTreeMap::new();
        let Ok(state) = fs::symlink_metadata(&self.directory) else { return Ok(out) };
        if state.is_symlink() {
            throw!("The samples directory must not be a symlink.");
        }
        for entry in fs::read_dir(&self.directory)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            let Some(stem) = name.strip_suffix(".jsonl").filter(|_| entry.file_type().is_ok_and(|kind| kind.is_file())) else { continue };
            let raw = fs::read(entry.path())?;
            let (id, text) = (id_of(stem), String::from_utf8_lossy(&raw));
            let mut broken = !text.is_empty() && !text.ends_with('\n');
            let mut samples = Vec::new();
            // A stop in the middle of an append can leave half a line. That one sample is lost and the rest stays.
            for line in text.split('\n').filter(|line| !line.is_empty()) {
                match V::parse(line) {
                    Ok(sample) => samples.push(Sample::from_v(&sample)),
                    Err(_) => broken = true,
                }
            }
            let (lines, stale, samples) = (samples.len(), detailed(&samples), Rc::new(samples));
            self.known.borrow_mut().insert(id.clone(), Known { samples: (!broken).then(|| samples.clone()), lines, cleaned_at: 0.0, stale });
            out.insert(id, samples);
        }
        Ok(out)
    }
    /// Write what changed since the last save. An unchanged monitor costs one comparison.
    pub fn save(&self, all: &BTreeMap<String, Samples>) -> Result<()> {
        let now = js::now();
        for (id, samples) in all {
            let added = match self.known.borrow().get(id) {
                Some(Known { samples: Some(before), .. }) if Rc::ptr_eq(before, samples) => continue,
                // Dropped samples and dropped diagnostics leave the file here, so it stays small and keeps the diagnostics limit.
                Some(known) => known.samples.as_ref().and_then(|before| added(before, samples)).filter(|from| {
                    (known.lines + samples.len() - from) as f64 <= samples.len() as f64 * 1.5 + SPARE_LINES && !(known.stale && now - known.cleaned_at > CLEAN_EVERY)
                }),
                None => None,
            };
            let Some(from) = added else {
                self.rewrite(id, samples)?;
                continue;
            };
            let new = &samples[from..];
            let mut known = self.known.borrow_mut();
            let Some(known) = known.get_mut(id) else { continue };
            if !new.is_empty() {
                let text: String = new.iter().map(Sample::line).collect();
                let write = || fs::OpenOptions::new().append(true).create(true).mode(0o600).open(self.file(id)).and_then(|mut file| file.write_all(text.as_bytes()));
                if let Err(error) = write() {
                    known.samples = None;
                    return Err(error.into());
                }
            }
            known.samples = Some(samples.clone());
            known.lines += new.len();
            known.stale |= detailed(new);
        }
        let gone: Vec<String> = self.known.borrow().keys().filter(|id| !all.contains_key(*id)).cloned().collect();
        for id in gone {
            remove_file(&self.file(&id))?;
            self.known.borrow_mut().remove(&id);
        }
        Ok(())
    }
    fn rewrite(&self, id: &str, samples: &Samples) -> Result<()> {
        make_private_directory(&self.directory)?;
        let text: String = samples.iter().map(Sample::line).collect();
        write_atomic(&self.file(id), text.as_bytes(), false)?;
        self.known.borrow_mut().insert(id.into(), Known { samples: Some(samples.clone()), lines: samples.len(), cleaned_at: js::now(), stale: detailed(samples) });
        Ok(())
    }
}
/// Where the samples start that the file does not have yet. None when the change is more than an append, such as an import.
fn added(before: &[Sample], after: &[Sample]) -> Option<usize> {
    let Some(last) = before.last() else { return Some(0) };
    let find = |sample: &Sample| after.iter().rposition(|other| other.same(sample));
    // A check can replace the last sample with a copy that has no diagnostics. The one before it shows the place then.
    let at = find(last).or_else(|| before.len().checked_sub(2).and_then(|at| find(&before[at])).map(|at| at + 1))?;
    (at < before.len()).then_some((at + 1).min(after.len()))
}
