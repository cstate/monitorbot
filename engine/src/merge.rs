//! The personal library of prompts, merged the same way everywhere.
//! These are the rules of cState Cloud (`PersonalLibrary.php`): the later change wins, a delete stays as an empty marker for 90 days,
//! and use counts never go down. So iCloud, an own server, Cloud and two phones all reach the same result.

use crate::time;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const MAX_PROMPTS: usize = 500;
const MAX_USES: usize = 1000;
const MAX_STYLES: usize = 500;
const MAX_TIMES: usize = 30;
const MARKER_DAYS: i64 = 90;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Prompt {
    pub id: String,
    #[serde(default)] pub title: String,
    #[serde(default)] pub body: String,
    #[serde(default)] pub labels: Option<Vec<String>>,
    pub updated_at: String,
    #[serde(default)] pub deleted: Option<bool>,
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Use {
    #[serde(default)] pub count: i64,
    #[serde(default)] pub times: Vec<String>,
    #[serde(default)] pub favored_at: Option<String>,
    pub updated_at: String,
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Style {
    #[serde(default)] pub emoji: Option<String>,
    #[serde(default)] pub color: Option<String>,
    pub updated_at: String,
}
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Library {
    #[serde(default)] pub prompts: Vec<Prompt>,
    #[serde(default)] pub uses: BTreeMap<String, Use>,
    #[serde(default)] pub label_styles: BTreeMap<String, Style>,
}

#[derive(Debug, PartialEq)]
pub enum MergeError { Full, BadTime(String) }
impl std::fmt::Display for MergeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Full => write!(f, "The library is full. It holds {MAX_PROMPTS} prompts."),
            Self::BadTime(value) => write!(f, "\"{value}\" is not a time in UTC."),
        }
    }
}
impl std::error::Error for MergeError {}

fn stamp(value: &str) -> Result<String, MergeError> { time::normal(value).ok_or_else(|| MergeError::BadTime(value.chars().take(40).collect())) }
fn newest(mut times: Vec<String>) -> Vec<String> {
    times.sort(); times.dedup();
    times.split_off(times.len().saturating_sub(MAX_TIMES))
}

/// Merges `incoming` into `stored`. On a tie the stored value stays.
pub fn merge(stored: Library, incoming: Library, now_ms: i64) -> Result<Library, MergeError> {
    let cutoff = time::iso(now_ms - MARKER_DAYS * 86_400_000);
    let mut prompts: BTreeMap<String, Prompt> = BTreeMap::new();
    for entry in stored.prompts.into_iter().chain(incoming.prompts) {
        // Devices send ids in upper case. One spelling keeps one prompt.
        let id = entry.id.to_uppercase();
        let deleted = entry.deleted == Some(true);
        let next = Prompt {
            title: if deleted { String::new() } else { entry.title },
            body: if deleted { String::new() } else { entry.body },
            labels: Some(if deleted { vec![] } else { entry.labels.or_else(|| prompts.get(&id).and_then(|p| p.labels.clone())).unwrap_or_default() }),
            updated_at: stamp(&entry.updated_at)?, deleted: Some(deleted), id: id.clone(),
        };
        if prompts.get(&id).is_none_or(|old| next.updated_at > old.updated_at) { prompts.insert(id, next); }
    }
    prompts.retain(|_, p| p.deleted != Some(true) || p.updated_at >= cutoff);
    if prompts.values().filter(|p| p.deleted != Some(true)).count() > MAX_PROMPTS { return Err(MergeError::Full); }

    let mut uses: BTreeMap<String, Use> = BTreeMap::new();
    for (key, entry) in stored.uses.into_iter().chain(incoming.uses) {
        let times = newest(entry.times.iter().map(|t| stamp(t)).collect::<Result<_, _>>()?);
        let next = Use { count: entry.count, times, favored_at: entry.favored_at.as_deref().map(stamp).transpose()?, updated_at: stamp(&entry.updated_at)? };
        let merged = match uses.remove(&key) {
            None => next,
            Some(old) => {
                let count = old.count.max(next.count);
                let times = newest(old.times.iter().chain(&next.times).cloned().collect());
                // The star follows the later change.
                let last = if next.updated_at > old.updated_at { next } else { old };
                Use { count, times, ..last }
            }
        };
        uses.insert(key, merged);
    }
    let mut styles: BTreeMap<String, Style> = BTreeMap::new();
    for (name, mut entry) in stored.label_styles.into_iter().chain(incoming.label_styles) {
        entry.updated_at = stamp(&entry.updated_at)?;
        if styles.get(&name).is_none_or(|old| entry.updated_at > old.updated_at) { styles.insert(name, entry); }
    }
    styles.retain(|_, s| s.emoji.is_some() || s.color.is_some() || s.updated_at >= cutoff);
    Ok(Library { prompts: prompts.into_values().collect(), uses: latest(uses, MAX_USES, |u| &u.updated_at), label_styles: latest(styles, MAX_STYLES, |s| &s.updated_at) })
}

/// Past the limit, the entries that changed longest ago go.
fn latest<T>(all: BTreeMap<String, T>, max: usize, at: impl Fn(&T) -> &String) -> BTreeMap<String, T> {
    if all.len() <= max { return all; }
    let mut list: Vec<_> = all.into_iter().collect();
    list.sort_by(|a, b| at(&b.1).cmp(at(&a.1)));
    list.truncate(max);
    list.into_iter().collect()
}
