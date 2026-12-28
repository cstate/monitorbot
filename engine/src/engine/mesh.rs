//! Hybrid peer to peer. A person's own computers keep items for their devices and pass them on to each other,
//! so two devices do not have to be on at the same time. Each item is sealed by the device that wrote it:
//! a computer that keeps it has no key and cannot read it.

use super::api::{Caller, OWNER};
use super::definition::need;
use super::{Engine, Refusal};
use crate::net::{Request, Response};
use crate::time::now_ms;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

/// One item. It fits into one message of the direct connection.
const ITEM: usize = 6 * 1024 * 1024;
/// All items together.
const HELD: usize = 120 * 1024 * 1024;
const COUNT: usize = 600;
const LONGEST: i64 = 90 * 86_400_000;
/// How far ahead the clock of another device may be.
const SKEW: i64 = 5 * 60_000;

#[derive(serde::Serialize, serde::Deserialize, Clone)]
pub struct Item { pub slot: String, pub data: String, pub updated: i64, pub expires: i64 }

fn is_slot(s: &str) -> bool { !s.is_empty() && s.len() <= 160 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(&b)) }

impl Engine {
    /// Keeps an item when it is newer than the one here. The writer of a slot decides what is newer.
    fn keep(&self, mut item: Item) -> Result<bool, Refusal> {
        let now = now_ms();
        need!(is_slot(&item.slot), "The name of this item is not valid.");
        need!(item.data.len() <= ITEM, "This item is too large.");
        // The apps seal the time of an item with it. A time far ahead would hold back each newer item until then.
        need!(item.updated <= now + SKEW, "The clock of this device is ahead. Set it to the right time.");
        item.expires = item.expires.min(now + LONGEST);
        if item.expires <= now { return Ok(false); }
        let (count, held) = self.store.mesh_size(&item.slot)?;
        need!(count < COUNT && held + item.data.len() <= HELD, "This computer keeps too much already.");
        let newer = self.store.mesh_keep(&item)?;
        if newer { self.mesh_news.notify_one(); }
        Ok(newer)
    }

    /// `/v1/mesh`, for the own devices of the owner only.
    pub(super) fn mesh(&self, who: &Caller, method: &str, parts: &[&str], query: &BTreeMap<String, String>, body: &str) -> Result<Response, Refusal> {
        if who.space.is_some() || who.person != OWNER || who.role != "admin" { return Err(Refusal(403, "Only the devices of the owner can use this.".into())); }
        let ok = |v: Value| Ok(Response { status: 200, body: v.to_string() });
        match (method, parts) {
            ("GET", []) => ok(json!({ "items": self.store.mesh_index()?.into_iter().map(|(slot, updated, expires)| json!({ "slot": slot, "updated": updated, "expires": expires })).collect::<Vec<_>>() })),
            ("GET", ["item"]) => match self.store.mesh_item(query.get("slot").map(|s| s.as_str()).unwrap_or(""))? {
                Some(item) => ok(json!(item)),
                None => Err(Refusal(404, "This does not exist.".into())),
            },
            ("PUT", ["item"]) => { let item: Item = serde_json::from_str(body).map_err(|_| Refusal(400, "This item is not readable.".into()))?; let kept = self.keep(item)?; ok(json!({ "kept": kept })) }
            _ => Err(Refusal(404, "This does not exist.".into())),
        }
    }

    /// Exchanges items with the own computers that this one has access to. One that is off is tried again later.
    pub async fn pass_on(self: &Arc<Self>) {
        let Ok(node) = self.node().cloned() else { return };
        let Ok(places) = self.store.locations() else { return };
        for (id, _) in places {
            // A computer that a teammate shares with this one is not an own computer.
            let about: Value = self.store.meta(&format!("about:{id}")).ok().flatten().and_then(|a| serde_json::from_str(&a).ok()).unwrap_or_default();
            if !about["space"].is_null() || about["role"].as_str().is_some_and(|r| r != "admin") { continue; }
            let ask = |method: &str, path: String, body: String| Request { method: method.into(), path, body, ..Default::default() };
            let Ok(answer) = node.request(&id, &ask("GET", "/v1/mesh".into(), String::new()), Duration::from_secs(20)).await else { continue };
            if answer.status != 200 { continue; }
            self.keep_address(&id).await;
            let theirs: HashMap<String, i64> = serde_json::from_str::<Value>(&answer.body).ok().and_then(|v| v["items"].as_array().map(|list| list.iter().filter_map(|i| Some((i["slot"].as_str()?.to_owned(), i["updated"].as_i64()?))).collect())).unwrap_or_default();
            let Ok(mine) = self.store.mesh_index() else { return };
            let mine: HashMap<String, i64> = mine.into_iter().map(|(slot, updated, _)| (slot, updated)).collect();
            // An item from the future waits until its time. Another computer must not hold back the new items of this one.
            for (slot, _) in theirs.iter().filter(|(slot, at)| is_slot(slot) && **at <= now_ms() && mine.get(*slot).is_none_or(|m| m < at)) {
                let Ok(answer) = node.request(&id, &ask("GET", format!("/v1/mesh/item?slot={slot}"), String::new()), Duration::from_secs(60)).await else { break };
                if let (200, Ok(item)) = (answer.status, serde_json::from_str::<Item>(&answer.body)) && item.slot == *slot && item.updated <= now_ms() { let _ = self.keep(item); }
            }
            for (slot, _) in mine.iter().filter(|(slot, at)| theirs.get(*slot).is_none_or(|t| t < at)) {
                let Ok(Some(item)) = self.store.mesh_item(slot) else { continue };
                if node.request(&id, &ask("PUT", "/v1/mesh/item".into(), json!(item).to_string()), Duration::from_secs(60)).await.is_err() { break; }
            }
        }
    }

    /// Passes new items on at once, and everything once a minute.
    pub(super) async fn keep_passing(self: Arc<Self>) {
        let mut wait = Duration::from_secs(5);
        loop {
            let _ = tokio::time::timeout(std::mem::replace(&mut wait, Duration::from_secs(60)), self.mesh_news.notified()).await;
            // Items often come together.
            tokio::time::sleep(Duration::from_millis(500)).await;
            self.pass_on().await;
        }
    }
}
