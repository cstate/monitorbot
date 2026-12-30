//! A browser tab as a device. The tab has its own key, and it asks a computer the same questions as the apps, over the same protocol
//! (`cstate/1` in `src/net.rs`). A browser has no UDP, so everything goes through a relay. The relay sees encrypted packets only.

use iroh::address_lookup::PkarrResolver;
use iroh::endpoint::{Connection, presets};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, RelayUrl, SecretKey};
use std::cell::RefCell;
use std::collections::HashMap;
use std::time::Duration;
use wasm_bindgen::prelude::*;

const ALPN: &[u8] = b"cstate/1";
const MAX_MESSAGE: usize = 8 * 1024 * 1024;
const DIAL: Duration = Duration::from_secs(15);

fn wrong(e: impl std::fmt::Display) -> JsError { JsError::new(&e.to_string()) }

/// A new key for this browser. It never leaves the browser.
#[wasm_bindgen(js_name = newKey)]
pub fn new_key() -> Result<Vec<u8>, JsError> { let mut raw = [0u8; 32]; getrandom::fill(&mut raw).map_err(wrong)?; Ok(raw.to_vec()) }

/// The public id that belongs to a key.
#[wasm_bindgen(js_name = idOf)]
pub fn id_of(key: &[u8]) -> Result<String, JsError> { Ok(secret(key)?.public().to_z32()) }

fn secret(key: &[u8]) -> Result<SecretKey, JsError> { Ok(SecretKey::from_bytes(key.try_into().map_err(|_| JsError::new("The key of this browser is damaged."))?)) }

#[wasm_bindgen]
pub struct Node { endpoint: Endpoint, open: RefCell<HashMap<EndpointId, Connection>> }

#[wasm_bindgen]
impl Node {
    /// `relays` replaces the public relays. An empty list means the public ones.
    pub async fn start(key: Vec<u8>, relays: Vec<String>) -> Result<Node, JsError> {
        let relays = relays.iter().map(|r| r.parse::<RelayUrl>()).collect::<Result<Vec<_>, _>>().map_err(wrong)?;
        // The tab only asks, so it looks others up and publishes nothing about itself.
        let endpoint = Endpoint::builder(presets::Minimal).address_lookup(PkarrResolver::n0_dns())
            .relay_mode(if relays.is_empty() { RelayMode::Default } else { RelayMode::custom(relays) })
            .secret_key(secret(&key)?).bind().await.map_err(wrong)?;
        Ok(Node { endpoint, open: Default::default() })
    }

    pub fn id(&self) -> String { self.endpoint.id().to_z32() }

    /// Asks a computer. The answer is `{"status":200,"body":"…"}`.
    pub async fn request(&self, to: String, method: String, path: String, seconds: u32) -> Result<String, JsError> {
        let id = EndpointId::from_z32(&to).map_err(|_| JsError::new("This is not a device id."))?;
        let ask = serde_json::to_vec(&serde_json::json!({ "method": method, "path": path, "headers": {}, "body": "" })).map_err(wrong)?;
        let wait = Duration::from_secs(seconds.into());
        // A connection that went quiet, for example after sleep, is replaced one time.
        let old = self.open.borrow().get(&id).filter(|c| c.close_reason().is_none()).cloned();
        if let Some(old) = old && let Ok(Ok(answer)) = n0_future::time::timeout(wait.min(Duration::from_secs(6)), exchange(&old, &ask)).await { return Ok(answer); }
        self.open.borrow_mut().remove(&id);
        let new = n0_future::time::timeout(DIAL, self.endpoint.connect(EndpointAddr::new(id), ALPN)).await.map_err(|_| JsError::new("no answer"))?.map_err(wrong)?;
        self.open.borrow_mut().insert(id, new.clone());
        n0_future::time::timeout(wait, exchange(&new, &ask)).await.map_err(|_| JsError::new("no answer"))?.map_err(|e| JsError::new(&e))
    }

    pub async fn close(&self) { self.endpoint.close().await; }
}

async fn exchange(connection: &Connection, ask: &[u8]) -> Result<String, String> {
    let (mut send, mut recv) = connection.open_bi().await.map_err(|e| e.to_string())?;
    send.write_all(ask).await.map_err(|e| e.to_string())?;
    send.finish().map_err(|e| e.to_string())?;
    String::from_utf8(recv.read_to_end(MAX_MESSAGE).await.map_err(|e| e.to_string())?).map_err(|e| e.to_string())
}
