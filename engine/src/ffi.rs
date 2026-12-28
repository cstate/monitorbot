//! The C interface for the Swift apps. Text in, text out, all of it JSON or plain UTF-8.
//! Every text this library returns goes back through `cs_core_free`.

use crate::{live, merge, net, time};
use std::collections::HashMap;
use std::ffi::{CStr, CString, c_char, c_void};
use std::sync::{Arc, Mutex, OnceLock, atomic::{AtomicU64, Ordering}};
use std::time::Duration;
use tokio::{runtime::Runtime, sync::{mpsc, oneshot}};

type AskApp = extern "C" fn(u64, *const c_char);
type Done = extern "C" fn(*mut c_void, *const c_char);

static RUNTIME: OnceLock<Runtime> = OnceLock::new();
static NODE: tokio::sync::RwLock<Option<Arc<net::Node>>> = tokio::sync::RwLock::const_new(None);
static WAITING: Mutex<Option<HashMap<u64, oneshot::Sender<net::Response>>>> = Mutex::new(None);
static NEXT: AtomicU64 = AtomicU64::new(1);

fn runtime() -> &'static Runtime {
    RUNTIME.get_or_init(|| tokio::runtime::Builder::new_multi_thread().worker_threads(2).thread_name("cstate-core").enable_all().build().expect("no threads"))
}
unsafe fn text(value: *const c_char) -> String { if value.is_null() { String::new() } else { unsafe { CStr::from_ptr(value) }.to_string_lossy().into_owned() } }
fn give(value: String) -> *mut c_char { CString::new(value.replace('\0', "")).unwrap_or_default().into_raw() }
struct Context(*mut c_void);
// The app promises that its context can move between threads.
unsafe impl Send for Context {}
// Calls come one after another, never two at once.
unsafe impl Sync for Context {}
impl Context { fn call(self, done: Done, value: String) { let value = CString::new(value.replace('\0', "")).unwrap_or_default(); done(self.0, value.as_ptr()); } }

/// # Safety
/// `value` comes from this library and is freed one time.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cs_core_free(value: *mut c_char) { if !value.is_null() { drop(unsafe { CString::from_raw(value) }); } }

/// A new private key for this device, as 64 hex digits. The app keeps it in the keychain.
#[unsafe(no_mangle)]
pub extern "C" fn cs_core_new_key() -> *mut c_char {
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).expect("the system has no random numbers");
    give(data_encoding::HEXLOWER.encode(&raw))
}
#[unsafe(no_mangle)]
pub extern "C" fn cs_core_new_secret() -> *mut c_char { give(crate::random_token(16)) }

/// Starts the connection, or gives the running one. `options` is `{"relays":[],"localOnly":false,"port":0}`. The answer is `{"id":"…","port":…}` or `{"error":"…"}`.
/// `ask` gets the questions of other devices. The app answers each with `cs_core_respond`.
/// # Safety
/// The texts are valid C strings, and `context` stays valid until `done` runs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cs_core_start(key: *const c_char, options: *const c_char, ask: Option<AskApp>, context: *mut c_void, done: Done) {
    let (key, options, context) = unsafe { (text(key), text(options), Context(context)) };
    runtime().spawn(async move {
        let answer = match start(key, options, ask).await { Ok((id, port)) => serde_json::json!({ "id": id, "port": port }), Err(e) => serde_json::json!({ "error": e.to_string() }) };
        context.call(done, answer.to_string());
    });
}
async fn start(key: String, options: String, ask: Option<AskApp>) -> anyhow::Result<(String, u16)> {
    let mut slot = NODE.write().await;
    if let Some(node) = slot.as_ref() { return Ok((node.id(), node.port())); }
    let key: [u8; 32] = data_encoding::HEXLOWER.decode(key.as_bytes()).ok().and_then(|k| k.try_into().ok()).ok_or_else(|| anyhow::anyhow!("The key of this device is not readable."))?;
    let raw: serde_json::Value = serde_json::from_str(&options).unwrap_or_default();
    let relays = raw["relays"].as_array().map(|l| l.iter().filter_map(|v| v.as_str().map(str::to_owned)).collect()).unwrap_or_default();
    let handler: Option<net::Handler> = ask.map(|ask| Arc::new(move |peer: String, request: net::Request| -> net::Answer { Box::pin(ask_app(ask, peer, request)) }) as net::Handler);
    let node = net::Node::start(key, net::Options { relays, local_only: raw["localOnly"] == true, port: raw["port"].as_u64().unwrap_or(0) as u16 }, handler, None, None).await?;
    let about = (node.id(), node.port());
    *slot = Some(node);
    Ok(about)
}
async fn ask_app(ask: AskApp, peer: String, request: net::Request) -> net::Response {
    let (send, receive) = oneshot::channel();
    let number = NEXT.fetch_add(1, Ordering::Relaxed);
    WAITING.lock().unwrap().get_or_insert_default().insert(number, send);
    let question = serde_json::json!({ "peer": peer, "method": request.method, "path": request.path, "headers": request.headers, "body": request.body }).to_string();
    let question = CString::new(question.replace('\0', "")).unwrap_or_default();
    ask(number, question.as_ptr());
    let answer = tokio::time::timeout(Duration::from_secs(20), receive).await;
    WAITING.lock().unwrap().get_or_insert_default().remove(&number);
    match answer { Ok(Ok(answer)) => answer, _ => net::Response::error(503, "The app did not answer.") }
}
/// Answers a question from another device.
/// # Safety
/// `body` is a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cs_core_respond(number: u64, status: u16, body: *const c_char) {
    let body = unsafe { text(body) };
    if let Some(send) = WAITING.lock().unwrap().get_or_insert_default().remove(&number) { let _ = send.send(net::Response { status, body }); }
}

/// Asks another device. `request` is `{"to","method","path","headers","body","timeout","at":[]}`; `to` is a device id or a join code,
/// and `at` holds the addresses of an earlier answer. The answer is `{"status","body","path","at":[]}` or `{"error":"…"}`.
/// # Safety
/// `request` is a valid C string, and `context` stays valid until `done` runs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cs_core_request(request: *const c_char, context: *mut c_void, done: Done) {
    let (request, context) = unsafe { (text(request), Context(context)) };
    runtime().spawn(async move {
        let answer = match ask(request).await { Ok(value) => value, Err(e) => serde_json::json!({ "error": e.to_string() }) };
        context.call(done, answer.to_string());
    });
}
async fn ask(raw: String) -> anyhow::Result<serde_json::Value> {
    let raw: serde_json::Value = serde_json::from_str(&raw)?;
    let node = NODE.read().await.clone().ok_or_else(|| anyhow::anyhow!("The direct connection is not on."))?;
    let mut to = raw["to"].as_str().unwrap_or("").to_owned();
    if to.starts_with("cs1") { let ticket: net::Ticket = to.parse()?; node.remember(&ticket).await; to = ticket.device(); }
    node.hint(&to, &raw["at"].as_array().into_iter().flatten().filter_map(|a| a.as_str()?.parse().ok()).collect::<Vec<_>>()).await;
    let request: net::Request = serde_json::from_value(serde_json::json!({ "method": raw["method"], "path": raw["path"], "headers": raw["headers"].as_object().cloned().unwrap_or_default(), "body": raw["body"].as_str().unwrap_or("") }))?;
    let answer = node.request(&to, &request, Duration::from_secs_f64(raw["timeout"].as_f64().unwrap_or(20.0).clamp(1.0, 120.0))).await?;
    Ok(serde_json::json!({ "status": answer.status, "body": answer.body, "path": node.path(&to).await, "at": node.seen_at(&to).await }))
}

/// The parts of a join code: `{"id","secret"}`, or null when it is not one.
/// # Safety
/// `code` is a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cs_core_read_ticket(code: *const c_char) -> *mut c_char {
    match unsafe { text(code) }.parse::<net::Ticket>() { Ok(t) => give(serde_json::json!({ "id": t.device(), "secret": t.secret_text() }).to_string()), Err(_) => std::ptr::null_mut() }
}
/// A join code for this device with a secret from `cs_core_new_secret`. Null when the connection is off.
/// # Safety
/// `secret` is a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cs_core_ticket(secret: *const c_char) -> *mut c_char {
    let secret = data_encoding::BASE32_NOPAD.decode(unsafe { text(secret) }.to_uppercase().as_bytes()).ok().and_then(|s| <[u8; 16]>::try_from(s).ok());
    let node = runtime().block_on(async { NODE.read().await.clone() });
    match (secret, node) { (Some(secret), Some(node)) => give(node.ticket(&secret)), _ => std::ptr::null_mut() }
}
/// The app came back, or the Wi-Fi changed.
#[unsafe(no_mangle)]
pub extern "C" fn cs_core_network_changed() { runtime().spawn(async { if let Some(node) = NODE.read().await.clone() { node.network_changed().await; } }); }

/// Merges two libraries of prompts. The answer is the library, or `{"error":"…"}`.
/// # Safety
/// Both are valid C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cs_core_merge(stored: *const c_char, incoming: *const c_char) -> *mut c_char {
    let (stored, incoming) = unsafe { (text(stored), text(incoming)) };
    let merged = (|| -> anyhow::Result<String> { Ok(serde_json::to_string(&merge::merge(serde_json::from_str(&stored)?, serde_json::from_str(&incoming)?, time::now_ms())?)?) })();
    give(merged.unwrap_or_else(|e| serde_json::json!({ "error": e.to_string() }).to_string()))
}

// MARK: live channels

type LiveFrame = extern "C" fn(*mut c_void, u8, *const u8, usize);
static CHANNELS: Mutex<Option<HashMap<u64, mpsc::UnboundedSender<live::Frame>>>> = Mutex::new(None);
impl Context { fn frame(&self, call: LiveFrame, kind: u8, bytes: &[u8]) { call(self.0, kind, bytes.as_ptr(), bytes.len()); } }

async fn target(raw: &serde_json::Value) -> Result<(Arc<net::Node>, String), serde_json::Value> {
    let node = NODE.read().await.clone().ok_or_else(|| serde_json::json!({ "code": "away", "error": "The direct connection is not on." }))?;
    let to = raw["to"].as_str().unwrap_or("").to_owned();
    node.hint(&to, &raw["at"].as_array().into_iter().flatten().filter_map(|a| a.as_str()?.parse().ok()).collect::<Vec<_>>()).await;
    Ok((node, to))
}
/// Opens a live channel. The header has the shape of `request` and the rules of `frame`.
/// # Safety
/// `request` is a valid C string, and `context` stays valid until `frame` ran with the kind 0.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cs_live_open(request: *const c_char, context: *mut c_void, frame: LiveFrame) -> u64 {
    let (request, context) = unsafe { (text(request), Context(context)) };
    let number = NEXT.fetch_add(1, Ordering::Relaxed);
    let (send, out) = mpsc::unbounded_channel();
    CHANNELS.lock().unwrap().get_or_insert_default().insert(number, send);
    runtime().spawn(async move {
        let raw: serde_json::Value = serde_json::from_str(&request).unwrap_or_default();
        let end = match target(&raw).await {
            Ok((node, to)) => { let context = &context; live::run(&node, &to, raw["hello"].clone(), out, |(kind, bytes)| if kind != 0 { context.frame(frame, kind, &bytes) }).await }
            Err(e) => Some(e),
        };
        CHANNELS.lock().unwrap().get_or_insert_default().remove(&number);
        context.frame(frame, 0, end.map(|e| e.to_string()).unwrap_or_default().as_bytes());
    });
    number
}
/// # Safety
/// `bytes` has `length` bytes, or is null when `length` is 0.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cs_live_send(channel: u64, kind: u8, bytes: *const u8, length: usize) {
    let bytes = if bytes.is_null() || length == 0 { vec![] } else { unsafe { std::slice::from_raw_parts(bytes, length) }.to_vec() };
    if let Some(send) = CHANNELS.lock().unwrap().get_or_insert_default().get(&channel) { let _ = send.send((kind, bytes)); }
}
/// Ends a channel. What was sent before still leaves.
#[unsafe(no_mangle)]
pub extern "C" fn cs_live_close(channel: u64) { CHANNELS.lock().unwrap().get_or_insert_default().remove(&channel); }

/// Passes a port of this device on to the same port of another one.
/// # Safety
/// `request` is a valid C string, and `context` stays valid until `done` runs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cs_live_forward(request: *const c_char, context: *mut c_void, done: Done) {
    let (request, context) = unsafe { (text(request), Context(context)) };
    runtime().spawn(async move {
        let raw: serde_json::Value = serde_json::from_str(&request).unwrap_or_default();
        let answer = match target(&raw).await {
            Ok((node, to)) => match live::forward(node, to, raw["port"].as_u64().unwrap_or(0) as u16).await { Ok(port) => serde_json::json!({ "port": port }), Err(e) => serde_json::json!({ "code": "failed", "error": e.to_string() }) },
            Err(e) => e,
        };
        context.call(done, answer.to_string());
    });
}
#[unsafe(no_mangle)]
pub extern "C" fn cs_live_forward_stop(port: u16) { live::stop_forward(port); }
/// `direct`, `relay`, or null without a live connection.
/// # Safety
/// `device` is a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cs_live_path(device: *const c_char) -> *mut c_char {
    let device = unsafe { text(device) };
    let way = runtime().block_on(async { let node = NODE.read().await.clone()?; net::way(&node.lives.connection(&device).await?) });
    way.map_or(std::ptr::null_mut(), |w| give(w.into()))
}
