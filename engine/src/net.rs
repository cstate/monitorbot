//! Direct connections. A device is known by its key, so a server needs no domain, no certificate and no open port.
//! iroh tries a direct path first and falls back to a relay, which forwards encrypted packets that it cannot read.

use anyhow::{Context, Result, anyhow, bail};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, RelayUrl, SecretKey, TransportAddr};
use iroh::endpoint::{Connection, Incoming, RecvStream, SendStream, presets};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::{Ipv4Addr, SocketAddr};
use std::{future::Future, pin::Pin, sync::Arc, time::{Duration, Instant}};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};

const ALPN: &[u8] = b"cstate/1";
/// The largest question or answer, in bytes.
const MAX_MESSAGE: usize = 8 * 1024 * 1024;

/// One question to another device. It has the shape of an HTTP request, so the same routes answer both.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Request {
    pub method: String,
    pub path: String,
    #[serde(default)] pub headers: BTreeMap<String, String>,
    #[serde(default)] pub body: String,
}
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Response { pub status: u16, #[serde(default)] pub body: String }
impl Response {
    pub fn error(status: u16, text: &str) -> Self { Self { status, body: serde_json::json!({ "error": text }).to_string() } }
}

pub type Answer = Pin<Box<dyn Future<Output = Response> + Send>>;
/// Answers another device. The first value is its id, proven by its key.
pub type Handler = Arc<dyn Fn(String, Request) -> Answer + Send + Sync>;
/// Takes a live connection of another device: a terminal, the screen or a local site.
pub type Live = Arc<dyn Fn(Connection) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;
/// Whether a device has access. Without it every device counts as known.
pub type Knows = Arc<dyn Fn(&str) -> bool + Send + Sync>;

#[derive(Clone, Debug, Default)]
pub struct Options {
    /// Relays to use in place of the public ones.
    pub relays: Vec<String>,
    /// No relay and no lookup: only devices whose address is known, such as in one network or in a test.
    pub local_only: bool,
    /// The UDP port. A port that stays the same lets devices in one network find each other without the internet. 0 takes any.
    pub port: u16,
}

pub struct Node { endpoint: Endpoint, open: Mutex<HashMap<EndpointId, Connection>>, known: Mutex<HashMap<EndpointId, Vec<SocketAddr>>>, dials: Mutex<HashMap<EndpointId, Dial>>,
    /// The relays that replace the public ones now.
    relays: Mutex<Vec<RelayUrl>>,
    /// The live connections that this device opened.
    pub lives: crate::live::Lives }
/// One attempt to connect at a time. It holds when the last one failed.
type Dial = Arc<Mutex<Option<Instant>>>;
/// A device that is off must not hold up the questions to the others.
const DIAL: Duration = Duration::from_secs(12);
const REST: Duration = Duration::from_secs(8);
/// A device without access can use a join code. This is enough for it.
const VISIT: Duration = Duration::from_secs(30);
const VISIT_MESSAGE: usize = 16 * 1024;

impl Node {
    pub async fn start(key: [u8; 32], options: Options, handler: Option<Handler>, knows: Option<Knows>, live: Option<Live>) -> Result<Arc<Self>> {
        let relays = options.relays.iter().map(|r| r.parse::<RelayUrl>().with_context(|| format!("{r} is not a relay address"))).collect::<Result<Vec<_>>>()?;
        let start = async |port: u16| {
            let builder = if options.local_only { Endpoint::builder(presets::Minimal).relay_mode(RelayMode::Disabled) } else { Endpoint::builder(presets::N0) };
            let builder = if relays.is_empty() { builder } else { builder.relay_mode(RelayMode::custom(relays.clone())) };
            builder.secret_key(SecretKey::from_bytes(&key)).alpns(if live.is_some() { vec![ALPN.to_vec(), crate::live::ALPN.to_vec()] } else { vec![ALPN.to_vec()] }).bind_addr((Ipv4Addr::UNSPECIFIED, port))?.bind().await.map_err(|e| anyhow!("The direct connection could not start: {e}"))
        };
        // Another program can have the port.
        let endpoint = match start(options.port).await { Ok(e) => e, Err(_) if options.port != 0 => start(0).await?, Err(e) => return Err(e) };
        let node = Arc::new(Self { endpoint, open: Default::default(), known: Default::default(), dials: Default::default(), relays: Default::default(), lives: Default::default() });
        if let Some(handler) = handler {
            let endpoint = node.endpoint.clone();
            tokio::spawn(async move {
                // A stranger can knock. The doors open for a moment only, and strangers have few places, so they never take those of the known devices.
                let (doors, visitors) = (Arc::new(Semaphore::new(256)), Arc::new(Semaphore::new(32)));
                while let Some(incoming) = endpoint.accept().await {
                    let Ok(door) = doors.clone().try_acquire_owned() else { incoming.refuse(); continue };
                    let (handler, knows, visitors, live) = (handler.clone(), knows.clone(), visitors.clone(), live.clone());
                    tokio::spawn(async move { let _ = serve(incoming, door, handler, knows, visitors, live).await; });
                }
            });
        }
        Ok(node)
    }

    pub fn id(&self) -> String { self.endpoint.id().to_z32() }
    /// Waits until the relay answers, so that a device outside of this network can find this one.
    pub async fn online(&self, wait: Duration) -> bool { tokio::time::timeout(wait, self.endpoint.online()).await.is_ok() }
    pub async fn network_changed(&self) { self.open.lock().await.clear(); self.lives.clear().await; self.dials.lock().await.clear(); self.endpoint.network_change().await; }
    /// Uses these relays in place of the public ones, or the public ones again when the list is empty. A device finds this one
    /// through its relay, so every device that comes here must be allowed there.
    pub async fn use_relays(&self, urls: &[String]) -> Result<()> {
        let wanted = urls.iter().map(|r| r.parse::<RelayUrl>().with_context(|| format!("{r} is not a relay address"))).collect::<Result<Vec<_>>>()?;
        let public = RelayMode::Default.relay_map().relays::<Vec<_>>();
        if wanted.is_empty() { for relay in &public { self.endpoint.insert_relay(relay.url.clone(), relay.clone()).await; } }
        for url in &wanted { self.endpoint.insert_relay(url.clone(), Arc::new(url.clone().into())).await; }
        let mut now = self.relays.lock().await;
        for old in now.iter().chain(public.iter().map(|r| &r.url).filter(|_| !wanted.is_empty())) { if !wanted.contains(old) { self.endpoint.remove_relay(old).await; } }
        *now = wanted;
        Ok(())
    }
    pub async fn close(&self) { self.endpoint.close().await; }

    /// Up to three addresses in the local network and in Tailscale. They make pairing work without the internet.
    pub fn addresses(&self) -> Vec<SocketAddr> {
        let mut list: Vec<SocketAddr> = self.endpoint.addr().ip_addrs().copied().filter(|a| a.is_ipv4()).collect();
        if list.is_empty() {
            list = self.endpoint.bound_sockets().into_iter().filter(SocketAddr::is_ipv4).map(|a| if a.ip().is_unspecified() { SocketAddr::new(Ipv4Addr::LOCALHOST.into(), a.port()) } else { a }).collect();
        }
        list.sort_by_key(|a| match a { SocketAddr::V4(v) if v.ip().is_private() => 0, SocketAddr::V4(v) if is_tailscale(*v.ip()) => 1, _ => 2 });
        // A computer with many virtual networks still names its address in Tailscale, which works from everywhere.
        if let Some(at) = list.iter().position(|a| matches!(a, SocketAddr::V4(v) if is_tailscale(*v.ip()))) && at > 2 { list.swap(2, at); }
        list.truncate(3);
        list
    }
    /// An invitation that another device can use one time: this device, a secret and where it is now.
    pub fn ticket(&self, secret: &[u8; 16]) -> String { Ticket { id: self.endpoint.id(), secret: *secret, addrs: self.addresses() }.to_string() }

    pub async fn remember(&self, ticket: &Ticket) { self.dials.lock().await.remove(&ticket.id); self.known.lock().await.insert(ticket.id, ticket.addrs.clone()); }
    /// An address from an earlier connection. It saves the search when both devices are in one network.
    pub async fn hint(&self, id: &str, addrs: &[SocketAddr]) { if let Ok(id) = parse_id(id) && !addrs.is_empty() { self.known.lock().await.entry(id).or_insert_with(|| addrs.to_vec()); } }
    /// The addresses in the local network or in Tailscale that the open connection to a device uses.
    pub async fn seen_at(&self, id: &str) -> Vec<SocketAddr> {
        let Ok(id) = parse_id(id) else { return vec![] };
        let open = self.open.lock().await;
        let Some(connection) = open.get(&id).filter(|c| c.close_reason().is_none()) else { return vec![] };
        let mut list: Vec<SocketAddr> = connection.paths().iter().filter_map(|p| match p.remote_addr() { TransportAddr::Ip(a) => Some(*a), _ => None }).filter(|a| match a { SocketAddr::V4(v) => v.ip().is_private() || v.ip().is_loopback() || is_tailscale(*v.ip()), _ => false }).collect();
        list.sort(); list.dedup(); list.truncate(3);
        list
    }
    /// The UDP port, to use again at the next start.
    pub fn port(&self) -> u16 { self.endpoint.bound_sockets().iter().find(|a| a.is_ipv4()).map(|a| a.port()).unwrap_or(0) }

    async fn live(&self, id: &EndpointId) -> Option<Connection> { self.open.lock().await.get(id).filter(|c| c.close_reason().is_none()).cloned() }
    /// The open connection, or a new one. `quiet` is a connection that did not answer, so it is not used again.
    async fn connect(&self, id: EndpointId, quiet: Option<usize>) -> Result<Connection> {
        let usable = |c: &Connection| Some(c.stable_id()) != quiet;
        if let Some(open) = self.live(&id).await.filter(usable) { return Ok(open); }
        let dial = self.dials.lock().await.entry(id).or_default().clone();
        // The questions that came at the same time wait for one attempt and share its result.
        let mut failed = dial.lock().await;
        if let Some(open) = self.live(&id).await.filter(usable) { return Ok(open); }
        if failed.is_some_and(|at| at.elapsed() < REST) { bail!("The other device does not answer."); }
        let addrs = self.known.lock().await.get(&id).cloned().unwrap_or_default();
        let target = EndpointAddr::from_parts(id, addrs.into_iter().map(TransportAddr::Ip));
        // A caller can give up before the end, so the failure counts from the start.
        *failed = Some(Instant::now());
        let connection = match tokio::time::timeout(DIAL, self.endpoint.connect(target, ALPN)).await {
            Ok(Ok(connection)) => connection,
            other => { *failed = Some(Instant::now()); return Err(match other { Ok(Err(e)) => anyhow!("{e}"), _ => anyhow!("The other device does not answer.") }); }
        };
        *failed = None;
        self.open.lock().await.insert(id, connection.clone());
        Ok(connection)
    }

    /// A new connection for another protocol. `open` does not keep it.
    pub async fn dial(&self, to: &str, alpn: &[u8]) -> Result<Connection> {
        let id = parse_id(to)?;
        let addrs = self.known.lock().await.get(&id).cloned().unwrap_or_default();
        let target = EndpointAddr::from_parts(id, addrs.into_iter().map(TransportAddr::Ip));
        tokio::time::timeout(DIAL, self.endpoint.connect(target, alpn)).await.map_err(|_| anyhow!("The other device does not answer."))?.map_err(|e| anyhow!("{e:#} {e:?}"))
    }

    /// Asks another device. A connection that went quiet is replaced one time. Changes carry an Idempotency-Key, so a repeat does no harm.
    pub async fn request(&self, to: &str, request: &Request, timeout: Duration) -> Result<Response> {
        let id = parse_id(to)?;
        if id == self.endpoint.id() { bail!("This is the same device."); }
        let first = self.live(&id).await;
        if first.is_some() && let Ok(Ok(answer)) = tokio::time::timeout(timeout.min(Duration::from_secs(6)), self.exchange(id, request, None)).await { return Ok(answer); }
        match tokio::time::timeout(timeout, self.exchange(id, request, first.map(|c| c.stable_id()))).await {
            Ok(answer) => answer,
            Err(_) => bail!("The other device did not answer in time."),
        }
    }
    async fn exchange(&self, id: EndpointId, request: &Request, quiet: Option<usize>) -> Result<Response> {
        let connection = self.connect(id, quiet).await?;
        let (mut send, mut recv) = connection.open_bi().await?;
        send.write_all(&serde_json::to_vec(request)?).await?;
        send.finish()?;
        Ok(serde_json::from_slice(&recv.read_to_end(MAX_MESSAGE).await?)?)
    }

    /// How the traffic to a device goes now: `direct`, `relay`, or nothing when there is no connection.
    pub async fn path(&self, id: &str) -> Option<&'static str> {
        let id = parse_id(id).ok()?;
        let open = self.open.lock().await;
        way(open.get(&id).filter(|c| c.close_reason().is_none())?)
    }
}
/// Tailscale gives each device an address in 100.64.0.0/10. It stays the same in every network.
fn is_tailscale(ip: Ipv4Addr) -> bool { let [a, b, ..] = ip.octets(); a == 100 && b & 0xc0 == 64 }
/// How the traffic of a connection goes now.
pub fn way(connection: &Connection) -> Option<&'static str> {
    let paths = connection.paths();
    let selected = paths.iter().find(|p| p.is_selected())?;
    Some(if selected.is_relay() { "relay" } else { "direct" })
}

async fn serve(incoming: Incoming, door: OwnedSemaphorePermit, handler: Handler, knows: Option<Knows>, visitors: Arc<Semaphore>, live: Option<Live>) -> Result<()> {
    let connection = tokio::time::timeout(Duration::from_secs(10), incoming).await??;
    drop(door);
    let peer = connection.remote_id().to_z32();
    let known = || knows.as_ref().is_none_or(|k| k(&peer));
    if connection.alpn() == crate::live::ALPN {
        // A stranger gets no live connection, not even for a moment.
        if let Some(live) = live.filter(|_| known()) { live(connection).await; } else { connection.close(2u32.into(), b"no access"); }
        return Ok(());
    }
    let room = Arc::new(Semaphore::new(32));
    // The place of a stranger, and the time until it has to go. A device that joins in this time stays.
    let mut visit: Option<(OwnedSemaphorePermit, tokio::time::Instant)> = None;
    loop {
        if known() { visit = None; } else if visit.is_none() {
            let Ok(place) = visitors.clone().try_acquire_owned() else { connection.close(1u32.into(), b"busy"); return Ok(()) };
            visit = Some((place, tokio::time::Instant::now() + VISIT));
        }
        let next = match &visit {
            None => connection.accept_bi().await,
            Some((_, end)) => match tokio::time::timeout_at(*end, connection.accept_bi()).await {
                Ok(next) => next,
                Err(_) if known() => continue,
                Err(_) => { connection.close(2u32.into(), b"no access"); return Ok(()); }
            }
        };
        let Ok((send, recv)) = next else { return Ok(()) };
        let limit = if visit.is_some() && !known() { VISIT_MESSAGE } else { MAX_MESSAGE };
        let (handler, peer, permit) = (handler.clone(), peer.clone(), room.clone().acquire_owned().await?);
        tokio::spawn(async move { let _permit = permit; let _ = answer(send, recv, handler, peer, limit).await; });
    }
}
async fn answer(mut send: SendStream, mut recv: RecvStream, handler: Handler, peer: String, limit: usize) -> Result<()> {
    let raw = tokio::time::timeout(Duration::from_secs(30), recv.read_to_end(limit)).await??;
    let response = match serde_json::from_slice::<Request>(&raw) { Ok(request) => handler(peer, request).await, Err(_) => Response::error(400, "This request is not readable.") };
    send.write_all(&serde_json::to_vec(&response)?).await?;
    send.finish()?;
    Ok(())
}

pub fn parse_id(text: &str) -> Result<EndpointId> { EndpointId::from_z32(text.trim()).map_err(|_| anyhow!("This is not a device id.")) }

/// What the join code holds. `cs1` and base32, so it survives a terminal, a QR code and a chat.
#[derive(Clone, Debug, PartialEq)]
pub struct Ticket { pub id: EndpointId, pub secret: [u8; 16], pub addrs: Vec<SocketAddr> }
impl Ticket {
    pub fn secret_text(&self) -> String { data_encoding::BASE32_NOPAD.encode(&self.secret).to_lowercase() }
    pub fn device(&self) -> String { self.id.to_z32() }
}
impl std::fmt::Display for Ticket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut raw = self.id.as_bytes().to_vec();
        raw.extend(self.secret);
        for addr in &self.addrs { if let SocketAddr::V4(v) = addr { raw.extend(v.ip().octets()); raw.extend(v.port().to_be_bytes()); } }
        write!(f, "cs1{}", data_encoding::BASE32_NOPAD.encode(&raw).to_lowercase())
    }
}
impl std::str::FromStr for Ticket {
    type Err = anyhow::Error;
    fn from_str(text: &str) -> Result<Self> {
        let wrong = || anyhow!("This join code is not complete. Copy it again.");
        let code = text.trim().to_lowercase();
        let code = code.rsplit(['/', '=']).next().unwrap_or("").strip_prefix("cs1").ok_or_else(wrong)?.to_uppercase();
        let raw = data_encoding::BASE32_NOPAD.decode(code.as_bytes()).map_err(|_| wrong())?;
        if raw.len() < 48 || (raw.len() - 48) % 6 != 0 || raw.len() > 48 + 18 { return Err(wrong()); }
        let id = EndpointId::from_bytes(raw[..32].try_into()?).map_err(|_| wrong())?;
        let addrs = raw[48..].chunks(6).map(|c| SocketAddr::from(([c[0], c[1], c[2], c[3]], u16::from_be_bytes([c[4], c[5]])))).collect();
        Ok(Self { id, secret: raw[32..48].try_into()?, addrs })
    }
}
