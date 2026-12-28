//! Live channels: a terminal, the screen or a local site over the encrypted link, with the protocol name `cstate-live/1`.
//! ../../docs/live.md has the frames. This file has the frames themselves and the side of the phone.

use crate::net::{Node, parse_id};
use anyhow::{Result, anyhow, bail};
use iroh::endpoint::{Connection, RecvStream};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};

pub const ALPN: &[u8] = b"cstate-live/1";
/// The largest frame, in bytes. A full picture of a large display stays far below it.
pub const MAX_FRAME: usize = 16 * 1024 * 1024;
/// Keys and pointers go before the pictures.
pub const FIRST: i32 = 1;
pub const LAST: i32 = -1;

pub type Frame = (u8, Vec<u8>);

/// The next frame, or nothing when the other side ended the stream between two frames.
pub async fn read(from: &mut (impl AsyncRead + Unpin), most: usize) -> Result<Option<Frame>> {
    let mut head = [0u8; 5];
    if from.read(&mut head[..1]).await? == 0 { return Ok(None); }
    from.read_exact(&mut head[1..]).await?;
    let length = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
    if length > most { bail!("A frame is too large."); }
    let mut bytes = vec![0u8; length];
    from.read_exact(&mut bytes).await?;
    Ok(Some((head[0], bytes)))
}
pub async fn write(to: &mut (impl AsyncWrite + Unpin), kind: u8, bytes: &[u8]) -> Result<()> {
    let mut whole = Vec::with_capacity(bytes.len() + 5);
    whole.push(kind);
    whole.extend((bytes.len() as u32).to_be_bytes());
    whole.extend(bytes);
    to.write_all(&whole).await?;
    Ok(to.flush().await?)
}
pub async fn write_json(to: &mut (impl AsyncWrite + Unpin), kind: u8, value: &Value) -> Result<()> { write(to, kind, value.to_string().as_bytes()).await }

/// What the phone signs. It names both devices and the level, so an answer is worth nothing in another place.
pub fn challenge(level: &str, mac: &str, phone: &str, nonce: &str) -> String { format!("cstate-live/1\n{level}\n{mac}\n{phone}\n{nonce}") }

fn ended(code: &str, error: &str) -> Value { json!({ "code": code, "error": error }) }

/// The live connections of the phone, and the pictures that wait for their channel.
#[derive(Default)]
pub struct Lives { open: tokio::sync::Mutex<HashMap<String, Live>> }
#[derive(Clone)]
struct Live { connection: Connection, video: Arc<Mutex<HashMap<u32, oneshot::Sender<RecvStream>>>> }

impl Lives {
    pub async fn clear(&self) { self.open.lock().await.clear(); }
    pub async fn connection(&self, id: &str) -> Option<Connection> { self.open.lock().await.get(id).map(|l| l.connection.clone()).filter(|c| c.close_reason().is_none()) }
    async fn get(&self, node: &Node, id: &str) -> Result<Live, Value> {
        // One attempt at a time. A page can open several channels at once.
        let mut open = self.open.lock().await;
        if let Some(live) = open.get(id).filter(|l| l.connection.close_reason().is_none()) { return Ok(live.clone()); }
        let connection = node.dial(id, ALPN).await.map_err(|e| {
            let text = format!("{e:#}");
            if text.contains("application protocol") || text.contains("known protocol") || text.contains("error 120") { ended("update", "The other computer needs a newer cState.") } else { ended("away", "The other computer does not answer.") }
        })?;
        let live = Live { connection: connection.clone(), video: Default::default() };
        let waiting = live.video.clone();
        tokio::spawn(async move {
            while let Ok(mut stream) = connection.accept_uni().await {
                let waiting = waiting.clone();
                tokio::spawn(async move {
                    let mut number = [0u8; 4];
                    if AsyncReadExt::read_exact(&mut stream, &mut number).await.is_err() { return; }
                    if let Some(give) = waiting.lock().unwrap().remove(&u32::from_be_bytes(number)) { let _ = give.send(stream); }
                });
            }
        });
        open.insert(id.to_owned(), live.clone());
        Ok(live)
    }
}

/// Runs one channel of the phone until it ends. `give` gets each frame in order; the answer is why it ended.
/// Nothing means that this side closed it.
pub async fn run(node: &Node, to: &str, hello: Value, mut out: mpsc::UnboundedReceiver<Frame>, mut give: impl FnMut(Frame) + Send) -> Option<Value> {
    let live = match node.lives.get(node, to).await { Ok(l) => l, Err(e) => return Some(e) };
    let lost = || Some(ended("lost", "The connection ended."));
    let video = hello["video"].as_u64().map(|n| n as u32).filter(|_| hello["kind"] == "screen");
    let pictures = video.map(|number| { let (send, get) = oneshot::channel(); live.video.lock().unwrap().insert(number, send); get });
    let Ok((mut send, mut recv)) = live.connection.open_bi().await else { return lost() };
    let _ = send.set_priority(FIRST);
    if write_json(&mut send, b'H', &hello).await.is_err() { return lost(); }

    let (to_app, mut frames) = mpsc::channel::<Result<Frame, Option<Value>>>(16);
    let main = to_app.clone();
    let reader = tokio::spawn(async move {
        let end = loop {
            match read(&mut recv, MAX_FRAME).await {
                Ok(Some((b'E', bytes))) => break Some(serde_json::from_slice(&bytes).unwrap_or_else(|_| ended("failed", "The other computer ended this."))),
                Ok(Some(frame)) => if main.send(Ok(frame)).await.is_err() { return },
                Ok(None) => break Some(ended("end", "")),
                Err(_) => break Some(ended("lost", "The connection ended.")),
            }
        };
        let _ = main.send(Err(end)).await;
    });
    let watcher = pictures.map(|pictures| tokio::spawn(async move {
        let Ok(mut stream) = pictures.await else { return };
        while let Ok(Some(frame)) = read(&mut stream, MAX_FRAME).await { if to_app.send(Ok(frame)).await.is_err() { return } }
    }));
    let end = loop {
        tokio::select! {
            frame = frames.recv() => match frame { Some(Ok(frame)) => give(frame), Some(Err(end)) => break end, None => break lost() },
            next = out.recv() => match next {
                Some((kind, bytes)) => if write(&mut send, kind, &bytes).await.is_err() { break lost() },
                None => { let _ = send.finish(); break None; }
            },
        }
    };
    reader.abort();
    if let Some(watcher) = watcher { watcher.abort(); }
    if let Some(number) = video { live.video.lock().unwrap().remove(&number); }
    end
}

/// The ports of the other computer that this device passes on.
static PORTS: Mutex<Option<HashMap<u16, tokio::task::AbortHandle>>> = Mutex::new(None);
pub fn stop_forward(port: u16) { if let Some(task) = PORTS.lock().unwrap().get_or_insert_default().remove(&port) { task.abort(); } }

/// Listens on the same port of this device. The page keeps its address, so live reload and secure features work.
pub async fn forward(node: Arc<Node>, to: String, port: u16) -> Result<u16> {
    parse_id(&to)?;
    stop_forward(port);
    let listen = async |port| tokio::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port))).await;
    // The task that had the port can need a moment to end. Below 1024 a phone may not listen.
    let listener = match listen(port).await { Ok(l) => l, Err(_) => { tokio::time::sleep(Duration::from_millis(150)).await; match listen(port).await { Ok(l) => l, Err(_) => listen(0).await.map_err(|_| anyhow!("This device cannot listen on port {port}."))? } } };
    let here = listener.local_addr()?.port();
    let task = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let (node, to) = (node.clone(), to.clone());
            tokio::spawn(async move { let _ = pass(&node, &to, port, socket).await; });
        }
    });
    PORTS.lock().unwrap().get_or_insert_default().insert(here, task.abort_handle());
    Ok(here)
}
async fn pass(node: &Node, to: &str, port: u16, socket: tokio::net::TcpStream) -> Result<()> {
    let live = node.lives.get(node, to).await.map_err(|e| anyhow!("{e}"))?;
    let (mut send, mut recv) = live.connection.open_bi().await?;
    write_json(&mut send, b'H', &json!({ "kind": "port", "port": port })).await?;
    match read(&mut recv, 64 * 1024).await? { Some((b'R', _)) => {} _ => bail!("The other computer refused this.") }
    tunnel(socket, send, recv).await
}
/// Carries one TCP connection in frames, until both sides ended.
pub async fn tunnel(socket: tokio::net::TcpStream, mut send: impl AsyncWrite + Unpin, mut recv: impl AsyncRead + Unpin) -> Result<()> {
    let _ = socket.set_nodelay(true);
    let (mut from, mut to) = socket.into_split();
    let up = async {
        let mut part = vec![0u8; 32 * 1024];
        loop {
            let n = from.read(&mut part).await?;
            if n == 0 { return write(&mut send, b'F', &[]).await; }
            write(&mut send, b'D', &part[..n]).await?;
        }
    };
    let down = async {
        while let Some((kind, bytes)) = read(&mut recv, MAX_FRAME).await? {
            match kind { b'D' => to.write_all(&bytes).await?, b'F' => break, b'E' => bail!("The other side ended this."), _ => {} }
        }
        Ok(to.shutdown().await?)
    };
    tokio::try_join!(up, down).map(|_| ())
}
