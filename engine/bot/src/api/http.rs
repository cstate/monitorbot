//! The HTTP side of the API: connections, limits of time and size, and the shape of requests and answers.
use std::{net::SocketAddr, time::Duration};

use http_body_util::{BodyExt, Full};
use hyper::{
    body::{Bytes, Incoming},
    header::{HeaderName, HeaderValue},
};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::{sync::Notify, time::Instant};

use crate::{api::query::Query, prelude::*};

/// A client has this long to send a complete request, and a connection without any traffic closes after it.
const LIMIT: Duration = Duration::from_secs(15);
const REQUESTS_PER_SOCKET: u32 = 100;
/// Node keeps the first of these when a client sends one twice. The others are joined.
const ONCE: [&str; 12] = ["authorization", "content-length", "content-type", "from", "host", "if-modified-since", "if-unmodified-since", "max-forwards", "proxy-authorization", "referer", "user-agent", "etag"];

/// The connection closes when nothing happens for `limit`.
struct Idle {
    since: Cell<Instant>,
    limit: Cell<Duration>,
}
impl Idle {
    fn set(&self, limit: Duration) {
        self.limit.set(limit);
        self.since.set(Instant::now());
    }
    async fn over(&self) {
        while self.since.get().elapsed() < self.limit.get() {
            tokio::time::sleep_until(self.since.get() + self.limit.get()).await;
        }
    }
}

pub struct Request {
    pub method: String,
    pub pathname: String,
    pub query: Query,
    pub headers: Headers,
    /// The address of the connection itself.
    pub remote: String,
    /// Aborts when the client leaves.
    pub left: Signal,
    /// Headers for each answer to this request.
    pub always: RefCell<Vec<(&'static str, String)>>,
    body: RefCell<Option<Incoming>>,
    started: Instant,
    idle: Rc<Idle>,
}
impl Request {
    pub fn is(&self, method: &str) -> bool {
        self.method == method
    }
    /// A request that waits for something may stay open longer than usual.
    pub fn hold(&self, seconds: f64) {
        self.idle.set(Duration::from_secs_f64(seconds));
    }
    /// The bytes of the body. `kind` is the pattern of the content type.
    pub async fn raw(&self, max: usize, kind: &Re) -> Result<Vec<u8>> {
        need!(kind.test(self.headers.text("content-type")), "Unsupported content type.", 415);
        need!(self.headers.text("content-encoding").is_empty(), "Content encoding is not supported.", 415);
        let length = self.headers.text("content-length");
        need!(length.is_empty() || text::number(length) <= max as f64, "Request too large.", 413);
        let (mut raw, body) = (Vec::new(), self.body.borrow_mut().take());
        let Some(mut body) = body else { return Ok(raw) };
        loop {
            let frame = tokio::time::timeout_at(self.started + LIMIT, body.frame()).await.map_err(|_| Error::api(408, "The request took too long."))?;
            let Some(frame) = frame else { return Ok(raw) };
            self.idle.since.set(Instant::now());
            if let Ok(data) = frame.map_err(|_| Error::new("aborted").code("ECONNRESET"))?.into_data() {
                need!(raw.len() + data.len() <= max, "Request too large.", 413);
                raw.extend_from_slice(&data);
            }
        }
    }
    /// A JSON object from the body.
    pub async fn json(&self, max: usize) -> Result<V> {
        parse_json(&self.raw(max, re!(r"^application\/json(?:;|$)", "i")).await?)
    }
}
pub fn parse_json(raw: &[u8]) -> Result<V> {
    let parsed = V::parse_bytes(raw).map_err(|_| Error::api(400, "Invalid JSON."))?;
    need!(parsed.is_obj(), "Expected a JSON object.");
    Ok(parsed)
}

pub struct Reply {
    pub status: u16,
    pub headers: Vec<(&'static str, String)>,
    pub body: Bytes,
}
impl Reply {
    pub fn json(status: u16, value: &V) -> Reply {
        Reply::text(status, value.json())
    }
    /// `text` is JSON already.
    pub fn text(status: u16, text: impl Into<Bytes>) -> Reply {
        Reply { status, headers: vec![("content-type", "application/json; charset=utf-8".into()), ("cache-control", "no-store".into()), ("x-content-type-options", "nosniff".into())], body: text.into() }
    }
    pub fn empty(status: u16) -> Reply {
        Reply { status, headers: Vec::new(), body: Bytes::new() }
    }
    pub fn header(mut self, name: &'static str, value: impl Into<String>) -> Reply {
        self.headers.push((name, value.into()));
        self
    }
}

/// Answers one request. None: the client left, so nobody reads an answer.
pub type Handler = Rc<dyn Fn(Rc<Request>) -> LocalBoxFuture<'static, Option<Reply>>>;

#[derive(Default)]
struct State {
    closing: Flag,
    open: Cell<usize>,
    changed: Notify,
}
pub struct HttpServer {
    state: Rc<State>,
    pub address: SocketAddr,
}
impl HttpServer {
    pub async fn listen(host: &str, port: u16, handler: Handler) -> Result<HttpServer> {
        let plain = host.trim_start_matches('[').trim_end_matches(']');
        let listener = tokio::net::TcpListener::bind((plain, port)).await.map_err(|error| {
            let at = if plain.contains(':') { format!("{plain}:{port}") } else { format!("{host}:{port}") };
            match error.kind() {
                std::io::ErrorKind::AddrInUse => Error::new(format!("listen EADDRINUSE: address already in use {at}")).code("EADDRINUSE"),
                std::io::ErrorKind::AddrNotAvailable => Error::new(format!("listen EADDRNOTAVAIL: address not available {at}")).code("EADDRNOTAVAIL"),
                std::io::ErrorKind::PermissionDenied => Error::new(format!("listen EACCES: permission denied {at}")).code("EACCES"),
                _ => Error::new(format!("listen {at}: {error}")),
            }
        })?;
        let (state, address) = (Rc::new(State::default()), listener.local_addr()?);
        let shared = state.clone();
        spawn(async move {
            loop {
                let accepted = tokio::select! {
                    accepted = listener.accept() => accepted,
                    () = closed(&shared) => return,
                };
                match accepted {
                    Ok((socket, remote)) => {
                        let _ = socket.set_nodelay(true);
                        let (state, handler) = (shared.clone(), handler.clone());
                        state.open.set(state.open.get() + 1);
                        spawn(async move {
                            let count = state.clone();
                            let _done = OnDrop(move || {
                                count.open.set(count.open.get() - 1);
                                count.changed.notify_waiters();
                            });
                            connection(socket, remote, &state, handler).await;
                        });
                    }
                    // Too many open files, for example. The next try waits a moment.
                    Err(_) => js::sleep(100.0).await,
                }
            }
        });
        Ok(HttpServer { state, address })
    }
    /// Takes no new connections, closes the idle ones, and waits for the requests that run.
    pub async fn close(&self) {
        self.state.closing.set(true);
        self.state.changed.notify_waiters();
        while self.state.open.get() > 0 {
            let changed = self.state.changed.notified();
            if self.state.open.get() == 0 {
                return;
            }
            changed.await;
        }
    }
}
async fn closed(state: &State) {
    while !state.closing.get() {
        let changed = state.changed.notified();
        if state.closing.get() {
            return;
        }
        changed.await;
    }
}

async fn connection(socket: tokio::net::TcpStream, remote: SocketAddr, state: &State, handler: Handler) {
    let count = Cell::new(0);
    let service = hyper::service::service_fn(|request| {
        count.set(count.get() + 1);
        respond(request, remote, count.get() >= REQUESTS_PER_SOCKET, handler.clone())
    });
    let mut http = hyper::server::conn::http1::Builder::new();
    http.timer(TokioTimer::new()).header_read_timeout(Duration::from_secs(10)).max_buf_size(16384);
    let served = http.serve_connection(TokioIo::new(socket), service);
    let mut served = std::pin::pin!(served);
    tokio::select! {
        _ = &mut served => return,
        () = closed(state) => {}
    }
    served.as_mut().graceful_shutdown();
    let _ = served.await;
}
/// Each request has its own task, so a client that leaves does not stop work in the middle. An error here closes the connection.
async fn respond(request: hyper::Request<Incoming>, remote: SocketAddr, last: bool, handler: Handler) -> std::result::Result<hyper::Response<Full<Bytes>>, std::io::Error> {
    let (parts, body) = request.into_parts();
    let mut headers = Headers::default();
    for (name, value) in &parts.headers {
        if !(ONCE.contains(&name.as_str()) && headers.get(name.as_str()).is_some()) {
            // As on Node, a byte is a character.
            headers.add(name.as_str(), &value.as_bytes().iter().map(|byte| *byte as char).collect::<String>());
        }
    }
    let idle = Rc::new(Idle { since: Cell::new(Instant::now()), limit: Cell::new(LIMIT) });
    let left = Signal::new();
    let (send, answer) = tokio::sync::oneshot::channel::<Option<Reply>>();
    match url::Url::parse("http://localhost").and_then(|base| base.join(&parts.uri.to_string())) {
        Ok(url) => {
            let request = Rc::new(Request {
                method: parts.method.to_string(),
                pathname: url.path().into(),
                query: Query::parse(url.query().unwrap_or("")),
                headers,
                remote: remote.ip().to_string(),
                left: left.clone(),
                always: RefCell::default(),
                body: RefCell::new(Some(body)),
                started: Instant::now(),
                idle: idle.clone(),
            });
            spawn(async move {
                let _ = send.send(handler(request).await);
            });
        }
        Err(_) => {
            let _ = send.send(Some(Reply::json(500, &failure(&Error::new("Invalid URL")))));
        }
    }
    let answered = Cell::new(false);
    let _left = OnDrop(|| {
        if !answered.get() {
            left.abort();
        }
    });
    let reply = tokio::select! {
        reply = answer => reply.unwrap_or_else(|_| Some(Reply::json(500, &failure(&Error::new("The request failed."))))),
        () = idle.over() => None,
    };
    answered.set(reply.is_some());
    let Some(reply) = reply else { return Err(std::io::ErrorKind::ConnectionAborted.into()) };
    let mut out = hyper::Response::new(Full::new(reply.body));
    *out.status_mut() = hyper::StatusCode::from_u16(reply.status).unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR);
    for (name, value) in reply.headers {
        if let Ok(value) = HeaderValue::from_bytes(&value.chars().map(|c| u8::try_from(c).unwrap_or(b'?')).collect::<Vec<u8>>()) {
            out.headers_mut().append(HeaderName::from_static(name), value);
        }
    }
    if last {
        out.headers_mut().insert(hyper::header::CONNECTION, HeaderValue::from_static("close"));
    }
    Ok(out)
}
/// The body of an answer about an error. An error without a status can hold private text, so its answer is general.
pub fn failure(error: &Error) -> V {
    let known = error.status != 0;
    obj! {
        "error": if known { error.message.as_str() } else { "Operation failed. Check the private service logs and retry with the same idempotency key." },
        "code": if known { error.code.as_deref().filter(|code| !code.is_empty()).map_or(V::Undefined, V::from) } else { V::Undefined }
    }
}
