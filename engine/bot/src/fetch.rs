//! `fetch` with the rules that the Node code counts on: a time limit, no silent redirect, and an answer that is read with a limit.
use std::{cell::RefCell, net::IpAddr, net::SocketAddr, rc::Rc, time::Duration};

use futures_util::{FutureExt, future::LocalBoxFuture};

use crate::{
    error::{Error, Result},
    js::{Signal, V},
};

#[derive(Clone, Copy, PartialEq, Default)]
pub enum Redirect {
    #[default]
    Follow,
    /// `redirect: 'error'`
    Error,
    /// `redirect: 'manual'`: the answer is the redirect itself.
    Manual,
}
/// The options of `fetch(url, { … })`.
#[derive(Clone, Default)]
pub struct Init {
    /// "" is GET.
    pub method: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub redirect: Redirect,
    /// `signal: AbortSignal.timeout(ms)`: the limit for the whole request with its answer. 0 is no limit.
    pub timeout: f64,
    pub signal: Option<Signal>,
}
impl Init {
    pub fn get() -> Init {
        Init::default()
    }
    pub fn post(body: impl Into<Vec<u8>>) -> Init {
        Init { method: "POST".into(), body: Some(body.into()), ..Init::default() }
    }
    /// A POST with JSON.
    pub fn json(body: &V) -> Init {
        Init::post(body.json()).header("Content-Type", "application/json")
    }
    pub fn method(mut self, method: &str) -> Init {
        self.method = method.into();
        self
    }
    pub fn header(mut self, name: &str, value: impl Into<String>) -> Init {
        self.headers.push((name.into(), value.into()));
        self
    }
    /// Adds the keys and texts of an object as headers.
    pub fn headers(mut self, headers: &V) -> Init {
        self.headers.extend(headers.entries().into_iter().filter(|(_, value)| !value.is_undefined()).map(|(name, value)| (name.to_string(), value.text())));
        self
    }
    pub fn redirect(mut self, redirect: Redirect) -> Init {
        self.redirect = redirect;
        self
    }
    pub fn timeout(mut self, ms: f64) -> Init {
        self.timeout = ms;
        self
    }
    pub fn signal(mut self, signal: Option<Signal>) -> Init {
        self.signal = signal;
        self
    }
}

/// Header names in small letters with their values. A header that comes twice is joined with ", ".
#[derive(Clone, Default, Debug)]
pub struct Headers(pub Vec<(String, String)>);
impl Headers {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0.iter().find(|(known, _)| known.eq_ignore_ascii_case(name)).map(|(_, value)| value.as_str())
    }
    /// The value, or "".
    pub fn text(&self, name: &str) -> &str {
        self.get(name).unwrap_or("")
    }
    pub fn add(&mut self, name: &str, value: &str) {
        let name = name.to_ascii_lowercase();
        match self.0.iter_mut().find(|(known, _)| *known == name) {
            Some((_, held)) => {
                held.push_str(if name == "cookie" { "; " } else { ", " });
                held.push_str(value);
            }
            None => self.0.push((name, value.into())),
        }
    }
    pub fn to_v(&self) -> V {
        V::from_entries(self.0.iter().map(|(name, value)| (name.as_str(), V::from(value))))
    }
}

enum Body {
    Net(reqwest::Response),
    Bytes(Vec<u8>),
}
pub struct Response {
    pub status: u16,
    /// The address after redirects.
    pub url: String,
    pub headers: Headers,
    body: Body,
    ends: Option<tokio::time::Instant>,
    signal: Option<Signal>,
}
impl Response {
    /// An answer without a network, for a check.
    pub fn made(status: u16, body: impl Into<Vec<u8>>) -> Response {
        Response { status, url: String::new(), headers: Headers::default(), body: Body::Bytes(body.into()), ends: None, signal: None }
    }
    pub fn with_header(mut self, name: &str, value: &str) -> Response {
        self.headers.add(name, value);
        self
    }
    /// `response.ok`
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
    /// The next part of the body. None at the end.
    pub async fn chunk(&mut self) -> Result<Option<Vec<u8>>> {
        let response = match &mut self.body {
            Body::Bytes(bytes) => return Ok(Some(std::mem::take(bytes)).filter(|bytes| !bytes.is_empty())),
            Body::Net(response) => response,
        };
        let next = async { response.chunk().await.map(|part| part.map(|bytes| bytes.to_vec())).map_err(broken) };
        limited(self.ends, self.signal.clone(), next).await
    }
    /// At most `limit` bytes of the body, and whether there was more.
    pub async fn read(mut self, limit: usize) -> Result<(Vec<u8>, bool)> {
        let mut all = Vec::new();
        while let Some(part) = self.chunk().await? {
            all.extend(part);
            if all.len() > limit {
                all.truncate(limit);
                return Ok((all, true));
            }
        }
        Ok((all, false))
    }
    /// `await response.text()`
    pub async fn text(self) -> Result<String> {
        Ok(String::from_utf8_lossy(&self.bytes().await?).trim_start_matches('\u{feff}').to_string())
    }
    pub async fn bytes(self) -> Result<Vec<u8>> {
        Ok(self.read(512 * 1024 * 1024).await?.0)
    }
    /// `await response.json()`
    pub async fn json(self) -> Result<V> {
        V::parse(&self.text().await?)
    }
}

async fn limited<T>(ends: Option<tokio::time::Instant>, signal: Option<Signal>, work: impl Future<Output = Result<T>>) -> Result<T> {
    let timed = async {
        match ends {
            Some(ends) => tokio::time::timeout_at(ends, work).await.unwrap_or_else(|_| Err(Error::named("TimeoutError", "The operation was aborted due to timeout"))),
            None => work.await,
        }
    };
    match signal {
        Some(signal) => signal.guard(timed).await,
        None => timed.await,
    }
}
/// The error of a request. `code` is the reason as Node names it, so a text for a person can be chosen from it.
fn failed(error: reqwest::Error) -> Error {
    let mut cause: Option<&dyn std::error::Error> = Some(&error);
    let (mut code, mut detail) = (None, String::new());
    while let Some(now) = cause {
        detail = now.to_string();
        if let Some(io) = now.downcast_ref::<std::io::Error>() {
            code = code.or(Error::from(std::io::Error::from(io.kind())).code.filter(|code| code != "EIO"));
        }
        let lower = detail.to_lowercase();
        if code.is_none() && (lower.contains("failed to lookup") || lower.contains("dns error")) {
            code = Some("ENOTFOUND".into());
        }
        if code.is_none() && lower.contains("connection closed before message completed") {
            code = Some("UND_ERR_SOCKET".into());
        }
        if code.is_none() && lower.contains("certificate") {
            code = Some(if lower.contains("expired") { "CERT_HAS_EXPIRED" } else if lower.contains("not valid for name") { "ERR_TLS_CERT_ALTNAME_INVALID" } else { "UNABLE_TO_VERIFY_LEAF_SIGNATURE" }.into());
        }
        cause = now.source();
    }
    if error.is_timeout() {
        return Error::named("TimeoutError", "The operation was aborted due to timeout");
    }
    let mut out = Error::named("TypeError", "fetch failed").with("cause", detail);
    out.code = code;
    out
}

/// The error of an answer that ends too early.
fn broken(error: reqwest::Error) -> Error {
    let error = failed(error);
    if error.name == "TimeoutError" { error } else { Error { message: "terminated".into(), ..error } }
}

/// The TLS library needs one choice of cryptography for the whole program. A second call does nothing.
#[allow(deprecated)]
pub fn install_crypto() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}
fn builder() -> reqwest::ClientBuilder {
    install_crypto();
    // A server closes a connection that waits (Node: after 5 seconds). A message sent at that moment is lost, so a connection is used again only at once.
    // Node reads the time in the `Keep-Alive` header. This library does not.
    reqwest::Client::builder().no_proxy().referer(false).connect_timeout(Duration::from_secs(10)).pool_idle_timeout(Duration::from_millis(500)).user_agent("cState-Monitor")
}
thread_local! {
    static FOLLOW: reqwest::Client = builder().redirect(reqwest::redirect::Policy::limited(20)).build().expect("the HTTP client starts");
    static STAY: reqwest::Client = builder().redirect(reqwest::redirect::Policy::none()).build().expect("the HTTP client starts");
}
async fn send(client: reqwest::Client, url: &str, init: Init) -> Result<Response> {
    let method = if init.method.is_empty() { "GET" } else { &init.method };
    let mut request = client.request(reqwest::Method::from_bytes(method.as_bytes()).map_err(|_| Error::named("TypeError", "This method is not valid."))?, url);
    for (name, value) in &init.headers {
        request = request.header(name, value);
    }
    if let Some(body) = init.body {
        request = request.body(body);
    } else if matches!(method, "POST" | "PUT" | "PATCH") {
        request = request.header("content-length", "0");
    }
    let ends = (init.timeout > 0.0).then(|| tokio::time::Instant::now() + Duration::from_millis(init.timeout as u64));
    let response = limited(ends, init.signal.clone(), async { request.send().await.map_err(failed) }).await?;
    if init.redirect == Redirect::Error && response.status().is_redirection() && response.headers().contains_key("location") {
        return Err(Error::named("TypeError", "fetch failed").with("cause", "unexpected redirect"));
    }
    let mut headers = Headers::default();
    for (name, value) in response.headers() {
        headers.add(name.as_str(), &String::from_utf8_lossy(value.as_bytes()));
    }
    Ok(Response { status: response.status().as_u16(), url: response.url().to_string(), headers, body: Body::Net(response), ends, signal: init.signal })
}
/// `fetch(url, init)`
pub async fn fetch(url: &str, init: Init) -> Result<Response> {
    let client = if init.redirect == Redirect::Follow { FOLLOW.with(Clone::clone) } else { STAY.with(Clone::clone) };
    send(client, url, init).await
}
/// The type of `fetchImpl`. `net()` is the real one.
pub type Fetch = Rc<dyn Fn(String, Init) -> LocalBoxFuture<'static, Result<Response>>>;
pub fn net() -> Fetch {
    Rc::new(|url, init| async move { fetch(&url, init).await }.boxed_local())
}

// ---------- addresses that a person typed ----------
fn inside(ip: IpAddr, ranges: &[(&str, u32)]) -> bool {
    ranges.iter().any(|(range, bits)| match (ip, range.parse::<IpAddr>()) {
        (IpAddr::V4(ip), Ok(IpAddr::V4(range))) => u32::from(ip) >> (32 - bits) == u32::from(range) >> (32 - bits),
        (IpAddr::V6(ip), Ok(IpAddr::V6(range))) => u128::from(ip) >> (128 - bits) == u128::from(range) >> (128 - bits),
        _ => false,
    })
}
/// Whether an address is on the public internet, so a request to it cannot reach this computer, its network or a metadata service.
pub fn is_public_address(address: &str) -> bool {
    match address.parse::<IpAddr>() {
        Ok(ip @ IpAddr::V4(_)) => !inside(
            ip,
            &[("0.0.0.0", 8), ("10.0.0.0", 8), ("100.64.0.0", 10), ("127.0.0.0", 8), ("169.254.0.0", 16), ("172.16.0.0", 12), ("192.0.0.0", 24), ("192.0.2.0", 24), ("192.88.99.0", 24), ("192.168.0.0", 16), ("198.18.0.0", 15), ("198.51.100.0", 24), ("203.0.113.0", 24), ("224.0.0.0", 3)],
        ),
        // Tunnels that can carry a private IPv4 address, and documentation, are not public.
        Ok(ip @ IpAddr::V6(_)) => inside(ip, &[("2000::", 3)]) && !inside(ip, &[("2001::", 32), ("2001:db8::", 32), ("2002::", 16)]),
        Err(_) => false,
    }
}
/// `dns.lookup(host, { all: true })`
pub async fn lookup(host: &str) -> Result<Vec<IpAddr>> {
    let found = tokio::net::lookup_host((host, 0)).await.map_err(|_| Error::new(format!("getaddrinfo ENOTFOUND {host}")).code("ENOTFOUND"))?;
    let mut out: Vec<IpAddr> = Vec::new();
    for address in found {
        if !out.contains(&address.ip()) {
            out.push(address.ip());
        }
    }
    Ok(out)
}
/// `createPublicFetch({ allowPrivate })`: a request to an address that a person typed. The name is resolved once, every answer is
/// checked, and the connection goes to a checked address, so DNS cannot change the target in between. It follows no redirect.
pub fn create_public_fetch(allow_private: bool) -> Fetch {
    Rc::new(move |url, init| {
        async move {
            let address = url::Url::parse(&url).map_err(|_| Error::named("TypeError", "Invalid URL").code("ERR_INVALID_URL"))?;
            let host = address.host_str().unwrap_or_default().trim_matches(['[', ']']).to_string();
            let found = match host.parse::<IpAddr>() {
                Ok(ip) => vec![ip],
                Err(_) => lookup(&host).await?,
            };
            if found.is_empty() {
                return Err(Error::new("No address.").code("ENOTFOUND"));
            }
            if !allow_private && !found.iter().all(|ip| is_public_address(&ip.to_string())) {
                return Err(Error::named("PrivateAddressError", "The address is private.").code("PRIVATE_ADDRESS"));
            }
            let port = address.port_or_known_default().unwrap_or(443);
            let to: Vec<SocketAddr> = found.into_iter().map(|ip| SocketAddr::new(ip, port)).collect();
            let client = builder().redirect(reqwest::redirect::Policy::none()).pool_max_idle_per_host(0).resolve_to_addrs(&host, &to).build().map_err(failed)?;
            let mut response = send(client, &url, Init { redirect: Redirect::Manual, ..init }).await.map_err(|error| if error.has_code("UND_ERR_SOCKET") { error.code("ECONNRESET") } else { error })?;
            let (status, url, headers) = (response.status, std::mem::take(&mut response.url), response.headers.clone());
            let (body, _) = response.read(64 * 1024).await?;
            Ok(Response { url, headers, ..Response::made(status, body) })
        }
        .boxed_local()
    })
}
thread_local!(static PUBLIC: RefCell<Option<Fetch>> = const { RefCell::new(None) });
pub fn public_fetch() -> Fetch {
    PUBLIC.with_borrow_mut(|made| made.get_or_insert_with(|| create_public_fetch(false)).clone())
}
