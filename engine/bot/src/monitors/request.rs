//! One HTTP request as axios makes it on Node: the same headers in the same order, the same rules for redirects and proxies, and the same
//! words for each problem, because the reason of a failed check is stored and shown.
use std::{net::IpAddr, pin::Pin, time::Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf};
use url::{Url, form_urlencoded};

use super::{
    inflate::{Stop, unpack},
    probe::{connect, ip_of},
    tls::{Wire, close, secure, wire_error},
};
use crate::prelude::*;

pub(crate) struct Ask {
    pub method: V,
    pub url: Url,
    pub headers: V,
    pub body: V,
    /// `user:password`
    pub auth: Option<String>,
    pub max_redirects: V,
    /// Header names in lower case that another host, or HTTP after HTTPS, must not receive.
    pub secrets: Vec<String>,
}
pub(crate) struct Answer {
    pub status: u16,
    pub headers: V,
    pub data: V,
}
/// The longest answer: 2 MiB.
const LONGEST: usize = 2 * 1024 * 1024;

fn invalid_url<T>(_: T) -> Error {
    Error::named("TypeError", "Invalid URL").code("ERR_INVALID_URL")
}
fn too_long() -> Error {
    Error::new(format!("maxContentLength size of {LONGEST} exceeded")).code("ERR_BAD_RESPONSE")
}

// ---------- the headers of axios ----------
fn find_key(headers: &V, name: &str) -> Option<Rc<str>> {
    headers.keys().into_iter().rev().find(|key| key.to_lowercase() == name)
}
/// A value without control characters and without spaces around it. `false` and null stay, and leave the header out later.
fn header_value(value: &V) -> V {
    match value {
        V::Undefined | V::Null | V::Bool(false) => value.clone(),
        V::Arr(_) => value.map(header_value),
        _ => v(clean(&value.text(), |one| one != '\t' && one < ' ' || one == '\x7f')),
    }
}
fn clean(text: &str, bad: impl Fn(char) -> bool) -> String {
    text.chars().filter(|one| !bad(*one)).collect::<String>().trim_matches([' ', '\t']).into()
}
/// `replace`: None keeps only a value of `false`, Some(false) keeps any value.
fn set_header(headers: &V, name: &str, value: impl Into<V>, replace: Option<bool>) {
    let lower = text::trim(name).to_lowercase();
    if lower.is_empty() {
        return;
    }
    let key = find_key(headers, &lower);
    let known = key.as_ref().map(|key| headers.get(key)).unwrap_or_default();
    if known.is_undefined() || replace.is_none() && known != false {
        headers.set(key.as_deref().unwrap_or(name), header_value(&value.into()));
    }
}
/// The default headers of axios with the headers of the check.
fn merged(own: &V, method: &str) -> V {
    const METHODS: [&str; 11] = ["get", "delete", "head", "options", "post", "put", "patch", "purge", "link", "unlink", "query"];
    let all = obj! { "common": obj! { "Accept": "application/json, text/plain, */*", "Content-Type": V::Undefined } };
    for method in METHODS {
        all.set(method, V::obj());
    }
    for (name, value) in own.entries() {
        if matches!(&*name, "__proto__" | "constructor" | "prototype") {
            continue;
        }
        let key = all.keys().into_iter().find(|key| key.to_lowercase() == name.to_lowercase()).unwrap_or(name);
        let known = all.get(&key);
        all.set(&key, if known.is_obj() && value.is_obj() { obj! { ..&known, ..&value } } else { value });
    }
    // An object under the name of a method holds the headers for that method.
    let headers = V::obj();
    for bucket in ["common", method] {
        let bucket = all.get(bucket);
        if bucket.is_obj() {
            for (name, value) in bucket.entries() {
                set_header(&headers, &name, value, None);
            }
        }
    }
    for name in METHODS.iter().chain(&["common"]) {
        if all.get(name).is_nullish() || all.get(name).is_obj() {
            all.delete(name);
        }
    }
    for (name, value) in all.entries() {
        set_header(&headers, &name, value, None);
    }
    headers
}
/// Names without spaces around them. A name that changes goes to the end.
fn normalize(headers: &V) {
    for (name, value) in headers.entries() {
        let short = text::trim(&name);
        if short != &*name {
            headers.delete(&name);
        }
        headers.set(short, value);
    }
}
fn remove_headers(headers: &V, fits: impl Fn(&str) -> bool) -> V {
    let mut last = V::Undefined;
    for name in headers.keys() {
        if fits(&name.to_lowercase()) {
            last = headers.get(&name);
            headers.delete(&name);
        }
    }
    last
}

// ---------- the body ----------
/// The fields of a form: `a[0][b]=1`, and `a[]=1` for a plain list.
fn fields(data: &V) -> Result<Vec<(String, String)>> {
    fn bare(key: &str) -> &str {
        key.strip_suffix("[]").unwrap_or(key)
    }
    fn build(value: &V, path: &[String], out: &mut Vec<(String, String)>) -> Result<()> {
        if path.len() > 100 {
            return Err(Error::new(format!("Object is too deeply nested ({} levels). Max depth: 100", path.len())).code("ERR_FORM_DATA_DEPTH_EXCEEDED"));
        }
        for (key, item) in value.entries() {
            if item.is_nullish() {
                continue;
            }
            let key = text::trim(&key).to_string();
            if path.is_empty() && item.is_object() {
                if key.ends_with("{}") {
                    out.push((key, item.json()));
                    continue;
                }
                if item.is_arr() && (key.ends_with("[]") || !item.some(V::is_object)) {
                    out.extend(item.list().iter().filter(|one| !one.is_nullish()).map(|one| (format!("{}[]", bare(&key)), one.text())));
                    continue;
                }
            }
            let path: Vec<String> = path.iter().cloned().chain([key]).collect();
            if item.is_object() {
                build(&item, &path, out)?;
            } else if let [key] = &path[..] {
                out.push((key.clone(), item.text()));
            } else {
                out.push((path.iter().enumerate().map(|(at, key)| if at > 0 { format!("[{}]", bare(key)) } else { bare(key).into() }).collect(), item.text()));
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    build(data, &[], &mut out)?;
    Ok(out)
}
/// The bytes to send. The kind of the content decides the form of an object.
fn body(data: &V, headers: &V) -> Result<Option<Vec<u8>>> {
    let kind = find_key(headers, "content-type").map(|key| headers.get(&key)).unwrap_or_default();
    let has = |name: &str| if kind.is_arr() { kind.some(|one| *one == name) } else { kind.as_str().is_some_and(|kind| kind.contains(name)) };
    let json = has("application/json");
    if data.is_object() && has("application/x-www-form-urlencoded") {
        let text = form_urlencoded::Serializer::new(String::new()).extend_pairs(fields(data)?).finish();
        return Ok(Some(text.into_bytes()).filter(|body| !body.is_empty()));
    }
    if data.is_object() && has("multipart/form-data") {
        let border = format!("--------------------------{}", crypto::random_hex(12));
        let safe = |name: &str| name.replace('\r', "%0D").replace('\n', "%0A").replace('"', "%22");
        let mut text: String = fields(data)?.iter().map(|(name, value)| format!("--{border}\r\nContent-Disposition: form-data; name=\"{}\"\r\n\r\n{value}\r\n", safe(name))).collect();
        if !text.is_empty() {
            text += &format!("--{border}--\r\n");
        }
        set_header(headers, "content-type", format!("multipart/form-data; boundary={border}"), None);
        return Ok(Some(text.into_bytes()));
    }
    let data = if data.is_object() || json {
        set_header(headers, "Content-Type", "application/json", Some(false));
        match data.as_str() {
            Some(text) if V::parse(text).is_ok() => v(text::trim(text)),
            _ if data.is_undefined() => V::Undefined,
            _ => v(data.json()),
        }
    } else {
        data.clone()
    };
    match data {
        V::Str(text) if !text.is_empty() => Ok(Some(text.as_bytes().to_vec())),
        data if data.truthy() => Err(Error::new("Data after transformation must be a string, an ArrayBuffer, a Buffer, or a Stream").code("ERR_BAD_REQUEST")),
        _ => Ok(None),
    }
}

// ---------- proxies ----------
/// A proxy that opens a tunnel to a server with HTTPS.
#[derive(Clone)]
struct Tunnel {
    secure: bool,
    host: String,
    port: u16,
    auth: Option<String>,
}
fn setting(name: &str) -> String {
    env::get(&name.to_lowercase()).filter(|value| !value.is_empty()).or_else(|| env::get(&name.to_uppercase())).unwrap_or_default()
}
fn default_port(scheme: &str) -> u16 {
    match scheme { "http" | "ws" => 80, "https" | "wss" => 443, "ftp" => 21, "gopher" => 70, _ => 0 }
}
/// An IPv4 address in any notation as four numbers, a short IPv6 address, and an IPv4 address in IPv6 as IPv4. Other names stay.
fn plain_host(host: &str) -> String {
    let host = host.strip_prefix('[').and_then(|host| host.strip_suffix(']')).unwrap_or(host).trim_end_matches('.');
    if host.contains(':') {
        return match host.parse::<IpAddr>() {
            Ok(IpAddr::V6(ip)) => ip.to_ipv4_mapped().map_or_else(|| ip.to_string(), |ip| ip.to_string()),
            _ => host.into(),
        };
    }
    if !host.is_ascii() {
        let bare = host.trim_start_matches(['*', '.']);
        let start = &host[..host.len() - bare.len()];
        return match url::Host::parse(bare) {
            Ok(name) => plain_host(&format!("{start}{}", name.to_string().trim_end_matches('.'))),
            Err(_) => String::new(),
        };
    }
    let number = |text: &str| -> Option<u32> {
        if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
            return u32::from_str_radix(hex, 16).ok();
        }
        if text.starts_with('+') {
            return None;
        }
        if text.len() > 1 && text.starts_with('0') { u32::from_str_radix(text, 8).ok() } else { text.parse().ok() }
    };
    let parts: Vec<&str> = host.split('.').collect();
    if !(2..=4).contains(&parts.len()) {
        return host.into();
    }
    let Some(numbers) = parts.iter().map(|part| number(part)).collect::<Option<Vec<u32>>>() else { return host.into() };
    let (tail, first) = (numbers[numbers.len() - 1], &numbers[..numbers.len() - 1]);
    let slots = 4 - first.len() as u32;
    if first.iter().any(|one| *one > 255) || u64::from(tail) >= 1 << (8 * slots) {
        return host.into();
    }
    first.iter().copied().chain((0..slots).rev().map(|at| tail >> (8 * at) & 255)).map(|one| one.to_string()).collect::<Vec<_>>().join(".")
}
/// `no_proxy` names this address: a host, `.domain`, `*.domain`, `host:port`, a network such as `10.0.0.0/8`, or `*`.
fn bypassed(url: &Url) -> bool {
    let list = setting("no_proxy").to_lowercase();
    let host = plain_host(url.host_str().unwrap_or(""));
    let port = url.port().unwrap_or_else(|| default_port(url.scheme()));
    let own = host.parse::<IpAddr>().ok();
    let bytes = |ip: IpAddr| match ip { IpAddr::V4(ip) => ip.octets().to_vec(), IpAddr::V6(ip) => ip.octets().to_vec() };
    let local = |host: &str| matches!(host, "localhost" | "0.0.0.0") || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback() || ip.is_ipv6() && ip.is_unspecified());
    list.split(|one: char| one == ',' || one.is_whitespace()).filter(|entry| !entry.is_empty()).any(|entry| {
        if entry == "*" {
            return true;
        }
        if let Some((base, size)) = entry.rsplit_once('/') {
            let Ok(mut size) = size.parse::<usize>() else { return false };
            let base_v6 = base.contains(':');
            let (Some(own), Ok(base)) = (own, plain_host(base).parse::<IpAddr>()) else { return false };
            if base_v6 && base.is_ipv4() {
                let Some(rest) = size.checked_sub(96) else { return false };
                size = rest;
            }
            let (own, base) = (bytes(own), bytes(base));
            return own.len() == base.len() && size <= base.len() * 8 && (0..size).all(|bit| (own[bit / 8] ^ base[bit / 8]) & 128 >> (bit % 8) == 0);
        }
        let digits = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
        let (name, only) = match entry.strip_prefix('[').and_then(|entry| entry.split_once(']')) {
            Some((name, rest)) => (name, rest.strip_prefix(':').filter(|port| digits(port))),
            None => match entry.split_once(':') {
                Some((name, port)) if digits(port) => (name, Some(port)),
                _ => (entry, None),
            },
        };
        if only.and_then(|only| only.parse::<u32>().ok()).is_some_and(|only| only > 0 && only != u32::from(port)) {
            return false;
        }
        let name = plain_host(name);
        let name = name.strip_prefix('*').unwrap_or(&name);
        if name.starts_with('.') { host.ends_with(name) } else { !name.is_empty() && (host == name || local(&host) && local(name)) }
    })
}
/// The proxy of the environment for an address.
fn proxy_for(location: &str) -> Result<Option<Url>> {
    let Ok(url) = Url::parse(location) else { return Ok(None) };
    if url.host_str().unwrap_or("").is_empty() || bypassed(&url) {
        return Ok(None);
    }
    let mut proxy = setting(&format!("{}_proxy", url.scheme()));
    if proxy.is_empty() {
        proxy = setting("all_proxy");
    }
    if proxy.is_empty() {
        return Ok(None);
    }
    if !proxy.contains("://") {
        proxy = format!("{}://{proxy}", url.scheme());
    }
    Url::parse(&proxy).map(Some).map_err(invalid_url)
}

// ---------- one hop ----------
/// The options of one request. A redirect changes them.
struct Hop {
    protocol: String,
    hostname: String,
    port: String,
    path: String,
    method: String,
    headers: V,
    body: Option<Vec<u8>>,
    auth: Option<String>,
    tunnel: Option<Tunnel>,
}
fn bare_host(url: &Url) -> String {
    let host = url.host_str().unwrap_or("");
    host.strip_prefix('[').and_then(|host| host.strip_suffix(']')).unwrap_or(host).into()
}
fn host_and_port(url: &Url) -> String {
    format!("{}{}", url.host_str().unwrap_or(""), url.port().map(|port| format!(":{port}")).unwrap_or_default())
}
fn path_of(url: &Url) -> String {
    format!("{}{}", url.path(), url.query().filter(|query| !query.is_empty()).map(|query| format!("?{query}")).unwrap_or_default())
}
impl Hop {
    fn go_to(&mut self, url: &Url) {
        self.protocol = format!("{}:", url.scheme());
        self.hostname = bare_host(url);
        self.port = url.port().map(|port| port.to_string()).unwrap_or_default();
        self.path = path_of(url);
    }
    /// The address of this request, for a relative redirect.
    fn address(&self) -> String {
        if !self.path.starts_with('/') {
            return self.path.clone();
        }
        let host = if self.hostname.contains(':') { format!("[{}]", self.hostname) } else { self.hostname.clone() };
        let port = if self.port.is_empty() { String::new() } else { format!(":{}", self.port) };
        format!("{}//{host}{port}{}", self.protocol, self.path)
    }
    fn use_proxy(&mut self, location: &str) -> Result<()> {
        let Some(proxy) = proxy_for(location)? else { return Ok(()) };
        let password = proxy.password().unwrap_or("");
        // As on Node, the name and the password are used as they stand in the address, with their percent signs.
        let auth = Some(format!("{}:{password}", proxy.username())).filter(|_| !proxy.username().is_empty());
        if self.protocol.contains("https") {
            let secure = proxy.scheme() == "https";
            self.tunnel = Some(Tunnel { secure, host: bare_host(&proxy), port: proxy.port().unwrap_or(if secure { 443 } else { 80 }), auth });
            return Ok(());
        }
        if let Some(auth) = auth {
            self.headers.set("Proxy-Authorization", format!("Basic {}", crypto::base64(auth)));
        }
        if find_key(&self.headers, "host").is_none() {
            self.headers.set("host", format!("{}{}", self.hostname, if self.port.is_empty() { String::new() } else { format!(":{}", self.port) }));
        }
        self.hostname = bare_host(&proxy);
        self.port = proxy.port().map(|port| port.to_string()).unwrap_or_default();
        self.path = location.into();
        self.protocol = format!("{}:", proxy.scheme());
        Ok(())
    }
    /// The request as it goes over the wire.
    fn text(&self) -> Result<Vec<u8>> {
        const TOKEN: &str = "^[\\^_`a-zA-Z\\-0-9!#$%&'*+.|~]+$";
        if let Some(name) = self.headers.keys().into_iter().find(|name| !re!(TOKEN).test(name)) {
            return Err(Error::named("TypeError", format!("Header name must be a valid HTTP token [\"{name}\"]")).code("ERR_INVALID_HTTP_TOKEN"));
        }
        let headers = self.headers.spread();
        let get = |name: &str| find_key(&headers, name).map(|key| headers.get(&key)).unwrap_or_default();
        if !get("host").truthy() {
            let host = if self.hostname.matches(':').count() > 1 { format!("[{}]", self.hostname) } else { self.hostname.clone() };
            let usual = if self.protocol == "https:" { "443" } else { "80" };
            let port = if self.port.is_empty() || self.port == usual { String::new() } else { format!(":{}", self.port) };
            headers.set(find_key(&headers, "host").as_deref().unwrap_or("Host"), format!("{host}{port}"));
        }
        if let Some(auth) = self.auth.as_ref().filter(|_| !get("authorization").truthy()) {
            headers.set(find_key(&headers, "authorization").as_deref().unwrap_or("Authorization"), format!("Basic {}", crypto::base64(auth)));
        }
        let mut text = format!("{} {} HTTP/1.1\r\n", self.method, self.path);
        let mut chunked = false;
        for (name, value) in headers.entries() {
            let lines = if value.is_arr() && (value.len() < 2 || !name.eq_ignore_ascii_case("cookie")) { value.list().iter().map(V::text).collect() } else if value.is_arr() { vec![value.join("; ")] } else { vec![value.text()] };
            for line in lines {
                chunked |= name.eq_ignore_ascii_case("transfer-encoding") && re!("(?:^|\\W)chunked(?:$|\\W)", "i").test(&line);
                text += &format!("{name}: {line}\r\n");
            }
        }
        let has = |name: &str| !get(name).is_undefined();
        if !has("connection") {
            text += if self.tunnel.is_some() { "Connection: close\r\n" } else { "Connection: keep-alive\r\n" };
        }
        if !has("content-length") && !has("transfer-encoding") && !matches!(self.method.as_str(), "GET" | "HEAD" | "DELETE" | "OPTIONS" | "TRACE" | "CONNECT") {
            // A request that expects an answer first goes out before its length is known.
            chunked = get("expect").truthy();
            text += if chunked { "Transfer-Encoding: chunked\r\n" } else { "Content-Length: 0\r\n" };
        }
        if has("trailer") && !chunked {
            return Err(Error::new("Trailers are invalid with this transfer encoding").code("ERR_HTTP_TRAILER_INVALID"));
        }
        text += "\r\n";
        let mut bytes: Vec<u8> = text.chars().map(|one| one as u8).collect();
        let body = self.body.as_deref().unwrap_or_default();
        if chunked {
            if !body.is_empty() {
                bytes.extend(format!("{:x}\r\n", body.len()).bytes().chain(body.iter().copied()).chain(*b"\r\n"));
            }
            bytes.extend(b"0\r\n\r\n");
        } else {
            bytes.extend(body);
        }
        Ok(bytes)
    }
    async fn open(&self) -> Result<Box<dyn Wire>> {
        let https = self.protocol == "https:";
        let port = self.port.parse().unwrap_or(if https { 443 } else { 80 });
        let touched = Cell::new(Instant::now());
        if let Some(tunnel) = &self.tunnel {
            let stream = connect(&tunnel.host, tunnel.port, &touched).await?;
            let mut stream: Box<dyn Wire> = if tunnel.secure {
                let name = if ip_of(&tunnel.host).is_some() { "" } else { &tunnel.host };
                Box::new(secure(stream, name, &tunnel.host, false).await?.0)
            } else {
                Box::new(stream)
            };
            let auth = tunnel.auth.as_ref().map(|auth| format!("Proxy-Authorization: Basic {}\r\n", crypto::base64(auth))).unwrap_or_default();
            let short = if port == 443 { self.hostname.clone() } else { format!("{}:{port}", self.hostname) };
            let text = format!("CONNECT {}:{port} HTTP/1.1\r\n{auth}Host: {short}\r\nConnection: close\r\n\r\n", self.hostname);
            stream.write_all(text.as_bytes()).await.map_err(|error| wire_error("write", &error))?;
            let mut answer = Vec::new();
            while !answer.windows(4).any(|end| end == b"\r\n\r\n") {
                // A proxy that closes without an answer leaves Node waiting until the limit of the check.
                if stream.read_buf(&mut answer).await.map_err(|error| wire_error("read", &error))? == 0 {
                    std::future::pending::<()>().await;
                }
            }
            let line = String::from_utf8_lossy(&answer);
            if text::number(line.lines().next().unwrap_or("").split(' ').nth(1).unwrap_or("NaN")) != 200.0 {
                // The answer of the proxy counts as the answer of the server.
                return Ok(Box::new(tokio::io::join(std::io::Cursor::new(answer), tokio::io::sink())));
            }
            if ip_of(&self.hostname).is_some() {
                throw!("The property 'options.servername' Setting the TLS ServerName to an IP address is not permitted.. Received '{}'", self.hostname);
            }
            return Ok(Box::new(secure(stream, &self.hostname, &self.hostname, true).await?.0));
        }
        let stream = connect(&self.hostname, port, &touched).await?;
        if !https {
            return Ok(Box::new(stream));
        }
        // The server gets the name of the Host header, and its certificate must have that name.
        let header = find_key(&self.headers, "host").map(|key| self.headers.get(&key).text()).filter(|name| !name.is_empty());
        let name = match &header {
            Some(name) => match name.strip_prefix('[') {
                Some(rest) => rest.split_once(']').map_or(name.as_str(), |(name, _)| name),
                None => name.split(':').next().unwrap_or(""),
            },
            None => &self.hostname,
        };
        let name = if ip_of(name).is_some() { "" } else { name };
        Ok(Box::new(secure(stream, name, if name.is_empty() { &self.hostname } else { name }, true).await?.0))
    }
    async fn send(&self) -> Result<Exchange> {
        let text = self.text()?;
        let (reader, mut writer) = tokio::io::split(self.open().await?);
        // The server can answer before it has the whole request, so both directions work at the same time.
        let write = async move {
            // What a failed write means shows in the answer.
            let _ = writer.write_all(&text).await;
            let _ = writer.flush().await;
            writer
        };
        Ok(Exchange { reader, write: Some(Box::pin(write)), writer: None, data: Vec::new(), at: 0 })
    }
}

// ---------- the answer ----------
type Writer = tokio::io::WriteHalf<Box<dyn Wire>>;
struct Exchange {
    reader: ReadHalf<Box<dyn Wire>>,
    write: Option<Pin<Box<dyn Future<Output = Writer>>>>,
    writer: Option<Writer>,
    data: Vec<u8>,
    at: usize,
}
#[derive(Clone, Copy, PartialEq)]
enum Size {
    Empty,
    Known(u64),
    Chunks,
    UntilEnd,
}
struct Head {
    status: u16,
    headers: Vec<(String, String)>,
    size: Size,
    keep: bool,
}
fn broken(reason: &str) -> Error {
    Error::new(format!("Parse Error: {reason}"))
}
/// The letters of a header name.
fn token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}
/// Reads the head of an answer with the rules of llhttp. None: the head is not complete yet.
fn read_head(data: &[u8], asks_head: bool) -> Result<Option<(Head, usize)>> {
    macro_rules! next {
        ($at:expr) => {
            match data.get($at) {
                Some(byte) => *byte,
                None => return Ok(None),
            }
        };
    }
    let mut at = 0;
    while matches!(data.get(at), Some(b'\r' | b'\n')) {
        at += 1;
    }
    let start = &data[at..];
    let Some(prefix) = ["HTTP/", "RTSP/", "ICE/"].iter().find(|name| start.starts_with(&name.as_bytes()[..start.len().min(name.len())])) else {
        return Err(broken("Expected HTTP/, RTSP/ or ICE/"));
    };
    if start.len() < prefix.len() {
        return Ok(None);
    }
    at += prefix.len();
    let major = next!(at);
    if !major.is_ascii_digit() {
        return Err(broken("Invalid major version"));
    }
    if next!(at + 1) != b'.' {
        return Err(broken("Expected dot"));
    }
    let minor = next!(at + 2);
    if !minor.is_ascii_digit() {
        return Err(broken("Invalid minor version"));
    }
    if !matches!([major, minor], [b'0', b'9'] | [b'1', b'0' | b'1'] | [b'2', b'0']) {
        return Err(broken("Invalid HTTP version"));
    }
    if next!(at + 3) != b' ' {
        return Err(broken("Expected space after version"));
    }
    at += 4;
    let mut status = 0;
    for _ in 0..3 {
        let digit = next!(at);
        if !digit.is_ascii_digit() {
            return Err(broken("Invalid status code"));
        }
        status = status * 10 + u16::from(digit - b'0');
        at += 1;
    }
    // The parts of the head may have 16 KiB together.
    let mut used = 0;
    let mut count = |size: usize| {
        used += size;
        if used >= 16 * 1024 { Err(broken("Header overflow")) } else { Ok(()) }
    };
    match next!(at) {
        b'\r' => {}
        b' ' => {
            let from = at + 1;
            at = from + data[from..].iter().take_while(|byte| !matches!(byte, b'\r' | b'\n')).count();
            count(at - from)?;
        }
        _ => return Err(broken("Invalid response status")),
    }
    if next!(at) == b'\n' {
        return Err(broken("Missing expected CR after response line"));
    }
    if next!(at + 1) != b'\n' {
        return Err(broken("Expected LF after CR"));
    }
    at += 2;

    let mut headers: Vec<(String, String)> = Vec::new();
    let latin = |bytes: &[u8]| bytes.iter().map(|byte| char::from(*byte)).collect::<String>();
    let (mut length, mut coded, mut chunked, mut closes, mut keeps) = (None, false, false, false, false);
    loop {
        match next!(at) {
            b'\r' => {
                if next!(at + 1) != b'\n' {
                    return Err(broken("Expected LF after headers"));
                }
                at += 2;
                break;
            }
            b'\n' => return Err(broken("Invalid header field char")),
            _ => {}
        }
        let from = at;
        at += data[at..].iter().take_while(|byte| token(**byte)).count();
        count(at - from)?;
        let name = latin(&data[from..at]).to_ascii_lowercase();
        match next!(at) {
            b':' if !name.is_empty() => {}
            b' ' if matches!(name.as_str(), "connection" | "content-length" | "proxy-connection" | "transfer-encoding" | "upgrade") => return Err(broken("Invalid header field char")),
            _ => return Err(broken("Invalid header token")),
        }
        at += 1;
        at += data[at..].iter().take_while(|byte| matches!(byte, b' ' | b'\t')).count();
        match (name.as_str(), next!(at)) {
            (_, b'\n') => return Err(broken("Invalid header value char")),
            (_, b'\r') => {
                // No value.
                if next!(at + 1) != b'\n' {
                    return Err(broken("Expected LF after CR"));
                }
                if matches!(next!(at + 2), b' ' | b'\t') {
                    return Err(broken("Invalid header value char"));
                }
                match name.as_str() {
                    "content-length" => return Err(broken("Empty Content-Length")),
                    "transfer-encoding" => return Err(broken("Empty Transfer-Encoding")),
                    _ => {}
                }
            }
            ("content-length", _) if length.is_some() => return Err(broken("Duplicate Content-Length")),
            ("content-length", _) if coded => return Err(broken("Content-Length can't be present with Transfer-Encoding")),
            ("transfer-encoding", _) if length.is_some() => return Err(broken("Transfer-Encoding can't be present with Content-Length")),
            _ => {}
        }
        let from = at;
        if name == "content-length" {
            let mut size = 0u64;
            while let Some(digit) = data.get(at).filter(|byte| byte.is_ascii_digit()) {
                size = size.checked_mul(10).and_then(|size| size.checked_add(u64::from(digit - b'0'))).ok_or_else(|| broken("Content-Length overflow"))?;
                at += 1;
            }
            at += data[at..].iter().take_while(|byte| matches!(byte, b' ' | b'\t')).count();
            if !matches!(next!(at), b'\r' | b'\n') {
                return Err(broken("Invalid character in Content-Length"));
            }
            length = Some(size);
        } else {
            at += data[at..].iter().take_while(|byte| **byte == b'\t' || **byte >= b' ' && **byte != 0x7f).count();
        }
        let raw = &data[from..at];
        count(raw.len())?;
        match next!(at) {
            b'\r' => {}
            b'\n' => return Err(broken("Missing expected CR after header value")),
            _ => return Err(broken("Invalid header value char")),
        }
        if next!(at + 1) != b'\n' {
            return Err(broken("Missing expected LF after header value"));
        }
        at += 2;
        if matches!(next!(at), b' ' | b'\t') {
            return Err(broken("Unexpected whitespace after header value"));
        }
        let value = latin(raw);
        let lower = value.to_ascii_lowercase();
        match name.as_str() {
            "transfer-encoding" => {
                coded = true;
                chunked = lower.rsplit(',').next().is_some_and(|last| last.trim_matches([' ', '\t']) == "chunked");
            }
            "connection" | "proxy-connection" => {
                for word in lower.split(',') {
                    closes |= word.trim_matches([' ', '\t']) == "close";
                    keeps |= word.trim_matches([' ', '\t']) == "keep-alive";
                }
            }
            _ => {}
        }
        // The value keeps its spaces in the middle only.
        headers.push((name, value.trim_end_matches([' ', '\t']).into()));
    }
    let size = if asks_head || status / 100 == 1 || matches!(status, 204 | 304) {
        Size::Empty
    } else if chunked {
        Size::Chunks
    } else if coded {
        Size::UntilEnd
    } else {
        length.map_or(Size::UntilEnd, |size| if size == 0 { Size::Empty } else { Size::Known(size) })
    };
    let keep = size != Size::UntilEnd && if major > b'0' && minor > b'0' { !closes } else { keeps };
    Ok(Some((Head { status, headers, size, keep }, at)))
}
/// The headers as an object: some names count once, some are joined, and `set-cookie` is a list.
fn header_object(list: Vec<(String, String)>) -> V {
    const ONCE: [&str; 18] = ["age", "authorization", "content-length", "content-type", "etag", "expires", "from", "host", "if-modified-since", "if-unmodified-since", "last-modified", "location",
        "max-forwards", "proxy-authorization", "referer", "retry-after", "server", "user-agent"];
    let headers = V::obj();
    for (name, value) in list.into_iter().take(1000) {
        let known = headers.get(&name);
        if name == "set-cookie" {
            if known.is_arr() { known.push(value) } else { headers.set(&name, arr![value]) }
        } else if known.is_undefined() {
            headers.set(&name, value);
        } else if !ONCE.contains(&name.as_str()) {
            headers.set(&name, format!("{known}{}{value}", if name == "cookie" { "; " } else { ", " }));
        }
    }
    headers
}
impl Exchange {
    /// Gets more data. False at the end of the connection.
    async fn more(&mut self) -> Result<bool> {
        if self.at > 0 {
            self.data.drain(..self.at);
            self.at = 0;
        }
        self.data.reserve(16 * 1024);
        loop {
            let read = self.reader.read_buf(&mut self.data);
            let count = match &mut self.write {
                Some(write) => tokio::select! {
                    count = read => count,
                    writer = write => {
                        (self.write, self.writer) = (None, Some(writer));
                        continue;
                    }
                },
                None => read.await,
            };
            return match count {
                Ok(count) => Ok(count > 0),
                // A server with TLS that closes without saying so.
                Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
                Err(error) => Err(wire_error("read", &error)),
            };
        }
    }
    async fn head(&mut self, asks_head: bool) -> Result<Head> {
        loop {
            match read_head(&self.data[self.at..], asks_head)? {
                Some((head, used)) => {
                    self.at += used;
                    let has = |name: &str, word: &str| head.headers.iter().any(|(key, value)| key == name && value.to_ascii_lowercase().split(',').any(|one| word.is_empty() || one.trim() == word));
                    match head.status {
                        // Another protocol follows. Nobody asked for one, so Node waits until the limit of the check.
                        101 if has("upgrade", "") && has("connection", "upgrade") => std::future::pending::<()>().await,
                        100 | 102..200 => self.after(head.keep)?,
                        _ => return Ok(head),
                    }
                }
                None => {
                    if !self.more().await? {
                        return Err(Error::new("socket hang up").code("ECONNRESET"));
                    }
                }
            }
        }
    }
    /// Waits for more of the body. Damaged data is an error at once, also when the rest never comes.
    async fn more_of(&mut self, body: &[u8], packing: Option<&str>) -> Result<bool> {
        let Some(packing) = packing else { return self.more().await };
        let first = tokio::time::timeout(std::time::Duration::from_millis(100), self.more()).await;
        if !matches!(first, Ok(Ok(true))) {
            decode(body, packing)?;
        }
        match first {
            Ok(more) => more,
            Err(_) => {
                let more = self.more().await;
                if more.is_err() {
                    decode(body, packing)?;
                }
                more
            }
        }
    }
    /// The body. `packing`: how it is compressed. The limit then holds for the text.
    async fn body(&mut self, head: &Head, packing: Option<&str>) -> Result<Vec<u8>> {
        let max = if packing.is_some() { LONGEST + 64 * 1024 } else { LONGEST };
        let cut = || Error::new(if packing.is_some() { "aborted" } else { "stream has been aborted" }).code("ECONNRESET");
        let mut body = Vec::new();
        let mut left = match head.size {
            Size::Known(size) => size,
            _ => 0,
        };
        let mut first = true;
        loop {
            match head.size {
                Size::Empty => break,
                Size::Chunks if left == 0 => {
                    let Some((size, used)) = read_chunk(&self.data[self.at..], first)? else {
                        if self.more_of(&body, packing).await? { continue } else { return Err(cut()) }
                    };
                    self.at += used;
                    (left, first) = (size, false);
                    if size == 0 {
                        break;
                    }
                }
                _ => {}
            }
            let ready = &self.data[self.at..];
            let count = if head.size == Size::UntilEnd { ready.len() } else { ready.len().min(usize::try_from(left).unwrap_or(usize::MAX)) };
            body.extend_from_slice(&ready[..count]);
            self.at += count;
            left = left.saturating_sub(count as u64);
            if body.len() > max {
                return if let Some(packing) = packing { decode(&body, packing) } else { Err(too_long()) };
            }
            match head.size {
                Size::Known(_) if left == 0 => break,
                Size::Chunks if left == 0 => continue,
                _ => {}
            }
            if !self.more_of(&body, packing).await? {
                if head.size == Size::UntilEnd {
                    break;
                }
                return Err(cut());
            }
        }
        match head.size {
            // The data belongs to another protocol, or there is none.
            Size::UntilEnd => {}
            _ if head.status == 101 => {}
            // Data after the answer breaks it when it came together with the answer.
            _ if head.keep => drop(read_head(&self.data[self.at..], false)?),
            _ => self.after(false)?,
        }
        if let Some(packing) = packing { decode(&body, packing) } else { Ok(body) }
    }
    /// After an answer that ends the connection, only empty lines may follow.
    fn after(&self, keep: bool) -> Result<()> {
        if !keep && self.data[self.at..].iter().any(|byte| !matches!(byte, b'\r' | b'\n')) {
            return Err(broken("Data after `Connection: close`"));
        }
        Ok(())
    }
    fn close(self) {
        if let Some(writer) = self.writer {
            close(self.reader.unsplit(writer));
        }
    }
}
/// Reads `;name=value` after the size of a chunk, from the semicolon to the end of the line.
fn extensions(data: &[u8], mut at: usize) -> Result<Option<usize>> {
    #[derive(PartialEq)]
    enum In {
        Start,
        Name,
        Value,
        Quotes,
        Pair,
        Done,
    }
    let (mut place, mut used) = (In::Start, 0);
    loop {
        at += 1;
        let Some(&byte) = data.get(at) else { return Ok(None) };
        used += usize::from(!matches!(byte, b';' | b'=' | b'\r'));
        if used > 16 * 1024 {
            return Err(broken("Chunk extensions overflow"));
        }
        let quoted = matches!(byte, b'\t' | b' ' | b'!' | 0x23..=0x5b | 0x5d..=0x7e | 0x80..);
        place = match (place, byte) {
            (In::Start, b' ' | b'\r') => return Err(broken("Invalid character in chunk extensions")),
            (In::Name | In::Value | In::Done, b'\r') => return Ok(Some(at)),
            (In::Start | In::Name | In::Value | In::Done, b';') => In::Start,
            (In::Start | In::Name, b'=') => In::Value,
            (In::Start | In::Name, _) if token(byte) => In::Name,
            (In::Start | In::Name, b'\n') => return Err(broken("Missing expected CR after chunk extension name")),
            (In::Start | In::Name, _) => return Err(broken("Invalid character in chunk extensions name")),
            (In::Value, b'"') => In::Quotes,
            (In::Value, _) if token(byte) => In::Value,
            (In::Value | In::Done, b'\n') => return Err(broken("Missing expected CR after chunk extension value")),
            (In::Value, _) => return Err(broken("Invalid character in chunk extensions value")),
            (In::Quotes, b'"') => In::Done,
            (In::Quotes, b'\\') => In::Pair,
            (In::Quotes, _) if quoted => In::Quotes,
            (In::Quotes, _) => return Err(broken("Invalid character in chunk extensions quoted value")),
            (In::Pair, _) if quoted || matches!(byte, b'"' | b'\\') => In::Quotes,
            (In::Pair, _) => return Err(broken("Invalid quoted-pair in chunk extensions quoted value")),
            (In::Done, _) => return Err(broken("Invalid character in chunk extensions quote value")),
        };
    }
}
/// The size of the next chunk and the place of its data. `first`: no chunk comes before it. Size 0 is the end, with its headers.
fn read_chunk(data: &[u8], first: bool) -> Result<Option<(u64, usize)>> {
    macro_rules! next {
        ($at:expr) => {
            match data.get($at) {
                Some(byte) => *byte,
                None => return Ok(None),
            }
        };
    }
    let mut at = 0;
    if !first {
        match next!(0) {
            b'\r' if next!(1) == b'\n' => {}
            b'\n' => return Err(broken("Missing expected CR after chunk data")),
            _ => return Err(broken("Expected LF after chunk data")),
        }
        at = 2;
    }
    let from = at;
    let mut size = 0u64;
    while let Some(digit) = char::from(next!(at)).to_digit(16) {
        size = size.checked_mul(16).ok_or_else(|| broken("Chunk size overflow"))? + u64::from(digit);
        at += 1;
    }
    if at == from {
        return Err(broken("Invalid character in chunk size"));
    }
    match next!(at) {
        b'\r' => {}
        b'\n' => return Err(broken("Missing expected CR after chunk size")),
        b';' => {
            let Some(end) = extensions(data, at)? else { return Ok(None) };
            at = end;
        }
        _ => return Err(broken("Invalid character in chunk size")),
    }
    if next!(at + 1) != b'\n' {
        return Err(broken("Expected LF after chunk size"));
    }
    at += 2;
    if size > 0 {
        return Ok(Some((size, at)));
    }
    // The headers after the last chunk.
    let mut head = b"HTTP/1.1 200 \r\n".to_vec();
    let start = head.len();
    head.extend_from_slice(&data[at..]);
    Ok(read_head(&head, true)?.map(|(_, used)| (0, at + used - start)))
}

// ---------- the request ----------
/// The answer of an address that holds its own data: `data:text/plain,hello`.
fn data_answer(url: &Url, method: &str) -> Result<Answer> {
    if method != "GET" {
        return Ok(Answer { status: 405, headers: V::obj(), data: V::Undefined });
    }
    let text = url.as_str().get(5..).unwrap_or("");
    let found = re!("^([^,;\\/]+\\/[^,;\\/]+)?((?:;[^,;=]+=[^,;]+)*)(;base64)?,([\\s\\S]*)$", "i").exec(text).ok_or_else(|| invalid_url(()))?;
    let bytes = if found.has(3) {
        crypto::from_base64(&re!("%([\\da-f]{2})", "gi").replace(found.s(4), |part| u8::from_str_radix(part.s(1), 16).map_or(String::new(), |byte| char::from(byte).to_string())))
    } else {
        text::decode_component(found.s(4)).ok_or_else(|| Error::named("URIError", "URI malformed"))?.into_bytes()
    };
    if bytes.len() > LONGEST {
        return Err(too_long());
    }
    Ok(Answer { status: 200, headers: V::obj(), data: v(plain_text(&bytes)) })
}
/// The text of compressed data.
fn decode(data: &[u8], packing: &str) -> Result<Vec<u8>> {
    // Some servers send `deflate` without its header.
    let bare = packing == "deflate" && data.first().is_some_and(|byte| *byte != 0x78);
    let text = if bare { unpack(&[&[0x78, 0x9c], data].concat(), LONGEST) } else { unpack(data, LONGEST) };
    text.map_err(|stop| match stop {
        Stop::Bad(text) => Error::new(text),
        _ => too_long(),
    })
}
fn plain_text(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    text.strip_prefix('\u{feff}').unwrap_or(&text).into()
}
fn redirect(hop: &mut Hop, status: u16, location: &str, ask: &Ask, auth: Option<&String>) -> Result<()> {
    if matches!(status, 301 | 302) && hop.method == "POST" || status == 303 && !matches!(hop.method.as_str(), "GET" | "HEAD") {
        hop.method = "GET".into();
        hop.body = None;
        remove_headers(&hop.headers, |name| name.starts_with("content-"));
    }
    let own_host = remove_headers(&hop.headers, |name| name == "host");
    let mut from = Url::parse(&hop.address()).map_err(invalid_url)?;
    let host = Some(text::trim(&own_host.text_or_empty()).to_string()).filter(|host| !host.is_empty()).unwrap_or_else(|| host_and_port(&from));
    if !re!("^\\w+:").test(location) && host != host_and_port(&from) {
        // A Host header of the check replaces the host of the address. A port that it does not name stays.
        if let Ok(other) = Url::parse(&format!("{}://{host}/", from.scheme())) {
            let _ = from.set_host(other.host_str());
            if other.port().is_some() {
                let _ = from.set_port(other.port());
            }
        }
    }
    let next = from.join(location).map_err(invalid_url)?;
    let next_host = host_and_port(&next);
    hop.go_to(&next);
    let below = next_host.len() > host.len() + 1 && next_host.ends_with(&format!(".{host}"));
    if next.scheme() != from.scheme() && next.scheme() != "https" || next_host != host && !below {
        remove_headers(&hop.headers, |name| matches!(name, "authorization" | "proxy-authorization" | "cookie"));
    }
    if from.origin().ascii_serialization() != next.origin().ascii_serialization() {
        remove_headers(&hop.headers, |name| matches!(name, "authorization" | "cookie"));
    }
    remove_headers(&hop.headers, |name| name == "proxy-authorization");
    hop.tunnel = None;
    hop.use_proxy(next.as_str())?;
    hop.auth = auth.filter(|_| next.origin().ascii_serialization() == ask.url.origin().ascii_serialization()).cloned();
    // Credentials belong to the address in the definition. A redirect to another host, or from HTTPS to HTTP, must not receive them.
    if next_host != host_and_port(&ask.url) || next.scheme() != "https" && next.scheme() != ask.url.scheme() {
        remove_headers(&hop.headers, |name| ask.secrets.iter().any(|secret| secret == name));
        hop.auth = None;
    }
    if !matches!(hop.protocol.as_str(), "http:" | "https:") {
        return Err(Error::named("TypeError", format!("Unsupported protocol {}", hop.protocol)));
    }
    Ok(())
}
pub(crate) async fn request(ask: &Ask) -> Result<Answer> {
    let method = ask.method.text().to_lowercase();
    let headers = merged(&ask.headers, &method);
    let body = body(&ask.body, &headers)?;
    if matches!(method.as_str(), "post" | "put" | "patch") {
        set_header(&headers, "Content-Type", "application/x-www-form-urlencoded", Some(false));
    }
    let method = method.to_uppercase();
    match ask.url.scheme() {
        "data" => return data_answer(&ask.url, &method),
        "http" | "https" | "file" => {}
        other => return Err(Error::new(format!("Unsupported protocol {other}:")).code("ERR_BAD_REQUEST")),
    }
    normalize(&headers);
    set_header(&headers, "User-Agent", "axios/1.23.0", Some(false));
    if let Some(body) = &body {
        set_header(&headers, "Content-Length", body.len(), Some(false));
    }
    let decode = |text: &str| text::decode_component(text).unwrap_or_else(|| text.into());
    let auth = ask.auth.clone().or_else(|| {
        let (user, password) = (ask.url.username(), ask.url.password().unwrap_or(""));
        Some(format!("{}:{}", decode(user), decode(password))).filter(|_| !user.is_empty() || !password.is_empty())
    });
    if auth.is_some() {
        remove_headers(&headers, |name| name == "authorization");
    }
    set_header(&headers, "Accept-Encoding", "gzip, compress, deflate", Some(false));
    let wire = V::obj();
    for (name, value) in headers.entries().into_iter().filter(|(_, value)| !value.is_nullish() && *value != false) {
        let bytes = |value: &V| v(clean(&value.text(), |one| one != '\t' && !(' '..='~').contains(&one) && !('\u{80}'..='\u{ff}').contains(&one)));
        wire.set(&name, if value.is_arr() { value.map(bytes) } else { bytes(&value) });
    }
    let mut hop = Hop { protocol: String::new(), hostname: String::new(), port: String::new(), path: String::new(), method: method.clone(), headers: wire, body, auth: auth.clone(), tunnel: None };
    hop.go_to(&ask.url);
    hop.use_proxy(&format!("{}//{}{}", hop.protocol, host_and_port(&ask.url), hop.path))?;
    let follow = ask.max_redirects != 0;
    if hop.protocol != "http:" && hop.protocol != "https:" {
        return Err(if follow { Error::new("protocol mismatch") } else { Error::named("TypeError", format!("Protocol \"{}\" not supported. Expected \"http:\"", hop.protocol)).code("ERR_INVALID_PROTOCOL") });
    }
    let most = if ask.max_redirects.truthy() { ask.max_redirects.num() } else { 21.0 };
    let mut count = 0.0;
    loop {
        let mut exchange = hop.send().await?;
        let head = exchange.head(hop.method == "HEAD").await?;
        let Head { status, size, keep, headers } = head;
        let headers = header_object(headers);
        let location = headers.get("location");
        if follow && location.truthy() && (300..400).contains(&status) {
            exchange.close();
            count += 1.0;
            if count > most {
                return Err(Error::new("Maximum number of redirects exceeded").code("ERR_FR_TOO_MANY_REDIRECTS"));
            }
            redirect(&mut hop, status, location.s(), ask, auth.as_ref()).map_err(|error| Error::new(format!("Redirected request failed: {}", error.message)).code("ERR_FR_REDIRECTION_FAILURE"))?;
            continue;
        }
        if method == "HEAD" || status == 204 {
            headers.delete("content-encoding");
        }
        let packing = headers.get("content-encoding").text_or_empty().to_lowercase();
        let packing = Some(packing.as_str()).filter(|packing| matches!(*packing, "gzip" | "x-gzip" | "compress" | "x-compress" | "deflate"));
        let bytes = exchange.body(&Head { status, size, keep, headers: Vec::new() }, packing).await?;
        exchange.close();
        if packing.is_some() {
            headers.delete("content-encoding");
        }
        let clean_headers = V::obj();
        for (name, value) in headers.entries() {
            set_header(&clean_headers, &name, value, None);
        }
        return Ok(Answer { status, headers: clean_headers, data: v(plain_text(&bytes)) });
    }
}
