use std::{
    cell::OnceCell,
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    rc::Weak,
    sync::{Arc, LazyLock, OnceLock},
    time::Duration,
};

use futures_util::{StreamExt, stream};
use hickory_resolver::{
    proto::{
        op::{Message, MessageType, Query, ResponseCode},
        rr::{Name, RData, RecordType},
    },
    system_conf::read_system_conf,
};
use rustls::{
    CertificateError, DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::timeout,
};
use x509_parser::prelude::{AttributeTypeAndValue, FromDer, GeneralName, ParsedExtension, X509Certificate};

use super::{
    assets::Assets,
    quantum::{ssh_exchanges, tls_quantum},
    service::SecurityService,
    store::SecurityStore,
    surface_data::{Plain, api_pages, bad_ports, browser_secrets, claimable, edges, files, group, jwt, names, ports, products},
    util::{compare_versions, severity_rank},
};
use crate::prelude::*;

const DAY: f64 = 86_400_000.0;
const HOUR: f64 = 3_600_000.0;
const BODY: usize = 512 * 1024;

/// `/^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/`
pub(super) fn is_host(name: &str) -> bool {
    let (letter, word) = (|b: u8| b.is_ascii_lowercase(), |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit());
    if name.len() > 253 {
        return false;
    }
    let Some((rest, last)) = name.rsplit_once('.') else { return false };
    let last = last.as_bytes();
    let end = (2..=63).contains(&last.len()) && letter(last[0]) && word(last[last.len() - 1]) && last.iter().all(|b| word(*b) || *b == b'-');
    end && rest.split('.').map(str::as_bytes).all(|label| match label {
        [] => false,
        [one] => word(*one) || *one == b'_',
        [first, middle @ .., end] => label.len() <= 63 && (word(*first) || *first == b'_') && word(*end) && middle.iter().all(|b| word(*b) || *b == b'-' || *b == b'_'),
    })
}
pub fn is_private(ip: &str) -> bool {
    re!(r"^(0\.|10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|22[4-9]\.|23\d\.|24\d\.|25[0-5]\.)").test(ip) || re!("^(::1?$|fe[89ab]|f[cd]|::ffff:)", "i").test(ip)
}
pub(super) fn title(body: &str) -> V {
    let page = Plain::new(body);
    let Some(found) = re!("<title[^>]{0,500}>([^<]{0,200})", "i").exec(&page.text) else { return V::Null };
    v(text::trim(&re!(r"\s+", "g").swap(group(&page, &found, 0), " "))).or(V::Null)
}
fn short_hash(text: &str, length: usize) -> String {
    crypto::sha256_hex(text)[..length].to_string()
}
fn slashed(location: &str, base: &str) -> Option<url::Url> {
    url::Url::parse(base).ok()?.join(location).ok()
}
/// `url.pathname + url.search`
fn path_of(url: &url::Url) -> String {
    format!("{}{}", url.path(), url.query().filter(|query| !query.is_empty()).map(|query| format!("?{query}")).unwrap_or_default())
}

// ---------- one request ----------
/// How `get` asks. The defaults are those of a page on HTTPS.
#[derive(Clone)]
pub struct Get {
    pub ip: String,
    pub port: u16,
    pub secure: bool,
    pub headers: Vec<(&'static str, String)>,
    pub timeout: f64,
    pub limit: usize,
    /// Give an error when the certificate is not trusted.
    pub trust: bool,
}
impl Default for Get {
    fn default() -> Get {
        Get { ip: String::new(), port: 443, secure: true, headers: Vec::new(), timeout: 10000.0, limit: BODY, trust: false }
    }
}
fn code(code: &str) -> Error {
    Error::new(code).code(code)
}

/// One GET to one address. The name travels in Host and SNI, so DNS cannot change the target between two steps.
/// Answers `{ status, headers, body, tls }`.
pub async fn get(host: &str, path: &str, options: Get) -> Result<V> {
    if path.chars().any(|c| !('\u{21}'..='\u{ff}').contains(&c)) {
        return Err(Error::named("TypeError", "Request path contains unescaped characters").code("ERR_UNESCAPED_CHARACTERS"));
    }
    match timeout(Duration::from_millis(options.timeout as u64 + 5000), request(host, path, &options)).await {
        Ok(Ok(Some(answer))) => Ok(answer),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(Error::new("timeout")),
        // A server may change to another protocol (101). Then there is no answer to wait for.
        Ok(Ok(None)) => Err(Error::new("The server changed the protocol.")),
    }
}
async fn request(host: &str, path: &str, options: &Get) -> Result<Option<V>> {
    let idle = Duration::from_millis(options.timeout as u64);
    let late = |_| Error::new("timeout");
    let to = SocketAddr::new(options.ip.parse::<IpAddr>().map_err(|_| code("ENOTFOUND"))?, options.port);
    let socket = timeout(idle, TcpStream::connect(to)).await.map_err(late)??;
    let mut headers = vec![("Host", host.to_string()), ("User-Agent", "cState-MonitorBot security check".into()), ("Accept", "*/*".into()), ("Accept-Encoding", "identity".into())];
    for (name, value) in &options.headers {
        match headers.iter_mut().find(|(known, _)| known.eq_ignore_ascii_case(name)) {
            Some(known) => known.1 = value.clone(),
            None => headers.push((name, value.clone())),
        }
    }
    let lines: String = headers.iter().map(|(name, value)| format!("{name}: {value}\r\n")).collect();
    // One byte for each letter: all of them are at most \u00ff.
    let head: Vec<u8> = format!("GET {path} HTTP/1.1\r\n{lines}Connection: close\r\n\r\n").chars().map(|c| c as u8).collect();
    if !options.secure {
        return exchange(socket, &head, idle, options.limit, V::Null).await;
    }
    let name = ServerName::try_from(host.to_string()).map_err(|_| code("ERR_INVALID_ARG_VALUE"))?;
    let stream = timeout(idle, tokio_rustls::TlsConnector::from(TLS.clone()).connect(name, socket)).await.map_err(late)?.map_err(|error| Error::new(error.to_string()).code("EPROTO"))?;
    let chain: Vec<CertificateDer<'static>> = stream.get_ref().1.peer_certificates().unwrap_or_default().iter().map(|one| one.clone().into_owned()).collect();
    let name = host.to_string();
    let judged = tokio::task::spawn_blocking(move || judge(&chain, &name, js::now())).await.map_err(|error| Error::new(error.to_string()))?;
    if let Some(error) = judged.error.filter(|_| options.trust) {
        return Err(code(error));
    }
    let issuer = match judged.issuer.as_slice() {
        [] => V::Null,
        [one] => v(one),
        several => several.iter().map(v).collect(),
    };
    exchange(stream, &head, idle, options.limit, obj! { "ok": judged.error.is_none(), "error": judged.error.map_or(V::Null, v), "expires_at": judged.expires_at.map_or(V::Null, |at| v(iso(at))), "issuer": issuer }).await
}
async fn exchange(mut stream: impl AsyncRead + AsyncWrite + Unpin, head: &[u8], idle: Duration, limit: usize, tls: V) -> Result<Option<V>> {
    timeout(idle, async {
        stream.write_all(head).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| Error::new("timeout"))??;
    let (mut reader, mut chunk) = (Reader::new(limit), vec![0; 65536]);
    loop {
        let count = match timeout(idle, stream.read(&mut chunk)).await.map_err(|_| Error::new("timeout"))? {
            Ok(count) => count,
            // A server that ends the connection without the goodbye of TLS.
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => 0,
            Err(error) => return Err(error.into()),
        };
        let done = if count == 0 { reader.end()? } else { reader.feed(&chunk[..count])? };
        match done {
            Done::Not => {}
            Done::Never => return Ok(None),
            Done::Yes => return Ok(Some(obj! { "status": reader.status, "headers": reader.headers, "body": String::from_utf8_lossy(&reader.body), "tls": tls })),
        }
    }
}

enum State {
    Start,
    Headers,
    Body(u64),
    UntilEnd,
    Size,
    Chunk(u64),
    ChunkEnd,
    Trailers,
}
enum Done {
    Not,
    Yes,
    /// The connection now speaks another protocol.
    Never,
}
/// Reads one HTTP/1 answer as strictly as Node does, so the same servers have an answer here.
struct Reader {
    data: Vec<u8>,
    at: usize,
    state: State,
    limit: usize,
    /// Bytes of names and values in this block of headers.
    head: usize,
    count: usize,
    status: u16,
    headers: V,
    length: Option<u64>,
    transfer: bool,
    chunked: bool,
    upgrade: bool,
    connection_upgrade: bool,
    body: Vec<u8>,
}
fn is_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}
fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| char::from(*byte)).collect()
}
impl Reader {
    fn new(limit: usize) -> Reader {
        Reader { data: Vec::new(), at: 0, state: State::Start, limit, head: 0, count: 0, status: 0, headers: V::obj(), length: None, transfer: false, chunked: false, upgrade: false, connection_upgrade: false, body: Vec::new() }
    }
    /// The next line without its end. None when it is not complete yet.
    fn line(&mut self) -> Result<Option<Vec<u8>>> {
        let Some(size) = self.data[self.at..].iter().position(|byte| *byte == b'\n') else {
            return if self.data.len() - self.at > 32768 { Err(code("HPE_HEADER_OVERFLOW")) } else { Ok(None) };
        };
        let line = self.data[self.at..self.at + size].strip_suffix(b"\r").ok_or_else(|| code("HPE_CR_EXPECTED"))?.to_vec();
        self.at += size + 1;
        if line.contains(&b'\r') { Err(code("HPE_LF_EXPECTED")) } else { Ok(Some(line)) }
    }
    fn track(&mut self, size: usize) -> Result<()> {
        self.head += size;
        if self.head >= 16384 { Err(code("HPE_HEADER_OVERFLOW")) } else { Ok(()) }
    }
    fn start(&mut self, line: &[u8]) -> Result<()> {
        let rest = [&b"HTTP/1.1"[..], b"HTTP/1.0", b"HTTP/2.0", b"HTTP/0.9"].iter().find_map(|version| line.strip_prefix(*version)).ok_or_else(|| code("HPE_INVALID_CONSTANT"))?;
        let (digits, rest) = rest.strip_prefix(b" ").and_then(|rest| rest.split_at_checked(3)).filter(|(digits, rest)| digits.iter().all(u8::is_ascii_digit) && matches!(rest.first(), None | Some(b' '))).ok_or_else(|| code("HPE_INVALID_STATUS"))?;
        self.track(rest.len().saturating_sub(1))?;
        *self = Reader { data: std::mem::take(&mut self.data), at: self.at, head: self.head, state: State::Headers, ..Reader::new(self.limit) };
        self.status = digits.iter().fold(0, |sum, digit| sum * 10 + u16::from(digit - b'0'));
        Ok(())
    }
    fn header(&mut self, line: &[u8], keep: bool) -> Result<()> {
        let wrong = || code("HPE_INVALID_HEADER_TOKEN");
        let cut = line.iter().position(|byte| *byte == b':').ok_or_else(wrong)?;
        let (name, value) = (&line[..cut], line[cut + 1..].trim_ascii_start());
        if name.is_empty() || !name.iter().copied().all(is_token) || line[cut + 1..].iter().any(|byte| *byte < 32 && *byte != b'\t' || *byte == 127) {
            return Err(wrong());
        }
        self.track(name.len() + value.len())?;
        let (name, value) = (latin1(name).to_lowercase(), latin1(value.trim_ascii_end()));
        match &*name {
            "content-length" => {
                if self.length.is_some() {
                    return Err(code("HPE_UNEXPECTED_CONTENT_LENGTH"));
                }
                let size = value.parse::<u64>().ok().filter(|_| !self.transfer && value.bytes().all(|byte| byte.is_ascii_digit()));
                self.length = Some(size.ok_or_else(|| code("HPE_INVALID_CONTENT_LENGTH"))?);
            }
            "transfer-encoding" => {
                if self.length.is_some() {
                    return Err(code("HPE_INVALID_TRANSFER_ENCODING"));
                }
                self.transfer = true;
                self.chunked = value.rsplit(',').next().is_some_and(|last| last.trim().eq_ignore_ascii_case("chunked"));
            }
            "connection" => self.connection_upgrade |= value.split(',').any(|one| one.trim().eq_ignore_ascii_case("upgrade")),
            "upgrade" => self.upgrade = true,
            _ => {}
        }
        self.count += 1;
        if keep && self.count <= 1000 {
            self.keep(&name, &value);
        }
        Ok(())
    }
    /// The rules of Node for a header that comes twice: some keep the first value, the others become one text.
    fn keep(&self, name: &str, value: &str) {
        let known = self.headers.get(name);
        match name {
            // On an object of JavaScript this name sets nothing.
            "__proto__" => {}
            "set-cookie" if known.is_arr() => known.push(value),
            "set-cookie" => self.headers.set(name, arr![value]),
            _ if known.is_undefined() => self.headers.set(name, value),
            "age" | "authorization" | "content-length" | "content-type" | "etag" | "expires" | "from" | "host" | "if-modified-since" | "if-unmodified-since" | "last-modified" | "location" | "max-forwards" | "proxy-authorization" | "referer" | "retry-after" | "server"
            | "user-agent" => {}
            _ => self.headers.set(name, format!("{}{}{value}", known.s(), if name == "cookie" { "; " } else { ", " })),
        }
    }
    /// The state after the empty line below the headers.
    fn after_head(&mut self) -> Result<Done> {
        self.head = 0;
        match self.status {
            101 => return Ok(if self.upgrade && self.connection_upgrade { Done::Never } else { Done::Yes }),
            // 100 Continue, 103 Early Hints: the real answer follows.
            100..=199 => {
                self.state = State::Start;
                return Ok(Done::Not);
            }
            204 | 304 => return self.complete(),
            _ => {}
        }
        self.state = match self.length {
            _ if self.chunked => State::Size,
            Some(0) => return self.complete(),
            Some(size) => State::Body(size),
            None => State::UntilEnd,
        };
        Ok(Done::Not)
    }
    /// The answer is complete. Bytes behind it must be the start of another answer.
    fn complete(&mut self) -> Result<Done> {
        if self.at < self.data.len() {
            Reader::new(usize::MAX).feed(&self.data[self.at..])?;
        }
        Ok(Done::Yes)
    }
    /// Moves bytes of the body. True when that was enough of it.
    fn take(&mut self, most: u64) -> (u64, bool) {
        let size = (self.data.len() - self.at).min(usize::try_from(most).unwrap_or(usize::MAX));
        self.body.extend_from_slice(&self.data[self.at..self.at + size]);
        self.at += size;
        (size as u64, size > 0 && self.body.len() >= self.limit)
    }
    fn feed(&mut self, bytes: &[u8]) -> Result<Done> {
        self.data.drain(..self.at);
        self.at = 0;
        self.data.extend_from_slice(bytes);
        loop {
            match self.state {
                State::Start => {
                    while matches!(self.data.get(self.at), Some(b'\r' | b'\n')) {
                        self.at += 1;
                    }
                    if !self.data[self.at..].iter().zip(b"HTTP/").all(|(a, b)| a == b) {
                        return Err(code("HPE_INVALID_CONSTANT"));
                    }
                    let Some(line) = self.line()? else { return Ok(Done::Not) };
                    self.start(&line)?;
                }
                State::Headers | State::Trailers => {
                    let trailers = matches!(self.state, State::Trailers);
                    let Some(line) = self.line()? else { return Ok(Done::Not) };
                    if !line.is_empty() {
                        self.header(&line, !trailers)?;
                    } else if trailers {
                        return self.complete();
                    } else {
                        match self.after_head()? {
                            Done::Not => {}
                            done => return Ok(done),
                        }
                    }
                }
                State::Body(left) => {
                    let (size, enough) = self.take(left);
                    if enough {
                        return Ok(Done::Yes);
                    }
                    if size == left {
                        return self.complete();
                    }
                    self.state = State::Body(left - size);
                    return Ok(Done::Not);
                }
                State::UntilEnd => return Ok(if self.take(u64::MAX).1 { Done::Yes } else { Done::Not }),
                State::Size => {
                    let Some(line) = self.line()? else { return Ok(Done::Not) };
                    let digits = line.iter().take_while(|byte| byte.is_ascii_hexdigit()).count();
                    let size = std::str::from_utf8(&line[..digits]).ok().and_then(|digits| u64::from_str_radix(digits, 16).ok()).filter(|_| matches!(line.get(digits), None | Some(b';'))).ok_or_else(|| code("HPE_INVALID_CHUNK_SIZE"))?;
                    let mut quoted = false;
                    for byte in &line[digits..] {
                        quoted ^= *byte == b'"';
                        if !quoted && !is_token(*byte) && !b"=;\"".contains(byte) || *byte < 32 && *byte != b'\t' {
                            return Err(code("HPE_STRICT"));
                        }
                    }
                    self.state = if size == 0 { State::Trailers } else { State::Chunk(size) };
                }
                State::Chunk(left) => {
                    let (size, enough) = self.take(left);
                    if enough {
                        return Ok(Done::Yes);
                    }
                    if size < left {
                        self.state = State::Chunk(left - size);
                        return Ok(Done::Not);
                    }
                    self.state = State::ChunkEnd;
                }
                State::ChunkEnd => match &self.data[self.at..] {
                    [b'\r', b'\n', ..] => {
                        self.at += 2;
                        self.state = State::Size;
                    }
                    [] | [b'\r'] => return Ok(Done::Not),
                    _ => return Err(code("HPE_STRICT")),
                },
            }
        }
    }
    /// The server closed the connection. A part of a body is an answer too.
    fn end(&mut self) -> Result<Done> {
        if matches!(self.state, State::Start | State::Headers) { Err(Error::new("socket hang up").code("ECONNRESET")) } else { Ok(Done::Yes) }
    }
}
pub async fn connects(ip: &str, port: u16) -> bool {
    let Ok(ip) = ip.parse::<IpAddr>() else { return false };
    matches!(timeout(Duration::from_millis(2500), TcpStream::connect(SocketAddr::new(ip, port))).await, Ok(Ok(_)))
}

// ---------- certificates ----------
/// Accepts every certificate, because a certificate that is not trusted must be read too. `judge` says what is wrong with it.
#[derive(Debug)]
struct Everyone(Arc<rustls::crypto::CryptoProvider>);
impl Everyone {
    fn signed(&self, message: &[u8], certificate: &CertificateDer<'_>, signed: &DigitallySignedStruct) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        let (_, certificate) = X509Certificate::from_der(certificate).map_err(|_| CertificateError::BadEncoding)?;
        // ring cannot check these. `judge` never calls a short RSA key right.
        if [SignatureScheme::ECDSA_NISTP521_SHA512, SignatureScheme::ED448].contains(&signed.scheme) || weak_key(&certificate) {
            return Ok(HandshakeSignatureValid::assertion());
        }
        let known = self.0.signature_verification_algorithms.mapping.iter().find(|(scheme, _)| *scheme == signed.scheme).map(|(_, all)| *all).unwrap_or_default();
        if known.iter().any(|one| one.verify_signature(&certificate.public_key().subject_public_key.data, message, signed.signature()).is_ok()) { Ok(HandshakeSignatureValid::assertion()) } else { Err(CertificateError::BadSignature.into()) }
    }
}
impl ServerCertVerifier for Everyone {
    fn verify_server_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, message: &[u8], certificate: &CertificateDer<'_>, signed: &DigitallySignedStruct) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.signed(message, certificate, signed)
    }
    fn verify_tls13_signature(&self, message: &[u8], certificate: &CertificateDer<'_>, signed: &DigitallySignedStruct) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.signed(message, certificate, signed)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        [self.0.signature_verification_algorithms.supported_schemes(), vec![SignatureScheme::ECDSA_NISTP521_SHA512, SignatureScheme::ED448]].concat()
    }
}
#[allow(deprecated)]
static TLS: LazyLock<Arc<rustls::ClientConfig>> = LazyLock::new(|| {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider.clone()).with_safe_default_protocol_versions().expect("ring has TLS 1.2 and 1.3");
    let mut config = config.dangerous().with_custom_certificate_verifier(Arc::new(Everyone(provider))).with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    Arc::new(config)
});
/// Apple systems have a verifier of their own, and it names the problems in another order.
const APPLE: bool = cfg!(target_vendor = "apple");
/// The certificates that this computer trusts, and those of NODE_EXTRA_CA_CERTS.
#[allow(deprecated)]
fn trust() -> Option<&'static dyn ServerCertVerifier> {
    static TRUST: OnceLock<Option<rustls_platform_verifier::Verifier>> = OnceLock::new();
    let made = TRUST.get_or_init(|| {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let extra: Vec<CertificateDer<'static>> = std::env::var_os("NODE_EXTRA_CA_CERTS").and_then(|file| CertificateDer::pem_file_iter(file).ok()).map(|all| all.flatten().collect()).unwrap_or_default();
        if extra.is_empty() { rustls_platform_verifier::Verifier::new(provider).ok() } else { rustls_platform_verifier::Verifier::new_with_extra_roots(extra, provider).ok() }
    });
    made.as_ref().map(|made| made as &dyn ServerCertVerifier)
}
struct Judged {
    /// The reason as Node names it. None when the certificate is right.
    error: Option<&'static str>,
    expires_at: Option<f64>,
    issuer: Vec<String>,
}
fn weak_key(certificate: &X509Certificate) -> bool {
    use x509_parser::public_key::PublicKey;
    match certificate.public_key().parsed() {
        Ok(PublicKey::RSA(key)) => key.modulus.iter().skip_while(|byte| **byte == 0).count() < 256,
        Ok(PublicKey::EC(key)) => (1..224).contains(&key.key_size()),
        _ => false,
    }
}
fn weak_signature(certificate: &X509Certificate) -> bool {
    // MD2, MD5 and SHA-1 with RSA, SHA-1 with ECDSA and with DSA.
    ["1.2.840.113549.1.1.2", "1.2.840.113549.1.1.4", "1.2.840.113549.1.1.5", "1.2.840.10045.4.1", "1.2.840.10040.4.3"].contains(&certificate.signature_algorithm.algorithm.to_id_string().as_str())
}
fn is_authority(certificate: &X509Certificate) -> bool {
    let usage = certificate.key_usage().ok().flatten();
    if usage.as_ref().is_some_and(|usage| !usage.value.key_cert_sign()) {
        return false;
    }
    match certificate.basic_constraints().ok().flatten() {
        Some(limits) => limits.value.ca,
        None => usage.is_some() || certificate.version().0 == 0 && certificate.subject().as_raw() == certificate.issuer().as_raw(),
    }
}
/// Whether the certificate may stand for a server, or for an authority of servers.
fn fits_servers(certificate: &X509Certificate, authority: bool) -> bool {
    let named = certificate.extended_key_usage().ok().flatten().is_none_or(|usage| usage.value.server_auth || usage.value.other.iter().any(|id| ["1.3.6.1.4.1.311.10.3.3", "2.16.840.1.113730.4.1"].contains(&id.to_id_string().as_str())));
    let used = certificate.key_usage().ok().flatten().is_none_or(|usage| usage.value.digital_signature() || usage.value.key_encipherment() || usage.value.key_agreement());
    named && if authority { is_authority(certificate) } else { used }
}
fn issued(child: &X509Certificate, parent: &X509Certificate) -> bool {
    let told = child.extensions().iter().find_map(|one| match one.parsed_extension() {
        ParsedExtension::AuthorityKeyIdentifier(id) => id.key_identifier.as_ref().map(|id| id.0),
        _ => None,
    });
    let own = parent.extensions().iter().find_map(|one| match one.parsed_extension() {
        ParsedExtension::SubjectKeyIdentifier(id) => Some(id.0),
        _ => None,
    });
    child.issuer().as_raw() == parent.subject().as_raw() && (told.is_none() || own.is_none() || told == own)
}
/// None when this library does not know the kind of signature.
#[allow(deprecated)]
fn signature_fits(child: &X509Certificate, parent: &X509Certificate) -> Option<bool> {
    let (kind, key) = (child.signature_algorithm.algorithm.as_bytes(), parent.public_key());
    let all: Vec<_> = rustls::crypto::ring::default_provider().signature_verification_algorithms.all.iter().filter(|one| one.signature_alg_id().as_ref().get(2..2 + kind.len()) == Some(kind)).collect();
    (!all.is_empty()).then(|| all.iter().any(|one| one.verify_signature(&key.subject_public_key.data, child.tbs_certificate.as_ref(), &child.signature_value.data).is_ok()))
}
fn seconds(certificate: &X509Certificate) -> (f64, f64) {
    let valid = certificate.validity();
    (valid.not_before.timestamp() as f64, valid.not_after.timestamp() as f64)
}
fn wrong_time(certificate: &X509Certificate, now: f64) -> Option<&'static str> {
    let (from, to) = seconds(certificate);
    if from > now { Some("CERT_NOT_YET_VALID") } else { (to <= now).then_some("CERT_HAS_EXPIRED") }
}
/// Whether an authority that this computer trusts stands right above this path. The name of the host and the times are not a part of the question.
fn is_trusted(path: &[&X509Certificate], host: &str, now: f64) -> bool {
    let Some((leaf, rest)) = path.split_first() else { return false };
    // A moment when all of these were valid, so an old certificate is still told apart from a strange one.
    let from = path.iter().map(|one| seconds(one).0).fold(f64::MIN, f64::max);
    let to = path.iter().map(|one| seconds(one).1).fold(f64::MAX, f64::min);
    let at = if APPLE { now } else if now <= from { from + 1.0 } else if now >= to { to - 1.0 } else { now };
    let own = leaf.subject_alternative_name().ok().flatten().and_then(|all| {
        all.value.general_names.iter().find_map(|one| match one {
            GeneralName::DNSName(name) => ServerName::try_from(name.replace('*', "a")).ok(),
            _ => None,
        })
    });
    let Some(name) = own.or_else(|| ServerName::try_from(host.to_string()).ok()) else { return false };
    let rest: Vec<CertificateDer> = rest.iter().map(|one| CertificateDer::from(one.as_raw())).collect();
    let answer = trust().map(|trust| trust.verify_server_cert(&CertificateDer::from(leaf.as_raw()), &rest, &name, &[], UnixTime::since_unix_epoch(Duration::from_secs(at.max(0.0) as u64))));
    match answer {
        Some(Ok(_)) => true,
        Some(Err(rustls::Error::InvalidCertificate(error))) => match error {
            // The verifier says this only after it found the authority. Node does not ask whether a certificate was taken back.
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => true,
            CertificateError::Revoked => APPLE,
            // Here a bad time and a wrong purpose come after the authority too. -67818 is "expired" and -67819 is "not valid yet".
            CertificateError::Other(cause) if APPLE => ["-67818", "-67819", "EkuError"].iter().any(|known| format!("{cause:?}").contains(known)),
            // These were never valid together. Then the time is the likely problem and not the authority.
            CertificateError::Expired | CertificateError::ExpiredContext { .. } | CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => from >= to,
            _ => false,
        },
        _ => false,
    }
}
/// The checks of OpenSSL in its order, because Node tells the last thing that is wrong.
fn judge(chain: &[CertificateDer<'static>], host: &str, now: f64) -> Judged {
    let all: Vec<X509Certificate> = chain.iter().map_while(|one| X509Certificate::from_der(one).ok().map(|(_, parsed)| parsed)).collect();
    let Some(leaf) = all.first() else { return Judged { error: Some("UNSPECIFIED"), expires_at: None, issuer: Vec::new() } };
    let now = (now / 1000.0).floor();
    // The way up from the certificate of the server, with what the server sent.
    let mut path = vec![leaf];
    let own = |one: &X509Certificate| issued(one, one);
    while let Some(top) = path.last().copied().filter(|top| !own(top)) {
        let above: Vec<&X509Certificate> = all.iter().filter(|one| issued(top, one) && !path.iter().any(|used| std::ptr::eq(*used, *one))).collect();
        match above.iter().find(|one| wrong_time(one, now).is_none()).or_else(|| above.iter().max_by(|a, b| seconds(a).1.total_cmp(&seconds(b).1))) {
            Some(next) => path.push(next),
            None => break,
        }
    }
    // The first authority that this computer trusts ends the way. What the server sent above it does not count.
    let end = (1..=path.len()).find(|end| is_trusted(&path[..*end], host, now));
    if let Some(end) = end.filter(|end| path.get(*end).is_some_and(|next| !own(next))) {
        path.truncate(end);
    }
    let (alone, closed, trusted) = (path.len() == 1, path.last().is_some_and(|top| own(top)), end.is_some());
    let mut error = match (trusted, closed, alone) {
        (true, ..) => None,
        (_, true, true) => Some("DEPTH_ZERO_SELF_SIGNED_CERT"),
        (_, true, false) => Some("SELF_SIGNED_CERT_IN_CHAIN"),
        (_, false, true) => Some("UNABLE_TO_VERIFY_LEAF_SIGNATURE"),
        (_, false, false) => Some("UNABLE_TO_GET_ISSUER_CERT_LOCALLY"),
    };
    let mut below = 0;
    for (depth, one) in path.iter().enumerate() {
        if one.extensions().iter().any(|part| part.critical && matches!(part.parsed_extension(), ParsedExtension::UnsupportedExtension { .. })) {
            error = Some("UNSPECIFIED");
        }
        if depth > 0 && !is_authority(one) {
            error = Some("INVALID_CA");
        }
        if !fits_servers(one, depth > 0) {
            error = Some("INVALID_PURPOSE");
        }
        if depth > 0 {
            if one.basic_constraints().ok().flatten().and_then(|limits| limits.value.path_len_constraint).is_some_and(|most| below > most) {
                error = Some("PATH_LENGTH_EXCEEDED");
            }
            below += u32::from(one.subject().as_raw() != one.issuer().as_raw());
        }
    }
    if path.iter().enumerate().any(|(depth, one)| weak_key(one) || (trusted || depth + 1 < path.len()) && weak_signature(one) && !own(one)) {
        error = Some("UNSPECIFIED");
    }
    // The times, from the top down. The last certificate of an incomplete chain is not looked at, except when it is alone.
    if !trusted && !closed && alone {
        error = Some("UNABLE_TO_VERIFY_LEAF_SIGNATURE");
    }
    for depth in (0..path.len()).rev() {
        if depth + 1 == path.len() && !trusted && !closed && !alone {
            continue;
        }
        if path.get(depth + 1).is_some_and(|above| signature_fits(path[depth], above) == Some(false)) {
            error = Some("CERT_SIGNATURE_FAILURE");
        }
        error = wrong_time(path[depth], now).or(error);
    }
    if error.is_none() && !names_host(leaf, host) {
        error = Some("ERR_TLS_CERT_ALTNAME_INVALID");
    }
    let read = |all: Vec<&AttributeTypeAndValue>| all.into_iter().map(written).collect::<Vec<_>>();
    let wrote = |all: &Vec<String>| !matches!(all.as_slice(), []) && all != &[""];
    let issuer = [read(leaf.issuer().iter_organization().collect()), read(leaf.issuer().iter_common_name().collect())].into_iter().find(wrote).unwrap_or_default();
    Judged { error, expires_at: Some(seconds(leaf).1 * 1000.0), issuer }
}
/// The text of a part of a name.
fn written(part: &AttributeTypeAndValue) -> String {
    use x509_parser::der_parser::asn1_rs::Tag;
    let bytes = part.as_slice();
    match part.attr_value().tag() {
        Tag::Utf8String => String::from_utf8_lossy(bytes).into(),
        Tag::BmpString => String::from_utf16_lossy(&bytes.chunks_exact(2).map(|two| u16::from_be_bytes([two[0], two[1]])).collect::<Vec<_>>()),
        Tag::UniversalString => bytes.chunks_exact(4).filter_map(|four| char::from_u32(u32::from_be_bytes([four[0], four[1], four[2], four[3]]))).collect(),
        _ => latin1(bytes),
    }
}
/// `tls.checkServerIdentity(host, certificate)`
fn names_host(certificate: &X509Certificate, host: &str) -> bool {
    let names = certificate.subject_alternative_name().ok().flatten().map(|all| all.value.general_names.clone()).unwrap_or_default();
    if let Ok(ip) = host.parse::<IpAddr>() {
        return names.iter().any(|one| match (one, ip) {
            (GeneralName::IPAddress(bytes), IpAddr::V4(ip)) => *bytes == ip.octets(),
            (GeneralName::IPAddress(bytes), IpAddr::V6(ip)) => *bytes == ip.octets(),
            _ => false,
        });
    }
    let dns: Vec<&str> = names.iter().filter_map(|one| if let GeneralName::DNSName(name) = one { Some(*name) } else { None }).collect();
    // The common name counts only when there is no other name.
    if dns.is_empty() { certificate.subject().iter_common_name().any(|name| name_fits(&written(name), host)) } else { dns.iter().any(|name| name_fits(name, host)) }
}
pub(super) fn name_fits(pattern: &str, host: &str) -> bool {
    let split = |name: &str| name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase().split('.').map(str::to_string).collect::<Vec<_>>();
    let (parts, host) = (split(pattern), split(host));
    if pattern.is_empty() || parts.len() != host.len() || parts.iter().any(|part| part.is_empty() || part.chars().any(|c| !('\u{21}'..='\u{7f}').contains(&c))) || parts[1..] != host[1..] {
        return false;
    }
    if !parts[0].contains('*') || parts[0].contains("xn--") {
        return parts[0] == host[0];
    }
    let around: Vec<&str> = parts[0].split('*').collect();
    // Two stars are always wrong, and so is *.com.
    around.len() == 2 && parts.len() > 2 && around[0].len() + around[1].len() <= host[0].len() && host[0].starts_with(around[0]) && host[0].ends_with(around[1])
}

// ---------- the network ----------
/// Everything that a check asks from the network. It can be replaced for a check without a network.
pub(super) trait Tools {
    /// `kind`: A, AAAA, CNAME, MX, TXT or NS. The answers have the shapes of node:dns.
    fn resolve(&self, kind: &'static str, name: String) -> LocalBoxFuture<'static, Result<V>>;
    fn get(&self, host: String, path: String, options: Get) -> LocalBoxFuture<'static, Result<V>>;
    fn connects(&self, ip: String, port: u16) -> LocalBoxFuture<'static, bool>;
    fn quantum(&self, ip: String, host: String) -> LocalBoxFuture<'static, V>;
    fn exchanges(&self, ip: String) -> LocalBoxFuture<'static, V>;
}
/// The name servers of this computer. Every check asks them again, as the resolver of Node does: three seconds, two tries, and the first
/// answer counts, also when it is a refusal.
pub(super) struct Resolver {
    servers: Vec<SocketAddr>,
    /// The server that answered last. A dead one costs its three seconds only once.
    good: Cell<usize>,
}
impl Resolver {
    pub(super) fn new(servers: Vec<SocketAddr>) -> Resolver {
        Resolver { servers: if servers.is_empty() { vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 53))] } else { servers }, good: Cell::new(0) }
    }
    fn of_system() -> Resolver {
        let mut servers: Vec<SocketAddr> = Vec::new();
        for server in read_system_conf().map(|(config, _)| config.name_servers).unwrap_or_default() {
            let to = SocketAddr::new(server.ip, server.connections.first().map_or(53, |one| one.port));
            if !servers.contains(&to) {
                servers.push(to);
            }
        }
        Resolver::new(servers)
    }
    async fn answer(&self, name: Name, kind: RecordType) -> std::result::Result<Message, &'static str> {
        let mut query = Message::query();
        query.metadata.recursion_desired = true;
        query.add_query(Query::query(name, kind));
        let bytes = query.to_vec().map_err(|_| "EBADNAME")?;
        let mut failed = "ETIMEOUT";
        for turn in 0..self.servers.len() * 2 {
            let at = (self.good.get() + turn) % self.servers.len();
            match timeout(Duration::from_secs(3), ask(self.servers[at], &bytes, &query)).await {
                Ok(Ok(answer)) => {
                    self.good.set(at);
                    return Ok(answer);
                }
                Ok(Err(_)) => failed = "ECONNREFUSED",
                Err(_) => failed = "ETIMEOUT",
            }
        }
        Err(failed)
    }
    async fn resolve(&self, kind: &'static str, name: &str) -> Result<V> {
        let (wanted, label) = match kind {
            "A" => (RecordType::A, "A"),
            "AAAA" => (RecordType::AAAA, "Aaaa"),
            "CNAME" => (RecordType::CNAME, "Cname"),
            "MX" => (RecordType::MX, "Mx"),
            "NS" => (RecordType::NS, "Ns"),
            _ => (RecordType::TXT, "Txt"),
        };
        let failed = |code: &str| Error::new(format!("query{label} {code} {name}")).code(code);
        let full = Name::from_ascii(format!("{name}.")).map_err(|_| failed("EBADNAME"))?;
        let answer = self.answer(full, wanted).await.map_err(failed)?;
        match answer.metadata.response_code {
            ResponseCode::NoError if !answer.answers.is_empty() => {}
            ResponseCode::NXDomain => return Err(failed("ENOTFOUND")),
            ResponseCode::ServFail => return Err(failed("ESERVFAIL")),
            ResponseCode::Refused => return Err(failed("EREFUSED")),
            ResponseCode::NotImp => return Err(failed("ENOTIMP")),
            ResponseCode::FormErr => return Err(failed("EFORMERR")),
            _ => return Err(failed("ENODATA")),
        }
        let mut rows: Vec<V> = answer
            .answers
            .iter()
            .filter_map(|record| match (&record.data, wanted) {
                (RData::A(ip), RecordType::A) => Some(v(ip.0.to_string())),
                (RData::AAAA(ip), RecordType::AAAA) => Some(v(plain_address(ip.0))),
                (RData::CNAME(name), RecordType::CNAME) => Some(v(plain_name(&name.0))),
                (RData::NS(name), RecordType::NS) => Some(v(plain_name(&name.0))),
                (RData::MX(mail), RecordType::MX) => Some(obj! { "exchange": plain_name(&mail.exchange), "priority": mail.preference }),
                (RData::TXT(words), RecordType::TXT) => Some(words.txt_data.iter().map(|part| latin1(part)).collect()),
                _ => None,
            })
            .collect();
        let has = |kind: RecordType| answer.answers.iter().any(|record| record.record_type() == kind);
        match wanted {
            // An alias has one target. A server that answers with an address instead gives the name itself, as on Node.
            RecordType::CNAME if rows.is_empty() && has(RecordType::A) => rows.push(v(name)),
            RecordType::CNAME => rows.truncate(1),
            _ => {}
        }
        // Only an alias, and nothing at its end: an empty list and not an error.
        let empty = match wanted {
            RecordType::A | RecordType::AAAA => has(RecordType::CNAME),
            _ => matches!(wanted, RecordType::MX | RecordType::TXT),
        };
        if rows.is_empty() && !empty { Err(failed("ENODATA")) } else { Ok(V::from_list(rows)) }
    }
}
/// One question to one server. A long answer comes over TCP.
async fn ask(server: SocketAddr, bytes: &[u8], query: &Message) -> std::io::Result<Message> {
    let fits = |answer: &Message| answer.metadata.id == query.metadata.id && answer.metadata.message_type == MessageType::Response && answer.queries == query.queries;
    let socket = UdpSocket::bind(if server.is_ipv4() { SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)) } else { SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)) }).await?;
    socket.connect(server).await?;
    socket.send(bytes).await?;
    let mut buffer = vec![0; 65535];
    loop {
        let size = socket.recv(&mut buffer).await?;
        match Message::from_vec(&buffer[..size]) {
            Ok(answer) if fits(&answer) && answer.metadata.truncation => break,
            Ok(answer) if fits(&answer) => return Ok(answer),
            _ => {}
        }
    }
    let mut stream = TcpStream::connect(server).await?;
    stream.write_all(&[&(bytes.len() as u16).to_be_bytes(), bytes].concat()).await?;
    let size = usize::from(stream.read_u16().await?);
    stream.read_exact(&mut buffer[..size]).await?;
    Message::from_vec(&buffer[..size]).ok().filter(fits).ok_or_else(|| std::io::ErrorKind::InvalidData.into())
}
/// A name as c-ares writes it: no dot at the end, and a backslash before signs that mean something in a zone file.
fn plain_name(name: &Name) -> String {
    let label = |bytes: &[u8]| {
        bytes
            .iter()
            .map(|byte| match byte {
                b'"' | b'.' | b';' | b'\\' | b'(' | b')' | b'@' | b'$' => format!("\\{}", char::from(*byte)),
                0x20..=0x7e => char::from(*byte).to_string(),
                _ => format!("\\{byte:03}"),
            })
            .collect::<String>()
    };
    name.iter().map(label).collect::<Vec<_>>().join(".")
}
/// An address with an old IPv4 address in it keeps the dots.
fn plain_address(ip: Ipv6Addr) -> String {
    match ip.segments() {
        [0, 0, 0, 0, 0, 0, high, _] if high != 0 => format!("::{}", Ipv4Addr::from_bits(ip.to_bits() as u32)),
        _ => ip.to_string(),
    }
}
#[derive(Default)]
pub(super) struct Network {
    pub(super) resolver: OnceCell<Rc<Resolver>>,
}
impl Tools for Network {
    fn resolve(&self, kind: &'static str, name: String) -> LocalBoxFuture<'static, Result<V>> {
        let resolver = self.resolver.get_or_init(|| Rc::new(Resolver::of_system())).clone();
        async move { resolver.resolve(kind, &name).await }.boxed_local()
    }
    fn get(&self, host: String, path: String, options: Get) -> LocalBoxFuture<'static, Result<V>> {
        async move { get(&host, &path, options).await }.boxed_local()
    }
    fn connects(&self, ip: String, port: u16) -> LocalBoxFuture<'static, bool> {
        async move { connects(&ip, port).await }.boxed_local()
    }
    fn quantum(&self, ip: String, host: String) -> LocalBoxFuture<'static, V> {
        async move { tls_quantum(&ip, &host, 443).await }.boxed_local()
    }
    fn exchanges(&self, ip: String) -> LocalBoxFuture<'static, V> {
        async move { ssh_exchanges(&ip, 22).await }.boxed_local()
    }
}

// ---------- findings of one check ----------
struct Findings(V);
impl Findings {
    #[allow(clippy::too_many_arguments)]
    fn add(&self, rule: &str, key: &str, severity: &str, title: String, detail: impl Into<V>, fix: impl Into<V>) -> V {
        let finding = obj! { "rule": rule, "key": key, "severity": severity, "title": title, "detail": detail, "fix": fix };
        self.0.push(&finding);
        finding
    }
}
/// The web server of one host at one address.
struct Web {
    tools: Rc<dyn Tools>,
    name: String,
    ip: String,
    secure: Cell<bool>,
    port: Cell<u16>,
}
impl Web {
    /// null when there is no answer.
    async fn page(&self, path: &str, options: Get) -> V {
        self.tools.get(self.name.clone(), path.into(), Get { ip: self.ip.clone(), secure: self.secure.get(), port: self.port.get(), ..options }).await.unwrap_or(V::Null)
    }
    async fn small(&self, path: &str) -> V {
        self.page(path, Get { limit: 65536, ..Get::default() }).await
    }
}

/// What the internet sees of the domains of this workspace. The checks touch only domains that the user verified.
pub struct Surface {
    service: Weak<SecurityService>,
    store: Rc<SecurityStore>,
    pub(super) tools: Rc<dyn Tools>,
    /// The id of a domain → its progress now.
    running: V,
    /// The address of a monitor → the host name in it. null when it has none.
    host_names: RefCell<HashMap<String, V>>,
}
impl Surface {
    pub fn new(service: &Weak<SecurityService>, store: Rc<SecurityStore>) -> Result<Surface> {
        Ok(Surface { service: service.clone(), store, tools: Rc::new(Network::default()), running: V::obj(), host_names: RefCell::default() })
    }
    fn s(&self) -> Rc<SecurityService> {
        self.service.upgrade().expect("the security service is there")
    }
    pub async fn get(&self, host: &str, path: &str, options: Get) -> Result<V> {
        self.tools.get(host.into(), path.into(), options).await
    }
    pub async fn connects(&self, ip: &str, port: u16) -> bool {
        self.tools.connects(ip.into(), port).await
    }
    pub async fn exchanges(&self, ip: &str) -> V {
        self.tools.exchanges(ip.into()).await
    }
    async fn resolve(&self, kind: &'static str, name: &str) -> Result<V> {
        self.tools.resolve(kind, name.into()).await
    }
    /// The answers, or an empty list.
    async fn records(&self, kind: &'static str, name: &str) -> V {
        self.resolve(kind, name).await.unwrap_or_else(|_| V::arr())
    }
    pub fn domains(&self) -> V {
        self.store.main.get("domains")
    }
    pub fn hosts(&self) -> V {
        V::from_list(self.store.hosts.all())
    }
    fn domain(&self, id: &V) -> Result<V> {
        let domain = self.domains().get(&id.text());
        need!(domain.truthy(), "Domain not found.", 404);
        Ok(domain)
    }
    pub fn host(&self, name: &V) -> Result<V> {
        let host = self.store.hosts.get(&v(name.text()));
        need!(host.truthy(), "Host not found.", 404);
        Ok(host)
    }
    fn of(&self, domain: &V) -> Vec<V> {
        self.store.hosts.all().into_iter().filter(|host| host.get("domain_id") == domain.get("id")).collect()
    }
    /// The host name that a monitor checks.
    fn host_name_of(&self, site: &V) -> V {
        let address = site.get("url").or_else(|| v(format!("https://{}", site.get("host").text()))).text();
        let mut known = self.host_names.borrow_mut();
        if known.len() > 5000 {
            known.clear();
        }
        known.entry(address).or_insert_with_key(|address| url::Url::parse(address).map_or(V::Null, |url| v(url.host_str().unwrap_or("")))).clone()
    }

    fn summary(&self, domain: &V) -> V {
        let (s, hosts) = (self.s(), self.of(domain).into_iter().filter(|host| host.get("ignored").falsy()).collect::<Vec<_>>());
        let open: usize = hosts.iter().map(|host| s.assets.all(&v(Assets::reference("host", &host.get("name").text()))).list().iter().filter(|finding| finding.get("state") == "open" && severity_rank(&finding.get("severity")) <= 2.0).count()).sum();
        let (id, name, verified) = (domain.get("id"), domain.get("name"), domain.get("verified"));
        obj! {
            "id": &id, "name": &name, "verified": &verified, "verify": if verified.truthy() { V::Null } else { obj! { "record": format!("_cstate.{name}"), "value": domain.get("proof") } }, "active": domain.get("active"), "last_scan_at": domain.get("last_scan_at"),
            "scanning": self.running.get(&id.text()).or(false), "hosts": hosts.len() as f64, "open": open as f64, "error": domain.get("error").or(V::Null)
        }
    }
    pub fn host_summary(&self, host: &V) -> V {
        self.host_row(host, &self.store.servers.all(), &self.monitor_names())
    }
    /// The host name of each monitor, and its id.
    fn monitor_names(&self) -> Vec<(V, V)> {
        self.s().runtime.monitors().list().iter().map(|monitor| (self.host_name_of(&monitor.get("site")), monitor.get("id"))).collect()
    }
    fn host_row(&self, host: &V, servers: &[V], monitors: &[(V, V)]) -> V {
        let (name, addresses) = (host.get("name"), host.get("addresses"));
        let server = servers.iter().find(|entry| entry.get("address").truthy() && addresses.includes(entry.get("address"))).map_or(V::Null, |entry| entry.get("id").or(V::Null));
        let monitor = monitors.iter().find(|(known, _)| *known == name).map_or(V::Null, |(_, id)| id.or(V::Null));
        obj! {
            ..host.without(&["hash", "checked_at"]), "new": js::now() - date::time_of(&host.get("first_seen")) < 7.0 * DAY && host.get("first_seen") != self.domains().by(&host.get("domain_id")).get("first_scan_at"),
            "server_id": server, "monitor_id": monitor, "counts": self.s().assets.counts(&v(Assets::reference("host", &name.text()))), "checked_at": host.get("checked_at").or(V::Null)
        }
    }
    pub fn list(&self) -> V {
        obj! { "domains": self.domains().values().iter().map(|domain| self.summary(domain)).collect::<V>() }
    }
    /// Keys: `{ domain, state, q }`
    pub fn list_hosts(&self, input: &V) -> V {
        let (domain, state, q, servers, monitors) = (input.get("domain"), input.get("state"), input.get("q"), self.store.servers.all(), self.monitor_names());
        let wanted = q.text().to_lowercase();
        let fits = |host: &V| {
            (domain.falsy() || host.get("domain_id") == domain)
                && (state.falsy() || host.get("state") == state)
                && (q.falsy() || format!("{} {} {}", host.get("name").text(), host.get("product").text_or_empty(), host.dig("http.title").text_or_empty()).to_lowercase().contains(&wanted))
        };
        let mut rows: Vec<(f64, V)> = self.store.hosts.all().iter().filter(|host| fits(host)).map(|host| self.host_row(host, &servers, &monitors)).map(|row| {
            let count = |severity: &str| row.dig("counts").get(severity).num();
            (count("critical") * 1000.0 + count("high") * 100.0 + count("medium") * 10.0 + count("low"), row)
        }).collect();
        let flag = |row: &V, key: &str| row.get(key).truthy();
        rows.sort_by(|(a_weight, a), (b_weight, b)| flag(a, "ignored").cmp(&flag(b, "ignored")).then(b_weight.total_cmp(a_weight)).then(flag(b, "new").cmp(&flag(a, "new"))).then_with(|| text::locale_compare(a.get("name").s(), b.get("name").s())));
        obj! { "hosts": rows.into_iter().map(|(_, row)| row).collect::<V>() }
    }

    pub async fn create(&self, input: &V, principal: &V) -> Result<V> {
        let s = self.s();
        s.assert_writable()?;
        let name = text::trim(&input.get("name").text_or_empty()).to_lowercase();
        let name = re!(r"\/.*$").swap(re!(r"^https?:\/\/").swap(name, ""), "");
        let name = name.strip_suffix('.').unwrap_or(&name).to_string();
        need!(is_host(&name), "Give a domain name such as example.com.");
        need!(input.get("confirm_rights") == true, "Confirm that this domain is yours, or that its owner lets you check it.");
        let (id, domains) = (name.replace('.', "-"), self.domains());
        need!(domains.get(&id).falsy(), "That domain is added already.", 409);
        need!(domains.len() < 100, "There are 100 domains already.");
        // On a hosted MonitorBot a TXT record proves the right to send requests. On your own server you are the one who sends them.
        let (hosted, proof) = (s.plan.get().truthy(), format!("cstate-{}", &crypto::sha256_hex([&s.key.0[..], name.as_bytes()].concat())[..32]));
        domains.set(&id, obj! { "id": &*id, "name": &*name, "verified": !hosted, "proof": proof, "active": true, "added_at": now_iso(), "last_scan_at": V::Null, "first_scan_at": V::Null, "last_names_at": 0 });
        s.log("domain added", &v(&*name), principal, &V::Undefined);
        self.store.save()?;
        if hosted {
            let _ = self.verify(&v(&*id), principal).await;
        } else {
            self.scan(&v(&*id))?;
        }
        let domain = self.domains().get(&id);
        if domain.is_undefined() {
            throw!("Cannot read properties of undefined (reading 'id')");
        }
        Ok(self.summary(&domain))
    }
    pub async fn verify(&self, id: &V, principal: &V) -> Result<V> {
        let domain = self.domain(id)?;
        if domain.get("verified").truthy() {
            return Ok(self.summary(&domain));
        }
        let (name, proof) = (domain.get("name"), domain.get("proof"));
        let rows = self.records("TXT", &format!("_cstate.{name}")).await;
        need!(rows.some(|row| proof == row.join("")), format!("No TXT record _cstate.{name} with this value yet. DNS can take a few minutes."), 409, "domain_not_verified");
        domain.set("verified", true);
        self.s().log("domain verified", &name, principal, &V::Undefined);
        self.store.save()?;
        self.scan(id)?;
        Ok(self.summary(&domain))
    }
    pub fn update(&self, id: &V, input: &V, principal: &V) -> Result<V> {
        let domain = self.domain(id)?;
        if input.has("active") {
            need!(input.get("active").is_bool(), "active must be true or false.");
            domain.set("active", input.get("active"));
        }
        self.s().log("domain changed", &domain.get("name"), principal, &V::Undefined);
        self.store.save()?;
        Ok(self.summary(&domain))
    }
    pub fn remove(&self, id: &V, principal: &V) -> Result<V> {
        let (domain, s) = (self.domain(id)?, self.s());
        for host in self.of(&domain) {
            let name = host.get("name").text();
            self.store.hosts.delete(&name)?;
            s.assets.drop(&v(Assets::reference("host", &name)))?;
        }
        self.domains().delete(&id.text());
        s.log("domain removed", &domain.get("name"), principal, &V::Undefined);
        self.store.save()?;
        Ok(obj! { "deleted": true })
    }
    pub fn update_host(&self, name: &V, input: &V, principal: &V) -> Result<V> {
        let (host, s) = (self.host(name)?, self.s());
        // Every field first: a refused change must change nothing.
        let (public, ignored, note) = (input.get("public"), input.get("ignored"), input.get("note"));
        need!(!input.has("public") || public.is_bool() || public.is_null(), "public must be true, false or null.");
        need!(!input.has("ignored") || ignored.is_bool(), "ignored must be true or false.");
        need!(!input.has("note") || note.is_str() && note.len() <= 500, "The note is up to 500 characters.");
        if input.has("public") {
            host.set("public", &public);
            if public.truthy() {
                for finding in s.assets.all(&v(Assets::reference("host", &name.text()))).list() {
                    if finding.get("rule") == "admin" && finding.get("state") == "open" {
                        finding.set("state", "dismissed");
                        finding.set("state_reason", "Meant to be public");
                        finding.set("state_by", s.who(principal));
                        finding.get("events").push(obj! { "at": now_iso(), "kind": "dismissed", "by": s.who(principal), "note": "Meant to be public" });
                    }
                }
            }
        }
        if input.has("ignored") {
            host.set("ignored", ignored);
        }
        // "Still needed?" comes back after 90 days.
        if input.get("needed") == true {
            host.set("needed_at", now_iso());
        }
        if input.has("note") {
            host.set("note", note);
        }
        self.store.hosts.touch(&name.text());
        s.log("host changed", name, principal, &V::Undefined);
        self.store.save()?;
        Ok(self.host_summary(&host))
    }
    pub async fn monitor(&self, name: &V, principal: &V) -> Result<V> {
        let (host, s) = (self.host(name)?, self.s());
        need!(host.get("state") == "live" && host.get("http").truthy(), "This host has no web page to watch.", 409);
        if let Some(cap) = s.plan.cap("monitors") {
            need!((s.runtime.monitors().len() as f64) < cap, format!("Your plan includes {} monitors.", js::json::number(cap)), 409, "limit_monitors");
        }
        let id = format!("web-{}", re!("[^a-z0-9]+", "g").swap(name.text(), "-"));
        let id = text::cut(&id, 60).trim_end_matches('-').to_string();
        s.runtime.add_monitors(&arr![obj! { "id": &*id, "type": "http", "name": name, "url": format!("https://{name}/") }], &V::Undefined).await?;
        s.log("monitor added", name, principal, &V::Undefined);
        Ok(obj! { "host": self.host_summary(&host), "monitor_id": id })
    }

    // ---------- finding hosts ----------
    /// The names that are known without asking anybody.
    fn known_names(&self, domain: &V) -> Names {
        let found = Names { found: V::obj(), domain: domain.get("name").text() };
        found.add(&found.domain, "names");
        for host in self.of(domain) {
            for by in host.get("found_by").list() {
                found.add(&host.get("name").text(), by.s());
            }
        }
        for monitor in self.s().runtime.monitors().list() {
            if let Some(name) = self.host_name_of(&monitor.get("site")).as_str() {
                found.add(name, "monitor");
            }
        }
        found
    }
    async fn discover(&self, domain: &V, found: &Names, progress: &V) {
        async fn json(url: String) -> Result<V> {
            let response = fetch(&url, Init::get().header("Accept", "application/json").header("User-Agent", "cState-MonitorBot").timeout(45000.0)).await?;
            if !response.ok() {
                throw!("{} answered {}", url::Url::parse(&url).ok().and_then(|url| url.host_str().map(str::to_string)).unwrap_or_default(), response.status);
            }
            response.json().await
        }
        fn rows(answer: &V) -> Result<Vec<V>> {
            if answer.is_arr() { Ok(answer.list()) } else { Err(Error::named("TypeError", "rows is not a list")) }
        }
        let name = &found.domain;
        // Two independent readers of the same public logs. One is enough.
        let first = async {
            for row in rows(&json(format!("https://crt.sh/?q={}&output=json&exclude=expired", text::encode_component(&format!("%.{name}")))).await?)?.iter().take(20000) {
                if row.is_nullish() {
                    throw!("Cannot read properties of {row} (reading 'name_value')");
                }
                row.get("name_value").text().split('\n').for_each(|name| found.add(name, "certificates"));
            }
            Ok(())
        };
        let second = async {
            for row in rows(&json(format!("https://api.certspotter.com/v1/issuances?domain={}&include_subdomains=true&expand=dns_names", text::encode_component(name))).await?)? {
                if row.is_nullish() {
                    throw!("Cannot read properties of {row} (reading 'dns_names')");
                }
                rows(&row.get("dns_names").or_else(V::arr))?.iter().for_each(|name| found.add(&name.text(), "certificates"));
            }
            Ok(())
        };
        let (first, second) = tokio::join!(first, second);
        domain.set("error", if first.is_err() && second.is_err() { v("The certificate logs did not answer. Only known and common names were checked.") } else { V::Null });
        if domain.get("verified").falsy() {
            return;
        }
        progress.set("step", "Trying common names");
        let wild = &self.records("A", &format!("cstate-{}.{name}", short_hash(&domain.get("proof").text(), 12))).await;
        let list: Vec<String> = names().list().iter().map(|word| format!("{word}.{name}")).filter(|name| !found.found.has(name)).collect();
        stream::iter(list)
            .for_each_concurrent(20, |name| async move {
                let there = match self.resolve("A", &name).await {
                    Ok(addresses) => !(!wild.is_empty() && addresses.every(|address| wild.includes(address))),
                    Err(_) => self.resolve("CNAME", &name).await.is_ok(),
                };
                if there {
                    found.add(&name, "names");
                }
            })
            .await;
    }
    async fn mail(&self, domain: &V) -> Vec<V> {
        let name = domain.get("name").text();
        let guard = format!("_dmarc.{name}");
        let (mx, txt, ns, dmarc) = tokio::join!(self.records("MX", &name), self.records("TXT", &name), self.records("NS", &name), self.records("TXT", &guard));
        let spf = txt.list().iter().map(|row| row.join("")).find(|row| re!("^v=spf1", "i").test(row));
        let policy = dmarc.list().iter().map(|row| row.join("")).find(|row| re!("^v=DMARC1", "i").test(row));
        let out = Findings(V::arr());
        domain.set("records", obj! { "mx": mx.map(|row| row.get("exchange")), "spf": v(spf.clone()).or(V::Null), "ns": ns });
        match policy {
            None => {
                let fix = format!("Add a TXT record _dmarc.{name} with \"v=DMARC1; p=quarantine\". Start with p=none and a report address if you send mail from many places.");
                out.add("mail", "dmarc", if mx.is_empty() { "low" } else { "medium" }, format!("Anyone can send mail as {name}"), "There is no DMARC record.", fix);
            }
            Some(policy) if re!("p=none", "i").test(&policy) => {
                out.add("mail", "dmarc", "low", format!("DMARC for {name} only watches"), text::cut(&policy, 200), "Read the reports, then change p=none to p=quarantine.");
            }
            Some(_) => {}
        }
        if spf.is_none() && !mx.is_empty() {
            out.add("mail", "spf", "low", format!("{name} has no SPF record"), V::Null, "Add a TXT record that lists the services that send your mail.");
        }
        out.0.list()
    }

    // ---------- one host ----------
    /// The host and its findings. The host is null when the name is gone and was never known.
    async fn check(&self, domain: &V, name: &str, found_by: &V, known: &V, origins: &V) -> Result<(V, V)> {
        let (at, found) = (now_iso(), Findings(V::arr()));
        let findings = found.0.clone();
        let cname = self.records("CNAME", name).await.idx(0).text_or_empty().to_lowercase();
        let addresses = self.records("A", name).await;
        let addresses = addresses.concat(&self.records("AAAA", name).await);
        let host = if known.truthy() { known.spread() } else { obj! { "first_seen": &*at, "public": V::Null, "ignored": false, "note": "" } };
        host.assign(&obj! {
            "name": name, "domain_id": domain.get("id"), "found_by": found_by.spread(), "addresses": &addresses, "cname": v(&*cname).or(V::Null), "last_seen": &*at, "checked_at": &*at, "ports": arr![], "http": V::Null, "tls": V::Null, "product": V::Null, "sign_in": false,
            "behind": V::Null, "state": if !addresses.is_empty() { "quiet" } else if !cname.is_empty() { "dangling" } else { "gone" }
        });
        if host.get("state") == "gone" {
            return Ok((if known.truthy() { host } else { V::Null }, findings));
        }
        if host.get("state") == "dangling" {
            let missing = self.resolve("CNAME", &cname).await.is_err_and(|error| error.has_code("ENOTFOUND") || error.has_code("NXDOMAIN"));
            let free = claimable().test(&cname) && missing;
            let more = if free { " Anyone can register that name and then answer as your site, with a valid certificate." } else { "" };
            found.add("dangling", &cname, if free { "high" } else { "medium" }, format!("{name} points to a name that is gone"), format!("It is an alias for {cname}, which has no address.{more}"), format!("Remove the DNS record {name}, or point it to something you own."));
            return Ok((host, findings));
        }
        let Some(ip) = addresses.list().iter().map(V::text).find(|address| !is_private(address)) else {
            found.add("private", "address", "info", format!("{name} shows a private address"), addresses.join(", "), "Move internal names to an internal DNS server if the name tells too much.");
            return Ok((host, findings));
        };

        let web = Web { tools: self.tools.clone(), name: name.into(), ip: ip.clone(), secure: Cell::new(true), port: Cell::new(443) };
        let (mut first, mut broken) = (web.page("/", Get { trust: true, ..Get::default() }).await, V::Null);
        if first.falsy() {
            first = web.page("/", Get::default()).await;
            broken = first.dig("tls.error").or(V::Null);
        }
        if first.falsy() {
            web.secure.set(false);
            web.port.set(80);
            first = web.page("/", Get::default()).await;
            if first.truthy() && !first.dig("headers.location").text_or_empty().starts_with("https:") {
                found.add("tls", "none", "medium", format!("{name} has no HTTPS"), "Only plain HTTP answers.", "Get a certificate and send visitors to HTTPS.");
            }
        }
        let behind = if first.truthy() { edges().iter().find(|(_, test)| test(&first.get("headers"))).map(|(label, _)| *label) } else { None };
        host.set("behind", behind.map_or(V::Null, v));
        // The shared addresses of a CDN say nothing about your own server.
        let (labels, bad) = (ports(), bad_ports());
        let open = if behind.is_none() {
            let list: Vec<u16> = labels.keys().iter().filter_map(|port| port.parse().ok()).collect();
            let answers = js::rt::map_limit(list.iter().copied(), 15, |port| {
                let ip = &ip;
                async move { Ok(self.connects(ip, port).await) }
            })
            .await?;
            let open: Vec<u16> = list.into_iter().zip(answers).filter(|(_, answers)| *answers).map(|(port, _)| port).collect();
            if open.len() > 20 { Vec::new() } else { open }
        } else {
            vec![web.port.get()]
        };
        host.set("ports", open.iter().map(|port| v(f64::from(*port))).collect::<V>());
        for port in open.iter().map(u16::to_string) {
            let severity = bad.get(&port);
            if severity.truthy() {
                let fix = if severity == "medium" { "Close the port, or put a sign-in or a VPN in front of it." } else { "Close it in the firewall now. Let the service listen on a private address, and look at its log for connections you do not know." };
                found.add("port", &port, severity.s(), format!("Port {port} is open to the internet: {}", labels.get(&port)), format!("{ip}:{port} accepts connections."), fix);
            }
        }
        if first.falsy() {
            return Ok((host, findings));
        }

        host.set("state", "live");
        let tls = first.get("tls");
        if tls.truthy() {
            let ends = tls.get("expires_at");
            host.set("tls", obj! { "expires_at": &ends, "issuer": tls.get("issuer"), "ok": broken.falsy() });
            let left = if ends.truthy() { (date::time_of(&ends) - js::now()) / DAY } else { 99.0 };
            if left < 0.0 {
                found.add("tls", "expired", "high", format!("The certificate of {name} has expired"), format!("It ended on {}.", text::cut(ends.s(), 10)), "Renew it, and check why the automatic renewal did not run.");
            } else if broken.truthy() {
                found.add("tls", "invalid", "medium", format!("Browsers do not trust the certificate of {name}"), &broken, "Use a certificate for this exact name.");
            } else if left < 10.0 {
                found.add("tls", "soon", "medium", format!("The certificate of {name} ends in {} days", js::json::number(left.ceil())), "Automatic renewal normally runs earlier.", "Check the renewal.");
            }
        }
        if web.secure.get() {
            let quantum = self.tools.quantum(ip.clone(), name.into()).await;
            host.set("quantum", &quantum);
            if quantum == false {
                let more = behind.map(|behind| format!(" {behind} answers this. Your own server was not checked.")).unwrap_or_default();
                let fix = match behind {
                    Some(behind) => format!("Turn on TLS 1.3 with X25519MLKEM768 at {behind}, and at your own server."),
                    None => "Turn on TLS 1.3 with the group X25519MLKEM768. nginx and Apache need OpenSSL 3.5 or newer. Keep X25519 beside it for old browsers.".into(),
                };
                found.add("quantum", "tls", "low", format!("{name} has no post-quantum key exchange"), format!("Traffic that someone stores today can be opened later with a quantum computer.{more}"), fix);
            }
        }
        // Follow redirects on the same host only.
        let mut shown = first.clone();
        for _ in 0..3 {
            if ![301.0, 302.0, 303.0, 307.0, 308.0].contains(&shown.get("status").num()) || shown.dig("headers.location").falsy() {
                break;
            }
            let Some(next) = slashed(&shown.dig("headers.location").text(), &format!("http{}://{name}/", if web.secure.get() { "s" } else { "" })) else { break };
            if next.host_str() != Some(name) || next.scheme() == "https" && !web.secure.get() {
                break;
            }
            shown = web.page(&path_of(&next), Get::default()).await.or(shown);
            if shown == first {
                break;
            }
        }
        let (body, location, status) = (shown.get("body"), first.dig("headers.location"), first.get("status").num());
        host.set("http", obj! {
            "status": status, "title": title(body.s()), "server": v(text::cut(&first.dig("headers.server").text_or_empty(), 80)).or(V::Null),
            "location": if location.truthy() { v(text::cut(&location.text(), 300)) } else { V::Null }
        });
        let all = shown.get("headers").json() + body.s();
        let product = products().iter().find({
            let all = Plain::new(&all);
            move |product| product.pattern.test(&all.text)
        });
        let sign_in = re!(r#"<input[^>]+type=["']?password"#, "i").test(Plain::new(body.s()).text);
        let public = host.get("public").truthy();
        host.set("sign_in", sign_in);
        host.set("product", product.map_or(V::Null, |product| v(product.name)));
        if let Some(product) = product.filter(|_| !public) {
            let label = product.name;
            if product.open && !sign_in && shown.get("status") == 200 {
                found.add("admin", label, "high", format!("{label} is open to everyone"), "It answers without a sign-in.", "Put it behind a VPN, an identity-aware proxy or a firewall rule.");
            } else if product.edge {
                found.add("admin", label, "high", format!("{label} faces the internet"), "Attackers look for these devices first, and new bugs in them are used within hours.", "Install the newest version today, limit who can reach the admin page, and watch the news of the vendor.");
            } else {
                found.add("admin", label, "medium", format!("The sign-in page of {label} is open to the internet"), v(text::trim(&host.dig("http.title").text_or_empty())).or(V::Null), "Limit it to your addresses or a VPN. If it must be public, mark it as meant to be public.");
            }
        }
        if re!(r"^<title>Index of \/", "m").test(Plain::new(body.s()).text) || body.s().contains("<h1>Index of /") {
            found.add("listing", "/", "medium", format!("{name} lists its files"), title(body.s()), "Turn off directory listing.");
        }

        // A page that answers the same to every address hides nothing; compare with an address that cannot exist.
        let nothing = &web.small(&format!("/cstate-{}", short_hash(name, 16))).await;
        let (web, found) = (&web, &found);
        stream::iter(files())
            .for_each_concurrent(5, |file| async move {
                let answer = web.small(file.path).await;
                let body = answer.get("body");
                if answer.get("status") == 200 && (file.test)(&Plain::new(body.s()).text) && !(nothing.get("status") == 200 && nothing.get("body") == body) {
                    let fix = if file.severity == "critical" { "Block it now, then change every password and key in it. Assume that someone has a copy." } else { "Block it in the web server." };
                    let more = if file.detail.is_empty() { String::new() } else { format!(". {}", file.detail) };
                    found.add("file", file.path, file.severity, format!("{} on {name}", file.title), format!("https://{name}{}{more}", file.path), fix).set("exploited", false);
                }
            })
            .await;
        let apis = js::rt::map_limit(api_pages(), 5, |(path, test)| async move {
            let answer = web.small(path).await;
            Ok((answer.get("status") == 200 && test(&Plain::new(answer.get("body").s()).text)).then(|| path.split('?').next().unwrap_or(path)))
        })
        .await?;
        let apis: Vec<&str> = apis.into_iter().flatten().collect();
        if !apis.is_empty() && !public {
            found.add("api", "description", "low", format!("{name} describes its whole API to everyone"), apis.join(", "), "Show it only to signed-in users, unless it is a public API. Then mark the host as meant to be public.");
        }
        // An MCP server gives tools to AI apps. One read request; a server with a sign-in answers 401.
        let tools = if public { V::Null } else { web.page("/mcp", Get { headers: vec![("Accept", "application/json, text/event-stream".into())], timeout: 4000.0, limit: 4096, ..Get::default() }).await };
        if tools.truthy() && tools.get("status") != 401 && tools.get("status") != 403 && product.is_none() && re!(r#"^\s*\{[^]*"jsonrpc"\s*:\s*"2\.0""#).test(Plain::new(tools.get("body").s()).text) {
            found.add("admin", "MCP server", "medium", format!("An MCP server on {name} answers without a sign-in"), format!("https://{name}/mcp"), "Ask for a sign-in, or let only your addresses in. If everyone may use its tools, mark the host as meant to be public.");
        }
        let echo = web.page("/", Get { headers: vec![("Origin", "https://cstate-check.invalid".into())], limit: 1024, ..Get::default() }).await.get("headers");
        if echo.get("access-control-allow-origin") == "https://cstate-check.invalid" && echo.get("access-control-allow-credentials") == "true" {
            found.add("cors", "origin", "high", format!("{name} lets every website act as a signed-in visitor"), "It repeats any Origin and allows credentials.", "Allow only the origins you know.");
        }
        self.scripts(name, body.s(), web, found).await?;
        self.versions(name, &first, found).await;
        if let Some(behind) = behind {
            for origin in origins.list() {
                let (address, machine) = (origin.get("address"), origin.get("name"));
                if addresses.includes(&address) {
                    continue;
                }
                let direct = self.tools.get(name.into(), "/".into(), Get { ip: address.text(), timeout: 5000.0, limit: 65536, ..Get::default() }).await.unwrap_or(V::Null);
                if direct.truthy() && direct.get("status").num() < 400.0 && status < 400.0 {
                    let own = title(direct.get("body").s());
                    if own.truthy() && own == title(first.get("body").s()) {
                        let detail = format!("{machine} ({address}) serves the same page directly. An attacker can go around the firewall of {behind}.");
                        found.add("origin", &address.text(), "medium", format!("{name} also answers past {behind}"), detail, format!("Let ports 80 and 443 of {machine} accept only the addresses of {behind}."));
                        break;
                    }
                }
            }
        }
        Ok((host, findings))
    }
    /// Keys in the page code. The keys themselves are never stored.
    async fn scripts(&self, name: &str, body: &str, web: &Web, found: &Findings) -> Result<()> {
        let page = Plain::new(body);
        let list: Vec<url::Url> = re!(r#"<script[^>]+src=["']([^"']+)["']"#, "gi").all(&page.text).iter().filter_map(|script| slashed(group(&page, script, 1), &format!("https://{name}/"))).filter(|url| url.host_str() == Some(name)).take(15).collect();
        let seen: RefCell<std::collections::HashSet<String>> = RefCell::default();
        let new = |key: &str| seen.borrow_mut().insert(key.into());
        let look = |body: &str, at: &str| {
            let body = &Plain::new(body).text;
            for key in re!(r"\bsb_secret_[A-Za-z0-9_-]{20,}", "g").all(body) {
                if new(key.s(0)) {
                    let (title, fix) = (format!("The admin key of the database is in the page code of {name}"), "Make a new secret key in Supabase and delete this one. The browser gets only the publishable key.");
                    found.add("script-secret", &format!("db:{}", short_hash(key.s(0), 16)), "critical", title, format!("{at} holds a Supabase secret key. It goes past every access rule."), fix);
                }
            }
            for (kind, pattern) in browser_secrets() {
                for key in pattern.all(body) {
                    let key = key.s(0);
                    if seen.borrow().contains(key) || re!("example|xxxx|your[_-]", "i").test(key) {
                        continue;
                    }
                    new(key);
                    found.add("script-secret", &short_hash(key, 16), "critical", format!("{kind} in the page code of {name}"), format!("{at} holds {}…", text::cut(key, 6)), "Revoke the key at its provider now. Then call that service from your server and not from the browser.");
                }
            }
            for token in jwt().map(|pattern| pattern.all(body)).unwrap_or_default() {
                let token = token.s(0);
                let role = V::parse_bytes(&crypto::from_base64(token.split('.').nth(1).unwrap_or(""))).unwrap_or_default().get("role");
                if re!("service_role|admin").test(role.text_or_empty()) && new(token) {
                    let detail = format!("{at} holds a token with the role \"{role}\".");
                    found.add("script-secret", &format!("db:{}", short_hash(token, 16)), "critical", format!("An admin token is in the page code of {name}"), detail, "Replace the token now. The browser gets only the public one.");
                }
            }
        };
        look(body, "The page");
        let (look, seen) = (&look, &seen);
        js::rt::map_limit(list, 4, |url| async move {
            let answer = web.page(&path_of(&url), Get { limit: 3 * 1024 * 1024, ..Get::default() }).await;
            if answer.get("status") != 200 {
                return Ok(());
            }
            let body = answer.get("body");
            look(body.s(), url.path());
            let Some(map) = re!(r"sourceMappingURL=([^\s*]+\.map)\s*(?:\*\/)?\s*$").exec(text::slice(body.s(), -400, None)).map(|map| map.s(1).to_string()) else { return Ok(()) };
            if seen.borrow().contains("map") || map.starts_with("data:") {
                return Ok(());
            }
            let Ok(path) = url.join(&map).map(|url| url.path().to_string()) else { return Ok(()) };
            let source = web.page(&path, Get { limit: 2048, ..Get::default() }).await;
            if source.get("status") == 200 && re!(r#""version"\s*:\s*3"#).test(Plain::new(source.get("body").s()).text) {
                seen.borrow_mut().insert("map".into());
                found.add("source-map", "map", "low", format!("{name} publishes the source of its scripts"), path, "Do not upload source maps, or limit who can read them.");
            }
            Ok(())
        })
        .await?;
        Ok(())
    }
    async fn versions(&self, name: &str, first: &V, found: &Findings) {
        let told = format!("{} {}", first.dig("headers.server").text_or_empty(), first.get("headers").get("x-powered-by").text_or_empty());
        let rows: V = re!(r"(nginx|Apache|PHP|OpenSSL|Tomcat)\/(\d+\.\d+(?:\.\d+)?)", "gi").all(told).iter().map(|one| obj! { "ecosystem": "Bitnami", "name": one.s(1).to_lowercase(), "version": one.s(2), "label": one.s(1), "where": name }).collect();
        if rows.is_empty() {
            return;
        }
        let bugs = self.s().servers.bugs(&rows).await.unwrap_or_else(|_| V::arr()).filter(|bug| !bug.get("fixes").is_empty());
        for bug in bugs.list() {
            let (row, fixes) = (bug.get("row"), bug.get("fixes").list());
            let (label, version) = (row.get("label"), row.get("version"));
            let exploited = fixes.iter().any(|fix| fix.get("kev").truthy());
            let target = fixes.iter().map(|fix| fix.get("version").text()).reduce(|best, next| if compare_versions(&next, &best) >= 0 { next } else { best }).unwrap_or_default();
            let severity = if exploited { "critical" } else if fixes.first().is_some_and(|fix| fix.get("severity") == "critical") { "high" } else { "medium" };
            let what = if exploited { "attackers use a bug in this version".into() } else { format!("{} known bug{}", fixes.len(), if fixes.len() > 1 { "s" } else { "" }) };
            let names = fixes.iter().take(3).map(|fix| fix.get("cve").text()).collect::<Vec<_>>().join(", ");
            let detail = format!("The answer of the server names this version. A Linux distribution can fix bugs without a new number, so check the package. {names}");
            found.add("version", row.get("name").s(), severity, format!("{label} {version} on {name}: {what}"), detail, format!("Update {label} to {target} or later, and hide the version."))
                .assign(&obj! { "exploited": exploited, "verdict": if exploited { "confirmed" } else { "plausible" }, "advisories": fixes.iter().map(|fix| obj! { "id": fix.get("cve"), "kev": fix.get("kev") }).collect::<V>() });
        }
        if bugs.is_empty() {
            let title = format!("{name} tells the version of {}", rows.map(|row| row.get("label")).join(" and "));
            found.add("version-shown", "header", "info", title, rows.map(|row| v(format!("{} {}", row.get("label"), row.get("version")))).join(", "), "Hide it (server_tokens off, expose_php=Off). It helps attackers to pick targets.");
        }
    }

    // ---------- the whole domain ----------
    pub fn scan(&self, id: &V) -> Result<V> {
        let (domain, key, service) = (self.domain(id)?, id.text(), self.s());
        if self.running.has(&key) {
            return Ok(self.summary(&domain));
        }
        self.running.set(&key, obj! { "step": "Starting", "done": 0, "total": 0 });
        let (run, now) = (self.run(&domain, false), domain.clone());
        spawn(async move {
            if let Err(error) = run.await {
                now.set("error", text::cut(&error.message, 200));
                log_error!("Surface check of {} failed: {}", now.get("name"), error.message);
            }
            service.surface.running.delete(&key);
            if let Err(error) = service.store.save() {
                log_error!("Surface check of {} was not saved: {}", now.get("name"), error.message);
            }
        });
        Ok(self.summary(&domain))
    }
    /// `only`: only hosts that are new. The first names are there when this answers; the rest needs the future.
    fn run(&self, domain: &V, only: bool) -> LocalBoxFuture<'static, Result<()>> {
        let (service, domain, first) = (self.s(), domain.clone(), domain.get("first_scan_at").falsy());
        let (id, progress, found) = (domain.get("id").text(), self.running.get(&domain.get("id").text()).or_else(V::obj), self.known_names(&domain));
        progress.set("step", "Reading certificate logs");
        async move {
            let surface = &service.surface;
            surface.discover(&domain, &found, &progress).await;
            let mail = &surface.mail(&domain).await;
            domain.set("last_names_at", js::now());
            if domain.get("verified").truthy() {
                // Between two full checks only new hosts get a look, so a forgotten test site shows up within the hour.
                let list: Vec<(Rc<str>, V)> = found.found.entries().into_iter().filter(|(name, _)| !only || surface.store.hosts.get(&v(name)).falsy()).collect();
                progress.set("step", "Checking hosts");
                progress.assign(&obj! { "done": 0, "total": list.len() as f64 });
                let (origins, domain, id, progress) = (&surface.origins(&domain), &domain, &id, &progress);
                js::rt::map_limit(list, 6, |(name, by)| async move {
                    if surface.s().stopping.get() || surface.domains().get(id).falsy() {
                        return Ok(());
                    }
                    surface.keep(domain, &name, &by, origins, first, mail).await?;
                    progress.bump("done", 1.0);
                    Ok(())
                })
                .await?;
            }
            if first {
                domain.set("first_scan_at", domain.get("added_at"));
            }
            if !only {
                domain.set("last_scan_at", now_iso());
            }
            service.news.detect()?;
            service.store.save()
        }
        .boxed_local()
    }
    /// Addresses of your own machines. A page behind a CDN must not answer there as well.
    fn origins(&self, domain: &V) -> V {
        let mut out: Vec<V> = Vec::new();
        let servers = self.store.servers.all().into_iter().map(|server| (server.get("name"), server.get("address")));
        let hosts = self.of(domain).into_iter().filter(|host| host.get("behind").falsy() && host.get("state") == "live").map(|host| (host.get("name"), host.get("addresses").find(|address| address.s().parse::<Ipv4Addr>().is_ok())));
        for (name, address) in servers.chain(hosts).filter(|(_, address)| address.truthy()) {
            if out.len() < 10 && !out.iter().any(|other| other.get("address") == address) {
                out.push(obj! { "name": name, "address": address });
            }
        }
        V::from_list(out)
    }
    /// Check one host and store what it found.
    async fn keep(&self, domain: &V, name: &str, by: &V, origins: &V, first: bool, mail: &[V]) -> Result<V> {
        let (s, known) = (self.s(), self.store.hosts.get(&v(name)));
        let asset = obj! { "type": "host", "id": name, "name": name, "kind": "surface" };
        let covered = arr!["dangling", "private", "port", "tls", "admin", "listing", "file", "api", "cors", "script-secret", "source-map", "version", "version-shown", "origin"];
        let (host, findings) = match self.check(domain, name, by, &known, origins).await {
            Ok(done) => done,
            Err(error) => {
                log_error!("Check of {name} failed: {}", error.message);
                if known.truthy() {
                    known.set("failed_at", now_iso());
                    self.store.hosts.touch(name);
                }
                return Ok(V::Null);
            }
        };
        if host.falsy() || self.domains().by(&domain.get("id")).falsy() {
            return Ok(V::Null);
        }
        // A name that is gone leaves the list. Its open findings are fixed.
        if host.get("state") == "gone" {
            self.store.hosts.delete(name)?;
            covered.push("quantum");
            s.assets.reconcile(&asset, &covered, &arr![])?;
            s.guide.host_gone(name);
            return Ok(V::Null);
        }
        if first {
            host.set("first_seen", domain.get("added_at"));
        }
        host.delete("failed_at");
        self.store.hosts.put(name, &host)?;
        s.guide.host_back(name);
        if domain.get("name") == name {
            mail.iter().for_each(|finding| findings.push(finding));
            covered.push("mail");
        }
        // No clear answer about the key exchange leaves the old finding as it is.
        if host.get("quantum").is_bool() {
            covered.push("quantum");
        }
        let outcome = s.assets.reconcile(&asset, &covered, &findings)?;
        if host.get("ignored").falsy() {
            self.react(name, &outcome.get("opened"))?;
        }
        Ok(host)
    }
    /// "Check again" for one host, and the test after a gate went up or down.
    pub async fn visit(&self, name: &V) -> Result<V> {
        let known = self.store.hosts.get(name);
        let domain = if known.truthy() { self.domains().by(&known.get("domain_id")) } else { V::Null };
        if domain.get("verified").falsy() {
            return Ok(V::Null);
        }
        let mail = if domain.get("name") == *name { self.mail(&domain).await } else { Vec::new() };
        let host = self.keep(&domain, &name.text(), &known.get("found_by"), &self.origins(&domain), false, &mail).await?;
        self.store.save()?;
        Ok(host)
    }
    /// The same for a person who waits for the answer. A name that left DNS gives null.
    pub async fn check_now(&self, name: &V) -> Result<V> {
        self.s().assert_writable()?;
        let known = self.host(name)?;
        need!(self.domains().by(&known.get("domain_id")).get("verified").truthy(), "Verify the domain first.", 409);
        self.visit(name).await?;
        let host = self.store.hosts.get(name);
        Ok(if host.truthy() { self.host_summary(&host) } else { V::Null })
    }
    /// The snooze of these findings ended and the problem is still there.
    pub fn again(&self, name: &V, findings: &V) -> Result<()> {
        let host = self.store.hosts.get(name);
        if host.falsy() || host.get("ignored").truthy() { Ok(()) } else { self.react(&name.text(), findings) }
    }
    fn react(&self, name: &str, opened: &V) -> Result<()> {
        let s = self.s();
        for finding in opened.list() {
            if finding.get("state") != "open" || finding.get("verdict") != "confirmed" || severity_rank(&finding.get("severity")) > 1.0 {
                continue;
            }
            let (id, exploited) = (finding.get("id"), finding.get("exploited"));
            let response = s.responses.signal(&obj! {
                "kind": "surface", "key": format!("surface:{id}"), "severity": finding.get("severity"), "exploited": &exploited, "host": name, "title": finding.get("title"),
                "detail": format!("{}\n{}", finding.get("detail").text_or_empty(), finding.get("fix").text_or_empty()), "finding_ids": arr![&id]
            })?;
            if response.falsy() || response.get("state") == "blocked" {
                let (s, name) = (s.clone(), name.to_string());
                spawn(async move {
                    let _ = s.alert_asset(&name, &arr![&finding], &finding, exploited.truthy(), true).await;
                });
            }
        }
        Ok(())
    }
    /// Names every hour, everything once a day.
    pub fn tick(&self, now: f64) -> Result<()> {
        for domain in self.domains().values() {
            if domain.get("active").falsy() || domain.get("verified").falsy() || !self.running.is_empty() {
                continue;
            }
            let last = domain.get("last_scan_at");
            if last.falsy() || now - date::time_of(&last) >= DAY {
                self.scan(&domain.get("id"))?;
                return Ok(());
            }
            if now - domain.get("last_names_at").num() >= HOUR {
                let (id, service) = (domain.get("id").text(), self.s());
                self.running.set(&id, obj! { "step": "Looking for new hosts", "done": 0, "total": 0 });
                let run = self.run(&domain, true);
                spawn(async move {
                    if let Err(error) = run.await {
                        log_error!("Host search for {} failed: {}", domain.get("name"), error.message);
                    }
                    service.surface.running.delete(&id);
                });
                return Ok(());
            }
        }
        Ok(())
    }
}
/// The names of one search, with the ways that found them.
struct Names {
    found: V,
    domain: String,
}
impl Names {
    fn add(&self, name: &str, by: &str) {
        let name = name.to_lowercase();
        let name = name.strip_prefix("*.").unwrap_or(&name);
        let name = name.strip_suffix('.').unwrap_or(name);
        let inside = name == self.domain || name.strip_suffix(&self.domain).is_some_and(|rest| rest.ends_with('.'));
        if inside && is_host(name) && self.found.len() < 2000 {
            let ways = self.found.or_set(name, V::arr);
            if !ways.includes(by) {
                ways.push(by);
            }
        }
    }
}
