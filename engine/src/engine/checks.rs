//! One check of one monitor. An error is the sentence that people read as the reason.

use super::definition::timeout;
use futures_util::StreamExt;
use hickory_resolver::TokioResolver;
use reqwest::{dns, redirect};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_BODY: usize = 2 * 1024 * 1024;
type Check = Result<(), String>;
use monitorbot::mcp_tools::{Next, Talk, Tools};

pub struct Checker { resolver: TokioResolver, public_only: bool }
/// What a check found. `offline` means that this computer has no internet, so the check says nothing about the target.
/// `tools`: what an MCP server gives, when it shows it.
pub struct Outcome { pub result: Check, pub latency: Option<i64>, pub offline: bool, pub tools: Option<Tools> }

impl Checker {
    pub fn new(public_only: bool) -> anyhow::Result<Self> {
        Ok(Self { resolver: TokioResolver::builder_tokio()?.build()?, public_only })
    }
    pub async fn run(&self, site: &Value) -> Outcome {
        let limit = Duration::from_millis(timeout(site) as u64);
        let start = Instant::now();
        let mut tools = None;
        let work = async { if site["type"] == "mcp" { tools = self.mcp(site).await?; Ok(()) } else { self.check(site, start).await } };
        let result = match tokio::time::timeout(limit, work).await {
            Ok(result) => result,
            Err(_) => Err(format!("No complete answer within {}", seconds(limit))),
        };
        let latency = start.elapsed().as_millis() as i64;
        let offline = result.is_err() && !self.is_private(site).await && !online().await;
        Outcome { latency: result.is_ok().then_some(latency), result, offline, tools }
    }
    async fn check(&self, site: &Value, start: Instant) -> Check {
        let host = site["host"].as_str().or(site["url"].as_str()).unwrap_or("");
        match site["type"].as_str().unwrap_or("") {
            "http" | "api" => self.http(site, start).await,
            "tcp" => self.tcp(host, port(&site["portConfig"])).await.map(|_| ()),
            "udp" => self.udp(host, &site["udpConfig"]).await,
            "ping" => self.ping(host, timeout(site)).await,
            "dns" => self.dns(&site["dnsConfig"]).await,
            "ssl" => self.ssl(host, site).await,
            other => Err(format!("\"{other}\" is not a type of monitor")),
        }
    }

    /// The addresses of a host. With `public_only`, an address inside a private network is refused, also when DNS points at one.
    async fn addresses(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let found = match host.parse::<IpAddr>() {
            Ok(ip) => vec![ip],
            Err(_) => tokio::net::lookup_host((host, 0)).await.map_err(|_| format!("The name {host} has no address"))?.map(|a| a.ip()).collect(),
        };
        if found.is_empty() { return Err(format!("The name {host} has no address")); }
        if found.iter().any(is_metadata) { return Err(METADATA.into()); }
        if self.public_only && !found.iter().all(is_public) { return Err("This address is private, and this location checks public addresses only".into()); }
        Ok(found)
    }
    /// A target in the local network can be checked without the internet.
    async fn is_private(&self, site: &Value) -> bool { self.any(site, |ip| !is_public(ip)).await }
    /// The target is on the computer that checks it.
    pub async fn is_loopback(&self, site: &Value) -> bool { self.any(site, |ip| ip.to_canonical().is_loopback() || ip.is_unspecified()).await }
    async fn any(&self, site: &Value, test: impl Fn(&IpAddr) -> bool) -> bool {
        let host = match site["type"].as_str() {
            Some("dns") => return false,
            Some("http" | "api" | "mcp") => site["url"].as_str().and_then(|u| url::Url::parse(u).ok()).and_then(|u| u.host_str().map(str::to_owned)).unwrap_or_default(),
            _ => site["host"].as_str().or(site["url"].as_str()).unwrap_or("").to_owned(),
        };
        self.addresses(&host).await.is_ok_and(|a| a.iter().any(test))
    }

    async fn tcp(&self, host: &str, port: u16) -> Result<tokio::net::TcpStream, String> {
        let mut last = String::new();
        for ip in self.addresses(host).await? {
            match tokio::net::TcpStream::connect((ip, port)).await { Ok(s) => return Ok(s), Err(e) => last = network(&e, port) }
        }
        Err(last)
    }
    async fn udp(&self, host: &str, config: &Value) -> Check {
        let ip = self.addresses(host).await?[0];
        let decode = |v: &Value| -> Vec<u8> {
            let text = v.as_str().unwrap_or("");
            match config["encoding"].as_str() {
                Some("hex") => data_encoding::HEXLOWER_PERMISSIVE.decode(text.as_bytes()).unwrap_or_default(),
                Some("base64") => data_encoding::BASE64.decode(text.as_bytes()).unwrap_or_default(),
                _ => text.into(),
            }
        };
        let any: SocketAddr = if ip.is_ipv4() { (Ipv4Addr::UNSPECIFIED, 0).into() } else { (Ipv6Addr::UNSPECIFIED, 0).into() };
        let socket = tokio::net::UdpSocket::bind(any).await.map_err(|e| e.to_string())?;
        socket.connect((ip, port(config))).await.map_err(|e| e.to_string())?;
        socket.send(&decode(&config["payload"])).await.map_err(|e| e.to_string())?;
        let mut answer = vec![0u8; 65_536];
        let size = socket.recv(&mut answer).await.map_err(|e| network(&e, port(config)))?;
        let want = decode(&config["expect"]);
        if want.is_empty() || answer[..size].windows(want.len()).any(|w| w == want) { Ok(()) } else { Err("The UDP answer is not the expected one".into()) }
    }
    /// Uses the `ping` of the system, because raw packets need root.
    async fn ping(&self, host: &str, limit: i64) -> Check {
        let ip = self.addresses(host).await?[0];
        let program = if cfg!(target_os = "macos") && ip.is_ipv6() { "ping6" } else { "ping" };
        let mut command = tokio::process::Command::new(program);
        command.args(["-c", "1"]).kill_on_drop(true);
        if cfg!(target_os = "macos") { if ip.is_ipv4() { command.args(["-W", &limit.to_string()]); } } else { command.args(["-W", &(limit / 1000).max(1).to_string()]); }
        let output = command.arg(ip.to_string()).output().await.map_err(|_| "This computer has no ping command".to_owned())?;
        if output.status.success() { Ok(()) } else { Err(format!("No answer to a ping from {ip}")) }
    }
    async fn dns(&self, config: &Value) -> Check {
        let (host, kind) = (config["host"].as_str().unwrap_or(""), config["recordType"].as_str().unwrap_or("A"));
        let found = self.resolver.lookup(host, kind.parse().map_err(|_| "This type of DNS record is not supported".to_owned())?).await.map_err(|_| format!("No {kind} record for {host}"))?;
        let values: Vec<String> = found.answers().iter().map(|r| r.data.to_string().trim_end_matches('.').to_lowercase()).collect();
        if values.is_empty() { return Err(format!("No {kind} record for {host}")); }
        let want = &config["expected"];
        let want: Vec<String> = want.as_array().map(|l| l.iter().filter_map(|v| v.as_str()).map(str::to_owned).collect()).unwrap_or_else(|| want.as_str().map(|w| vec![w.to_owned()]).unwrap_or_default());
        match want.iter().find(|w| !values.iter().any(|v| v.trim_matches('"') == w.trim_end_matches('.').to_lowercase() || v.ends_with(&format!(" {}", w.trim_end_matches('.').to_lowercase())))) {
            Some(missing) => Err(format!("The {kind} record is {}, not {missing}", values.join(", "))),
            None => Ok(()),
        }
    }
    /// The records of one kind. Empty when there are none.
    pub async fn records(&self, host: &str, kind: &str) -> Vec<String> {
        let Ok(kind) = kind.parse() else { return vec![] };
        self.resolver.lookup(host, kind).await.map(|f| f.answers().iter().filter(|r| r.record_type() == kind).map(|r| r.data.to_string().trim_end_matches('.').to_lowercase()).collect()).unwrap_or_default()
    }
    /// Every address behind a name. Empty without internet.
    pub async fn places(&self, host: &str) -> Vec<IpAddr> { let mut all = self.addresses(host).await.unwrap_or_default(); all.sort(); all.dedup(); all }
    /// The certificate that one address shows for a name, with its whole life.
    pub async fn certificate(&self, host: &str, ip: IpAddr, port: u16) -> Value {
        let look = async {
            let stream = tokio::net::TcpStream::connect((ip, port)).await.map_err(|_| "It cannot be reached".to_owned())?;
            let seen = Arc::new(Seen::default());
            let config = rustls::ClientConfig::builder_with_provider(Arc::new(crypto())).with_safe_default_protocol_versions().map_err(|e| e.to_string())?.dangerous().with_custom_certificate_verifier(seen.clone()).with_no_client_auth();
            tokio_rustls::TlsConnector::from(Arc::new(config)).connect(ServerName::try_from(host.to_owned()).map_err(|_| "This is not a host name".to_owned())?, stream).await.map_err(|e| format!("No secure connection: {e}"))?;
            let chain = seen.0.lock().unwrap().take().ok_or("The server sent no certificate")?;
            let (_, cert) = x509_parser::parse_x509_certificate(&chain.0).map_err(|_| "The certificate is not readable")?;
            Ok::<_, String>((cert.validity().not_before.timestamp() * 1000, cert.validity().not_after.timestamp() * 1000, chain.1))
        };
        match tokio::time::timeout(Duration::from_secs(10), look).await.unwrap_or(Err("It cannot be reached".into())) {
            Ok((from, to, problem)) => json!({ "ip": ip.to_string(), "from": from, "to": to, "problem": problem }),
            // A computer without IPv6 cannot reach those addresses. That says nothing about the server.
            Err(e) => json!({ "ip": ip.to_string(), "problem": if ip.is_ipv6() || e == "It cannot be reached" { None } else { Some(e) } }),
        }
    }
    /// Reads the certificate and checks its name, its chain and the days that are left.
    async fn ssl(&self, host: &str, site: &Value) -> Check {
        let (name, port) = match host.rsplit_once(':') { Some((h, p)) if p.parse::<u16>().is_ok() && !h.contains(':') => (h, p.parse().unwrap()), _ => (host, site["port"].as_u64().unwrap_or(443) as u16) };
        let stream = self.tcp(name, port).await?;
        let seen = Arc::new(Seen::default());
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(crypto())).with_safe_default_protocol_versions().map_err(|e| e.to_string())?.dangerous().with_custom_certificate_verifier(seen.clone()).with_no_client_auth();
        let server = ServerName::try_from(name.to_owned()).map_err(|_| "This is not a host name".to_owned())?;
        tokio_rustls::TlsConnector::from(Arc::new(config)).connect(server, stream).await.map_err(|e| format!("No secure connection: {e}"))?;
        let chain = seen.0.lock().unwrap().take().ok_or("The server sent no certificate")?;
        let (_, cert) = x509_parser::parse_x509_certificate(&chain.0).map_err(|_| "The certificate is not readable")?;
        let left = (cert.validity().not_after.timestamp() - crate::time::now_ms() / 1000).div_euclid(86_400);
        if left < 0 { return Err("The certificate has expired".into()); }
        if let Some(problem) = chain.1 { return Err(problem); }
        let least = site["sslConfig"]["threshold"].as_i64().or(site["threshold"].as_i64()).unwrap_or(14);
        if left < least { return Err(format!("The certificate ends in {left} {}", if left == 1 { "day" } else { "days" })); }
        Ok(())
    }

    /// Does the server answer as an MCP server, and which tools does it give? `None`: it asks for a sign-in first.
    async fn mcp(&self, site: &Value) -> Result<Option<Tools>, String> {
        let own = site["headers"].as_object().cloned().unwrap_or_default();
        let mut talk = Talk::new(!site["auth"].is_null() || !own.is_empty());
        loop {
            let (headers, body) = talk.ask();
            let (mut site, mut all) = (site.clone(), own.clone());
            all.extend(headers.into_iter().map(|(name, value)| (name.to_owned(), value.into())));
            (site["method"], site["headers"], site["body"]) = ("POST".into(), all.into(), body.into());
            let (status, headers, body) = self.ask(&site).await?;
            let session = headers.get("mcp-session-id").and_then(|v| v.to_str().ok());
            if let Next::Done(tools) = talk.take(status, session, &String::from_utf8_lossy(&body))? { return Ok(tools); }
        }
    }
    /// One request with the sign-in, the headers and the limits of a monitor.
    async fn ask(&self, site: &Value) -> Result<(u16, reqwest::header::HeaderMap, Vec<u8>), String> {
        let mut url = url::Url::parse(site["url"].as_str().unwrap_or("")).map_err(|_| "The address is not valid".to_owned())?;
        if let Some(query) = site["query"].as_object() { for (k, v) in query { url.query_pairs_mut().append_pair(k, &plain(v)); } }
        if let Some(host) = url.host_str() { self.addresses(host).await?; }
        let public_only = self.public_only;
        let hops = if site["followRedirect"] == true { site["maxRedirects"].as_u64().unwrap_or(5) as usize } else { 0 };
        let redirect = if hops == 0 { redirect::Policy::none() } else {
            redirect::Policy::custom(move |a| {
                let ip = a.url().host_str().and_then(|h| h.trim_matches(['[', ']']).parse::<IpAddr>().ok());
                if ip.is_some_and(|ip| is_metadata(&ip)) { a.error(METADATA) }
                else if public_only && ip.is_some_and(|ip| !is_public(&ip)) { a.error("a redirect to a private address") } else if a.previous().len() > hops { a.error("too many redirects") } else { a.follow() }
            })
        };
        // A new connection for each check, so a check sees what a new visitor sees.
        let client = reqwest::Client::builder().redirect(redirect).user_agent("cState-MonitorBot/7").pool_max_idle_per_host(0).no_proxy()
            .dns_resolver(Arc::new(Names { public_only })).build().map_err(|e| e.to_string())?;
        let method = reqwest::Method::from_bytes(site["method"].as_str().unwrap_or("GET").as_bytes()).map_err(|e| e.to_string())?;
        let mut request = client.request(method, url);
        if let Some(headers) = site["headers"].as_object() { for (k, v) in headers { request = request.header(k, plain(v)); } }
        let auth = &site["auth"];
        let secret = |value: &str, env: &str| auth[env].as_str().filter(|n| super::definition::may_send(n)).and_then(|n| std::env::var(n).ok()).or_else(|| auth[value].as_str().map(str::to_owned)).unwrap_or_default();
        match auth["type"].as_str() {
            Some("basic") => request = request.basic_auth(auth["username"].as_str().unwrap_or(""), Some(secret("password", "passwordEnv"))),
            Some("bearer") => request = request.bearer_auth(secret("token", "tokenEnv")),
            Some("apiKey") => request = request.header(auth["name"].as_str().unwrap_or("X-API-Key"), secret("token", "tokenEnv")),
            _ => {}
        }
        match &site["body"] { Value::Null => {} Value::String(s) => request = request.body(s.clone()), other => request = request.body(other.to_string()) }
        let response = request.send().await.map_err(|e| failure(&e))?;
        let (status, headers) = (response.status().as_u16(), response.headers().clone());
        let mut body = Vec::new();
        let mut stream = response.bytes_stream();
        while let Some(part) = stream.next().await {
            body.extend_from_slice(&part.map_err(|e| failure(&e))?);
            if body.len() > MAX_BODY { return Err("The answer is larger than 2 MB".into()); }
        }
        Ok((status, headers, body))
    }
    async fn http(&self, site: &Value, start: Instant) -> Check {
        let (status, headers, body) = self.ask(site).await?;
        let elapsed = start.elapsed().as_millis() as f64;
        let want = site.get("expectStatus").filter(|v| !v.is_null()).cloned().unwrap_or(200.into());
        if !status_is(status, &want) { return Err(format!("Status {status}")); }
        let body = String::from_utf8_lossy(&body);
        for rule in site["assertions"].as_array().into_iter().flatten() { assert_rule(rule, status, &headers, &body, elapsed)?; }
        Ok(())
    }
}

fn port(config: &Value) -> u16 { config["port"].as_u64().unwrap_or(0) as u16 }
fn plain(v: &Value) -> String { v.as_str().map(str::to_owned).unwrap_or_else(|| v.to_string()) }
fn seconds(d: Duration) -> String { let s = d.as_secs_f64(); if s.fract() == 0.0 { format!("{s:.0} s") } else { format!("{s:.1} s") } }
fn network(e: &std::io::Error, port: u16) -> String {
    match e.kind() {
        std::io::ErrorKind::ConnectionRefused => format!("The connection to port {port} was refused"),
        std::io::ErrorKind::HostUnreachable | std::io::ErrorKind::NetworkUnreachable => "The server cannot be reached".into(),
        std::io::ErrorKind::ConnectionReset => "The server closed the connection".into(),
        _ => e.to_string(),
    }
}
/// The deepest cause, in plain words. The outer texts of the library repeat the address.
fn failure(e: &reqwest::Error) -> String {
    let mut cause: &dyn std::error::Error = e;
    let mut texts = vec![];
    loop {
        if let Some(io) = cause.downcast_ref::<std::io::Error>() && io.raw_os_error().is_some() { return network(io, e.url().and_then(|u| u.port_or_known_default()).unwrap_or(443)); }
        if let Some(tls) = cause.downcast_ref::<rustls::Error>() { return tls_text(tls); }
        texts.push(cause.to_string());
        match cause.source() { Some(next) => cause = next, None => break }
    }
    // An error that wraps another one inside of an io::Error does not always give it as its source.
    let last = texts.pop().unwrap_or_default();
    if last.contains("invalid peer certificate") { certificate(&last) } else { last }
}
/// macOS gives only the number of the problem.
fn certificate(text: &str) -> String {
    for (codes, plain) in [(["-67818", "Expired"], "The certificate has expired"), (["-67602", "NotValidForName"], "The certificate is for another name"), (["-67843", "UnknownIssuer"], "The certificate is from an unknown issuer")] {
        if codes.iter().any(|c| text.contains(c)) { return plain.into(); }
    }
    "The certificate is not valid".into()
}
fn tls_text(e: &rustls::Error) -> String {
    use rustls::CertificateError as C;
    match e {
        rustls::Error::InvalidCertificate(C::Expired | C::ExpiredContext { .. }) => "The certificate has expired".into(),
        rustls::Error::InvalidCertificate(C::NotValidForName | C::NotValidForNameContext { .. }) => "The certificate is for another name".into(),
        rustls::Error::InvalidCertificate(C::UnknownIssuer) => "The certificate is from an unknown issuer".into(),
        rustls::Error::InvalidCertificate(_) => certificate(&e.to_string()),
        other => format!("No secure connection: {other}"),
    }
}
fn status_is(code: u16, want: &Value) -> bool {
    let one = |v: &Value| { let t = plain(v); match t.split_once('-') { Some((a, b)) => a.parse().is_ok_and(|a: u16| code >= a) && b.parse().is_ok_and(|b: u16| code <= b), None => t.parse() == Ok(code) } };
    match want { Value::Array(l) => l.iter().any(one), v => one(v) }
}
fn assert_rule(rule: &Value, status: u16, headers: &reqwest::header::HeaderMap, body: &str, elapsed: f64) -> Check {
    let kind = rule["type"].as_str().unwrap_or("");
    let operator = rule["operator"].as_str().unwrap_or(if kind == "responseTime" { "lessThan" } else { "equals" });
    let parsed = || serde_json::from_str::<Value>(body).map_err(|_| "The answer is not valid JSON".to_owned());
    let value: Option<Value> = match kind {
        "status" => Some(status.into()),
        "responseTime" => Some(elapsed.into()),
        "body" => Some(body.into()),
        "header" => headers.get(rule["name"].as_str().unwrap_or("")).and_then(|h| h.to_str().ok()).map(Into::into),
        _ => {
            let path = rule["path"].as_str().unwrap_or("").trim_start_matches('$').replace('[', ".").replace(']', "");
            let data = parsed()?;
            path.split('.').filter(|k| !k.is_empty()).try_fold(&data, |node, key| match node { Value::Array(l) => l.get(key.parse::<usize>().ok()?), node => node.get(key) }).cloned()
        }
    };
    let fold = |t: String| if rule["caseSensitive"] == false { t.to_lowercase() } else { t };
    let has = |v: &str| fold(v.to_owned()).contains(&fold(plain(&rule["value"])));
    // A rule for a JSON body also works when the server adds spaces.
    let compact = || if kind == "body" { parsed().map(|v| v.to_string()).unwrap_or_else(|_| body.into()) } else { value.as_ref().map(plain).unwrap_or_default() };
    let text = value.as_ref().map(plain).unwrap_or_default();
    let number = |v: &Value| v.as_f64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()));
    let numbers = || Some((number(value.as_ref()?)?, number(&rule["value"])?));
    let same = || if kind == "status" { status_is(status, &rule["value"]) } else if rule["asText"] == true || kind != "json" { value.is_some() && (text == plain(&rule["value"]) || compact() == plain(&rule["value"])) } else { value.as_ref() == Some(&rule["value"]) };
    let pass = match operator {
        "exists" => value.as_ref().is_some_and(|v| !v.is_null()),
        "notExists" => value.as_ref().is_none_or(|v| v.is_null()),
        "contains" => has(&text) || has(&compact()),
        "notContains" => !has(&text) && !has(&compact()),
        "lessThan" => numbers().is_some_and(|(a, b)| a < b),
        "greaterThan" => numbers().is_some_and(|(a, b)| a > b),
        "notEquals" => !same(),
        _ => same(),
    };
    if pass { return Ok(()); }
    let want = plain(&rule["value"]);
    Err(match (kind, operator) {
        ("body", "contains") => format!("The text \"{}\" is not on the page", short(&want)),
        ("body", "notContains") => format!("The text \"{}\" is on the page", short(&want)),
        ("responseTime", _) => format!("The answer took {elapsed:.0} ms"),
        ("header", _) => format!("The header {} is not as expected", rule["name"].as_str().unwrap_or("")),
        ("json", _) => format!("{} is {}", rule["path"].as_str().unwrap_or("The value"), if value.is_none() { "missing".into() } else { short(&text) }),
        _ => format!("Status {status}"),
    })
}
fn short(t: &str) -> String { if t.chars().count() > 60 { format!("{}…", t.chars().take(59).collect::<String>()) } else { t.into() } }

/// Three big public resolvers. One answer is enough to know that this computer has internet.
pub(super) async fn online() -> bool {
    let tries = ["1.1.1.1:443", "8.8.8.8:443", "9.9.9.9:443"].map(|a| Box::pin(async move { match tokio::time::timeout(Duration::from_secs(4), tokio::net::TcpStream::connect(a)).await { Ok(Ok(_)) => Ok(()), _ => Err(()) } }));
    futures_util::future::select_ok(tries).await.is_ok()
}

/// Runs one time at the start of the program, before any connection.
pub fn install_crypto() { let _ = crypto().install_default(); }
/// ring needs no C toolchain for each target, so one computer builds the engine for all of them.
#[allow(deprecated)]
fn crypto() -> rustls::crypto::CryptoProvider { rustls::crypto::ring::default_provider() }

struct Names { public_only: bool }
impl dns::Resolve for Names {
    fn resolve(&self, name: dns::Name) -> dns::Resolving {
        let public_only = self.public_only;
        Box::pin(async move {
            let list: Vec<SocketAddr> = tokio::net::lookup_host((name.as_str(), 0)).await?.filter(|a| !is_metadata(&a.ip()) && (!public_only || is_public(&a.ip()))).collect();
            if list.is_empty() { return Err("The name has no address that can be checked".into()); }
            Ok(Box::new(list.into_iter()) as dns::Addrs)
        })
    }
}

const METADATA: &str = "This is the address of a cloud metadata service, which holds the keys of the server. No monitor checks it";
/// The metadata services of cloud servers (AWS, Google, Azure, ECS, Alibaba). Their answers hold keys, so no monitor may read them.
pub fn is_metadata(ip: &IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => [[169, 254, 169, 254], [169, 254, 170, 2], [100, 100, 100, 200]].contains(&a.octets()),
        IpAddr::V6(a) => a.segments() == [0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254],
    }
}

/// The same list as `utils/publicFetch.js`.
pub fn is_public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let n = u32::from(*a);
            ![("0.0.0.0", 8), ("10.0.0.0", 8), ("100.64.0.0", 10), ("127.0.0.0", 8), ("169.254.0.0", 16), ("172.16.0.0", 12), ("192.0.0.0", 24), ("192.0.2.0", 24), ("192.88.99.0", 24),
              ("192.168.0.0", 16), ("198.18.0.0", 15), ("198.51.100.0", 24), ("203.0.113.0", 24), ("224.0.0.0", 3)].iter().any(|(net, bits)| n >> (32 - bits) == u32::from(net.parse::<Ipv4Addr>().unwrap()) >> (32 - bits))
        }
        IpAddr::V6(a) => { let s = a.segments(); s[0] & 0xe000 == 0x2000 && s[0] != 0x2002 && !(s[0] == 0x2001 && (s[1] == 0 || s[1] == 0xdb8)) }
    }
}

/// Keeps the certificate and what is wrong with it. The caller reads both.
type Found = (Vec<u8>, Option<String>);
#[derive(Default, Debug)]
struct Seen(Mutex<Option<Found>>);
impl ServerCertVerifier for Seen {
    fn verify_server_cert(&self, cert: &CertificateDer, chain: &[CertificateDer], name: &ServerName, ocsp: &[u8], now: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        let provider = Arc::new(crypto());
        let problem = rustls_platform_verifier::Verifier::new(provider).and_then(|v| v.verify_server_cert(cert, chain, name, ocsp, now)).err().map(|e| tls_text(&e));
        *self.0.lock().unwrap() = Some((cert.to_vec(), problem));
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer, d: &rustls::DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &crypto().signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer, d: &rustls::DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &crypto().signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> { crypto().signature_verification_algorithms.supported_schemes() }
}
