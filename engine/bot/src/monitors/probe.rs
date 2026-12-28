use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV6},
    os::fd::{AsRawFd, FromRawFd, IntoRawFd},
    time::Instant,
};

use tokio::net::{TcpSocket, TcpStream};

use crate::{
    monitoring::diagnostics::{redact_text, request_secrets},
    prelude::*,
    utils::incident_manager::IncidentManager,
};

/// Node gives one error for several addresses an empty message. The reasons are then on its parts.
pub(crate) fn failure_text(error: &Error) -> String {
    let parts = arr![error.message.as_str()].concat(&error.get("errors").map(|part| part.get("message").or(part.get("code"))));
    let text = parts.filter(V::truthy).unique().join("; ");
    if text.is_empty() { error.code.clone().unwrap_or_else(|| error.name.into()) } else { text }
}
/// Each publication reads incident_state.json, publishes and saves it. Checks run at the same time, so their publications wait in line.
/// When publishing fails, the error carries the result of the check: it still counts, and the people on call still hear of it.
pub(crate) async fn publish_result(result: V, publish: impl AsyncFnOnce(&IncidentManager) -> Result<()>) -> Result<V> {
    let work = with_incidents(async |manager| {
        publish(manager).await?;
        Ok(obj! { ..&result, "publications": manager.take_publications() })
    });
    work.await.map_err(|error: Error| error.with("checkResult", &result))
}
/// The incidents of the checks of this server, for one piece of work at a time.
pub(crate) async fn with_incidents<T>(work: impl AsyncFnOnce(&IncidentManager) -> Result<T>) -> Result<T> {
    thread_local!(static LINE: Rc<tokio::sync::Mutex<()>> = Rc::default());
    let line = LINE.with(Rc::clone);
    let _turn = line.lock().await;
    work(&IncidentManager::standard()?).await
}
/// Milliseconds since `start`, as `Math.round(performance.now() - start)`.
pub(crate) fn since(start: Instant) -> f64 {
    text::round(start.elapsed().as_secs_f64() * 1000.0)
}
/// Probe failures become incidents; publication errors remain execution errors. The work answers its diagnostics.
/// `dry_run`: answer the result and publish nothing.
pub(crate) async fn publish_probe(site: &V, kind: &str, dry_run: bool, work: impl Future<Output = Result<V>>) -> Result<V> {
    let start = Instant::now();
    let (failure, diagnostics) = match work.await {
        Ok(diagnostics) => (None, diagnostics),
        Err(error) => (Some(redact_text(&failure_text(&error), &request_secrets(site))), error.get("diagnostics")),
    };
    let result = obj! { "ok": failure.is_none(), "latencyMs": since(start) };
    if let Some(failure) = &failure {
        result.set("reason", failure);
    }
    if diagnostics.get("mcpTools").truthy() {
        result.set("tools", diagnostics.get("mcpTools"));
    } else if diagnostics.truthy() {
        result.set("diagnostics", diagnostics);
    }
    let name = site.get("name").text();
    log_info!("[{name}] [{kind}] {}", failure.as_ref().map_or_else(|| "Healthy".into(), |failure| format!("Failed: {failure}")));
    if dry_run {
        return Ok(result);
    }
    publish_result(result, async |manager: &IncidentManager| match &failure {
        Some(failure) => manager.create_or_update_incident(kind, &format!("{name} check failed"), &format!("{kind}: {failure}"), "disrupted", site).await,
        None => manager.resolve_incident_if_existing(kind, site).await,
    }).await
}

// ---------- the words of Node ----------
/// What a message says of a value of the wrong type: `type number (5)`, `an instance of Array`.
pub(crate) fn received(value: &V) -> String {
    match value {
        V::Undefined | V::Null => value.text(),
        V::Arr(_) => "an instance of Array".into(),
        V::Obj(_) => "an instance of Object".into(),
        V::Str(text) => {
            let text = if text::len(text) > 28 { format!("{}...", text::cut(text, 25)) } else { text.to_string() };
            if text.contains('\'') { format!("type string ({})", v(text).json()) } else { format!("type string ('{text}')") }
        }
        V::Num(number) if *number == 0.0 && number.is_sign_negative() => "type number (-0)".into(),
        _ => format!("type {} ({})", value.type_of(), value.text()),
    }
}
/// The port as a number, or the error of Node for a port that is not one.
pub(crate) fn port_number(port: &V, zero: bool) -> Result<u16> {
    let number = port.num();
    let fits = (port.is_num() || port.as_str().is_some_and(|port| !text::trim(port).is_empty())) && number.fract() == 0.0 && (0.0..=65535.0).contains(&number);
    if !fits || port.as_num() == Some(0.0) && !zero {
        return Err(Error::named("RangeError", format!("Port should be {} 0 and < 65536. Received {}.", if zero { ">=" } else { ">" }, received(port))).code("ERR_SOCKET_BAD_PORT"));
    }
    Ok(number as u16)
}
/// The name of a system error: `ECONNREFUSED`.
pub(crate) fn errno_name(error: &std::io::Error) -> &'static str {
    use std::io::ErrorKind as Kind;
    match error.raw_os_error().unwrap_or(0) {
        libc::ECONNREFUSED => "ECONNREFUSED",
        libc::ECONNRESET => "ECONNRESET",
        libc::ECONNABORTED => "ECONNABORTED",
        libc::ETIMEDOUT => "ETIMEDOUT",
        libc::EHOSTUNREACH => "EHOSTUNREACH",
        libc::EHOSTDOWN => "EHOSTDOWN",
        libc::ENETUNREACH => "ENETUNREACH",
        libc::ENETDOWN => "ENETDOWN",
        libc::EADDRNOTAVAIL => "EADDRNOTAVAIL",
        libc::EADDRINUSE => "EADDRINUSE",
        libc::EAFNOSUPPORT => "EAFNOSUPPORT",
        libc::EACCES => "EACCES",
        libc::EPERM => "EPERM",
        libc::EPIPE => "EPIPE",
        libc::EINVAL => "EINVAL",
        libc::EMSGSIZE => "EMSGSIZE",
        libc::ENOBUFS => "ENOBUFS",
        libc::ENOMEM => "ENOMEM",
        libc::EMFILE => "EMFILE",
        libc::ENFILE => "ENFILE",
        libc::ENOENT => "ENOENT",
        libc::ENOTSOCK => "ENOTSOCK",
        libc::ENOTCONN => "ENOTCONN",
        libc::EPROTOTYPE => "EPROTOTYPE",
        libc::EPROTO => "EPROTO",
        libc::EIO => "EIO",
        _ => match error.kind() {
            Kind::UnexpectedEof => "ECONNRESET",
            Kind::TimedOut => "ETIMEDOUT",
            _ => "UNKNOWN",
        },
    }
}
/// `connect ECONNREFUSED 127.0.0.1:1`. `local`: the own address, which Node adds when the call itself fails.
pub(crate) fn address_error(call: &str, code: &str, address: &str, port: u16, local: Option<SocketAddr>) -> Error {
    let port = if port > 0 { format!(":{port}") } else { String::new() };
    let local = local.map_or_else(String::new, |local| format!(" - Local ({}:{})", local.ip(), local.port()));
    Error::new(format!("{call} {code} {address}{port}{local}")).code(code)
}

// ---------- addresses ----------
/// An address as Node shows it, and as the system takes it.
#[derive(Clone)]
pub(crate) struct Address {
    pub text: String,
    pub ip: IpAddr,
    scope: u32,
}
impl Address {
    pub fn socket(&self, port: u16) -> SocketAddr {
        match self.ip {
            IpAddr::V4(ip) => (ip, port).into(),
            IpAddr::V6(ip) => SocketAddrV6::new(ip, port, 0, self.scope).into(),
        }
    }
}
/// `net.isIP(host)`, with the address. An IPv6 address can name its network card: `fe80::1%en0`.
pub(crate) fn ip_of(host: &str) -> Option<Address> {
    let (plain, scope) = host.split_once('%').map_or((host, None), |(plain, scope)| (plain, Some(scope)));
    let ip: IpAddr = plain.parse().ok()?;
    let scope = match scope {
        None => 0,
        Some(name) if ip.is_ipv6() && re!("^[0-9a-zA-Z.:-]+$").test(name) => name.parse().unwrap_or_else(|_| card(name)),
        Some(_) => return None,
    };
    Some(Address { text: host.into(), ip, scope })
}
fn card(name: &str) -> u32 {
    // SAFETY: the name is a text with a zero at its end.
    std::ffi::CString::new(name).map_or(0, |name| unsafe { libc::if_nametoindex(name.as_ptr()) })
}
/// `dns.lookup(host, { all: true, family })`: the addresses in the order of the system. `family`: 0, 4 or 6.
pub(crate) async fn lookup(host: &str, family: u8) -> Result<Vec<Address>> {
    if let Some(address) = ip_of(host) {
        return Ok(vec![address]);
    }
    let fail = |code: &str| Error::new(format!("getaddrinfo {code} {host}")).code(code);
    let name = if host.is_ascii() {
        host.to_ascii_lowercase()
    } else {
        match url::Host::parse(host) {
            Ok(url::Host::Domain(name)) => name,
            Ok(ip) => ip.to_string(),
            Err(_) => return Err(fail("EINVAL")),
        }
    };
    if name.len() > 255 {
        return Err(fail("EINVAL"));
    }
    let Ok(name) = std::ffi::CString::new(name) else { return Err(fail("EINVAL")) };
    // The system may ask a server and wait, so it works beside the thread of the program.
    match tokio::task::spawn_blocking(move || system_lookup(&name, family)).await {
        Ok(Ok(list)) => Ok(list),
        Ok(Err(code)) => Err(fail(code)),
        Err(_) => Err(fail("EAI_FAIL")),
    }
}
fn system_lookup(name: &std::ffi::CStr, family: u8) -> std::result::Result<Vec<Address>, &'static str> {
    // SAFETY: `hints` is a plain C struct where zero means "not set". The list comes from getaddrinfo, each entry is checked for null
    // and read by the kind that it names, and the list is given back once, after the last use.
    unsafe {
        let mut hints: libc::addrinfo = std::mem::zeroed();
        hints.ai_family = match family { 4 => libc::AF_INET, 6 => libc::AF_INET6, _ => libc::AF_UNSPEC };
        hints.ai_socktype = libc::SOCK_STREAM;
        hints.ai_flags = if family == 0 { libc::AI_ADDRCONFIG } else { 0 };
        let mut first: *mut libc::addrinfo = std::ptr::null_mut();
        let code = libc::getaddrinfo(name.as_ptr(), std::ptr::null(), &raw const hints, &raw mut first);
        if code != 0 {
            return Err(match code {
                libc::EAI_AGAIN => "EAI_AGAIN",
                libc::EAI_FAIL => "EAI_FAIL",
                libc::EAI_FAMILY => "EAI_FAMILY",
                libc::EAI_MEMORY => "EAI_MEMORY",
                libc::EAI_SYSTEM => errno_name(&std::io::Error::last_os_error()),
                _ => "ENOTFOUND",
            });
        }
        let (mut list, mut at) = (Vec::new(), first);
        while let Some(entry) = at.as_ref() {
            if !entry.ai_addr.is_null() {
                if entry.ai_family == libc::AF_INET {
                    let ip = Ipv4Addr::from(u32::from_be((*entry.ai_addr.cast::<libc::sockaddr_in>()).sin_addr.s_addr));
                    list.push(Address { text: ip.to_string(), ip: ip.into(), scope: 0 });
                } else if entry.ai_family == libc::AF_INET6 {
                    let address = *entry.ai_addr.cast::<libc::sockaddr_in6>();
                    let ip = std::net::Ipv6Addr::from(address.sin6_addr.s6_addr);
                    list.push(Address { text: ip.to_string(), ip: ip.into(), scope: address.sin6_scope_id });
                }
            }
            at = entry.ai_next;
        }
        libc::freeaddrinfo(first);
        if list.is_empty() { Err("ENOTFOUND") } else { Ok(list) }
    }
}

// ---------- connections ----------
/// The time of the last step of a connection, for a limit that counts silence.
pub(crate) type Touched = Cell<Instant>;

async fn attempt(address: &Address, port: u16) -> Result<TcpStream> {
    let socket = if address.ip.is_ipv4() { TcpSocket::new_v4() } else { TcpSocket::new_v6() };
    let socket = socket.map_err(|error| address_error("connect", errno_name(&error), &address.text, port, None))?;
    // The system call is made here and not by tokio, because Node words an error of the call itself in another way than a refusal.
    if let Err(error) = start(&socket, address.socket(port)) {
        let code = errno_name(&error);
        return Err(address_error("connect", code, &address.text, port, socket.local_addr().ok().filter(|_| code != "ECONNREFUSED")));
    }
    let later = |error: std::io::Error| address_error("connect", errno_name(&error), &address.text, port, None);
    // SAFETY: the number of the socket moves from one owner to the next.
    let stream = TcpStream::from_std(unsafe { std::net::TcpStream::from_raw_fd(socket.into_raw_fd()) }).map_err(later)?;
    stream.writable().await.map_err(later)?;
    match stream.take_error() {
        Ok(None) => {
            let _ = stream.set_nodelay(true);
            Ok(stream)
        }
        Ok(Some(error)) | Err(error) => Err(later(error)),
    }
}
fn start(socket: &TcpSocket, to: SocketAddr) -> std::io::Result<()> {
    // SAFETY: the structs are plain C data, filled before the call, and the length is the length of the struct.
    let done = unsafe {
        match to {
            SocketAddr::V4(to) => {
                let mut raw: libc::sockaddr_in = std::mem::zeroed();
                raw.sin_family = libc::AF_INET as libc::sa_family_t;
                raw.sin_port = to.port().to_be();
                raw.sin_addr.s_addr = u32::from(*to.ip()).to_be();
                libc::connect(socket.as_raw_fd(), (&raw const raw).cast(), size_of_val(&raw) as libc::socklen_t)
            }
            SocketAddr::V6(to) => {
                let mut raw: libc::sockaddr_in6 = std::mem::zeroed();
                raw.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                raw.sin6_port = to.port().to_be();
                raw.sin6_addr.s6_addr = to.ip().octets();
                raw.sin6_scope_id = to.scope_id();
                libc::connect(socket.as_raw_fd(), (&raw const raw).cast(), size_of_val(&raw) as libc::socklen_t)
            }
        }
    };
    let error = std::io::Error::last_os_error();
    if done == 0 || matches!(error.raw_os_error(), Some(libc::EINPROGRESS | libc::EINTR)) { Ok(()) } else { Err(error) }
}
/// `net.connect(port, host)`: a name with several addresses gets one attempt for each, IPv4 and IPv6 in turn.
pub(crate) async fn connect(host: &str, port: u16, touched: &Touched) -> Result<TcpStream> {
    touched.set(Instant::now());
    let host = if host.is_empty() { "localhost" } else { host };
    if let Some(address) = ip_of(host) {
        return attempt(&address, port).await;
    }
    let found = lookup(host, 0).await?;
    touched.set(Instant::now());
    let first = found[0].ip.is_ipv4();
    let mut groups: [Vec<Address>; 2] = Default::default();
    for address in found {
        let group = &mut groups[usize::from(address.ip.is_ipv4() != first)];
        // Only try an address once.
        if !group.iter().any(|known| known.text == address.text) {
            group.push(address);
        }
    }
    let [mut ours, mut others] = groups.map(|group| group.into_iter());
    let mut addresses = Vec::new();
    loop {
        let pair = [ours.next(), others.next()];
        if pair.iter().all(Option::is_none) {
            break;
        }
        addresses.extend(pair.into_iter().flatten());
    }
    if let [address] = &addresses[..] {
        return attempt(address, port).await;
    }
    let errors = V::arr();
    let mut code = None;
    for (at, address) in addresses.iter().enumerate() {
        let work = attempt(address, port);
        let error = match if at + 1 < addresses.len() { tokio::time::timeout(std::time::Duration::from_millis(500), work).await } else { Ok(work.await) } {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(error)) => error,
            Err(_) => address_error("connect", "ETIMEDOUT", &address.text, port, None),
        };
        errors.push(obj! { "message": &error.message, "code": error.code.clone() });
        code = code.or(error.code);
    }
    Err(Error { code, ..Error::named("AggregateError", "").with("errors", errors) })
}
