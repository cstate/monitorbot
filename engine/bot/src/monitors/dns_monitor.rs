use std::{
    net::{Ipv6Addr, SocketAddr},
    time::Duration,
};

use hickory_resolver::{
    proto::{
        op::{Message, MessageType, OpCode, Query, ResponseCode},
        rr::{DNSClass, Name, RData, RecordType},
    },
    system_conf::read_system_conf,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::{Instant, timeout_at},
};

use super::probe::{ip_of, publish_probe, received};
use crate::prelude::*;

/// The code of a question that has no answer, such as `ENOTFOUND`.
type Failed = &'static str;
type Asked<T> = std::result::Result<T, Failed>;

// ---------- names and values ----------
/// A name as text, without the last dot. Odd characters have a backslash, or their number.
fn text_of(name: &Name) -> String {
    let labels = name.iter().map(|label| {
        label.iter().fold(String::new(), |text, &byte| match byte {
            b'"' | b'.' | b';' | b'\\' | b'(' | b')' | b'@' | b'$' => text + "\\" + &char::from(byte).to_string(),
            b' '..=b'~' => text + &char::from(byte).to_string(),
            _ => text + &format!("\\{byte:03}"),
        })
    });
    labels.collect::<Vec<_>>().join(".")
}
fn name_of(host: &str) -> Asked<Name> {
    let bad = "EBADNAME";
    let (mut labels, mut rest) = (vec![Vec::new()], host.bytes());
    while let Some(byte) = rest.next() {
        if byte == b'.' {
            labels.push(Vec::new());
            continue;
        }
        let byte = if byte != b'\\' {
            byte
        } else {
            match rest.next().ok_or(bad)? {
                first @ b'0'..=b'9' => {
                    let number = [first, rest.next().ok_or(bad)?, rest.next().ok_or(bad)?];
                    std::str::from_utf8(&number).ok().and_then(|number| number.parse().ok()).ok_or(bad)?
                }
                byte => byte,
            }
        };
        if !byte.is_ascii_alphanumeric() && !b"-._/*".contains(&byte) {
            return Err(bad);
        }
        if let Some(label) = labels.last_mut() {
            label.push(byte);
        }
    }
    if labels.last().is_some_and(Vec::is_empty) {
        labels.pop();
    }
    if labels.len() == 1 && labels[0].is_empty() {
        labels.pop();
    }
    if labels.iter().any(Vec::is_empty) {
        return Err(bad);
    }
    Name::from_labels(labels.iter().map(Vec::as_slice)).map_err(|_| bad)
}
fn text_of_ip(ip: &Ipv6Addr) -> String {
    // The old form of an IPv4 address in IPv6 keeps its dots, as in the C library.
    match ip.segments() {
        [0, 0, 0, 0, 0, 0, high, low] if high != 0 => format!("::{}.{}.{}.{}", high >> 8, high & 255, low >> 8, low & 255),
        _ => ip.to_string(),
    }
}
fn latin(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| char::from(*byte)).collect()
}
/// One record as Node shows it. `any`: the form in the answer to a question for every type.
fn value_of(data: &RData, ttl: u32, any: bool) -> V {
    let named = |name: &Name, kind: &str| if any { obj! { "value": text_of(name), "type": kind } } else { v(text_of(name)) };
    match data {
        RData::A(ip) if any => obj! { "address": ip.0.to_string(), "ttl": ttl, "type": "A" },
        RData::A(ip) => v(ip.0.to_string()),
        RData::AAAA(ip) if any => obj! { "address": text_of_ip(&ip.0), "ttl": ttl, "type": "AAAA" },
        RData::AAAA(ip) => v(text_of_ip(&ip.0)),
        RData::CNAME(name) => named(&name.0, "CNAME"),
        RData::NS(name) => named(&name.0, "NS"),
        RData::PTR(name) => named(&name.0, "PTR"),
        RData::MX(mx) => obj! { "exchange": text_of(&mx.exchange), "priority": mx.preference, "type": "MX" },
        RData::TXT(txt) => {
            let parts = txt.txt_data.iter().map(|part| v(latin(part))).collect::<V>();
            if any { obj! { "entries": parts, "type": "TXT" } } else { parts }
        }
        RData::SRV(srv) => obj! { "name": text_of(&srv.target), "port": srv.port, "priority": srv.priority, "weight": srv.weight, "type": "SRV" },
        RData::NAPTR(naptr) => obj! {
            "flags": latin(&naptr.flags), "service": latin(&naptr.services), "regexp": latin(&naptr.regexp), "replacement": text_of(&naptr.replacement),
            "order": naptr.order, "preference": naptr.preference, "type": "NAPTR"
        },
        RData::SOA(soa) => {
            let value = obj! {
                "nsname": text_of(&soa.mname), "hostmaster": text_of(&soa.rname), "serial": soa.serial, "refresh": soa.refresh, "retry": soa.retry, "expire": soa.expire, "minttl": soa.minimum
            };
            if any {
                value.set("type", "SOA");
            }
            value
        }
        RData::CAA(caa) => obj! { "critical": u16::from(caa.flags()), "type": "CAA", [&caa.tag]: latin(&caa.value) },
        // The data is a buffer on Node, and a buffer has no text in JSON.
        RData::TLSA(tlsa) => obj! { "certUsage": u16::from(u8::from(tlsa.cert_usage)), "selector": u16::from(u8::from(tlsa.selector)), "match": u16::from(u8::from(tlsa.matching)), "data": obj! {}, "type": "TLSA" },
        _ => V::Undefined,
    }
}
/// The records of an answer that belong to the question.
fn pick(answer: &Message, kind: RecordType, host: &str) -> Asked<Vec<V>> {
    let of = |kind: RecordType, any: bool| -> Vec<V> {
        answer.answers.iter().filter(|record| record.dns_class == DNSClass::IN && record.data.record_type() == kind).map(|record| value_of(&record.data, record.ttl, any)).collect()
    };
    if answer.answers.iter().any(|record| matches!(&record.data, RData::CAA(caa) if caa.value.is_empty())) {
        return Err("EBADRESP");
    }
    let list = of(kind, false);
    match kind {
        RecordType::SOA => list.into_iter().next().map(|soa| vec![soa]).ok_or("EBADRESP"),
        _ if answer.answers.is_empty() => Err("ENODATA"),
        // A name that only points to another name is an answer without addresses.
        RecordType::A | RecordType::AAAA if list.is_empty() && of(RecordType::CNAME, false).is_empty() => Err("ENODATA"),
        // As on Node, addresses without another name mean that the name is its own.
        RecordType::CNAME => list.into_iter().next().or_else(|| (!of(RecordType::A, false).is_empty()).then(|| v(host))).map(|name| vec![name]).ok_or("ENODATA"),
        RecordType::NS | RecordType::PTR if list.is_empty() => Err("ENODATA"),
        RecordType::ANY => {
            use RecordType as Type;
            let mut all: Vec<V> = of(Type::CNAME, true).into_iter().take(1).collect();
            if all.is_empty() {
                all = of(Type::A, true);
            }
            all.extend([Type::AAAA, Type::MX, Type::NS, Type::TXT, Type::SRV, Type::PTR, Type::NAPTR, Type::SOA, Type::CAA, Type::TLSA].into_iter().flat_map(|kind| of(kind, true)));
            Ok(all)
        }
        _ => Ok(list),
    }
}

// ---------- questions ----------
/// Sends one question to one server. After an answer that is too long for UDP (`long`), all questions go with TCP.
async fn exchange(server: SocketAddr, question: &Message, until: Instant, long: &Flag) -> Asked<Message> {
    let refused = |_: std::io::Error| "ECONNREFUSED";
    let bytes = question.to_vec().map_err(|_| "EBADNAME")?;
    let read = |data: &[u8]| Message::from_vec(data).map_err(|_| "EBADRESP");
    // An answer to another question does not count.
    let fits = |answer: &Message| {
        let same = |(own, other): (&Query, &Query)| own.query_type() == other.query_type() && own.query_class() == other.query_class() && text_of(own.name()).eq_ignore_ascii_case(&text_of(other.name()));
        answer.metadata.id == question.metadata.id && question.queries.len() == answer.queries.len() && question.queries.iter().zip(&answer.queries).all(same)
    };
    let by_udp = async {
        let own: SocketAddr = if server.is_ipv4() { ([0, 0, 0, 0], 0).into() } else { (Ipv6Addr::UNSPECIFIED, 0).into() };
        let socket = tokio::net::UdpSocket::bind(own).await.map_err(refused)?;
        socket.connect(server).await.map_err(refused)?;
        socket.send(&bytes).await.map_err(refused)?;
        let mut buffer = vec![0; 65535];
        loop {
            let count = socket.recv(&mut buffer).await.map_err(refused)?;
            let answer = read(&buffer[..count])?;
            if fits(&answer) {
                return Asked::Ok(answer);
            }
        }
    };
    if !long.get() {
        let answer = timeout_at(until, by_udp).await.map_err(|_| "ETIMEOUT")??;
        if !answer.metadata.truncation {
            return Ok(answer);
        }
        long.set(true);
    }
    let by_tcp = async {
        let mut stream = tokio::net::TcpStream::connect(server).await.map_err(refused)?;
        let size = u16::try_from(bytes.len()).map_err(|_| "EBADNAME")?;
        stream.write_all(&[&size.to_be_bytes()[..], &bytes].concat()).await.map_err(refused)?;
        loop {
            let size = stream.read_u16().await.map_err(refused)?;
            let mut buffer = vec![0; size.into()];
            stream.read_exact(&mut buffer).await.map_err(refused)?;
            let answer = read(&buffer)?;
            if fits(&answer) {
                return Asked::Ok(answer);
            }
        }
    };
    timeout_at(until, by_tcp).await.map_err(|_| "ETIMEOUT")?
}
/// Asks the servers in turn, up to twice each, until one answers. The server with the fewest failures is next.
/// An answer that reports a failure of the server is an answer too.
async fn ask(host: &str, kind: RecordType, servers: &[SocketAddr], timeout: f64) -> Asked<Message> {
    let name = name_of(host)?;
    if re!("\\.onion\\.?$", "i").test(host) {
        return Err("ENOTFOUND");
    }
    let mut question = Message::new(0, MessageType::Query, OpCode::Query);
    question.metadata.recursion_desired = true;
    question.add_query(Query::query(name, kind));

    // A question is given up only on a step of a timer that starts with the first question.
    let (began, step, least) = (Instant::now(), timeout.min(1000.0), timeout.clamp(250.0, 5000.0));
    let mut now = 0.001;
    let long = Flag::default();
    let mut failures = vec![0; servers.len()];
    let mut last = "ETIMEOUT";
    for count in 0..servers.len() * 2 {
        let Some(at) = (0..servers.len()).min_by_key(|at| failures[*at]) else { break };
        // The second round waits up to twice as long, with some chance in it.
        let chance = crypto::random(2).iter().fold(0.0, |sum, byte| sum * 256.0 + f64::from(*byte)) / 65535.0;
        let limit = if count < servers.len() { least } else { least * (2.0 - chance) };
        let end = ((now + limit) / step).ceil() * step;
        let until = began + Duration::from_secs_f64(end / 1000.0);
        question.metadata.id = crypto::random(2).iter().fold(0, |id, byte| id << 8 | u16::from(*byte));
        last = match exchange(servers[at], &question, until, &long).await {
            Err(code) => code,
            Ok(answer) => {
                return match answer.metadata.response_code {
                    ResponseCode::ServFail => Err("ESERVFAIL"),
                    ResponseCode::NotImp => Err("ENOTIMP"),
                    ResponseCode::Refused => Err("EREFUSED"),
                    ResponseCode::FormErr => Err("EFORMERR"),
                    ResponseCode::NXDomain => Err("ENOTFOUND"),
                    ResponseCode::NoError if answer.answers.is_empty() => Err("ENODATA"),
                    _ => Ok(answer),
                };
            }
        };
        now = if last == "ETIMEOUT" { end } else { began.elapsed().as_secs_f64() * 1000.0 };
        failures[at] += 1;
    }
    Err(last)
}

// ---------- settings ----------
fn wrong_type(what: &str, wanted: &str, value: &V) -> Error {
    Error::named("TypeError", format!("The \"{what}\" {wanted}. Received {}", received(value))).code("ERR_INVALID_ARG_TYPE")
}
/// `resolver.setServers(servers)`
fn own_servers(servers: &V) -> Result<Vec<SocketAddr>> {
    if !servers.is_arr() {
        return Err(wrong_type("servers", "argument must be an instance of Array", servers));
    }
    let mut list = Vec::new();
    for (index, server) in servers.list().iter().enumerate() {
        let Some(text) = server.as_str() else { return Err(wrong_type(&format!("servers[{index}]"), "argument must be of type string", server)) };
        let split = re!("(^.+?)(?::(\\d+))?$").exec(text);
        let inside = re!("^\\[([^[\\]]*)\\]").exec(text);
        let (host, port) = split.as_ref().map_or(("", ""), |split| (split.s(1), split.s(2)));
        let inside = inside.as_ref().and_then(|inside| ip_of(inside.s(1)));
        let found = ip_of(text).map(|address| (address, "")).or_else(|| inside.or_else(|| ip_of(host)).map(|address| (address, port)));
        let Some((address, port)) = found else { return Err(Error::named("TypeError", format!("Invalid IP address: {text}")).code("ERR_INVALID_IP_ADDRESS")) };
        let number = Some(text::number(port)).filter(|port| *port > 0.0).unwrap_or(53.0);
        if number > 65535.0 {
            return Err(Error::named("RangeError", format!("Port should be >= 0 and < 65536. Received type number ({}).", v(number))).code("ERR_SOCKET_BAD_PORT"));
        }
        let address = address.socket(number as u16);
        if !list.contains(&address) {
            list.push(address);
        }
    }
    Ok(list)
}
/// The servers of this computer.
fn system_servers() -> Vec<SocketAddr> {
    let mut list = Vec::new();
    if cfg!(target_vendor = "apple") {
        let servers = read_system_conf().map(|(config, _)| config.name_servers().to_vec()).unwrap_or_default();
        list.extend(servers.iter().map(|server| SocketAddr::new(server.ip, server.connections.first().map_or(53, |connection| connection.port))));
    } else {
        let text = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
        let names = text.lines().filter_map(|line| line.trim().strip_prefix("nameserver")).filter(|names| names.starts_with([' ', '\t']));
        // A server that is not an address is left out.
        list.extend(names.flat_map(|names| names.split([' ', '\t', ','])).flat_map(|name| own_servers(&arr![name]).unwrap_or_default()));
    }
    let mut seen = Vec::new();
    list.retain(|server| !seen.contains(server) && { seen.push(*server); true });
    if list.is_empty() { vec![([127, 0, 0, 1], 53).into()] } else { list }
}
fn timeout_of(site: &V) -> Result<f64> {
    let timeout = site.get("timeout").or(5000);
    let Some(limit) = timeout.as_num() else { return Err(wrong_type("options.timeout", "property must be of type number", &timeout)) };
    if limit.fract() != 0.0 || !(-1.0..=2_147_483_647.0).contains(&limit) {
        let rule = if limit.fract() == 0.0 { ">= -1 && <= 2147483647" } else { "an integer" };
        return Err(Error::named("RangeError", format!("The value of \"options.timeout\" is out of range. It must be {rule}. Received {timeout}")).code("ERR_OUT_OF_RANGE"));
    }
    Ok(if limit < 0.0 { 2000.0 } else { limit })
}
async fn inspect_dns(site: &V) -> Result<V> {
    let options = site.get("dnsConfig");
    let timeout = timeout_of(site)?;
    if options.is_nullish() {
        return Err(Error::named("TypeError", format!("Cannot read properties of {} (reading 'servers')", options.text())));
    }
    let servers = if options.get("servers").truthy() { own_servers(&options.get("servers"))? } else { system_servers() };
    let kind = options.get("recordType");
    let (record, call) = match kind.as_str() {
        None if kind.is_undefined() => (RecordType::A, "A"),
        None => return Err(wrong_type("rrtype", "argument must be of type string", &kind)),
        Some("A") => (RecordType::A, "A"),
        Some("AAAA") => (RecordType::AAAA, "Aaaa"),
        Some("ANY") => (RecordType::ANY, "Any"),
        Some("CAA") => (RecordType::CAA, "Caa"),
        Some("CNAME") => (RecordType::CNAME, "Cname"),
        Some("MX") => (RecordType::MX, "Mx"),
        Some("NAPTR") => (RecordType::NAPTR, "Naptr"),
        Some("NS") => (RecordType::NS, "Ns"),
        Some("PTR") => (RecordType::PTR, "Ptr"),
        Some("SOA") => (RecordType::SOA, "Soa"),
        Some("SRV") => (RecordType::SRV, "Srv"),
        Some("TLSA") => (RecordType::TLSA, "Tlsa"),
        Some("TXT") => (RecordType::TXT, "Txt"),
        Some(other) => return Err(Error::named("TypeError", format!("The argument 'rrtype' is invalid. Received '{other}'")).code("ERR_INVALID_ARG_VALUE")),
    };
    let host = options.get("host");
    let Some(host) = host.as_str() else { return Err(wrong_type("name", "argument must be of type string", &host)) };
    if host.contains('\0') {
        let shown = host.replace('\0', "\\x00");
        return Err(Error::named("TypeError", format!("The argument 'name' must be a string without null bytes. Received '{shown}'")).code("ERR_INVALID_ARG_VALUE"));
    }
    let ascii = if host.is_ascii() { host.to_ascii_lowercase() } else { url::Host::parse(host).map(|name| name.to_string()).unwrap_or_default() };
    let answer = if servers.is_empty() { Err("UNKNOWN_ARES_ERROR") } else { ask(&ascii, record, &servers, timeout).await };
    let answers = answer.and_then(|answer| pick(&answer, record, &ascii)).map_err(|code| Error::new(format!("query{call} {code} {host}").trim_end()).code(code))?;
    if answers.is_empty() {
        throw!("No DNS answers");
    }
    let values = answers.iter().map(|answer| if answer.is_arr() { v(answer.join("")) } else if answer.is_obj() { answer.get("exchange").or_else(|| answer.get("value")).or_else(|| answer.get("name")).or_else(|| v(answer.json())) } else { answer.clone() }).collect::<V>();
    let expected = options.get("expectedValue");
    let wanted = if expected.is_arr() { expected.clone() } else { arr![&expected] };
    if !expected.is_undefined() && !wanted.every(|value| values.includes(value)) {
        throw!("Unexpected DNS result");
    }
    Ok(V::Undefined)
}
pub(crate) async fn dns_monitor(site: &V, dry_run: bool) -> Result<V> {
    publish_probe(site, "dns-resolution", dry_run, inspect_dns(site)).await
}
