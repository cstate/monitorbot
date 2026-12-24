use tokio::net::UdpSocket;

use super::{port_monitor::part_of, probe::{address_error, errno_name, lookup, port_number, publish_probe, received}};
use crate::prelude::*;

/// `Buffer.from(value, encoding)`
fn buffer(value: &V, encoding: &V) -> Result<Vec<u8>> {
    if value.is_arr() {
        return Ok(value.list().iter().map(|item| if item.num().is_finite() { item.num().trunc().rem_euclid(256.0) as u8 } else { 0 }).collect());
    }
    let Some(text) = value.as_str() else {
        return Err(Error::named("TypeError", format!("The first argument must be of type string or an instance of Buffer, ArrayBuffer, or Array or an Array-like Object. Received {}", received(value))));
    };
    let encoding = encoding.as_str().filter(|name| !name.is_empty()).unwrap_or("utf8");
    Ok(match encoding.to_lowercase().as_str() {
        "utf8" | "utf-8" => text.as_bytes().to_vec(),
        "latin1" | "binary" | "ascii" => text.encode_utf16().map(|unit| unit as u8).collect(),
        "utf16le" | "utf-16le" | "ucs2" | "ucs-2" => text.encode_utf16().flat_map(u16::to_le_bytes).collect(),
        "base64" | "base64url" => crypto::from_base64(text),
        // The bytes until the first pair that is no hex.
        "hex" => text.as_bytes().chunks_exact(2).map_while(|pair| std::str::from_utf8(pair).ok().filter(|pair| !pair.starts_with('+')).and_then(|pair| u8::from_str_radix(pair, 16).ok())).collect(),
        _ => return Err(Error::named("TypeError", format!("Unknown encoding: {encoding}")).code("ERR_UNKNOWN_ENCODING")),
    })
}
async fn inspect_udp(site: &V) -> Result<V> {
    let v6 = site.get("family") == V::Num(6.0);
    let port = port_number(&part_of(site, "udpConfig", "port")?, false)?;
    let host = site.get("host").or_else(|| site.get("url"));
    if !host.is_undefined() && !host.is_str() {
        return Err(Error::named("TypeError", format!("The \"address\" argument must be of type string. Received {}", received(&host))));
    }
    let host = host.as_str().filter(|host| !host.is_empty()).unwrap_or(if v6 { "::1" } else { "127.0.0.1" });
    let options = site.get("udpConfig");
    let system = |call: &'static str| move |error: std::io::Error| Error::new(format!("{call} {}", errno_name(&error))).code(errno_name(&error));
    let socket = UdpSocket::bind(if v6 { "[::]:0" } else { "0.0.0.0:0" }).await.map_err(system("bind"))?;
    // An address that does not resolve arrives here as an error.
    let address = lookup(host, if v6 { 6 } else { 4 }).await?.swap_remove(0);
    let refused = |code: &str| address_error("connect", code, host, port, None);
    if address.ip.is_ipv6() != v6 {
        return Err(refused("EINVAL"));
    }
    socket.connect(address.socket(port)).await.map_err(|error| refused(errno_name(&error)))?;
    socket.send(&buffer(&options.get("payload").nullish(""), &options.get("encoding"))?).await.map_err(system("send"))?;
    let mut reply = vec![0; 65536];
    let count = socket.recv(&mut reply).await.map_err(system("recvmsg"))?;
    let expected = options.get("expect");
    if !expected.is_undefined() {
        let expected = buffer(&expected, &options.get("encoding"))?;
        if !expected.is_empty() && !reply[..count].windows(expected.len()).any(|part| part == expected) {
            throw!("Unexpected UDP response");
        }
    }
    Ok(V::Undefined)
}
pub(crate) async fn udp_monitor(site: &V, dry_run: bool) -> Result<V> {
    let limit = site.get("timeout").or(5000).num();
    publish_probe(site, "udp-response", dry_run, js::with_timeout(limit, "No UDP reply before timeout", inspect_udp(site))).await
}
