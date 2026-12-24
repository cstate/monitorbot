//! The address of the person behind a reverse proxy. `X-Forwarded-For` counts only when a trusted proxy sent it,
//! because every client can write that header. The rightmost address that is not a trusted proxy is the client.
use std::net::IpAddr;

use crate::prelude::*;

const PRIVATE_RANGES: [&str; 6] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10"];
fn plain(value: &str) -> String {
    let value = re!(r"^\[([^\]]+)\](?::\d+)?$").swap(text::trim(value), "$1");
    let value = re!(r"^(\d+\.\d+\.\d+\.\d+):\d+$").swap(value, "$1");
    re!(r"^::ffff:(?=\d+\.)", "i").swap(re!("%.*$").swap(value, ""), "")
}

/// Ranges of IPv6. An IPv4 address counts as `::ffff:<address>`, so both ways to write it match.
pub struct TrustedProxies(Vec<(u128, u32)>);
fn number(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(ip) => ip.to_ipv6_mapped().into(),
        IpAddr::V6(ip) => ip.into(),
    }
}
impl TrustedProxies {
    pub fn new(list: &V) -> Result<TrustedProxies> {
        let mut out = vec![(number([127, 0, 0, 0].into()), 104), (1, 128)];
        let entries = list.list().into_iter().flat_map(|item| match item.s() {
            "private" => PRIVATE_RANGES.map(String::from).to_vec(),
            "loopback" => vec![],
            other => vec![other.to_string()],
        });
        for entry in entries {
            let mut parts = entry.split('/');
            let (address, bits, more) = (parts.next().unwrap_or(""), parts.next(), parts.next());
            let range = address.parse::<IpAddr>().ok().and_then(|ip| {
                let most = if ip.is_ipv4() { 32 } else { 128 };
                let size = match bits {
                    None => most,
                    Some(bits) if bits.bytes().all(|b| b.is_ascii_digit()) => bits.parse().ok()?,
                    Some(_) => return None,
                };
                (more.is_none() && size <= most).then_some((number(ip), size + 128 - most))
            });
            let Some(range) = range else { throw!("MONITORBOT_TRUSTED_PROXIES: \"{entry}\" is not an address, a range such as 10.0.0.0/8, or \"private\".") };
            out.push(range);
        }
        Ok(TrustedProxies(out))
    }
    pub fn has(&self, address: &str) -> bool {
        address.parse().is_ok_and(|ip| self.0.iter().any(|(range, bits)| (number(ip) ^ range).leading_zeros() >= *bits))
    }
}
pub fn client_address(remote: &str, headers: &Headers, trusted: &TrustedProxies) -> String {
    let mut address = plain(remote);
    if !trusted.has(&address) {
        return address;
    }
    for hop in headers.text("x-forwarded-for").split(',').rev() {
        let next = plain(hop);
        if next.parse::<IpAddr>().is_err() {
            break;
        }
        address = next;
        if !trusted.has(&address) {
            break;
        }
    }
    address
}
/// One household or office can hold a whole /64, so IPv6 clients share the limit of their /64.
pub fn client_group(address: &str) -> String {
    match address.parse::<IpAddr>() {
        Ok(IpAddr::V6(ip)) => ip.segments()[..4].iter().map(|part| format!("{part:x}")).collect::<Vec<_>>().join(":") + "::/64",
        _ => address.into(),
    }
}
