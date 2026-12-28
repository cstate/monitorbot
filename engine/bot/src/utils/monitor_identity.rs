use crate::prelude::*;

fn group_of(kind: &str) -> Option<(&'static str, &'static str, &'static str)> {
    Some(match kind {
        "http-status" => ("httpMonitor", "urls", "http"),
        "ssl-certificate" => ("sslMonitor", "sites", "ssl"),
        "dns-resolution" => ("dnsMonitor", "sites", "dns"),
        "port-connectivity" => ("portMonitor", "sites", "port"),
        "ping" => ("pingMonitor", "sites", "ping"),
        "mcp-server" => ("mcpMonitor", "sites", "mcp"),
        _ => return None,
    })
}
/// The id of a monitor, and whether the old state files can mean more than one monitor by its name.
pub fn monitor_identity(kind: &str, site: &V, config: &V) -> (String, bool) {
    let (group, key, short) = group_of(kind).unwrap_or(("undefined", "undefined", "undefined"));
    let configured = config.get(group).get(key).list();
    let matching: Vec<usize> = (0..configured.len()).filter(|at| configured[*at].get("name") == site.get("name")).collect();
    let index = configured.iter().position(|candidate| candidate == site);
    // Runtime supplies the same fallback id that appears in /v1/monitors. Explicit
    // ids remain stable across display-name and configuration-order changes.
    let id = site.get("id").or_else(|| match (index, &matching[..]) {
        (Some(index), _) => v(format!("{short}-{}", index + 1)),
        (None, [only]) => configured[*only].get("id").or_else(|| v(format!("{short}-{}", only + 1))),
        _ => {
            let parts = arr![kind, site.get("name"), site.get("url"), site.get("dnsConfig"), site.get("portConfig")];
            v(format!("check-{}", &crypto::sha256_hex(parts.json())[..16]))
        }
    });
    (id.text(), matching.len() > 1)
}
