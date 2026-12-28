pub mod api_monitor;
pub mod dns_monitor;
pub mod http_monitor;
pub mod mcp_monitor;
pub mod ping_monitor;
pub mod port_monitor;
pub mod probe;
mod inflate;
mod request;
pub mod ssl_monitor;
mod tls;
pub mod udp_monitor;

use crate::prelude::*;

/// Runs one check. `kind` is the type of the monitor. The answer has `ok`, `latencyMs`, `reason`, `diagnostics` and `publications`.
/// `dry_run`: only look, and publish nothing (a worker does that).
pub async fn check(kind: &str, site: &V, dry_run: bool) -> Result<V> {
    match kind {
        "http" => http_monitor::http_probe(site, dry_run, "http-status").await,
        "api" => api_monitor::api_monitor(site, dry_run).await,
        "udp" => udp_monitor::udp_monitor(site, dry_run).await,
        "tcp" | "port" => port_monitor::port_monitor(site, dry_run).await,
        "ssl" => ssl_monitor::ssl_monitor(site, dry_run).await,
        "dns" => dns_monitor::dns_monitor(site, dry_run).await,
        "mcp" => mcp_monitor::mcp_monitor(site, dry_run).await,
        "ping" => ping_monitor::ping_monitor(site, dry_run).await,
        _ => return Err(Error::named("TypeError", "this.checks[monitor.type] is not a function")),
    }
}
