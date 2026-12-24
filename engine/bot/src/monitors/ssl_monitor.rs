use std::time::Instant;

use super::{
    probe::{connect, publish_result, since},
    tls::{Until, close, secure},
};
use crate::{config::config::config, prelude::*, utils::incident_manager::IncidentManager};

/// The time when the certificate ends, in seconds.
async fn inspect_certificate(host: &str, port: u16) -> Result<Until> {
    let work = async {
        let stream = connect(host, port, &Cell::new(Instant::now())).await?;
        let (stream, until) = secure(stream, host, host, false).await?;
        close(stream);
        Ok(until)
    };
    // A limit for the whole check. A slow server must not start it again with every byte.
    js::with_timeout(15000.0, "SSL check timed out", work).await
}
fn threshold_days(value: &V) -> Option<f64> {
    if !value.is_num() && value.as_str().is_none_or(|value| text::trim(value).is_empty()) {
        return None;
    }
    Some(value.num()).filter(|days| days.is_finite() && *days >= 0.0)
}
pub(crate) async fn ssl_monitor(site: &V, dry_run: bool) -> Result<V> {
    let started = Instant::now();
    let raw = site.get("url").or_else(|| site.get("host")).text();
    let target = if re!("^https?:\\/\\/").test(&raw) { raw } else { format!("https://{raw}") };
    let target = url::Url::parse(&target).map_err(|_| Error::named("TypeError", "Invalid URL").code("ERR_INVALID_URL"))?;
    let port = target.port().filter(|port| *port > 0).unwrap_or(443);
    // Order: this monitor's own days (set in the console or the monitor JSON), then the global `sslMonitor` block
    // (a JSON block replaces the built-in one, so it may carry none), then 14.
    let threshold = match threshold_days(&site.get("expirationThresholdDays")) {
        Some(days) => days,
        None => threshold_days(&config()?.dig("sslMonitor.expirationThresholdDays")).unwrap_or(14.0),
    };
    let name = site.get("name").text();
    let result = inspect_certificate(target.host_str().unwrap_or("").trim_matches(['[', ']']), port).await;
    let latency = since(started);
    let problem = match result {
        Err(error) => Some((format!("{name} SSL connection error!"), error.message, "disrupted")),
        Ok(until) => {
            let left = until as f64 * 1000.0 - js::now();
            let days = text::round(left / (1000.0 * 60.0 * 60.0 * 24.0));
            // A certificate that ends soon still works, so it is a notice. It never becomes an outage by itself.
            if left <= 0.0 {
                Some((format!("{name} SSL certificate has expired!"), "Certificate has expired".into(), "disrupted"))
            } else if days < threshold {
                Some((format!("{name} SSL certificate expiring soon!"), format!("Certificate expires in {} days", v(days)), "notice"))
            } else {
                None
            }
        }
    }.map(|(title, reason, severity)| (title, format!("SSL Check failed: {reason}"), severity));
    log_info!("[{name}] {}", problem.as_ref().map_or("SSL Check successful", |(_, reason, _)| reason));
    let outcome = obj! { "ok": problem.is_none(), "latencyMs": latency };
    if let Some((_, reason, severity)) = &problem {
        outcome.set("reason", reason);
        outcome.set("severity", *severity);
    }
    let action = if problem.is_some() { "create or update incident" } else { "resolve incident if existing" };
    if dry_run {
        log_info!("  [TEST MODE] Would {action}: ssl-certificate");
        outcome.set("publications", V::arr());
        return Ok(outcome);
    }
    log_info!("[{name}] Taking action: {action}");
    publish_result(outcome, async |manager: &IncidentManager| match &problem {
        Some((title, reason, severity)) => manager.create_or_update_incident("ssl-certificate", title, reason, severity, site).await,
        None => manager.resolve_incident_if_existing("ssl-certificate", site).await,
    }).await
}
