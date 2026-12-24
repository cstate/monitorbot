use std::time::{Duration, Instant};

use super::probe::{connect, errno_name, port_number, publish_probe, received};
use crate::prelude::*;

/// The host of a check: a name, or the host of an address with `http:`.
pub(crate) fn host_of(site: &V) -> Result<V> {
    let host = site.get("host").or_else(|| site.get("url"));
    if re!("^https?:").test(host.text()) {
        let url = url::Url::parse(&host.text()).map_err(|_| Error::named("TypeError", "Invalid URL").code("ERR_INVALID_URL"))?;
        return Ok(v(url.host_str().unwrap_or("")));
    }
    Ok(host)
}
/// `site.portConfig.port`, with the error of Node for a check without such a part.
pub(crate) fn part_of(site: &V, name: &str, key: &str) -> Result<V> {
    let part = site.get(name);
    if part.is_nullish() {
        return Err(Error::named("TypeError", format!("Cannot read properties of {} (reading '{key}')", part.text())));
    }
    Ok(part.get(key))
}
async fn inspect_port(site: &V) -> Result<V> {
    let limit = site.get("timeout").or(15000);
    if !limit.is_num() {
        return Err(Error::named("TypeError", format!("The \"msecs\" argument must be of type number. Received {}", received(&limit))));
    }
    if !limit.is_finite() || limit.num() < 0.0 {
        return Err(Error::named("RangeError", format!("The value of \"msecs\" is out of range. It must be a non-negative finite number. Received {limit}")));
    }
    let limit = Duration::from_secs_f64(limit.num().clamp(1.0, 2_147_483_647.0) / 1000.0);
    let host = host_of(site)?;
    let port = part_of(site, "portConfig", "port")?;
    if let Some(path) = port.as_str().filter(|port| !(text::number(port) >= 0.0)) {
        // Node takes a text that is no number as the path of a local socket.
        let failed = |error: std::io::Error| Error::new(format!("connect {} {path}", errno_name(&error)));
        return tokio::net::UnixStream::connect(path).await.map(|_| V::Undefined).map_err(failed);
    }
    if port.is_undefined() || port.is_object() {
        return Err(Error::named("TypeError", "The \"options\" or \"port\" or \"path\" argument must be specified"));
    }
    if !port.is_num() && !port.is_str() {
        return Err(Error::named("TypeError", format!("The \"options.port\" property must be one of type number or string. Received {}", received(&port))));
    }
    let port = port_number(&port, true)?;
    // The limit counts silence: it starts again when the name has its addresses.
    let touched = Cell::new(Instant::now());
    let watch = async {
        while touched.get().elapsed() < limit {
            tokio::time::sleep_until((touched.get() + limit).into()).await;
        }
    };
    tokio::select! {
        biased;
        done = connect(host.s(), port, &touched) => done.map(|_| V::Undefined),
        () = watch => Err(Error::new("Timeout")),
    }
}
pub(crate) async fn port_monitor(site: &V, dry_run: bool) -> Result<V> {
    publish_probe(site, "port-connectivity", dry_run, inspect_port(site)).await
}
