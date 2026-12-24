use std::process::Stdio;

use tokio::io::AsyncReadExt;

use super::{port_monitor::host_of, probe::{ip_of, publish_probe}};
use crate::prelude::*;

/// The `ping` program of the system, with the same arguments and the same reading of its answer as the npm package `ping`.
async fn alive(host: &str, timeout: f64) -> Result<bool> {
    let (mac, v6) = (cfg!(target_os = "macos"), ip_of(host).is_some_and(|address| address.ip.is_ipv6()));
    if mac && v6 {
        throw!("There is no timeout option on ping6");
    }
    let timeout = if timeout.is_nan() || timeout == 0.0 { 2.0 } else { timeout };
    let wait = js::json::number(if mac { timeout * 1000.0 } else { timeout });
    let mut command = tokio::process::Command::new(if mac { "/sbin/ping" } else if v6 { "ping6" } else { "ping" });
    command.args(["-n", "-W", &wait, "-c", "1", "-s", "56", host]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    if !mac {
        command.env("LANG", "C");
    }
    let failed = || Error::new("ping.probe: there was an error while executing the ping program. . Check the path or permissions...");
    let mut child = command.spawn().map_err(|_| failed())?;
    let (Some(mut out), Some(mut errors)) = (child.stdout.take(), child.stderr.take()) else { return Err(failed()) };
    // Both streams make one text, in the order of their arrival.
    let (mut text, mut one, mut two) = (Vec::new(), [0; 4096], [0; 4096]);
    let (mut out_open, mut errors_open) = (true, true);
    while out_open || errors_open {
        tokio::select! {
            count = out.read(&mut one), if out_open => match count { Ok(count) if count > 0 => text.extend_from_slice(&one[..count]), _ => out_open = false },
            count = errors.read(&mut two), if errors_open => match count { Ok(count) if count > 0 => text.extend_from_slice(&two[..count]), _ => errors_open = false },
        }
    }
    let _ = child.wait().await;
    let text = String::from_utf8_lossy(&text);
    // The first line with text is the header. The lines of the answers come next, until the statistics that start with ---.
    for line in text.split('\n').filter(|line| !line.trim_end_matches(['\r', ' ']).is_empty()).skip(1) {
        if line.matches('=').count() >= 3 && re!("([0-9.]+)[ ]*ms").test(line) {
            return Ok(true);
        }
        if line.contains("---") {
            break;
        }
    }
    Ok(false)
}
pub(crate) async fn ping_monitor(site: &V, dry_run: bool) -> Result<V> {
    publish_probe(site, "ping", dry_run, async {
        let host = host_of(site)?;
        if !alive(&host.text(), (site.get("timeout").or(5000).num() / 1000.0).ceil()).await? {
            throw!("Host unreachable");
        }
        Ok(V::Undefined)
    }).await
}
