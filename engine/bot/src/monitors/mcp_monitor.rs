use std::time::Instant;

use super::{http_monitor::request_once, probe::publish_probe};
use crate::{
    mcp_tools::{Next, Talk},
    prelude::*,
};

/// Does the server answer as an MCP server, and which tools does it give? The runtime compares them with the last list.
async fn inspect(site: &V) -> Result<V> {
    let (limit, start) = (site.get("timeout").or(15000).num(), Instant::now());
    let mut talk = Talk::new(site.get("auth").truthy() || !site.get("headers").entries().is_empty());
    loop {
        let (own, body) = talk.ask();
        let left = limit - start.elapsed().as_secs_f64() * 1000.0;
        if left <= 0.0 {
            throw!("No complete response within {limit} ms");
        }
        let headers = obj! { ..&site.get("headers") };
        for (name, value) in own {
            headers.set(name, value);
        }
        let answer = request_once(&obj! { ..site, "method": "POST", "headers": headers, "body": body, "timeout": left.ceil() }).await?;
        let session = answer.headers.get("mcp-session-id");
        match talk.take(answer.status, session.as_str(), &answer.data.text()).map_err(Error::new)? {
            Next::Ask => {}
            Next::Done(None) => return Ok(V::Undefined),
            Next::Done(Some(tools)) => return Ok(obj! { "mcpTools": tools.iter().fold(V::obj(), |all, (name, print)| { all.set(name, print.as_str()); all }) }),
        }
    }
}
pub(crate) async fn mcp_monitor(site: &V, dry_run: bool) -> Result<V> {
    publish_probe(site, "mcp-server", dry_run, inspect(site)).await
}
