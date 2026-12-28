use crate::{monitors, prelude::*};

const TYPES: [&str; 9] = ["http", "api", "dns", "tcp", "port", "ping", "udp", "ssl", "mcp"];

/// Asks the coordinator for one check, runs it and sends the result.
pub async fn work_once(base_url: &str, token: &str, id: &str) -> Result<V> {
    let url = url::Url::parse(base_url).map_err(|_| Error::named("TypeError", "Invalid URL"))?;
    if url.scheme() != "https" && !(url.scheme() == "http" && matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"))) {
        throw!("Workers require HTTPS, except loopback fixtures.");
    }
    let given = |part: Option<&str>| part.is_some_and(|part| !part.is_empty());
    if !url.username().is_empty() || given(url.password()) || given(url.query()) || given(url.fragment()) {
        throw!("Use a coordinator URL without credentials/query.");
    }
    let request = async |route: &str, body: Option<V>| -> Result<V> {
        let init = body.map_or_else(Init::get, |body| Init::json(&body).header("Content-Type", "application/json"));
        let address = url.join(&format!("/v1/workers/{route}")).map_err(|_| Error::named("TypeError", "Invalid URL"))?;
        let response = fetch(address.as_str(), init.header("Authorization", format!("Bearer {token}")).timeout(15000.0)).await?;
        let ok = response.ok();
        let data = response.json().await?;
        if ok { Ok(data) } else { Err(Error::new(data.get("error").or("Coordinator request failed.").text())) }
    };
    let assignment = request("pull", None).await?.get("assignment");
    if assignment.falsy() {
        return Ok(obj! { "idle": true, "pollAfterMs": 10000 });
    }
    let answer = obj! { "assignmentId": assignment.get("id"), "monitorId": assignment.get("monitorId"), "workerId": id };
    if assignment.get("resume").truthy() {
        return request("results", Some(answer)).await;
    }
    let kind = assignment.get("type").text();
    if !TYPES.contains(&&*kind) {
        throw!("Unsupported assigned probe type.");
    }
    let result = monitors::check(&kind, &assignment.get("site"), true).await?;
    answer.assign(&obj! { "sampledAt": now_iso(), "ok": result.get("ok"), "latencyMs": result.get("latencyMs").or_null() });
    if result.get("reason").truthy() {
        answer.set("reason", result.get("reason"));
    }
    if result.get("severity") == "notice" {
        answer.set("severity", "notice");
    }
    if result.get("diagnostics").truthy() {
        answer.set("diagnostics", result.get("diagnostics"));
    }
    if result.get("tools").truthy() {
        answer.set("tools", result.get("tools"));
    }
    request("results", Some(answer)).await
}
