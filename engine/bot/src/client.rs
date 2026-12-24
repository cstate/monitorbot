//! Requests to the API of a MonitorBot that runs.
use url::Url;

use crate::{cli::parse_json, prelude::*};

pub const LOCAL: &str = "http://127.0.0.1:8081/";

pub struct MonitorBotClient {
    base: String,
    token: String,
}
/// The address of an API: HTTPS, or HTTP on this computer, and nothing that could carry a secret. None when it is another one.
/// The answer ends with one `/`.
pub fn api_base(url: &str) -> Result<Option<String>> {
    let base = Url::parse(url).map_err(|_| Error::named("TypeError", "Invalid URL").code("ERR_INVALID_URL"))?;
    let filled = |text: Option<&str>| text.is_some_and(|text| !text.is_empty());
    let local = matches!(base.host_str().unwrap_or_default(), "localhost" | "127.0.0.1" | "[::1]");
    if !(base.scheme() == "https" || base.scheme() == "http" && local) || !base.username().is_empty() || filled(base.password()) || filled(base.query()) || filled(base.fragment()) {
        return Ok(None);
    }
    let href = base.as_str();
    Ok(Some(format!("{}/", href.strip_suffix('/').unwrap_or(href))))
}
/// `new URL('v1/' + route, base)`
pub fn api_url(base: &str, route: &str) -> Result<String> {
    let url = Url::parse(base).and_then(|base| base.join(&format!("v1/{route}")));
    Ok(url.map_err(|_| Error::named("TypeError", "Invalid URL").code("ERR_INVALID_URL"))?.to_string())
}
impl MonitorBotClient {
    pub fn new(url: &str, token: &str) -> Result<MonitorBotClient> {
        match api_base(url)? {
            Some(base) if !token.is_empty() => Ok(MonitorBotClient { base, token: token.into() }),
            _ => throw!("Supply an API token and an HTTPS URL (HTTP is allowed on loopback)."),
        }
    }
    /// `method`: "" is GET. `revision` and `request_id`: undefined when there is none; a new request id is then made.
    pub async fn request(&self, route: &str, method: &str, body: &V, revision: &V, request_id: &V) -> Result<V> {
        let request_id = if request_id.is_undefined() { crypto::uuid() } else { request_id.text() };
        let mut init = Init::get().method(method).redirect(Redirect::Error).timeout(60_000.0);
        init = init.header("Authorization", format!("Bearer {}", self.token)).header("Content-Type", "application/json").header("Idempotency-Key", request_id.as_str());
        if revision.truthy() {
            init = init.header("If-Match", format!("\"{revision}\""));
        }
        init.body = body.truthy().then(|| body.json().into_bytes());
        let response = fetch(&api_url(&self.base, route)?, init).await?;
        let (status, ok) = (response.status, response.ok());
        let result = parse_json(&response.text().await?)?;
        if !ok && result.is_null() {
            return Err(Error::named("TypeError", "Cannot read properties of null (reading 'error')"));
        }
        if !ok {
            return Err(Error::new(result.get("error").or("MonitorBot request failed.").text()).status(status).with("requestId", request_id));
        }
        Ok(result)
    }
}
