//! Read-only imports. Tokens are supplied by the operator, never stored in imported monitors.
use url::Url;

use crate::{integrations::providers::field, prelude::*};

fn root_of(source: &str) -> &'static str {
    match source {
        "pingdom" => "https://api.pingdom.com/api/3.1/",
        "uptimerobot" => "https://api.uptimerobot.com/v2/",
        "better-stack" => "https://incidents.betterstack.com/api/v2/",
        "hetrixtools" => "https://api.hetrixtools.com/v3/",
        "sentry" => "https://sentry.io/api/0/",
        "oh-dear" => "https://ohdear.app/api/",
        _ => "",
    }
}
fn invalid_url<T>(_: T) -> Error {
    Error::named("TypeError", "Invalid URL").code("ERR_INVALID_URL")
}
/// `a < b`: two texts by their letters, everything else as numbers.
fn less(a: &V, b: &V) -> bool {
    match (a, b) {
        (V::Str(a), V::Str(b)) => a.encode_utf16().lt(b.encode_utf16()),
        _ => a.num() < b.num(),
    }
}
async fn request(url: &Url, init: Init) -> Result<(Headers, V)> {
    let response = fetch(url.as_str(), init.redirect(Redirect::Error).timeout(30_000.0)).await?;
    if !response.ok() {
        throw!("Import request failed (HTTP {}); check provider access and quota.", response.status);
    }
    let headers = response.headers.clone();
    let data = super::providers::parse_json(&response.text().await?)?;
    if field(&data, "stat")? == "fail" || data.get("status") == "ERROR" || data.get("error").truthy() {
        throw!("Provider rejected the import request.");
    }
    Ok((headers, data))
}
/// Every monitor of an account, page by page, as the provider describes it.
pub async fn fetch_provider(source: &str, token: &V, organization: &V, base_url: &V) -> Result<V> {
    if source == "uptime-kuma" {
        throw!("Use a monitorList JSON export from Kuma; it has no supported public REST monitor-list API.");
    }
    if token.falsy() {
        throw!("Set MONITORBOT_IMPORT_TOKEN or supply a JSON export.");
    }
    let root = Url::parse(&base_url.or(root_of(source)).text()).map_err(invalid_url)?;
    if root.scheme() != "https" && !(root.scheme() == "http" && matches!(root.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))) {
        throw!("Use HTTPS, or loopback HTTP for tests.");
    }
    let mut next = match source {
        "pingdom" => "checks?limit=100&offset=0".to_string(),
        "uptimerobot" => "getMonitors".into(),
        "sentry" => format!("organizations/{}/monitors/", text::encode_component(&organization.text_or_empty())),
        "hetrixtools" => "uptime-monitors?page=1&per_page=100".into(),
        _ => "monitors".into(),
    };
    if source == "sentry" && organization.falsy() {
        throw!("Supply the Sentry organization slug.");
    }
    let signed = || Init::get().header("Authorization", format!("Bearer {token}")).header("Accept", "application/json");
    let result = V::arr();
    let mut page = 0;
    while !next.is_empty() {
        if page >= 1000 {
            throw!("Import pagination exceeded 1000 pages. Export a filtered set.");
        }
        page += 1;
        let url = root.join(&next).map_err(invalid_url)?;
        if url.origin() != root.origin() {
            throw!("Provider pagination changed origin.");
        }
        // UptimeRobot wants its key in the form, and gets no Authorization header.
        let init = if source == "uptimerobot" {
            let form = [("api_key", &*token.text()), ("format", "json"), ("offset", &result.len().to_string()), ("limit", "50"), ("http_request_details", "true"), ("custom_http_headers", "1")];
            Init::post(text::form(&form)).header("Content-Type", "application/x-www-form-urlencoded")
        } else {
            signed()
        };
        let (headers, data) = request(&url, init).await?;
        let rows = if data.is_arr() { data.clone() } else { data.get("checks").or(data.get("monitors")).or(data.get("data")).or(data.get("sites")) };
        if !rows.is_arr() {
            throw!("Provider returned an unexpected monitor list.");
        }
        for item in rows.list() {
            if source == "pingdom" {
                let detail = root.join(&format!("checks/{}", text::encode_component(&field(&item, "id")?.text()))).map_err(invalid_url)?;
                result.push(request(&detail, signed()).await?.1.get("check").or(item));
            } else {
                result.push(item);
            }
        }
        next = match source {
            "uptimerobot" if (result.len() as f64) < data.dig("pagination.total").num() => "getMonitors".into(),
            "pingdom" if rows.len() == 100 => format!("checks?limit=100&offset={}", result.len()),
            "uptimerobot" | "pingdom" => String::new(),
            "sentry" => {
                let links = headers.text("link").split(',').filter(|link| link.contains("rel=\"next\"") && link.contains("results=\"true\""));
                links.last().and_then(|link| re!("<([^>]+)>").exec(link)).map(|found| found.s(1).to_string()).unwrap_or_default()
            }
            "hetrixtools" => {
                let pages = data.dig("meta.pagination").or(data.get("pagination"));
                if less(&pages.get("current"), &pages.get("last")) { format!("uptime-monitors?page={}&per_page=100", v(pages.get("current").num() + 1.0)) } else { String::new() }
            }
            _ => {
                let link = data.dig("links.next");
                data.dig("pagination.next").or(if link.is_str() { link } else { link.get("href") }).text_or_empty()
            }
        };
        if !next.is_empty() && rows.is_empty() {
            throw!("Provider returned an empty page with a next-page link.");
        }
    }
    Ok(result)
}
