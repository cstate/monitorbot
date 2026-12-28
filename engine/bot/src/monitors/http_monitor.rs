use std::time::Instant;

use url::Url;

use super::{
    probe::{publish_probe, received},
    request::{Answer, Ask, request},
};
use crate::{
    monitoring::diagnostics::{capture_response, sensitive},
    prelude::*,
};

/// The status fits a number, a range such as `200-299`, or one of a list. A status as text fits only a range.
pub(crate) fn matches_status(code: &V, values: &V) -> bool {
    let fits = |value: &V| match re!("^(\\d{3})-(\\d{3})$").exec(&value.text()) {
        Some(range) => code.num() >= text::number(range.s(1)) && code.num() <= text::number(range.s(2)),
        None => code.as_num() == Some(value.num()),
    };
    if values.is_arr() { values.some(fits) } else { fits(values) }
}
/// `JSON.stringify(value)`, where a value that is not there has no text.
fn json(value: &V) -> Option<String> {
    Some(value.json()).filter(|_| !value.is_undefined())
}
fn compact(value: &V) -> V {
    value.as_str().and_then(|text| V::parse(text).ok()).map_or_else(|| value.clone(), |value| v(value.json()))
}
pub(crate) fn assert_response(status: u16, headers: &V, data: &V, assertions: &V, latency: f64) -> Result<()> {
    for rule in assertions.list().iter() {
        let kind = rule.get("type");
        let mut value = match kind.as_str().unwrap_or("") {
            "status" => v(status),
            "responseTime" => v(latency),
            "body" => if data.is_str() { data.clone() } else { json(data).map_or(V::Undefined, V::from) },
            "header" => headers.get(&rule.get("name").text().to_lowercase()),
            "json" => {
                let data = match data.as_str() {
                    Some(text) => V::parse(text).map_err(|_| Error::new("Response body is not valid JSON"))?,
                    None => data.clone(),
                };
                let path = rule.get("path").or("").text();
                let path = re!("\\[(\\d+)\\]", "g").swap(&re!("^\\$\\.?").swap(&path, ""), ".$1");
                path.split('.').filter(|key| !key.is_empty()).fold(data, |node, key| match &node {
                    _ if !node.truthy() => V::Undefined,
                    V::Str(text) if key == "length" => v(text::len(text)),
                    V::Arr(_) if key == "length" => v(node.len()),
                    V::Str(_) | V::Arr(_) => match (key.parse::<usize>().ok().filter(|at| at.to_string() == key), &node) {
                        (Some(at), V::Str(text)) => text.encode_utf16().nth(at).map_or(V::Undefined, |unit| v(String::from_utf16_lossy(&[unit]))),
                        (Some(at), _) => node.idx(at),
                        _ => V::Undefined,
                    },
                    V::Obj(_) if node.has(key) => node.get(key),
                    _ => V::Undefined,
                })
            }
            _ => throw!("Unsupported assertion: {}", kind.text()),
        };
        // asText: compare the text of the value, so 200 equals "200". Imported checks use it.
        let as_text = rule.get("asText").truthy();
        if as_text && !value.is_undefined() && !value.is_str() {
            value = v(value.json());
        }
        let wanted = rule.get("value");
        let expected = if as_text { v(wanted.text()) } else { wanted.clone() };
        let operator = rule.get("operator").or(if kind == "responseTime" { "lessThan" } else { "equals" }).text();
        let contains = |value: &V| {
            let (text, part) = (if value.is_nullish() { String::new() } else { value.text() }, wanted.text());
            if rule.get("caseSensitive") == false { text.to_lowercase().contains(&part.to_lowercase()) } else { text.contains(&part) }
        };
        let same = |value: &V| json(value) == json(&expected);
        let test = |value: &V| match operator.as_str() {
            "exists" => !value.is_nullish(),
            "notExists" => value.is_nullish(),
            "contains" => contains(value),
            "notContains" => !contains(value),
            "lessThan" => value.num() < wanted.num(),
            "greaterThan" => value.num() > wanted.num(),
            "notEquals" => !same(value),
            "equals" => if kind == "status" { matches_status(value, &wanted) } else { same(value) },
            _ => false,
        };
        // A body rule sees the text as the server sent it. A rule written for the compact form of a JSON body still works.
        let forms = if kind == "body" { vec![value.clone(), compact(&value)] } else { vec![value] };
        let pass = if matches!(operator.as_str(), "notContains" | "notEquals" | "notExists") { forms.iter().all(test) } else { forms.iter().any(test) };
        if !pass {
            throw!("{} assertion failed ({operator})", kind.text());
        }
    }
    Ok(())
}
/// A setting from the environment when the check names one, else the value in the check.
fn secret(auth: &V, name: &str, own: &str) -> V {
    let name = auth.get(name);
    env::get(&name.text()).filter(|value| !value.is_empty()).map_or_else(|| auth.get(own).or(""), V::from)
}
/// One request with the sign-in, the headers and the limits of a monitor.
pub(crate) async fn request_once(site: &V) -> Result<Answer> {
    let mut url = Url::parse(&site.get("url").text()).map_err(|_| Error::named("TypeError", "Invalid URL").code("ERR_INVALID_URL"))?;
    let query = site.get("query").entries();
    if !query.is_empty() {
        // The first pair with the name gets the value, and the others go.
        let mut pairs: Vec<(String, String)> = url.query_pairs().into_owned().collect();
        for (key, value) in query {
            let at = pairs.iter().position(|(name, _)| *name == *key);
            let mut index = 0;
            pairs.retain(|(name, _)| {
                index += 1;
                *name != *key || Some(index - 1) == at
            });
            match at {
                Some(at) => pairs[at].1 = value.text(),
                None => pairs.push((key.to_string(), value.text())),
            }
        }
        url.query_pairs_mut().clear().extend_pairs(pairs);
    }
    let own = site.get("headers");
    let auth = site.get("auth");
    let kind = auth.get("type");
    let headers = obj! { "User-Agent": "cState-MonitorBot/7", ..&own };
    let key_name = auth.get("name").or("X-API-Key").text();
    if kind == "bearer" {
        headers.set("Authorization", format!("Bearer {}", secret(&auth, "tokenEnv", "token")));
    }
    if kind == "apiKey" {
        headers.set(&key_name, secret(&auth, "tokenEnv", "token"));
    }
    // Credentials belong to the address in the definition. A redirect to another host, or from HTTPS to HTTP, must not receive them.
    let mut secrets: Vec<String> = own.keys().iter().filter(|name| sensitive(name)).map(|name| name.to_lowercase()).collect();
    if auth.truthy() {
        secrets.extend(["authorization".into(), key_name.to_lowercase()]);
    }
    let timeout = site.get("timeout").or(15000);
    let timeout = if timeout.is_num() { v(timeout.num().ceil()) } else { timeout };
    if !timeout.is_num() {
        return Err(Error::named("TypeError", format!("The \"delay\" argument must be of type number. Received {}", received(&timeout))).code("ERR_INVALID_ARG_TYPE"));
    }
    let limit = timeout.num();
    if limit.fract() != 0.0 || !limit.is_finite() || !(0.0..=4_294_967_295.0).contains(&limit) {
        let rule = if limit.is_finite() && limit.fract() == 0.0 { ">= 0 && <= 4294967295" } else { "an integer" };
        return Err(Error::named("RangeError", format!("The value of \"delay\" is out of range. It must be {rule}. Received {timeout}")).code("ERR_OUT_OF_RANGE"));
    }
    let ask = Ask {
        method: site.get("method").or("GET"),
        url,
        headers,
        body: site.get("body"),
        auth: (kind == "basic").then(|| format!("{}:{}", auth.get("username").or(""), secret(&auth, "passwordEnv", "password"))),
        max_redirects: if site.get("followRedirect").truthy() { site.get("maxRedirects").nullish(5) } else { v(0) },
        secrets,
    };
    // The limit holds for the whole answer, so an endless one cannot hold the other checks.
    js::with_timeout(limit, &format!("No complete response within {timeout} ms"), request(&ask)).await
}
async fn inspect(site: &V) -> Result<V> {
    let start = Instant::now();
    let answer = request_once(site).await?;
    let diagnostics = capture_response(site, &obj! { "status": answer.status, "headers": &answer.headers, "data": &answer.data });
    let expected = site.get("expectStatus").nullish(200);
    let check = || {
        if !matches_status(&v(answer.status), &expected) {
            throw!("Status {}", answer.status);
        }
        assert_response(answer.status, &answer.headers, &answer.data, &site.get("assertions"), start.elapsed().as_secs_f64() * 1000.0)
    };
    check().map_err(|error: Error| error.with("diagnostics", &diagnostics))?;
    Ok(diagnostics)
}
pub(crate) async fn http_probe(site: &V, dry_run: bool, kind: &str) -> Result<V> {
    publish_probe(site, kind, dry_run, inspect(site)).await
}
