//! Reads one series of numbers from Prometheus, Pingdom, Datadog or New Relic.
use url::Url;

use crate::{
    imports::providers::parse_json,
    integrations::providers::{field, to_iso},
    prelude::*,
};

// The APIs: https://prometheus.io/docs/prometheus/latest/querying/api/#range-queries, https://docs.pingdom.com/api/,
// https://docs.datadoghq.com/api/latest/metrics/query-timeseries-data-across-multiple-products/,
// https://docs.newrelic.com/docs/apis/nerdgraph/examples/nerdgraph-nrql-tutorial/
fn home(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "prometheus" => "http://localhost:9090/",
        "pingdom" => "https://api.pingdom.com/",
        "datadog" => "https://api.datadoghq.com/",
        "new-relic" => "https://api.newrelic.com/",
        _ => return None,
    })
}
fn numeric(value: &V) -> V {
    let number = value.num();
    if value.is_nullish() || *value == "" || !number.is_finite() { V::Null } else { number.into() }
}
fn resolution_seconds(resolution: &V) -> V {
    match resolution.s() {
        "hour" => 3600.into(),
        "day" => 86400.into(),
        "week" => 604_800.into(),
        _ => V::Undefined,
    }
}
fn credential(name: &V) -> Result<String> {
    let found = name.as_str().filter(|name| re!("^[A-Z][A-Z0-9_]*$").test(name)).and_then(env::get).filter(|value| !value.is_empty());
    found.ok_or_else(|| Error::api(400, "Configure the collector credential environment reference."))
}
fn invalid_url<T>(_: T) -> Error {
    Error::named("TypeError", "Invalid URL").code("ERR_INVALID_URL")
}
/// The items of a list; everything else is the TypeError of `value.map`.
fn list(value: &V) -> Result<Vec<V>> {
    if value.is_arr() { Ok(value.list()) } else { Err(Error::named("TypeError", "The value is not iterable")) }
}

/// `from` and `to` are times in milliseconds.
pub async fn collect_metric(source: &V, from: f64, to: f64) -> Result<V> {
    let get = |key: &str| source.get(key);
    let kind = field(source, "kind")?;
    let home = home(kind.s());
    need!(home.is_some(), "Unsupported metric collector.");
    need!(from.is_finite() && to.is_finite() && from < to, "Invalid collector time range.");
    let resolution = get("resolution").or("hour");
    let step = if kind == "pingdom" { resolution_seconds(&resolution) } else { get("intervalSeconds").or(60) };
    need!(step.is_integer() && step.num() > 0.0 && (to - from) / (step.num() * 1000.0) <= 5000.0, "Choose a collector interval producing at most 5000 points.");
    let mut base = Url::parse(&get("url").or(home.unwrap_or_default()).text()).map_err(invalid_url)?;
    let empty = |part: Option<&str>| part.unwrap_or_default().is_empty();
    need!(
        matches!(base.scheme(), "https" | "http") && base.username().is_empty() && empty(base.password()) && empty(base.query()) && empty(base.fragment()),
        "Use an explicit collector origin/path without credentials."
    );
    if !base.path().ends_with('/') {
        base.set_path(&format!("{}/", base.path()));
    }
    let query = get("query");
    let short = query.is_str() && query.len() <= 8000;
    let mut init = Init::get().header("Accept", "application/json").redirect(Redirect::Error).timeout(15_000.0);
    let mut payload = V::Undefined;
    let endpoint = match kind.s() {
        "prometheus" => {
            need!(short, "Configure a Prometheus query.");
            let mut endpoint = base.join("api/v1/query_range").map_err(invalid_url)?;
            endpoint.set_query(Some(&text::form(&[("query", query.s()), ("start", &v(from / 1000.0).text()), ("end", &v(to / 1000.0).text()), ("step", &step.text())])));
            if get("tokenEnv").truthy() {
                init = init.header("Authorization", format!("Bearer {}", credential(&get("tokenEnv"))?));
            }
            endpoint
        }
        "pingdom" => {
            let check = get("checkId").text();
            need!(re!(r"^\d+$").test(&check), "Configure a Pingdom checkId.");
            let mut endpoint = base.join(&format!("api/3.1/summary.performance/{check}")).map_err(invalid_url)?;
            let second = |at: f64| v((at / 1000.0).floor()).text();
            endpoint.set_query(Some(&text::form(&[("from", &second(from)), ("to", &second(to)), ("resolution", resolution.s()), ("includeuptime", "true"), ("order", "asc")])));
            init = init.header("Authorization", format!("Bearer {}", credential(&get("tokenEnv"))?));
            endpoint
        }
        "datadog" => {
            need!(short, "Configure a Datadog query.");
            init = if get("bearerTokenEnv").truthy() {
                init.header("Authorization", format!("Bearer {}", credential(&get("bearerTokenEnv"))?))
            } else {
                init.header("DD-API-KEY", credential(&get("apiKeyEnv"))?).header("DD-APPLICATION-KEY", credential(&get("appKeyEnv"))?)
            };
            let attributes = obj! {
                "from": from, "to": to, "interval": step.num() * 1000.0, "queries": arr![obj! { "data_source": "metrics", "query": &query, "name": "a" }], "formulas": arr![obj! { "formula": "a" }]
            };
            payload = obj! { "data": obj! { "type": "timeseries_request", "attributes": attributes } };
            base.join("api/v2/query/timeseries").map_err(invalid_url)?
        }
        _ => {
            need!(
                get("accountId").is_integer() && get("accountId").num() > 0.0 && short && re!(r"\bTIMESERIES\b", "i").test(query.s()),
                "Configure an accountId and a TIMESERIES NRQL query with a numeric value alias."
            );
            need!(!re!(r"\bFACET\b", "i").test(query.s()), "Publish one aggregate NRQL series; remove FACET.");
            init = init.header("API-Key", credential(&get("tokenEnv"))?);
            // The operator supplies the NRQL range explicitly; no hidden rewriting of their query.
            payload = obj! { "query": format!("{{actor{{account(id:{}){{nrql(query:{}){{results}}}}}}}}", get("accountId"), query.json()) };
            base.join("graphql").map_err(invalid_url)?
        }
    };
    if payload.truthy() {
        init = Init { method: "POST".into(), body: Some(payload.json().into()), ..init.header("Content-Type", "application/json") };
    }
    let response = fetch(endpoint.as_str(), init).await?;
    need!(response.ok(), format!("Metric collector returned HTTP {}.", response.status), 502);
    let data = parse_json(&response.text().await?)?;
    let availability = get("value") == "availability";
    let mut interval = step.num();
    // The time of each point in milliseconds, with its number or null.
    let mut points: Vec<(f64, V)> = Vec::new();
    match kind.s() {
        "prometheus" => {
            need!(field(&data, "status")? == "success" && data.dig("data.resultType") == "matrix" && data.dig("data.result").is_arr(), "Invalid Prometheus range response.", 502);
            let labels = get("labels");
            let mut series = Vec::new();
            for one in data.dig("data.result").list() {
                if labels.falsy() || !labels.is_str() && labels.entries().is_empty() || !labels.is_str() && field(&one, "metric").map(|metric| labels.entries().iter().all(|(key, value)| metric.get(key) == *value))? {
                    series.push(one);
                }
            }
            need!(series.len() <= 1, "Metric query returned multiple series; select labels or aggregate the query.", 502);
            for pair in list(&series.first().map_or(V::Undefined, |one| one.get("values")).or_else(V::arr))? {
                // A text is a list of letters here.
                let pair = pair.as_str().map_or_else(|| list(&pair), |text| Ok(text.chars().map(|letter| V::from(letter.to_string())).collect()))?;
                let part = |at: usize| pair.get(at).cloned().unwrap_or_default();
                points.push((part(0).num() * 1000.0, numeric(&part(1))));
            }
        }
        "pingdom" => {
            let rows = field(&data, "summary")?.get(&format!("{resolution}s"));
            need!(rows.is_arr(), "Invalid Pingdom performance response.", 502);
            for row in rows.list() {
                let (up, down) = (field(&row, "uptime")?.num(), row.get("downtime").num());
                let part = if up + down > 0.0 { v(100.0 * up / (up + down)) } else { V::Null };
                let latency = if up + down == 0.0 { V::Null } else { numeric(&row.get("avgresponse")) };
                points.push((row.get("starttime").num() * 1000.0, if availability { part } else { latency }));
            }
        }
        "datadog" => {
            let attributes = field(&data, "data")?.get("attributes");
            let (times, all) = (attributes.get("times"), attributes.get("values"));
            need!(data.get("errors").falsy() && times.is_arr() && all.is_arr() && all.len() <= 1, "Datadog query must return one series.", 502);
            let values = all.idx(0).or_else(V::arr);
            need!(values.get("length").falsy() || values.get("length") == times.len(), "Invalid Datadog time/value alignment.", 502);
            points = times.list().iter().enumerate().map(|(index, at)| (at.num(), numeric(&values.get(&index.to_string())))).collect();
            if times.len() > 1 {
                interval = (times.idx(1).num() - times.idx(0).num()) / 1000.0;
            }
        }
        _ => {
            let rows = field(&data, "data")?.dig("actor.account.nrql.results");
            need!(data.get("errors").falsy() && rows.is_arr(), "Invalid New Relic timeseries response.", 502);
            let name = get("valueField").or("value").text();
            for row in rows.list() {
                need!(field(&row, "beginTimeSeconds")?.is_finite() && row.has(&name), "NRQL results need beginTimeSeconds and the configured value alias.", 502);
                points.push((row.get("beginTimeSeconds").num() * 1000.0, numeric(&row.get(&name))));
            }
            let (start, end) = (rows.idx(0).get("beginTimeSeconds").num(), rows.idx(0).get("endTimeSeconds").num());
            if end > start {
                interval = end - start;
            }
        }
    }
    let scale = get("scale").nullish(1);
    need!(scale.is_finite(), "Metric scale must be finite.");
    let unit = if kind == "pingdom" && availability { "%".into() } else { get("unit").or(if kind == "pingdom" { "ms" } else { "" }) };
    let points = points.into_iter().map(|(at, value)| Ok(obj! { "at": to_iso(at)?, "value": if value.is_null() { V::Null } else { v(value.num() * scale.num()) } })).collect::<Result<V>>()?;
    Ok(obj! {
        "id": get("id"), "title": get("title"), "unit": unit, "public": get("public") == true, "source": kind,
        "intervalSeconds": interval, "staleAfterSeconds": get("staleAfterSeconds").or(interval * 3.0), "points": points
    })
}
