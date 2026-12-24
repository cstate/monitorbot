use std::collections::HashMap;

use super::{
    lockfiles::{iterate, read},
    util::{security_error, sha},
};
use crate::prelude::*;

fn level_of(severity: &V) -> &'static str {
    match severity.s() {
        "critical" | "high" => "error",
        "medium" => "warning",
        _ => "note",
    }
}
fn severity_of(result: &V, rule: &V) -> &'static str {
    let score = result.get("properties").get("security-severity").nullish(rule.get("properties").get("security-severity")).num();
    if score.is_finite() {
        return if score >= 9.0 { "critical" } else if score >= 7.0 { "high" } else if score >= 4.0 { "medium" } else { "low" };
    }
    match result.get("level").or_else(|| rule.dig("defaultConfiguration.level")).s() {
        "error" => "high",
        "note" => "low",
        "none" => "info",
        _ => "medium",
    }
}
fn is_no(what: &str) -> Error {
    Error::named("TypeError", format!("{what} is not a function"))
}

/// SARIF 2.1.0 in. One result becomes one finding of kind "import".
pub fn import_sarif(document: &V) -> Result<V> {
    let runs = document.get("runs");
    if !document.is_object() || !runs.is_arr() {
        return Err(security_error(400, "This is not a SARIF document (no runs)."));
    }
    let version = document.get("version");
    if version.truthy() && !version.text().starts_with("2.1") {
        return Err(security_error(400, "Only SARIF 2.1.0 is supported."));
    }
    let findings = V::arr();
    for run in runs.list() {
        let driver = read(&run, "tool")?.get("driver");
        let tool = driver.get("name").or("SARIF");
        let list = driver.get("rules").or_else(V::arr);
        if !list.is_arr() {
            return Err(is_no("(run.tool?.driver?.rules || []).map"));
        }
        // A rule or a result without an id has the key "undefined".
        let mut rules = HashMap::new();
        for rule in list.list() {
            let id = read(&rule, "id")?;
            rules.insert((id.type_of(), id.text()), rule);
        }
        let results = run.get("results").or_else(V::arr).slice(0, Some(5000));
        if results.is_undefined() {
            return Err(is_no("(run.results || []).slice"));
        }
        for result in iterate(&results)? {
            let id = read(&result, "ruleId")?;
            let (rule, location) = (rules.get(&(id.type_of(), id.text())).cloned().unwrap_or_default(), result.get("locations").idx(0).get("physicalLocation"));
            let (uri, region) = (location.dig("artifactLocation.uri"), location.get("region"));
            if !uri.is_nullish() && !uri.is_str() {
                return Err(is_no("location?.artifactLocation?.uri?.replace"));
            }
            let file = uri.s().strip_prefix("file://").unwrap_or(uri.s());
            let start = region.get("startLine").or_null();
            let snippet = region.dig("snippet.text");
            let text = result.dig("message.text").or_else(|| rule.dig("shortDescription.text")).or(&id).or("Finding");
            let tags = rule.dig("properties.tags").or_else(V::arr);
            if !tags.is_arr() {
                return Err(is_no("(rule?.properties?.tags || []).find"));
            }
            let cwe = tags.list().iter().find(|tag| re!(r"^(?:external\/cwe\/)?cwe-\d+", "i").test(tag.text())).and_then(|tag| Some(re!(r"cwe-\d+", "i").exec(tag.text())?.s(0).to_uppercase()));
            let partial = result.get("partialFingerprints");
            let place = if partial.truthy() { partial.json() } else { snippet.or(&text).text() };
            findings.push(obj! {
                "kind": "import", "rule": format!("{tool}:{}", id.or("result")), "severity": severity_of(&result, &rule), "title": text::cut(text.text().split('\n').next().unwrap_or_default(), 200), "cwe": cwe,
                "file": file, "start_line": &start, "end_line": region.get("endLine").nullish(&start), "excerpt_text": snippet.or(""), "fix": rule.dig("help.text").or(V::Null),
                "fingerprint": sha(&["import", &tool.text(), &id.text_or_nullish(), file, &place])
            });
        }
    }
    Ok(findings)
}

pub fn export_sarif(repo: &V, findings: &V) -> V {
    let rules = V::obj();
    let results = findings.map(|finding| {
        let [title, cwe, severity] = ["title", "cwe", "severity"].map(|name| finding.get(name));
        let id = finding.dig("advisory.id").or_else(|| finding.get("rule")).or_else(|| format!("{}/{}", finding.get("kind"), cwe.or("finding")).into());
        rules.or_set(&id.text(), || {
            let tags = if cwe.truthy() { arr![format!("external/cwe/{}", cwe.text().to_lowercase())] } else { arr![] };
            obj! { "id": &id, "name": &id, "shortDescription": obj! { "text": &title }, "properties": obj! { "tags": tags } }
        });
        let start = finding.get("start_line");
        let region = start.truthy().then(|| obj! { "region": obj! { "startLine": &start, "endLine": finding.get("end_line").or(&start) } });
        obj! {
            "ruleId": &id, "level": level_of(&severity), "message": obj! { "text": &title },
            "locations": arr![obj! { "physicalLocation": obj! { "artifactLocation": obj! { "uri": finding.get("file").or("") }, ..region } }],
            "partialFingerprints": obj! { "cstate": finding.get("fingerprint") }, "properties": obj! { "severity": &severity, "state": finding.get("state"), "kind": finding.get("kind") }
        }
    });
    let driver = obj! { "name": "cState Security", "informationUri": "https://cstate.app/monitor/security/", "rules": rules.values() };
    obj! {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": arr![obj! { "tool": obj! { "driver": driver }, "automationDetails": obj! { "id": repo.get("id") }, "results": results }]
    }
}

fn purl(component: &V) -> String {
    let kind = match component.get("ecosystem").s() {
        "npm" => "npm",
        "PyPI" => "pypi",
        "Packagist" => "composer",
        "Go" => "golang",
        "crates.io" => "cargo",
        "RubyGems" => "gem",
        "SwiftURL" => "swift",
        _ => "generic",
    };
    let name = component.get("name").text();
    let name = name.strip_prefix('@').map_or_else(|| name.clone(), |rest| format!("%40{rest}"));
    format!("pkg:{kind}/{name}@{}", component.get("version"))
}
pub fn export_cyclone_dx(repo: &V, components: &V, vulnerabilities: &V) -> V {
    let product = |kind: &str, name: V| obj! { "type": kind, "name": name };
    obj! {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "metadata": obj! { "component": product("application", repo.get("name")), "tools": obj! { "components": arr![product("application", "cState MonitorBot".into())] } },
        "components": components.map(|component| {
            let id = purl(component);
            obj! { "type": "library", "bom-ref": &id, "name": component.get("name"), "version": component.get("version"), "purl": &id }
        }),
        "vulnerabilities": vulnerabilities.or_else(V::arr).map(|entry| {
            let id = entry.dig("advisory.id");
            obj! {
                "id": &id, "source": obj! { "name": "OSV", "url": format!("https://osv.dev/vulnerability/{id}") },
                "ratings": arr![obj! { "severity": entry.get("severity") }], "affects": arr![obj! { "ref": purl(&entry.get("component")) }]
            }
        })
    }
}
