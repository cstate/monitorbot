use crate::prelude::*;

/// `sensitive.test(name)`: a header, a key or a query parameter that can hold a secret.
pub fn sensitive(name: &str) -> bool {
    re!("authorization|cookie|password|passwd|secret|token|api[-_]?key", "i").test(name)
}
/// The secrets that a definition holds, and the values of the environment variables that it names.
pub fn request_secrets(site: &V) -> Vec<String> {
    fn walk(value: &V, values: &mut Vec<String>) {
        for (key, child) in value.entries() {
            let found = if key.ends_with("Env") { child.as_str().and_then(env::get) } else if sensitive(&key) { child.as_str().map(Into::into) } else { None };
            if let Some(secret) = found.filter(|secret: &String| !secret.is_empty() && !values.contains(secret)) {
                values.push(secret);
            }
            walk(&child, values);
        }
    }
    let mut values = Vec::new();
    walk(site, &mut values);
    values
}
pub fn redact_text(value: &str, secrets: &[String]) -> String {
    let mut secrets: Vec<&String> = secrets.iter().filter(|secret| text::len(secret) >= 3).collect();
    secrets.sort_by_key(|secret| std::cmp::Reverse(text::len(secret)));
    secrets.into_iter().fold(value.to_string(), |text, secret| text.replace(secret.as_str(), "[redacted]"))
}
pub fn redact_definition(site: &V) -> Result<V> {
    fn walk(value: &V, key: &str, secrets: &[String]) -> V {
        if key.ends_with("Env") {
            return value.clone();
        }
        if sensitive(key) {
            return v("[redacted]");
        }
        if value.is_arr() {
            return value.map(|item| walk(item, "", secrets));
        }
        if value.is_obj() {
            return V::from_entries(value.entries().into_iter().map(|(key, child)| (key.clone(), walk(&child, &key, secrets))));
        }
        if let Some(text) = value.as_str() {
            let secret_query = || re!("^https?:").test(text) && url::Url::parse(text).is_ok_and(|url| url.query_pairs().any(|(name, _)| sensitive(&name)));
            if secrets.iter().any(|secret| text::len(secret) >= 3 && text.contains(secret.as_str())) || secret_query() {
                return v("[redacted]");
            }
        }
        value.clone()
    }
    Ok(walk(site, "", &request_secrets(site)))
}
pub fn preserve_redactions(input: &V, previous: &V) -> V {
    if *input == "[redacted]" {
        return previous.clone();
    }
    if input.is_arr() {
        return input.list().iter().enumerate().map(|(at, value)| preserve_redactions(value, &previous.idx(at))).collect();
    }
    if input.is_obj() {
        return V::from_entries(input.entries().into_iter().map(|(key, value)| (key.clone(), preserve_redactions(&value, &previous.get(&key)))));
    }
    input.clone()
}
/// What a check keeps of an answer: the status, the chosen headers and, only when the definition asks for it, the body.
pub fn capture_response(site: &V, response: &V) -> V {
    let (policy, secrets, headers) = (site.get("diagnostics"), request_secrets(site), V::obj());
    for name in policy.get("headers").or_else(|| arr!["content-type"]).list() {
        let name = name.text().to_lowercase();
        let value = response.get("headers").get(&name);
        if !value.is_undefined() {
            headers.set(&name, if sensitive(&name) { v("[redacted]") } else { v(text::cut(&redact_text(&value.text(), &secrets), 1000)) });
        }
    }
    let result = obj! { "statusCode": response.get("status"), "headers": headers };
    if policy.get("body") == true {
        fn scrub(value: &V) -> V {
            if value.is_arr() {
                return value.map(scrub);
            }
            if !value.is_obj() {
                return value.clone();
            }
            V::from_entries(value.entries().into_iter().map(|(key, child)| (key.clone(), if sensitive(&key) { v("[redacted]") } else { scrub(&child) })))
        }
        let mut body = response.get("data");
        // Plain bodies remain explicitly opt-in.
        if let Some(parsed) = body.as_str().and_then(|text| V::parse(text).ok()) {
            body = parsed;
        }
        let text = if body.is_undefined() || body.is_str() { body.text() } else { scrub(&body).json() };
        let max = policy.get("maxBodyLength").or(4096).num();
        result.set("body", text::slice(&redact_text(&text, &secrets), 0, Some(if max.is_nan() { 0 } else { max as isize })));
    }
    result
}
