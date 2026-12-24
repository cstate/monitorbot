//! One call surface for every AI provider. Structured answers come back through a "report" tool whose
//! input schema is the answer schema. Models may also call read-only tools first.
use super::{
    ai::ToolRun,
    util::{cents, security_error},
};
use crate::prelude::*;

/// The options of `llm.ask`.
#[derive(Clone, Default)]
pub struct Ask {
    pub model: String,
    pub system: String,
    pub user: String,
    pub schema: V,
    /// "" is "report".
    pub report_name: String,
    pub report_description: String,
    /// A list, or undefined.
    pub tools: V,
    pub run: Option<ToolRun>,
    pub max_tool_calls: usize,
    /// 0 is 4096.
    pub max_tokens: usize,
}

/// US dollars per million tokens: in, out and cache read. The same numbers as `security/prices.json`.
/// Estimates only. The provider invoice is the truth.
const PRICES: [(&str, [f64; 3]); 7] = [
    ("claude-haiku-5-5", [0.10, 0.50, 0.01]),
    ("claude-sonnet-5-5", [2.0, 10.0, 0.2]),
    ("claude-opus-5-5", [4.0, 20.0, 0.4]),
    ("gpt-6-luna", [0.10, 0.50, 0.01]),
    ("gpt-6.2-sol", [2.0, 10.0, 0.2]),
    ("gemini-3.1-pro-preview", [2.0, 12.0, 0.2]),
    ("deepseek-v4-pro", [0.66, 1.98, 0.013]),
];
const UNKNOWN_PRICE: [f64; 3] = [3.0, 15.0, 0.3];

pub fn kinds() -> V {
    let kind = |name: &str, wire: &str, base_url: &str, triage: &str, review: &str, note: &str| obj! { "name": name, "wire": wire, "base_url": base_url, "triage": triage, "review": review, "retention_note": note };
    obj! {
        "anthropic": kind("Claude", "anthropic", "https://api.anthropic.com", "claude-haiku-5-5", "claude-sonnet-5-5",
            "Retention follows your Anthropic agreement. Check it before you scan private code."),
        "openai": kind("OpenAI", "openai", "https://api.openai.com/v1", "gpt-6-luna", "gpt-6.2-sol",
            "Retention follows your OpenAI agreement. Check it before you scan private code."),
        "gemini": kind("Gemini", "openai", "https://generativelanguage.googleapis.com/v1beta/openai", "gemini-3.1-pro-preview", "gemini-3.1-pro-preview",
            "Retention depends on your Google plan. Paid API use and free API use differ. Check it before you scan private code."),
        "deepseek": kind("DeepSeek", "openai", "https://api.deepseek.com", "deepseek-v4-pro", "deepseek-v4-pro",
            "cState has not verified DeepSeek retention terms. Check them before you scan private code."),
        "openrouter": kind("OpenRouter", "openai", "https://openrouter.ai/api/v1", "anthropic/claude-haiku-5-5", "anthropic/claude-sonnet-5-5",
            "Retention depends on the model provider. Turn on zero data retention to route only to providers that keep nothing.")
    }
}
/// Batch APIs: half price, results within 24 hours. OpenRouter and DeepSeek do not offer one.
pub fn can_batch(kind: &str) -> bool {
    matches!(kind, "anthropic" | "openai" | "gemini")
}
pub fn kind_list() -> V {
    let row = |(kind, entry): (Rc<str>, V)| {
        obj! {
            "kind": &kind, "name": entry.get("name"), "base_url": entry.get("base_url"), "retention_note": entry.get("retention_note"),
            "default_triage_model": entry.get("triage"), "default_review_model": entry.get("review"), "batch": can_batch(&kind)
        }
    };
    kinds().entries().into_iter().map(row).collect()
}

/// `[in, out, cache_read]`. The settings can hold other prices than the table.
fn price_for(model: &str, overrides: &V) -> [f64; 3] {
    let bare = re!(r"^[\w-]+\/").swap(model, "");
    let own = overrides.get(model).or_else(|| overrides.get(&bare));
    if own.truthy() {
        let input = own.get("in").num();
        return [input, own.get("out").num(), own.get("cache_read").nullish_else(|| v(input * 0.1)).num()];
    }
    let known = |name: &str| PRICES.iter().find(|(known, _)| *known == name).map(|(_, price)| *price);
    known(model).or_else(|| known(&bare)).unwrap_or(UNKNOWN_PRICE)
}
/// Cost in US cents from token counts. Cached tokens bill at the cache-read price.
pub fn cost_cents(model: &str, usage: &V, overrides: &V, batch: bool) -> f64 {
    let [input, output, cache_read] = price_for(model, overrides);
    let cached = usage.get("cached").or(0).num().min(usage.get("in").or(0).num());
    cents((((usage.get("in").num() - cached) * input + cached * cache_read + usage.get("out").num() * output) / 1e6) * 100.0 * if batch { 0.5 } else { 1.0 })
}

/// `value || 0`
fn count(value: V) -> f64 {
    value.or(0).num()
}
/// The tokens of an answer in the notation of Anthropic. Its input count leaves out what the cache gave or took.
fn claude_usage(usage: &V) -> [f64; 3] {
    let cached = count(usage.get("cache_read_input_tokens"));
    [count(usage.get("input_tokens")) + cached + count(usage.get("cache_creation_input_tokens")), count(usage.get("output_tokens")), cached]
}
fn usage([input, output, cached]: [f64; 3]) -> V {
    obj! { "in": input, "out": output, "cached": cached }
}
fn no_report(usage: &V) -> Error {
    security_error(502, "The model did not call the report tool.").with("usage", usage)
}
/// The part of an address before `/openai`: the batches of Gemini are not in its OpenAI notation.
fn native(base: &str) -> String {
    re!(r"\/openai\/?$").swap(base, "")
}

/// `data[key]`. An answer that is only `null` has no fields.
fn field(data: &V, key: &str) -> Result<V> {
    if data.is_null() { Err(Error::named("TypeError", format!("Cannot read properties of null (reading '{key}')"))) } else { Ok(data.get(key)) }
}
/// The body of an answer. A connection that ends too early has its own error text.
async fn body(response: Response) -> Result<String> {
    response.text().await.map_err(|error| if error.is("TypeError") { Error::named("TypeError", "terminated") } else { error })
}

pub struct Llm {
    provider: V,
    key: String,
    spec: V,
}
impl Llm {
    pub fn new(provider: V, key: String) -> Llm {
        let spec = kinds().by(&provider.get("kind"));
        Llm { provider, key, spec }
    }
    fn kind(&self) -> V {
        self.provider.get("kind")
    }
    fn base(&self) -> String {
        self.provider.get("base_url").or(self.spec.get("base_url")).text()
    }
    fn claude_headers(&self) -> V {
        obj! { "x-api-key": &self.key, "anthropic-version": "2023-06-01" }
    }
    fn bearer(&self) -> V {
        obj! { "Authorization": format!("Bearer {}", self.key) }
    }
    fn google_headers(&self) -> V {
        obj! { "x-goog-api-key": &self.key }
    }

    /// The text of the answer. An error text names the provider and says what it answered.
    async fn call(&self, url: &str, init: Init) -> Result<String> {
        let name = self.spec.get("name");
        let response = fetch(url, init.timeout(120_000.0)).await.map_err(|error| security_error(502, format!("{name} could not be reached: {}", if error.is("TimeoutError") { "timed out" } else { &error.message })))?;
        let (ok, status) = (response.ok(), response.status);
        let text = body(response).await?;
        if ok {
            return Ok(text);
        }
        let detail = match V::parse(&text) {
            Ok(data) if !data.is_null() => data.dig("error.message").or(data.get("error")).text_or_empty(),
            _ => text::cut(&text, 160).into(),
        };
        Err(security_error(if matches!(status, 401 | 403) { 401 } else { 502 }, format!("{name} answered {status}: {}", text::cut(&detail, 200))))
    }
    async fn json(&self, url: &str, init: Init) -> Result<V> {
        let text = self.call(url, init).await?;
        V::parse(&text).map_err(|_| security_error(502, format!("{} sent an answer that is not JSON.", self.spec.get("name"))))
    }
    async fn post(&self, url: &str, body: &V, headers: &V) -> Result<V> {
        self.json(url, Init::json(body).headers(headers)).await
    }

    pub async fn models(&self) -> Result<V> {
        let (base, claude) = (self.base(), self.spec.get("wire") == "anthropic");
        let (url, headers) = if claude { (format!("{base}/v1/models?limit=100"), self.claude_headers()) } else { (format!("{base}/models"), self.bearer()) };
        let response = fetch(&url, Init::get().headers(&headers).timeout(20_000.0)).await?;
        if !response.ok() {
            return Err(security_error(if response.status == 401 { 401 } else { 502 }, format!("{} answered {} for the model list.", self.spec.get("name"), response.status)));
        }
        let data = V::parse(&body(response).await?)?;
        let list = field(&data, "data")?.or_else(|| data.get("models")).or_else(V::arr);
        let mut names: Vec<String> = list.list().iter().map(|entry| re!(r"^models\/").swap(entry.get("id").or(entry.get("name")).text(), "")).collect();
        names.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
        Ok(v(names))
    }

    /// Answers `{ json, usage: { in, out, cached }, tool_calls }`. `run` executes a read-only tool and answers a text; `max_tool_calls`
    /// bounds the loop. An error after an answer has the field `usage`: such an answer costs money too.
    pub async fn ask(&self, input: Ask) -> Result<V> {
        let Ask { model, system, user, schema, report_name, report_description, tools, run, max_tool_calls, max_tokens } = input;
        let used = usage([0.0; 3]);
        let add = |[input, output, cached]: [f64; 3]| {
            used.bump("in", input);
            used.bump("out", output);
            used.bump("cached", cached);
        };
        let name = if report_name.is_empty() { "report" } else { &report_name };
        let report = obj! { "name": name, "description": if report_description.is_empty() { "Report the result." } else { &report_description }, "input_schema": schema };
        let max_tokens = if max_tokens == 0 { 4096 } else { max_tokens };
        let (claude, base) = (self.spec.get("wire") == "anthropic", self.base());
        let history = arr![obj! { "role": "user", "content": user }];
        let mut calls = 0;
        let answer = async |tool: &V, input: V| match &run {
            Some(run) => run(tool.s().into(), input).await,
            None => Err(Error::named("TypeError", "run is not a function")),
        };
        for _ in 0..=max_tool_calls + 1 {
            let must_report = calls >= max_tool_calls;
            let available = if must_report { arr![&report] } else { tools.concat(&arr![&report]) };
            let done = |reported: V| obj! { "json": reported, "usage": &used, "tool_calls": calls };
            if claude {
                let body = obj! {
                    "model": &model, "max_tokens": max_tokens, "system": arr![obj! { "type": "text", "text": &system, "cache_control": obj! { "type": "ephemeral" } }],
                    "messages": &history, "tools": available, "tool_choice": if must_report { obj! { "type": "tool", "name": name } } else { obj! { "type": "any" } }
                };
                let data = self.post(&format!("{base}/v1/messages"), &body, &self.claude_headers()).await?;
                add(claude_usage(&field(&data, "usage")?));
                let blocks = data.get("content").filter(|block| block.get("type") == "tool_use");
                let reported = blocks.find(|block| block.get("name") == name).get("input");
                if reported.truthy() {
                    return Ok(done(reported));
                }
                let called = blocks.filter(|block| block.get("name") != name);
                if called.is_empty() {
                    return Err(no_report(&used));
                }
                history.push(obj! { "role": "assistant", "content": data.get("content") });
                let results = V::arr();
                for block in called.list() {
                    calls += 1;
                    results.push(obj! { "type": "tool_result", "tool_use_id": block.get("id"), "content": answer(&block.get("name"), block.get("input")).await? });
                }
                history.push(obj! { "role": "user", "content": results });
            } else {
                let tools = available.map(|tool| obj! { "type": "function", "function": obj! { "name": tool.get("name"), "description": tool.get("description"), "parameters": tool.get("input_schema") } });
                let body = obj! {
                    "model": &model, "max_tokens": max_tokens, "messages": arr![obj! { "role": "system", "content": &system }].concat(&history), "tools": tools,
                    "tool_choice": if must_report { obj! { "type": "function", "function": obj! { "name": name } } } else { v("required") }
                };
                if self.kind() == "openrouter" && self.provider.get("zdr").truthy() {
                    body.set("provider", obj! { "zdr": true });
                }
                let data = self.post(&format!("{base}/chat/completions"), &body, &self.bearer()).await?;
                let tokens = field(&data, "usage")?;
                let cached = tokens.dig("prompt_tokens_details.cached_tokens").nullish(tokens.get("prompt_cache_hit_tokens")).nullish(0);
                add([count(tokens.get("prompt_tokens")), count(tokens.get("completion_tokens")), cached.num()]);
                let message = data.get("choices").idx(0).get("message");
                // Arguments that are no JSON count as an empty input.
                let parsed = message.get("tool_calls").map(|call| {
                    let input = V::parse(&call.dig("function.arguments").or("{}").text()).unwrap_or_else(|_| V::obj());
                    obj! { "id": call.get("id"), "name": call.dig("function.name"), "input": input }
                });
                let reported = parsed.find(|call| call.get("name") == name).get("input");
                if reported.truthy() {
                    return Ok(done(reported));
                }
                let called = parsed.filter(|call| call.get("name") != name);
                if called.is_empty() {
                    return Err(no_report(&used));
                }
                history.push(obj! { "role": "assistant", "content": message.get("content").or(V::Null), "tool_calls": message.get("tool_calls") });
                for call in called.list() {
                    calls += 1;
                    history.push(obj! { "role": "tool", "tool_call_id": call.get("id"), "content": answer(&call.get("name"), call.get("input")).await? });
                }
            }
        }
        Err(security_error(502, "The model did not finish within the tool limit.").with("usage", &used))
    }

    // ---------- batch mode ----------

    /// One job for a list of independent requests: `[{ id, model, system, user, schema, reportName, reportDescription, maxTokens }]`.
    /// No tools: the model must answer through the report tool in one turn. The handle is plain data, so a scan can wait for it across a restart.
    pub async fn submit_batch(&self, requests: &V) -> Result<V> {
        let (kind, base) = (self.kind(), self.base());
        if !can_batch(kind.s()) {
            return Err(security_error(400, format!("{} has no batch API.", self.spec.get("name"))));
        }
        if requests.is_empty() {
            return Err(security_error(400, "Nothing to send."));
        }
        let (map, names) = (V::obj(), V::obj());
        let rows: Vec<(String, V)> = requests.list().into_iter().enumerate().map(|(index, request)| (format!("c{index}"), request)).collect();
        for (custom, request) in &rows {
            map.set(custom, request.get("id"));
            names.set(request.get("id").text(), request.get("reportName"));
        }
        let description = |request: &V| request.get("reportDescription").or("Report the result.");
        let max_tokens = |request: &V| request.get("maxTokens").or(4096);
        if kind == "anthropic" {
            let row = |(custom, request): &(String, V)| {
                obj! { "custom_id": custom, "params": obj! {
                    "model": request.get("model"), "max_tokens": max_tokens(request), "system": arr![obj! { "type": "text", "text": request.get("system"), "cache_control": obj! { "type": "ephemeral" } }],
                    "messages": arr![obj! { "role": "user", "content": request.get("user") }],
                    "tools": arr![obj! { "name": request.get("reportName"), "description": description(request), "input_schema": request.get("schema") }], "tool_choice": obj! { "type": "tool", "name": request.get("reportName") }
                } }
            };
            let body = obj! { "requests": rows.iter().map(row).collect::<V>() };
            let data = self.post(&format!("{base}/v1/messages/batches"), &body, &self.claude_headers()).await?;
            return Ok(obj! { "kind": kind, "id": field(&data, "id")?, "map": map, "names": names });
        }
        if kind == "openai" {
            let line = |(custom, request): &(String, V)| {
                let choice = obj! { "name": request.get("reportName") };
                let tool = obj! { "name": request.get("reportName"), "description": description(request), "parameters": request.get("schema") };
                obj! { "custom_id": custom, "method": "POST", "url": "/v1/chat/completions", "body": obj! {
                    "model": request.get("model"), "max_tokens": max_tokens(request), "messages": arr![obj! { "role": "system", "content": request.get("system") }, obj! { "role": "user", "content": request.get("user") }],
                    "tools": arr![obj! { "type": "function", "function": tool }], "tool_choice": obj! { "type": "function", "function": choice }
                } }
                .json()
            };
            let lines = rows.iter().map(line).collect::<Vec<_>>().join("\n");
            let border = format!("----formdata-cstate-{}", crypto::random_hex(12));
            let form = format!(
                "--{border}\r\nContent-Disposition: form-data; name=\"purpose\"\r\n\r\nbatch\r\n--{border}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"scan.jsonl\"\r\nContent-Type: application/jsonl\r\n\r\n{lines}\r\n--{border}--\r\n"
            );
            let init = Init::post(form).header("Content-Type", format!("multipart/form-data; boundary={border}")).headers(&self.bearer());
            let file = self.json(&format!("{base}/files"), init).await?;
            let body = obj! { "input_file_id": field(&file, "id")?, "endpoint": "/v1/chat/completions", "completion_window": "24h" };
            let data = self.post(&format!("{base}/batches"), &body, &self.bearer()).await?;
            return Ok(obj! { "kind": kind, "id": field(&data, "id")?, "map": map, "names": names });
        }
        let models = requests.map(|request| request.get("model")).unique();
        if models.len() != 1 {
            return Err(security_error(500, "A Gemini batch uses one model."));
        }
        let entry = |(custom, request): &(String, V)| {
            let parts = |text: V| arr![obj! { "text": text }];
            let tool = obj! { "name": request.get("reportName"), "description": description(request), "parametersJsonSchema": request.get("schema") };
            obj! { "metadata": obj! { "key": custom }, "request": obj! {
                "systemInstruction": obj! { "parts": parts(request.get("system")) }, "contents": arr![obj! { "role": "user", "parts": parts(request.get("user")) }],
                "tools": arr![obj! { "functionDeclarations": arr![tool] }],
                "toolConfig": obj! { "functionCallingConfig": obj! { "mode": "ANY", "allowedFunctionNames": arr![request.get("reportName")] } }, "generationConfig": obj! { "maxOutputTokens": max_tokens(request) }
            } }
        };
        let body = obj! { "batch": obj! { "display_name": "cstate-security-scan", "input_config": obj! { "requests": obj! { "requests": rows.iter().map(entry).collect::<V>() } } } };
        let url = format!("{}/models/{}:batchGenerateContent", native(&base), text::encode_component(&models.idx(0).text()));
        let data = self.post(&url, &body, &self.google_headers()).await?;
        Ok(obj! { "kind": kind, "name": field(&data, "name")?, "map": map, "names": names })
    }

    pub async fn cancel_batch(&self, handle: &V) -> Result<()> {
        let (kind, base, id) = (self.kind(), self.base(), text::encode_component(&handle.get("id").text()));
        let (url, headers) = match kind.s() {
            "anthropic" => (format!("{base}/v1/messages/batches/{id}/cancel"), self.claude_headers()),
            "openai" => (format!("{base}/batches/{id}/cancel"), self.bearer()),
            _ => (format!("{}/{}:cancel", native(&base), handle.get("name")), self.google_headers()),
        };
        self.post(&url, &V::obj(), &headers).await.map(|_| ())
    }

    /// `{ state: "running" }`, `{ state: "failed", detail }`, or `{ state: "ended", results }`.
    /// `results` is an object: the id of a request → `{ json, usage }` or `{ error, usage }`.
    pub async fn check_batch(&self, handle: &V) -> Result<V> {
        let (kind, base, map, id) = (self.kind(), self.base(), handle.get("map"), text::encode_component(&handle.get("id").text()));
        let results = V::obj();
        let put = |id: &V, value: V| results.set(id.text(), value);
        let failed = |id: &V, message: V| put(id, obj! { "error": text::cut(&message.or("The request failed.").text(), 200) });
        let report = |id: &V, json: Option<V>, tokens: [f64; 3]| {
            put(id, json.map_or_else(|| obj! { "error": "The model did not call the report tool.", "usage": usage(tokens) }, |json| obj! { "json": json, "usage": usage(tokens) }));
        };
        let name_of = |id: &V| handle.get("names").by(id);
        let ended = || {
            for id in map.values() {
                if !results.has(&id.text()) {
                    put(&id, obj! { "error": "The provider sent no result for this request." });
                }
            }
            Ok(obj! { "state": "ended", "results": &results })
        };
        let state = |state: &str| Ok(obj! { "state": state });
        let lost = |detail: String| Ok(obj! { "state": "failed", "detail": detail });
        // One JSON value a line. A line that is no JSON, or that this scan did not ask for, does not count.
        let rows = |text: &str| -> Vec<(V, V)> { text.split('\n').filter(|line| !line.is_empty()).filter_map(|line| V::parse(line).ok()).map(|row| (map.by(&row.get("custom_id")), row)).filter(|(id, _)| id.truthy()).collect() };
        if kind == "anthropic" {
            let get = || Init::get().headers(&self.claude_headers());
            let info = self.json(&format!("{base}/v1/messages/batches/{id}"), get()).await?;
            if field(&info, "processing_status")? != "ended" {
                return state("running");
            }
            let text = self.call(&format!("{base}/v1/messages/batches/{id}/results"), get()).await?;
            for (id, row) in rows(&text) {
                let result = row.get("result");
                if result.get("type") != "succeeded" {
                    put(&id, obj! { "error": format!("The request {}.", result.get("type").or("failed")) });
                    continue;
                }
                let message = result.get("message");
                if message.is_nullish() {
                    return Err(Error::named("TypeError", format!("Cannot read properties of {message} (reading 'usage')")));
                }
                let block = message.get("content").find(|entry| entry.get("type") == "tool_use" && entry.get("name") == name_of(&id));
                report(&id, block.truthy().then(|| block.get("input")), claude_usage(&message.get("usage")));
            }
            return ended();
        }
        if kind == "openai" {
            let get = || Init::get().headers(&self.bearer());
            let info = self.json(&format!("{base}/batches/{id}"), get()).await?;
            let status = field(&info, "status")?;
            if ["validating", "in_progress", "finalizing", "cancelling"].contains(&status.s()) {
                return state("running");
            }
            if status == "failed" {
                return lost(text::cut(&info.dig("errors.data").idx(0).get("message").or("The batch failed.").text(), 200).into());
            }
            let file = info.get("output_file_id");
            if file.falsy() {
                return if status == "completed" { ended() } else { lost(format!("The batch {status} before it produced a result.")) };
            }
            let text = self.call(&format!("{base}/files/{}/content", text::encode_component(&file.text())), get()).await?;
            for (id, row) in rows(&text) {
                let body = row.dig("response.body");
                if row.get("error").truthy() || row.dig("response.status_code") != 200 || body.falsy() {
                    failed(&id, row.dig("error.message").or(body.dig("error.message")));
                    continue;
                }
                let tokens = body.get("usage");
                let call = body.get("choices").idx(0).dig("message.tool_calls").find(|entry| entry.dig("function.name") == name_of(&id));
                let json = Some(call).filter(V::truthy).and_then(|call| V::parse(&call.dig("function.arguments").or("{}").text()).ok()).filter(V::truthy);
                report(&id, json, [count(tokens.get("prompt_tokens")), count(tokens.get("completion_tokens")), count(tokens.dig("prompt_tokens_details.cached_tokens"))]);
            }
            return ended();
        }
        let info = self.json(&format!("{}/{}", native(&base), handle.get("name")), Init::get().headers(&self.google_headers())).await?;
        let now = field(&info, "state")?.or(info.dig("metadata.state")).text_or_empty();
        if re!("FAILED|CANCELLED|EXPIRED").test(&now) {
            return lost(format!("The batch {}.", re!("^(?:JOB|BATCH)_STATE_").swap(&now, "").to_lowercase()));
        }
        if !now.contains("SUCCEEDED") && info.get("done").falsy() {
            return state("running");
        }
        let items = ["dest.inlinedResponses", "response.inlinedResponses.inlinedResponses", "response.inlinedResponses", "inlinedResponses"].iter().map(|path| info.dig(path)).find(|items| !items.is_nullish()).unwrap_or_default();
        for row in items.list() {
            let id = map.by(&row.dig("metadata.key"));
            if id.falsy() {
                continue;
            }
            let response = row.get("response");
            if row.get("error").truthy() || response.falsy() {
                failed(&id, row.dig("error.message"));
                continue;
            }
            let meta = response.get("usageMetadata");
            let part = response.get("candidates").idx(0).dig("content.parts").find(|entry| entry.dig("functionCall.name") == name_of(&id));
            let json = part.truthy().then(|| part.dig("functionCall.args").or_else(V::obj));
            report(&id, json, [count(meta.get("promptTokenCount")), count(meta.get("candidatesTokenCount")), count(meta.get("cachedContentTokenCount"))]);
        }
        ended()
    }
}
