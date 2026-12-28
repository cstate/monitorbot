//! The questions to an MCP server and what its answers mean. It sends nothing itself, so the engine and the server both use it.
//! First the version of 2026, where one request is enough. A server that does not know it gets the older greeting.
use std::collections::BTreeMap;

use serde_json::{Value, json};

const NEWEST: &str = "2026-07-28";
const OLDER: &str = "2025-06-18";
const MOST_TOOLS: usize = 500;
const MOST_PAGES: usize = 20;

/// The name of each tool with a print of its texts.
pub type Tools = BTreeMap<String, String>;

/// JSON where the order of the keys says nothing, so the same tool always has the same print.
fn canonical(value: &Value) -> String {
    match value {
        Value::Array(list) => format!("[{}]", list.iter().map(canonical).collect::<Vec<_>>().join(",")),
        Value::Object(map) => {
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            format!("{{{}}}", sorted.into_iter().map(|(key, value)| format!("{}:{}", json!(key), canonical(value))).collect::<Vec<_>>().join(","))
        }
        // Node writes 1.0 as 1.
        Value::Number(number) => match number.as_f64() {
            Some(float) if number.is_f64() && float.fract() == 0.0 && float.abs() < 9e15 => format!("{}", float as i64),
            _ => number.to_string(),
        },
        _ => value.to_string(),
    }
}
pub fn print_of(tool: &Value) -> String {
    let said = ["title", "description", "inputSchema", "outputSchema", "annotations"];
    let said: serde_json::Map<String, Value> = said.iter().filter(|key| !tool[**key].is_null()).map(|key| ((*key).to_owned(), tool[*key].clone())).collect();
    let hash = ring::digest::digest(&ring::digest::SHA256, canonical(&Value::Object(said)).as_bytes());
    data_encoding::HEXLOWER.encode(&hash.as_ref()[..8])
}
/// The name comes from the server and goes into alerts. Only plain characters stay.
fn plain(name: &str) -> String {
    name.chars().map(|one| if one.is_ascii_alphanumeric() || "_./:-".contains(one) { one } else { '?' }).take(64).collect()
}
/// An answer is JSON, or a stream of events where one of them is the answer.
fn message(body: &str, id: u64) -> Value {
    let fits = |one: &Value| one["id"] == id && (one["result"].is_object() || one["error"].is_object());
    if let Some(one) = serde_json::from_str(body).ok().filter(fits) {
        return one;
    }
    let body = body.replace("\r\n", "\n");
    let event = |event: &str| event.lines().filter_map(|line| line.strip_prefix("data:")).map(str::trim_start).collect::<Vec<_>>().join("\n");
    body.split("\n\n").filter_map(|part| serde_json::from_str(&event(part)).ok()).find(fits).unwrap_or(Value::Null)
}

#[derive(Clone, Copy, PartialEq)]
enum Step { New, Hello, Ready, List }
pub struct Talk { signed: bool, step: Step, id: u64, pages: usize, cursor: Option<String>, session: Option<String>, version: String, tools: Tools }
pub enum Next {
    Ask,
    /// `None`: the server only shows its tools after a sign-in.
    Done(Option<Tools>),
}
impl Talk {
    /// `signed`: the monitor has a key or a password for this server.
    pub fn new(signed: bool) -> Talk {
        Talk { signed, step: Step::New, id: 1, pages: 0, cursor: None, session: None, version: OLDER.into(), tools: Tools::new() }
    }
    /// The headers and the body of the next request. It is a POST.
    pub fn ask(&self) -> (Vec<(&'static str, String)>, String) {
        let me = json!({ "name": "cState Monitor", "version": "1" });
        let mut headers = vec![("Content-Type", "application/json".to_owned()), ("Accept", "application/json, text/event-stream".to_owned())];
        let (method, mut params) = match self.step {
            Step::New => ("tools/list", json!({ "_meta": { "io.modelcontextprotocol/protocolVersion": NEWEST, "io.modelcontextprotocol/clientInfo": me, "io.modelcontextprotocol/clientCapabilities": {} } })),
            Step::Hello => ("initialize", json!({ "protocolVersion": OLDER, "capabilities": {}, "clientInfo": me })),
            Step::Ready => ("notifications/initialized", Value::Null),
            Step::List => ("tools/list", json!({})),
        };
        match self.step {
            Step::New => headers.extend([("MCP-Protocol-Version", NEWEST.to_owned()), ("Mcp-Method", method.to_owned())]),
            Step::Hello => {}
            _ => headers.push(("MCP-Protocol-Version", self.version.clone())),
        }
        if let Some(session) = &self.session {
            headers.push(("Mcp-Session-Id", session.clone()));
        }
        if let Some(cursor) = &self.cursor {
            params["cursor"] = json!(cursor);
        }
        let mut body = json!({ "jsonrpc": "2.0", "method": method });
        if !params.is_null() {
            body["params"] = params;
        }
        if self.step != Step::Ready {
            body["id"] = json!(self.id);
        }
        (headers, body.to_string())
    }
    /// `session`: the header `Mcp-Session-Id` of the answer.
    pub fn take(&mut self, status: u16, session: Option<&str>, body: &str) -> Result<Next, String> {
        if status == 401 && !self.signed {
            return Ok(Next::Done(None));
        }
        if status == 401 || status == 403 && self.signed {
            return Err(format!("The server refused the sign-in (status {status})"));
        }
        let ok = (200..300).contains(&status);
        let wrong = |text: &str| Err(if ok { text.to_owned() } else { format!("Status {status}") });
        if self.step == Step::Ready {
            if !ok { return wrong(""); }
            self.step = Step::List;
            return Ok(Next::Ask);
        }
        let answer = message(body, self.id);
        self.id += 1;
        if self.step == Step::Hello {
            let Some(version) = answer["result"]["protocolVersion"].as_str() else { return wrong("This address does not answer as an MCP server") };
            self.version = version.chars().filter(char::is_ascii_graphic).take(40).collect();
            self.session = session.filter(|session| session.len() <= 1000).map(str::to_owned);
            self.step = Step::Ready;
            return Ok(Next::Ask);
        }
        let Some(tools) = answer["result"]["tools"].as_array() else {
            if self.step == Step::New && self.pages == 0 {
                self.step = Step::Hello;
                return Ok(Next::Ask);
            }
            if answer["error"]["code"] == -32601 {
                return Ok(Next::Done(Some(Tools::new())));
            }
            return wrong("The server did not give its list of tools");
        };
        for tool in tools {
            if let Some(name) = tool["name"].as_str().filter(|_| self.tools.len() < MOST_TOOLS) {
                self.tools.insert(plain(name), print_of(tool));
            }
        }
        self.pages += 1;
        if let Some(cursor) = answer["result"]["nextCursor"].as_str().filter(|cursor| !cursor.is_empty() && self.pages < MOST_PAGES && self.tools.len() < MOST_TOOLS) {
            self.cursor = Some(cursor.to_owned());
            return Ok(Next::Ask);
        }
        Ok(Next::Done(Some(std::mem::take(&mut self.tools))))
    }
}
/// What is different between two lists, in words. `None` when they are the same.
pub fn changes(before: &Tools, after: &Tools) -> Option<String> {
    let names = |list: Vec<&String>| {
        let more = if list.len() > 15 { format!(" and {} more", list.len() - 15) } else { String::new() };
        format!("{}{more}", list.iter().take(15).map(|name| name.as_str()).collect::<Vec<_>>().join(", "))
    };
    let parts = [
        ("New", after.keys().filter(|name| !before.contains_key(*name)).collect::<Vec<_>>()),
        ("Removed", before.keys().filter(|name| !after.contains_key(*name)).collect()),
        ("Changed description or input", after.iter().filter(|(name, print)| before.get(*name).is_some_and(|old| old != *print)).map(|(name, _)| name).collect()),
    ];
    let parts: Vec<String> = parts.into_iter().filter(|(_, list)| !list.is_empty()).map(|(word, list)| format!("{word}: {}.", names(list))).collect();
    (!parts.is_empty()).then(|| format!("{} The text of a tool tells an AI app what to do, so read it before you use this server again.", parts.join(" ")))
}
