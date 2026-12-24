use super::inventory::Inventory;
use crate::prelude::*;

/// Files in a repository that start a command or hold a key when an AI tool or an editor opens the project.
/// A hook is not a fault: a team can want it. It is a finding so that somebody looks at it once.
fn kind_of(path: &str) -> Option<&'static str> {
    [
        (re!(r"(^|\/)\.claude\/settings(\.local)?\.json$"), "hooks"),
        (re!(r"(^|\/)\.(cursor|gemini|codex)\/(hooks|settings)\.json$"), "hooks"),
        (re!(r"(^|\/)\.vscode\/tasks\.json$"), "tasks"),
        (re!(r"(^|\/)(\.mcp|mcp|\.cursor\/mcp|\.vscode\/mcp|\.claude\/mcp|claude_desktop_config)\.json$"), "mcp"),
    ]
    .iter()
    .find(|(pattern, _)| pattern.test(path))
    .map(|(_, kind)| *kind)
}
/// JSON, also with comments and with a comma after the last item. Null when it is no JSON.
fn parse(text: &str) -> V {
    V::parse(text).unwrap_or_else(|_| {
        let plain = re!(r#"("(?:[^"\\]|\\.)*")|\/\/[^\n]*|\/\*[\s\S]*?\*\/"#, "g").swap(text, "$1");
        V::parse(&re!(r",(\s*[}\]])", "g").swap(plain, "$1")).unwrap_or(V::Null)
    })
}
/// Every key and value of the objects in a value. `inside`: the key or the place that holds the object, or "".
fn walk(value: &V, inside: &str, visit: &mut dyn FnMut(&str, &V, &str)) {
    for (key, item) in value.entries() {
        if value.is_obj() {
            visit(&key, &item, inside);
        }
        walk(&item, &key, visit);
    }
}
/// The line with the start of a value as JSON writes it, or 1.
fn line_of(text: &str, value: &str) -> usize {
    let json = V::from(value).json();
    let start = text::slice(&json, 1, Some(40));
    let start = start.strip_suffix('"').unwrap_or(start);
    text.split('\n').position(|line| line.contains(start)).map_or(1, |at| at + 1)
}

/// `[{ rule, severity, title, file, line, text, fix }]`. `known`: secrets that the secret scan found already.
pub fn ai_tool_files(inv: &Inventory, known: &V) -> V {
    let out = V::arr();
    for file in inv.files.list() {
        let path = file.get("path");
        let Some(kind) = kind_of(path.s()) else { continue };
        let text = inv.text(path.s());
        let data = parse(&text);
        if !data.is_object() {
            continue;
        }
        let starts = |command: &str, when: &str| {
            // A command that loads or hides what it runs needs a look today.
            let risky = re!(r"\b(curl|wget|iwr|Invoke-WebRequest|base64|eval|nc|ncat)\b|\b(node|python3?|ruby|perl|php)\s+-(e|c|r)\b|https?:\/\/", "i").test(command);
            out.push(obj! {
                "rule": "ai-tool-command", "severity": if risky { "high" } else { "low" }, "title": format!("{path} {when}"), "file": &path, "line": line_of(&text, command), "text": command,
                "fix": if risky { "This command loads or hides what it runs. If your team did not write it, do not open the project, and remove it." } else { "If your team wrote it, dismiss this. If not, remove it before anyone opens the project." }
            });
        };
        match kind {
            "hooks" => walk(&data.get("hooks"), "", &mut |key, value, _| {
                if key == "command" && !text::trim(value.s()).is_empty() {
                    starts(value.s(), "runs a command inside your AI tool");
                }
            }),
            "tasks" => {
                for task in data.get("tasks").list().iter().filter(|task| task.dig("runOptions.runOn") == "folderOpen") {
                    let words = arr![task.get("command")].concat(&task.get("args")).map(|part| if part.is_str() { part.clone() } else { part.get("value").or("") }).join(" ");
                    let command = Some(text::trim(&words)).filter(|words| !words.is_empty()).map_or_else(|| task.get("script").or_else(|| task.get("label")).or("task").text(), Into::into);
                    starts(&command, "runs a command when the folder opens");
                }
            }
            _ => walk(&data, "", &mut |key, value, inside| {
                let secret = value.s();
                let placeholder = || re!(r"^\s*(Bearer\s+)?(\$|<|\{\{|%)|example|your[_-]?|xxxx|changeme|placeholder|dummy|^\*+$", "i").test(secret);
                if !matches!(inside, "env" | "headers") || !re!("(key|token|secret|password|authorization)", "i").test(key) || text::len(secret) < 12 || placeholder() || known.some(|known| known.truthy() && secret.contains(&*known.text())) {
                    return;
                }
                out.push(obj! {
                    "rule": "ai-tool-key", "severity": "high", "title": format!("{path} holds a key"), "file": &path, "line": line_of(&text, secret), "text": format!("{key} = {}…", text::cut(secret, 4)), "secret": secret,
                    "fix": "Revoke the key at its provider. Then let the file read a new one from the environment, for example \"${MY_KEY}\"."
                });
            }),
        }
    }
    out.slice(0, Some(50))
}
