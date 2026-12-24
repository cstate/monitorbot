//! `control`: one request to the API of a server that runs. It takes its settings from the environment only.
use super::{input::Input, parse_json};
use crate::{
    client::{LOCAL, api_base, api_url},
    prelude::*,
};

/// The method and the address of a command. None for a command that does not exist.
fn route(command: &str, id: &str) -> Option<(&'static str, String)> {
    let id = text::encode_component(id);
    Some(match command {
        "status" | "monitors" | "records" | "oncall" => ("GET", command.into()),
        "create" => ("POST", "records".into()),
        "update" => ("PATCH", format!("records/{id}")),
        "resolve" => ("POST", format!("incidents/{id}/resolve")),
        "run" | "pause" | "resume" | "enable" | "disable" | "archive" | "restore" => ("POST", format!("monitors/{id}/{command}")),
        "monitor-show" => ("GET", format!("monitors/{id}")),
        "monitor-edit" => ("PATCH", format!("monitors/{id}")),
        "monitor-clone" => ("POST", format!("monitors/{id}/clone")),
        "monitor-export" => ("GET", "monitors/export".into()),
        "preview" => ("POST", "records/preview".into()),
        "uptime" => ("GET", format!("monitors/{id}/uptime")),
        _ => return None,
    })
}
pub async fn run(args: &[String]) -> Result<i32> {
    let arg = |at: usize| args.get(at).map_or("", String::as_str);
    let (command, id, filename) = (if args.is_empty() { "status" } else { arg(0) }, arg(1), arg(2));
    let token = env::text("MONITORBOT_API_TOKEN");
    if token.is_empty() {
        throw!("Set MONITORBOT_API_TOKEN in the environment.");
    }
    let Some(base) = api_base(&Some(env::text("MONITORBOT_API_URL")).filter(|url| !url.is_empty()).unwrap_or_else(|| LOCAL.into()))? else { throw!("Use HTTPS for remote APIs or HTTP on loopback.") };
    let (method, endpoint) = if command == "request" {
        if !re!(r"^[A-Z]+$").test(id) || !filename.starts_with("v1/") || filename.contains("..") || filename.contains("://") {
            throw!("Use request METHOD v1/path [body.json].");
        }
        (id, filename[3..].to_string())
    } else {
        let Some(found) = route(command, id) else {
            throw!("Use status, monitors, monitor-show/edit/clone/export, archive, restore, records, preview, create, update, resolve, run, pause, resume, enable, disable, uptime, oncall, or request METHOD v1/path [body.json].")
        };
        found
    };
    let body = match command {
        "create" | "preview" => Input::of(id).text().await?,
        "update" | "monitor-edit" | "monitor-clone" => Input::of(filename).text().await?,
        "request" if !arg(3).is_empty() => Input::of(arg(3)).text().await?,
        "resolve" | "archive" | "restore" => "{}".into(),
        _ => String::new(),
    };
    if !body.is_empty() && matches!(method, "GET" | "HEAD") {
        throw!("Request with GET/HEAD method cannot have body.");
    }
    if matches!(method, "CONNECT" | "TRACE" | "TRACK") {
        throw!("'{method}' HTTP method is unsupported.");
    }
    let request_id = Some(env::text("MONITORBOT_REQUEST_ID")).filter(|id| !id.is_empty()).unwrap_or_else(crypto::uuid);
    let mut init = Init::get().method(method).redirect(Redirect::Error).timeout(60_000.0);
    init = init.header("Authorization", format!("Bearer {token}")).header("Content-Type", "application/json").header("Idempotency-Key", request_id);
    let revision = env::text("MONITORBOT_REVISION");
    if !revision.is_empty() {
        init = init.header("If-Match", format!("\"{revision}\""));
    }
    init.body = Some(body.into_bytes()).filter(|body| !body.is_empty());
    let response = fetch(&api_url(&base, &endpoint)?, init).await?;
    let ok = response.ok();
    log_info!("{}", parse_json(&response.text().await?)?.json_pretty());
    Ok(i32::from(!ok))
}
