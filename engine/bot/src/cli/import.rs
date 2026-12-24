//! `import`: monitors from another service.
use std::path::Path;

use super::{args::parse_args, input::Input, input::write_new, parse_json};
use crate::{
    client::{LOCAL, MonitorBotClient},
    imports::{
        fetch::fetch_provider,
        providers::{preview_import, providers, suggest_service_url},
    },
    prelude::*,
};

pub async fn run(args: &[String]) -> Result<()> {
    let given = parse_args(args, &[("file", true), ("out", true), ("apply", false), ("organization", true), ("base-url", true), ("help", false)], true)?;
    let (values, source) = (given.values, given.positionals.first().cloned().unwrap_or_default());
    if source.is_empty() || values.get("help").truthy() {
        let names = providers().map(|provider| provider.get("name")).join(", ");
        log_info!(
            "Import monitors from {names}.\n\ncstate-monitor bot import <provider> --file export.json [--out preview.json] [--apply]\ncstate-monitor bot import <provider> [--organization sentry-org]\n\nLive imports read MONITORBOT_IMPORT_TOKEN. Apply uses MONITORBOT_API_URL/TOKEN.\nImported checks are paused until explicitly enabled.\nSuggest a service: {}",
            suggest_service_url()
        );
        return Ok(());
    }
    let setting = |name: &str| env::get(name).map_or(V::Undefined, V::from);
    let file = values.get("file");
    let input = if file.truthy() {
        parse_json(&Input::of(if file == "-" { "" } else { file.s() }).text().await?)?
    } else {
        fetch_provider(&source, &setting("MONITORBOT_IMPORT_TOKEN"), &values.get("organization"), &values.get("base-url")).await?
    };
    let source = v(source);
    let preview = preview_import(&source, &input)?;
    let monitors = preview.get("monitors");
    if values.get("out").truthy() {
        write_new(Path::new(values.get("out").s()), &(preview.json_pretty() + "\n"))?;
    }
    let short = monitors.map(|monitor| obj! { "id": monitor.get("id"), "name": monitor.get("name"), "type": monitor.get("type") });
    log_info!(
        "{}",
        obj! { "source": source, "count": monitors.len(), "monitors": short, "warnings": preview.get("warnings"), "skipped": preview.get("skipped"), "suggestServiceURL": suggest_service_url() }.json_pretty()
    );
    if values.get("apply").truthy() {
        if monitors.is_empty() {
            throw!("No compatible monitors to import.");
        }
        let client = MonitorBotClient::new(&env::get("MONITORBOT_API_URL").unwrap_or_else(|| LOCAL.into()), &env::text("MONITORBOT_API_TOKEN"))?;
        let none = V::Undefined;
        log_info!("{}", client.request("monitors", "POST", &obj! { "monitors": monitors }, &none, &none).await?.json_pretty());
    }
    Ok(())
}
