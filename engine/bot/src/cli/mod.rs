//! `cstate-monitor bot <command>`: the command line of MonitorBot.
pub mod args;
mod control;
mod import;
pub mod input;
mod json;
mod mail;
pub mod password;
mod site;
mod worker;

use std::path::{Path, PathBuf};

use args::parse_args;
pub use json::parse_json;

use crate::{
    config,
    integrations::chat_alerts::{chat_test_message, is_chat, provider_fix, provider_name, send_chat_message, target_problem},
    prelude::*,
    setup::{demo::demo, service, site::on_file, users::manage_users},
};

const HELP: &str = "cState MonitorBot

cstate-monitor bot demo
cstate-monitor bot vapid-keys
cstate-monitor bot user set USER --directory <directory> --role owner
cstate-monitor bot worker [--once]
cstate-monitor bot migrate [arguments]
cstate-monitor bot mail [arguments]
cstate-monitor bot init [directory]
cstate-monitor bot start --directory <directory>
cstate-monitor bot import <provider> --file export.json [--apply]
cstate-monitor bot service --directory <directory> [--platform darwin|win32|linux]
cstate-monitor bot doctor --directory <directory>
cstate-monitor bot alerts-test --directory <directory>

Service prints installation commands; it does not register a daemon for you.";

/// Runs one command and answers the exit code of the program. Call it inside of a `LocalSet`.
pub async fn main(args: Vec<String>) -> i32 {
    run(&args).await.unwrap_or_else(|error| {
        log_error!("{}", error.message);
        1
    })
}
async fn run(args: &[String]) -> Result<i32> {
    let (command, rest) = args.split_first().map_or(("", args), |(command, rest)| (command.as_str(), rest));
    match command {
        "user" => return manage_users(rest).await.map(|()| 0),
        "demo" => return demo().await,
        "vapid-keys" => {
            log_info!("{}", crate::response::subscriber_delivery::generate_vapid_keys().json_pretty());
            return Ok(0);
        }
        "migrate" => return migrate(rest),
        "worker" => return worker::run(rest).await,
        "mail" => return mail::run(rest).await,
        "import" => {
            env::load(".env");
            return import::run(rest).await.map(|()| 0);
        }
        "control" => return control::run(rest).await,
        "site" => return site::run(rest).await.map(|()| 0),
        _ => {}
    }
    let given = parse_args(rest, &[("directory", true), ("platform", true), ("json", false), ("help", false)], true)?;
    let values = given.values;
    let directory = files::resolve([values.get("directory").or(given.positionals.first().cloned().unwrap_or_default()).s()]);
    if command.is_empty() || values.get("help").truthy() || command == "help" {
        log_info!("{HELP}");
        return Ok(0);
    }
    let json = values.get("json").truthy();
    if command == "init" {
        let made = initialize(&directory)?;
        if json {
            log_info!("{}", made.json());
        } else {
            let field = |name: &str| made.get(name);
            log_info!("Created {}\nStart: cstate-monitor bot start --directory \"{}\"\nOpen {}\nThe API token is in {}.", field("configuration"), directory.display(), field("dashboard"), field("environment"));
        }
        return Ok(0);
    }
    env::load(&directory.join(".env").to_string_lossy());
    match command {
        "doctor" => doctor(&directory),
        "alerts-test" | "slack-test" => alerts_test(command == "slack-test").await,
        "service" => {
            let platform = values.get("platform").or(service::platform());
            let made = service::write_service(&directory, platform.s())?;
            let (path, destination) = (made.get("path"), made.get("destination"));
            let instructions = match platform.s() {
                "darwin" => format!("Copy {path} to {destination}\nlaunchctl bootstrap gui/$(id -u) \"{destination}\""),
                "win32" => format!("schtasks /Create /TN cStateMonitorBot /XML \"{path}\"\nschtasks /Run /TN cStateMonitorBot"),
                _ => format!("Copy {path} to {destination}\nsystemctl --user daemon-reload\nsystemctl --user enable --now monitorbot"),
            };
            log_info!("{}", if json { made.json() } else { format!("{path}\n{instructions}") });
            Ok(0)
        }
        "start" => {
            if !directory.join(".env").exists() {
                throw!("Run cstate-monitor bot init first, or put your own environment in a .env file in this directory.");
            }
            enter(&directory)?;
            Ok(crate::index::run().await)
        }
        _ => throw!("Unknown command. Run cstate-monitor bot help."),
    }
}
/// `process.chdir(directory)`
fn enter(directory: &Path) -> Result<()> {
    std::env::set_current_dir(directory).map_err(|error| on_file(error, "chdir", directory))
}

/// The text of a new `.env`.
fn environment(directory: &Path, configuration: &Path, token: &str) -> String {
    let quoted = |path: &Path| v(path.display().to_string().replace('\\', "/")).json();
    [
        format!("MONITORBOT_CONFIG={}", quoted(configuration)),
        format!("MONITORBOT_STATE_DIR={}", quoted(&directory.join(".monitorbot"))),
        "MONITORBOT_API_ENABLED=true".into(),
        "MONITORBOT_DASHBOARD=true".into(),
        format!("MONITORBOT_API_TOKEN={token}"),
        "MONITORBOT_API_HOST=127.0.0.1".into(),
        "MONITORBOT_API_PORT=8081".into(),
        "TESTMODE=true".into(),
        "DEPLOYMENT_METHOD=local".into(),
        "# Set LOCAL_CSTATE_PATH and TESTMODE=false when ready to publish.".into(),
        String::new(),
    ]
    .join("\n")
}
/// Makes a directory with settings that publish nothing. It never changes settings that are there.
pub fn initialize(directory: &Path) -> Result<V> {
    let directory = files::resolve([directory]);
    std::fs::create_dir_all(&directory).map_err(|error| on_file(error, "mkdir", &directory))?;
    let (env_path, config_path) = (directory.join(".env"), directory.join("monitorbot.json"));
    if env_path.exists() || config_path.exists() {
        throw!("This directory already has MonitorBot configuration; existing files were kept.");
    }
    input::write_new(&config_path, &(obj! { "runningMethod": "cron", "checkInterval": 30000, "monitors": arr![] }.json_pretty() + "\n"))?;
    input::write_new(&env_path, &environment(&directory, &config_path, &crypto::random_hex(32)))?;
    let text = |path: &Path| path.display().to_string();
    Ok(obj! { "directory": text(&directory), "configuration": text(&config_path), "environment": text(&env_path), "dashboard": "http://localhost:8081/dashboard" })
}

fn chat_targets() -> Result<Vec<V>> {
    let api = config::api::load()?;
    if !api.outbound.is_arr() {
        throw!("MONITORBOT_OUTBOUND_HOOKS must be a list.");
    }
    Ok(api.outbound.list().into_iter().filter(is_chat).collect())
}
/// Says as JSON if the server can start with these settings.
fn doctor(directory: &Path) -> Result<i32> {
    // Load the configuration the way `start` does, so dryRun is the value the server would use.
    let config = enter(directory).and_then(|()| config::config::config()).ok();
    let dry_run = config.as_ref().map(|config| config.get("testMode").truthy());
    let filled = |name: &str| env::get(name).filter(|text| !text.is_empty());
    let checks = obj! {
        "configuration": config.is_some() && filled("MONITORBOT_CONFIG").map_or_else(|| directory.join("monitorbot.json"), PathBuf::from).exists(),
        "environment": directory.join(".env").exists(), "apiToken": text::len(&env::text("MONITORBOT_API_TOKEN")) >= 32,
        "publishing": dry_run == Some(true) || env::get("DEPLOYMENT_METHOD").as_deref() != Some("local") || filled("LOCAL_CSTATE_PATH").is_some()
    };
    match chat_targets() {
        Ok(chat) if chat.is_empty() => {}
        Ok(chat) => checks.set("alerts", chat.iter().all(|target| target_problem(target, &env::process()).is_none())),
        Err(_) => checks.set("alerts", false),
    }
    let good = checks.values().iter().all(V::truthy);
    log_info!("{}", obj! { "checks": checks, "dryRun": dry_run }.json_pretty());
    Ok(i32::from(!good))
}
/// Posts one test message to each configured chat channel. Addresses and tokens are never printed.
async fn alerts_test(only_slack: bool) -> Result<i32> {
    let targets: Vec<V> = chat_targets()?.into_iter().filter(|target| !only_slack || target.get("kind") == "slack").collect();
    if targets.is_empty() {
        throw!(
            "{}",
            if only_slack {
                "Set MONITORBOT_SLACK_WEBHOOK_URL in .env first."
            } else {
                "No chat channel is set. Add one to .env, for example MONITORBOT_DISCORD_WEBHOOK_URL. The README section \"Chat alerts\" lists all of them."
            }
        );
    }
    let mut code = 0;
    for target in targets {
        let (id, name, env) = (target.get("id"), provider_name(&target), env::process());
        let sent = match target_problem(&target, &env) {
            Some(reason) => Err(Error::new(reason)),
            None => {
                let context = obj! { "at": js::now(), "siteURL": env::get("MONITORBOT_PUBLIC_SITE_URL").map_or(V::Undefined, V::from) };
                send_chat_message(&target, &chat_test_message(&target, &context)?, &crate::fetch::net(), &env).await
            }
        };
        match sent {
            Ok(()) => log_info!("{id}: {name} accepted the test message."),
            Err(error) => {
                log_error!("{id}: {name} did not get the test message ({error}). Check {}.", provider_fix(&target));
                code = 1;
            }
        }
    }
    Ok(code)
}
/// `migrate export-site`: the records of a site as JSON.
fn migrate(args: &[String]) -> Result<i32> {
    let (command, rest) = args.split_first().map_or(("", args), |(command, rest)| (command.as_str(), rest));
    let directory = parse_args(rest, &[("directory", true)], false)?.values.get("directory");
    if command != "export-site" || directory.falsy() {
        throw!("Use cstate-monitor bot migrate export-site --directory /path/to/cstate-site > history.json. Preview/apply through the private API/dashboard.");
    }
    log_info!("{}", crate::migrations::site::export_site(Path::new(directory.s()))?.json_pretty());
    Ok(0)
}
