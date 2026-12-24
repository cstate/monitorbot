//! `user set`, `user disable` and `user list`: the accounts of the people, changed on the computer of the server.
use std::path::PathBuf;

use crate::{
    api::{lock::lock_state, store::StateStore, team::TeamAccess},
    cli::{args::parse_args, input::Input, password},
    prelude::*,
};

pub async fn manage_users(args: &[String]) -> Result<()> {
    let given = parse_args(args, &[("directory", true), ("role", true), ("name", true), ("password-stdin", false), ("disabled", false), ("member", true)], true)?;
    let (values, command) = (given.values, given.positionals.first().cloned().unwrap_or_default());
    let username = given.positionals.get(1).cloned().unwrap_or_default();
    let directory = files::resolve([values.get("directory").s()]);
    env::load(&directory.join(".env").to_string_lossy());
    let state = Some(env::text("MONITORBOT_STATE_DIR")).filter(|state| !state.is_empty()).map_or_else(|| directory.join(".monitorbot"), PathBuf::from);
    let store = StateStore::new(state, false)?;
    // The lease goes back when this function ends, also after an error.
    let _lock = lock_state(&store.directory)?;
    let team = TeamAccess::new(store, V::obj())?;
    if command == "list" {
        log_info!("{}", team.list().json_pretty());
        return Ok(());
    }
    if !matches!(command.as_str(), "set" | "disable") || username.is_empty() {
        throw!("Use cstate-monitor bot user set USER --name NAME --role owner|editor|responder|viewer|agent [--password-stdin] or user disable USER. Stop the daemon before local account maintenance.");
    }
    let previous = team.list().find(|user| user.get("username") == username.as_str());
    let mut password = V::Undefined;
    if command == "set" {
        password = if values.get("password-stdin").truthy() {
            let raw = Input::stdin().read(2048, "Password input is too long.").await?;
            re!(r"\r?\n$").swap(String::from_utf8_lossy(&raw), "").into()
        } else {
            if !password::is_terminal() {
                throw!("Use --password-stdin for automation.");
            }
            password::ask("Password (12+ characters):").await?.into()
        };
    }
    let given = |key: &str, before: &str| values.get(key).or(previous.get(before));
    let input = obj! {
        "username": &username, "name": given("name", "name").or(&username), "role": given("role", "role").or("viewer"), "memberId": given("member", "memberId"),
        "disabled": if command == "disable" { true.into() } else { values.get("disabled") }
    };
    if !password.is_undefined() {
        input.set("password", password);
    }
    log_info!("{}", team.user(&input, &V::Undefined, true).await?.json_pretty());
    Ok(())
}
