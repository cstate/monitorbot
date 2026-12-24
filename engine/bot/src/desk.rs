//! Monitor on the Mac of one person. The cState app writes desk.json and starts this program with launchd. The API answers this Mac only.
//!   { "kind": "security", "port": 49201, "token": "<64 hex>" }                       checks code, servers and domains
//!   { "kind": "page", ..., "folder": "/path/to/site", "branch": "main", "pull": true }   posts to the git repository of a status page
use std::{fs, io::Write, os::unix::fs::OpenOptionsExt, path::Path};

use crate::prelude::*;

/// Runs until a signal stops it. The answer is the exit code; 78 tells launchd that the settings are wrong.
pub async fn run(file: Option<&str>) -> i32 {
    match prepare(file.unwrap_or("desk.json")) {
        Ok(true) => crate::index::run().await,
        Ok(false) => {
            log_error!("desk.json is not complete.");
            78
        }
        Err(error) => {
            log_error!("{error}");
            1
        }
    }
}
fn prepare(file: &str) -> Result<bool> {
    let file = files::resolve([file]);
    let home = file.parent().unwrap_or(Path::new("/")).to_path_buf();
    let desk = V::parse_bytes(&fs::read(&file).map_err(|error| Error::new(format!("{}, open '{}'", Error::from(error), file.display())))?)?;
    let (port, token, kind) = (desk.get("port"), desk.get("token"), desk.get("kind"));
    if !port.is_integer() || !token.as_str().is_some_and(|token| re!("^[0-9a-f]{64}$").test(token)) || !matches!(kind.s(), "security" | "page") {
        return Ok(false);
    }
    let config = home.join("monitorbot.json");
    if !config.exists() {
        fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&config)?.write_all(b"{\"runningMethod\":\"server\",\"monitors\":[]}\n")?;
    }
    std::env::set_current_dir(&home)?;
    // SAFETY: umask only changes the mode of new files, and it cannot fail.
    unsafe { libc::umask(0o077) };
    let scopes = arr!["read", "write", "control", "respond", "admin", "security", "monitors"];
    let mut settings = vec![
        ("MONITORBOT_CONFIG", config.to_string_lossy().into_owned()),
        ("MONITORBOT_STATE_DIR", home.join("state").to_string_lossy().into_owned()),
        ("RUNNING_METHOD", "server".into()),
        ("TESTMODE", "false".into()),
        ("MONITORBOT_SKILLS", "off".into()),
        ("MONITORBOT_API_RATE_LIMIT", "1200".into()),
        ("MONITORBOT_API_ENABLED", "true".into()),
        ("MONITORBOT_API_HOST", "127.0.0.1".into()),
        ("MONITORBOT_API_PORT", port.text()),
        ("MONITORBOT_API_TOKENS", arr![obj! { "token": token, "scopes": scopes }].json()),
    ];
    if desk.get("engine").truthy() {
        settings.push(("MONITORBOT_ENGINE_FILE", desk.get("engine").text()));
    }
    if kind == "security" {
        settings.extend([("MONITORBOT_SECURITY_ENABLED", "true".into()), ("DEPLOYMENT_METHOD", "local".into())]);
    } else {
        settings.extend([
            ("DEPLOYMENT_METHOD", "git".into()),
            ("LOCAL_CSTATE_PATH", desk.get("folder").text()),
            ("GIT_REMOTE", "origin".into()),
            ("GIT_BRANCH", desk.get("branch").or("main").text()),
            ("GIT_TERMINAL_PROMPT", "0".into()),
            ("GIT_SSH_COMMAND", env::get("GIT_SSH_COMMAND").filter(|command| !command.is_empty()).unwrap_or_else(|| "ssh -o BatchMode=yes".into())),
            ("MONITORBOT_SITE_ADOPT", "true".into()),
            ("MONITORBOT_SITE_PULL", desk.get("pull").truthy().to_string()),
        ]);
    }
    for (name, value) in settings {
        env::set(name, &value);
    }
    Ok(true)
}
