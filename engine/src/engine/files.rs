//! Where a location keeps its files, and how the app and the command find a running engine.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// How to reach the engine on this computer. Only the owner of the folder can read it, because of the token.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Running { pub port: u16, pub token: String, pub pid: u32, pub version: String, #[serde(flatten)] pub program: Program }

/// The program file that an engine runs. An update puts another file in the same place, often with the same version.
/// Both are empty for an engine from before this.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Program { #[serde(default)] pub program: String, #[serde(default)] pub build: String }
impl Program {
    /// Read it at the start. Later, the file can be the one of an update already.
    pub fn this() -> Self {
        let Ok(path) = std::env::current_exe().and_then(|p| p.canonicalize()) else { return Self::default() };
        let build = std::fs::metadata(&path).ok().and_then(|m| Some(format!("{}-{}", m.len(), m.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok()?.as_nanos())));
        Self { program: path.display().to_string(), build: build.unwrap_or_default() }
    }
}

pub fn is_root() -> bool { cfg!(unix) && std::env::var("USER").as_deref() == Ok("root") || std::env::var("HOME").as_deref() == Ok("/root") }
pub fn default_folder() -> PathBuf {
    if let Ok(path) = std::env::var("CSTATE_MONITOR_DATA") { return path.into(); }
    let home = PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into()));
    if cfg!(target_os = "macos") { return home.join("Library/Application Support/cState/Monitor"); }
    if is_root() { return "/var/lib/cstate-monitor".into(); }
    std::env::var("XDG_DATA_HOME").map(PathBuf::from).unwrap_or_else(|_| home.join(".local/share")).join("cstate-monitor")
}
pub fn prepare(folder: &Path) -> Result<()> {
    std::fs::create_dir_all(folder).with_context(|| format!("{} cannot be created", folder.display()))?;
    #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o700))?; }
    Ok(())
}
pub fn write_private(path: &Path, text: &str) -> Result<()> {
    use std::io::Write;
    let draft = path.with_extension("new");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)] { use std::os::unix::fs::OpenOptionsExt; options.mode(0o600); }
    options.open(&draft)?.write_all(text.as_bytes())?;
    Ok(std::fs::rename(draft, path)?)
}
pub fn running_file(folder: &Path) -> PathBuf { folder.join("engine.json") }
pub fn read_running(folder: &Path) -> Option<Running> { serde_json::from_str(&std::fs::read_to_string(running_file(folder)).ok()?).ok() }

/// The engine that answers now, or nothing. A file from an engine that stopped is not enough.
pub async fn alive(folder: &Path) -> Option<Running> {
    let running = read_running(folder)?;
    let client = reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(3)).build().ok()?;
    let answer = client.get(format!("http://127.0.0.1:{}/v1/node", running.port)).bearer_auth(&running.token).send().await.ok()?;
    answer.status().is_success().then_some(running)
}

/// Gives the running engine, and starts one when there is none. An engine of another version is replaced, and so is one from before an update of this program.
pub async fn ensure(folder: &Path) -> Result<Running> {
    prepare(folder)?;
    let this = Program::this();
    // To stop an engine helps only when this program is the next one. A service can have another copy of it.
    let next = service::program(folder).is_none_or(|p| p.canonicalize().is_ok_and(|p| p.display().to_string() == this.program));
    // A service that waited for the folder since before the update takes over with the old code, so it stops too.
    for _ in 0..if next { 3 } else { 1 } {
        let Some(running) = alive(folder).await else { break };
        let updated = next && running.program != this && (running.program.program.is_empty() || running.program.program == this.program);
        if running.version == crate::VERSION && !updated { return Ok(running); }
        let client = reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(3)).build()?;
        let _ = client.post(format!("http://127.0.0.1:{}/v1/stop", running.port)).bearer_auth(&running.token).send().await;
        for _ in 0..50 { tokio::time::sleep(Duration::from_millis(100)).await; if alive(folder).await.is_none_or(|r| r.pid != running.pid) { break; } }
        // A service starts the new version by itself.
        for _ in 0..15 { if alive(folder).await.is_some() { break; } tokio::time::sleep(Duration::from_millis(100)).await; }
    }
    if let Some(running) = alive(folder).await { return Ok(running); }
    // A service is the only one that starts the engine of its folder. A second engine beside it would hold the folder, and the service would fail again and again.
    if service::start(folder) {
        for _ in 0..150 { if let Some(running) = alive(folder).await { return Ok(running); } tokio::time::sleep(Duration::from_millis(100)).await; }
    }
    let log = std::fs::OpenOptions::new().create(true).append(true).open(folder.join("engine.log"))?;
    let mut command = std::process::Command::new(std::env::current_exe()?);
    command.arg("serve").arg("--data").arg(folder).stdin(std::process::Stdio::null()).stdout(log.try_clone()?).stderr(log);
    // This one is not the service, also when a service called it.
    command.env_remove("XPC_SERVICE_NAME").env_remove("INVOCATION_ID");
    #[cfg(unix)] { use std::os::unix::process::CommandExt; command.process_group(0); }
    let mut child = command.spawn()?;
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if let Some(running) = alive(folder).await { return Ok(running); }
        // Another call started it at the same moment.
        if let Ok(Some(_)) = child.try_wait() && read_running(folder).is_none() { bail!("The monitor could not start. The reason is in {}.", folder.join("engine.log").display()); }
    }
    bail!("The monitor did not start in time. Its log is {}.", folder.join("engine.log").display())
}

/// Keeps the engine running after a restart of the computer.
pub mod service {
    use super::*;
    use std::process::Command;
    pub const LABEL: &str = "app.cstate.monitor";
    const OPTIONS: &str = "# options: ";

    fn agent() -> PathBuf { PathBuf::from(std::env::var("HOME").unwrap_or_default()).join(format!("Library/LaunchAgents/{LABEL}.plist")) }
    fn unit() -> PathBuf {
        if is_root() { return "/etc/systemd/system/cstate-monitor.service".into(); }
        PathBuf::from(std::env::var("HOME").unwrap_or_default()).join(".config/systemd/user/cstate-monitor.service")
    }
    fn systemctl(args: &[&str]) -> Result<()> {
        let mut c = Command::new("systemctl");
        if !is_root() { c.arg("--user"); }
        let out = c.args(args).output().context("This system has no systemd. Start `cstate-monitor serve` with your own service manager")?;
        if !out.status.success() { bail!("systemctl {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()); }
        Ok(())
    }
    /// A service that root installed, seen by another user who has no access to its folder.
    pub fn of_the_system(folder: &Path) -> bool { cfg!(target_os = "linux") && !is_root() && folder == default_folder() && std::env::var_os("CSTATE_MONITOR_DATA").is_none() && Path::new("/etc/systemd/system/cstate-monitor.service").exists() }
    /// The options that the installed service starts with.
    pub fn options() -> Vec<String> {
        if cfg!(target_os = "macos") {
            let text = std::fs::read_to_string(agent()).unwrap_or_default();
            let list = text.split("<key>ProgramArguments</key><array>").nth(1).and_then(|t| t.split("</array>").next()).unwrap_or("");
            return list.split("<string>").skip(5).map(|a| a.trim_end_matches("</string>").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")).collect();
        }
        std::fs::read_to_string(unit()).unwrap_or_default().lines().find_map(|l| serde_json::from_str(l.strip_prefix(OPTIONS)?).ok()).unwrap_or_default()
    }
    /// Starts the installed service when it runs the engine of this folder. False when there is none, or the system refuses.
    pub fn start(folder: &Path) -> bool {
        let folder = folder.display().to_string();
        if cfg!(target_os = "macos") {
            let text = std::fs::read_to_string(agent()).unwrap_or_default().replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&");
            if !text.contains(&format!("<string>--data</string><string>{folder}</string>")) { return false; }
            let Ok(uid) = uid() else { return false };
            let launchctl = |args: &[&str]| Command::new("launchctl").args(args).output().is_ok_and(|o| o.status.success());
            let (domain, file) = (format!("gui/{uid}"), agent().display().to_string());
            launchctl(&["kickstart", &format!("{domain}/{LABEL}")]) || launchctl(&["bootstrap", &domain, &file])
        } else {
            std::fs::read_to_string(unit()).is_ok_and(|t| t.contains(&format!("CSTATE_MONITOR_DATA={folder}\""))) && systemctl(&["start", "cstate-monitor.service"]).is_ok()
        }
    }
    /// The program that the installed service starts for this folder. Nothing when there is no such service.
    pub fn program(folder: &Path) -> Option<PathBuf> {
        let folder = folder.display();
        if cfg!(target_os = "macos") {
            let text = std::fs::read_to_string(agent()).ok()?.replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&");
            if !text.contains(&format!("<string>--data</string><string>{folder}</string>")) { return None; }
            return Some(text.split("<key>ProgramArguments</key><array><string>").nth(1)?.split("</string>").next()?.into());
        }
        let text = std::fs::read_to_string(unit()).ok()?;
        if !text.contains(&format!("CSTATE_MONITOR_DATA={folder}\"")) { return None; }
        Some(text.lines().find_map(|l| l.strip_prefix("ExecStart=\""))?.split('"').next()?.into())
    }
    pub fn installed() -> bool { if cfg!(target_os = "macos") { agent().exists() } else { unit().exists() } }

    pub async fn install(folder: &Path, extra: &[String]) -> Result<()> {
        let program = std::env::current_exe()?;
        prepare(folder)?;
        // The service takes over from an engine that the app started.
        stop(folder).await;
        if cfg!(target_os = "macos") {
            let esc = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
            let mut args = vec![program.display().to_string(), "serve".into(), "--data".into(), folder.display().to_string()];
            args.extend(extra.iter().cloned());
            let args: String = args.iter().map(|a| format!("<string>{}</string>", esc(a))).collect();
            let log = esc(&folder.join("engine.log").display().to_string());
            let text = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict><key>Label</key><string>{LABEL}</string><key>ProgramArguments</key><array>{args}</array><key>RunAtLoad</key><true/><key>KeepAlive</key><true/><key>ThrottleInterval</key><integer>10</integer><key>ProcessType</key><string>Background</string><key>AssociatedBundleIdentifiers</key><string>com.uncascade.cstate.macos</string><key>StandardOutPath</key><string>{log}</string><key>StandardErrorPath</key><string>{log}</string></dict></plist>\n");
            std::fs::create_dir_all(agent().parent().unwrap())?;
            std::fs::write(agent(), text)?;
            let domain = format!("gui/{}", uid()?);
            let _ = Command::new("launchctl").args(["bootout", &format!("{domain}/{LABEL}")]).output();
            let out = Command::new("launchctl").args(["bootstrap", &domain]).arg(agent()).output()?;
            if !out.status.success() { bail!("macOS did not start the service: {}", String::from_utf8_lossy(&out.stderr).trim()); }
        } else {
            let quote = |s: &str| format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"").replace('%', "%%").replace('$', "$$"));
            let mut args = vec![quote(&program.display().to_string()), "serve".into()];
            args.extend(extra.iter().map(|a| quote(a)));
            // The system makes a user without rights for the service, and only its own folder can be written.
            let limits = if is_root() { "DynamicUser=yes\nStateDirectory=cstate-monitor\nStateDirectoryMode=0700\nEnvironment=CSTATE_MONITOR_DATA=/var/lib/cstate-monitor\nAmbientCapabilities=CAP_NET_RAW\nCapabilityBoundingSet=CAP_NET_RAW\nProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\nPrivateDevices=yes\nProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectControlGroups=yes\nRestrictSUIDSGID=yes\nLockPersonality=yes\nMemoryMax=512M\n".to_owned() } else {
                // The shells of open terminals go on when this program stops for an update.
                format!("KillMode=process\nEnvironment={}\n", quote(&format!("CSTATE_MONITOR_DATA={}", folder.display())))
            };
            let text = format!("{OPTIONS}{}\n[Unit]\nDescription=cState Monitor\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nExecStart={}\nRestart=always\nRestartSec=3\n{limits}\n[Install]\nWantedBy={}\n", serde_json::to_string(extra)?, args.join(" "), if is_root() { "multi-user.target" } else { "default.target" });
            std::fs::create_dir_all(unit().parent().unwrap())?;
            std::fs::write(unit(), text)?;
            systemctl(&["daemon-reload"])?;
            systemctl(&["enable", "--now", "cstate-monitor.service"])?;
            systemctl(&["restart", "cstate-monitor.service"])?;
        }
        for _ in 0..100 { if alive(folder).await.is_some() { return Ok(()); } tokio::time::sleep(Duration::from_millis(100)).await; }
        bail!("The service was installed but does not answer. Look at its log.")
    }
    pub async fn uninstall(folder: &Path) -> Result<()> {
        // Nobody can reach the open terminals after this.
        for open in super::super::terminal::list(folder).await { let _ = super::super::terminal::end(folder, open["id"].as_str().unwrap_or("")).await; }
        if cfg!(target_os = "macos") {
            let _ = Command::new("launchctl").args(["bootout", &format!("gui/{}/{LABEL}", uid()?)]).output();
            if agent().exists() { std::fs::remove_file(agent())?; }
        } else if unit().exists() {
            systemctl(&["disable", "--now", "cstate-monitor.service"])?;
            std::fs::remove_file(unit())?;
            systemctl(&["daemon-reload"])?;
        }
        stop(folder).await;
        Ok(())
    }
    fn uid() -> Result<String> { Ok(String::from_utf8(Command::new("id").arg("-u").output()?.stdout)?.trim().to_owned()) }
}
pub async fn stop(folder: &Path) -> bool {
    let Some(running) = alive(folder).await else { return false };
    let Ok(client) = reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(3)).build() else { return false };
    let _ = client.post(format!("http://127.0.0.1:{}/v1/stop", running.port)).bearer_auth(&running.token).send().await;
    for _ in 0..50 { if alive(folder).await.is_none() { return true; } tokio::time::sleep(Duration::from_millis(100)).await; }
    false
}
