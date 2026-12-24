//! The file that makes a system start MonitorBot by itself: launchd on a Mac, systemd on Linux, the task scheduler on Windows.
use std::{
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

use super::site::on_file;
use crate::prelude::*;

/// `process.platform`
pub fn platform() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        "windows" => "win32",
        other => other,
    }
}
fn xml(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&apos;")
}
fn systemd(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\"").replace('%', "%%"))
}
fn home(file: &str) -> String {
    let home = env::get("HOME").map(PathBuf::from).or_else(std::env::home_dir).unwrap_or_default();
    files::normal(&home.join(file)).display().to_string()
}
fn definition(directory: &Path, platform: &str, program: &str) -> Result<V> {
    let place = |name: &str| xml(&files::normal(&directory.join(name)).display().to_string());
    let args = [program.to_string(), "bot".into(), "start".into(), "--directory".into(), files::resolve([directory]).display().to_string()];
    Ok(match platform {
        "darwin" => {
            let args: String = args.iter().map(|arg| format!("<string>{}</string>", xml(arg))).collect();
            let (out, err) = (place("monitorbot.log"), place("monitorbot-error.log"));
            obj! { "name": "com.cstate.monitorbot.plist", "destination": home("Library/LaunchAgents/com.cstate.monitorbot.plist"), "content": format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict><key>Label</key><string>com.cstate.monitorbot</string><key>ProgramArguments</key><array>{args}</array><key>RunAtLoad</key><true/><key>KeepAlive</key><true/><key>StandardOutPath</key><string>{out}</string><key>StandardErrorPath</key><string>{err}</string></dict></plist>\n") }
        }
        "win32" => {
            let (command, folder) = (xml(program), xml(&directory.display().to_string()));
            let args = xml(&args[1..].iter().map(|arg| format!("\"{}\"", arg.replace('"', "\\\""))).collect::<Vec<_>>().join(" "));
            obj! { "name": "monitorbot-task.xml", "content": format!("<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n<Task version=\"1.3\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers><Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><RestartOnFailure><Interval>PT1M</Interval><Count>3</Count></RestartOnFailure></Settings><Principals><Principal id=\"Author\"><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals><Actions Context=\"Author\"><Exec><Command>{command}</Command><Arguments>{args}</Arguments><WorkingDirectory>{folder}</WorkingDirectory></Exec></Actions></Task>\n") }
        }
        "linux" => {
            let start = args.iter().map(|arg| systemd(arg)).collect::<Vec<_>>().join(" ");
            obj! { "name": "monitorbot.service", "destination": home(".config/systemd/user/monitorbot.service"), "content": format!("[Unit]\nDescription=cState MonitorBot\nAfter=network-online.target\n\n[Service]\nType=simple\nExecStart={start}\nRestart=on-failure\nRestartSec=10\n\n[Install]\nWantedBy=default.target\n") }
        }
        _ => throw!("Supported services: macOS launchd, Windows Task Scheduler, Linux systemd."),
    })
}
/// Writes the file and answers { name, destination, content, path }. The system does not know it yet.
pub fn write_service(directory: &Path, platform: &str) -> Result<V> {
    write_for(directory, platform, &std::env::current_exe()?.display().to_string())
}
pub fn write_for(directory: &Path, platform: &str, program: &str) -> Result<V> {
    let made = definition(directory, platform, program)?;
    let target = files::normal(&directory.join(made.get("name").s()));
    let content = made.get("content");
    let raw = if platform == "win32" { "\u{feff}".encode_utf16().chain(content.s().encode_utf16()).flat_map(u16::to_le_bytes).collect() } else { content.s().as_bytes().to_vec() };
    let written = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&target).and_then(|mut file| file.write_all(&raw));
    written.map_err(|error| on_file(error, "open", &target))?;
    Ok(obj! { ..made, "path": target.display().to_string() })
}
