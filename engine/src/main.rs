//! `cstate-monitor`: runs monitors on this computer and answers the apps and the terminal.

use anyhow::{Result, anyhow, bail};
use clap::{Args, Parser, Subcommand};
use cstate_core::engine::{Engine, Options, api, files, store::Store};
use cstate_core::net;
use serde_json::{Value, json};
use std::path::PathBuf;

mod connect;
mod mcp;

#[derive(Parser)]
#[command(name = "cstate-monitor", version, about = "Watches your sites, servers and jobs from this computer", disable_help_subcommand = true)]
struct Cli {
    /// The folder of this location
    #[arg(long, global = true)] data: Option<PathBuf>,
    /// Another location, by its name or id. See `locations`
    #[arg(long, global = true)] at: Option<String>,
    /// Print JSON
    #[arg(long, global = true)] json: bool,
    #[command(subcommand)] command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Add a monitor and check it at once
    Add(Add),
    /// List the monitors
    #[command(alias = "ls")] List,
    /// Check an address one time, without a monitor
    Check { target: String },
    /// Check a monitor now
    Run { id: String },
    Pause { id: String },
    Resume { id: String },
    /// Choose the computers that take over a monitor when this one sleeps or does not answer
    Backup {
        id: String,
        /// Names or ids of locations, in the order in which they take over. Leave them out to see the backups
        places: Vec<String>,
        /// Use no backup any more
        #[arg(long, conflicts_with = "places")] none: bool,
    },
    /// Archive a monitor. Its history stays
    #[command(alias = "rm")] Remove { id: String },
    /// Show the uptime of the last 7 days
    History { id: String },
    /// Show the incidents
    Incidents,
    /// Show this location
    Status,
    /// List the locations that this computer can reach
    #[command(alias = "ls-locations")] Locations,
    /// Make a one-time code, for a phone or for a server
    Invite {
        /// The code is for a server that this computer will manage
        #[arg(long)] server: bool,
        /// The other device belongs to another person
        #[arg(long)] teammate: bool,
        /// admin, editor or viewer. A device of yours is admin, a teammate is editor, unless you say otherwise.
        /// A teammate never manages devices or sees the secrets of monitors, also as admin
        #[arg(long)] role: Option<String>,
    },
    /// Use a code from cState on another device, which then manages the monitors here
    Join {
        code: String,
        /// Get access to the other device in place of giving access to this one
        #[arg(long)] visit: bool,
    },
    /// Show or remove the devices that can use this location
    Devices { #[arg(long)] remove: Option<String> },
    /// Keep the monitor running after a restart of this computer
    Service { #[command(subcommand)] action: Service },
    /// Stop the monitor on this computer
    Stop,
    /// Start the monitor when it does not run, and print how to reach it
    #[command(hide = true)] Ensure,
    /// Run in the foreground, for a service manager or a container
    Serve(Serve),
    /// Run MonitorBot: records, on-call, alerts, agents and cState Security, with its own API. See `bot help`
    #[command(disable_help_flag = true)] Bot { #[arg(trailing_var_arg = true, allow_hyphen_values = true)] arguments: Vec<String> },
    /// Show or change what a phone can control on this computer
    Remote { #[command(subcommand)] action: Option<Remote> },
    /// Give AI apps on this computer the tools of cState, as an MCP server. The AI app starts it. It works without Node
    Mcp {
        /// The name of the AI app that people see in requests and in the history
        #[arg(long)] agent: Option<String>,
    },
    /// Connect an AI app on this computer to cState. Without a name it lists the apps
    Connect {
        /// claude-code, codex, opencode, claude or cursor. Or the name of an agent whose access ended
        app: Option<String>,
        /// Show the change and do nothing
        #[arg(long)] dry_run: bool,
        /// Replace another server with the name cstate
        #[arg(long)] replace: bool,
    },
    /// Take the access of an AI app or an agent away
    Disconnect {
        /// claude-code, codex, opencode, claude or cursor. Or the name of an agent, such as "Fixer 1"
        app: String,
        /// Show the change and do nothing
        #[arg(long)] dry_run: bool,
    },
    /// Go on in this window with a terminal that a phone opened. Without an id it is the newest one
    Attach { id: Option<String> },
    /// Hold one terminal
    #[command(hide = true)] Hold { id: String, #[arg(long, default_value_t = 80)] cols: u16, #[arg(long, default_value_t = 24)] rows: u16, #[arg(long)] folder: Option<String> },
    /// MonitorBot for one person on this Mac. The app starts it with a file of settings
    #[command(hide = true)] Desk { file: Option<String> },
}
#[derive(Subcommand)]
enum Service {
    Install {
        #[command(flatten)] options: Place,
        /// Drop the options of an earlier installation. Without this they stay when you give no new ones
        #[arg(long)] reset: bool,
    },
    Uninstall,
    Status,
}
#[derive(Subcommand)]
enum Remote {
    /// Allow a device to use the terminal and the local sites. Name what you allow, or nothing for both
    Allow { device: String, #[arg(value_parser = ["terminal", "ports", "actions"])] levels: Vec<String> },
    /// Take everything away from a device
    Deny { device: String },
    /// End all open sessions now
    Stop,
}
#[derive(Args, Clone, Default)]
struct Place {
    /// The name that people see for this location
    #[arg(long)] name: Option<String>,
    /// Refuse addresses inside of private networks
    #[arg(long)] public_only: bool,
    /// The address that other computers use for heartbeats
    #[arg(long)] public_url: Option<String>,
    /// Use this relay in place of the public ones. Repeat it for more
    #[arg(long)] relay: Vec<String>,
    /// Use no relay and no lookup, so only devices in the same network connect
    #[arg(long)] local_only: bool,
}
#[derive(Args)]
struct Serve {
    #[command(flatten)] place: Place,
    #[arg(long, default_value_t = 8972)] port: u16,
    /// The address to listen on. Keep it local unless a proxy with TLS is in front
    #[arg(long, default_value = "127.0.0.1")] host: String,
}
#[derive(Args)]
struct Add {
    /// https://example.com, db.example.com:5432 or a host name. Leave it out for --type heartbeat
    target: Option<String>,
    #[arg(long)] name: Option<String>,
    /// http, tcp, ping, dns, ssl, udp, mcp or heartbeat. The address tells it when you leave it out
    #[arg(long = "type")] kind: Option<String>,
    /// Seconds between two checks, or between two signals
    #[arg(long)] every: Option<u64>,
    /// Checks that must fail before people hear about it
    #[arg(long, default_value_t = 2)] fail_after: u32,
    /// Text that must be on the page
    #[arg(long)] contains: Option<String>,
    /// A location that takes over when this one does not answer. Repeat it for more
    #[arg(long)] backup: Vec<String>,
}

fn main() {
    let cli = Cli::parse();
    // MonitorBot has its own settings, its own API and its own arguments. It shares only the program.
    match cli.command {
        Command::Bot { arguments } => finish(monitorbot::cli::main(arguments)),
        Command::Desk { file } => finish(monitorbot::desk::run(file.as_deref())),
        _ => {}
    }
    cstate_core::engine::checks::install_crypto();
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().expect("no threads");
    if let Err(e) = runtime.block_on(run(cli)) { eprintln!("{e}"); std::process::exit(1); }
}

fn finish(work: impl Future<Output = i32>) -> ! {
    std::process::exit(monitorbot::block_on(work).unwrap_or_else(|e| { eprintln!("{e}"); 1 }))
}

fn computer() -> String {
    let get = |program: &str, args: &[&str]| std::process::Command::new(program).args(args).output().ok().filter(|o| o.status.success()).map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned()).filter(|s| !s.is_empty());
    (if cfg!(target_os = "macos") { get("scutil", &["--get", "ComputerName"]) } else { std::fs::read_to_string("/etc/hostname").ok().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) }).or_else(|| get("hostname", &[])).unwrap_or_else(|| "This computer".into())
}

async fn serve(folder: PathBuf, options: Serve) -> Result<()> {
    let program = files::Program::this();
    files::prepare(&folder)?;
    // Two engines with one folder would check everything twice.
    let lock = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(folder.join("engine.lock"))?;
    if lock.try_lock().is_err() {
        // launchd and systemd start a service again when it ends, so it waits and takes over when the other engine stops.
        if !["XPC_SERVICE_NAME", "INVOCATION_ID"].iter().any(|k| std::env::var(k).is_ok_and(|v| k != &"XPC_SERVICE_NAME" || v == files::service::LABEL)) { bail!("A monitor already runs with the folder {}.", folder.display()); }
        eprintln!("A monitor already runs with the folder {}. This service takes over when it stops.", folder.display());
        lock.lock()?;
    }
    let store = Store::open(&folder.join("monitor.sqlite"))?;
    let port = match store.meta("port")?.and_then(|p| p.parse().ok()) { Some(p) if options.port == 8972 => p, _ => options.port };
    // The port stays the same, because heartbeats use it. Another program can have it at the first start.
    let listener = match tokio::net::TcpListener::bind((options.host.as_str(), port)).await { Ok(l) => l, Err(e) if options.port == 8972 => { eprintln!("Port {port}: {e}"); tokio::net::TcpListener::bind((options.host.as_str(), 0)).await? } Err(e) => return Err(e.into()) };
    let port = listener.local_addr()?.port();
    store.set_meta("port", &port.to_string())?;
    let name = match options.place.name { Some(n) => { store.set_meta("name", &n)?; n } None => store.meta("name")?.unwrap_or_else(computer) };
    let direct = std::env::var("CSTATE_MONITOR_DIRECT").as_deref() != Ok("0");
    let engine = Engine::new(store, Options { name, public_only: options.place.public_only, public_url: options.place.public_url, net: net::Options { relays: options.place.relay, local_only: options.place.local_only, port: 0 }, direct })?;
    engine.set_port(port);
    if engine.options.direct && let Err(e) = engine.go_direct().await { eprintln!("{e} This location works for this computer only."); }
    files::write_private(&files::running_file(&folder), &serde_json::to_string(&files::Running { port, token: engine.token.clone(), pid: std::process::id(), version: cstate_core::VERSION.into(), program })?)?;
    println!("cState Monitor {} watches from \"{}\" on port {port}.", cstate_core::VERSION, engine.options.name);
    tokio::spawn(engine.clone().run());
    let signals = engine.clone();
    tokio::spawn(async move {
        #[cfg(unix)] {
            let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("signals");
            tokio::select! { _ = term.recv() => {}, _ = tokio::signal::ctrl_c() => {} }
        }
        #[cfg(not(unix))] let _ = tokio::signal::ctrl_c().await;
        signals.stop.notify_one();
    });
    api::serve(engine, listener).await?;
    let _ = std::fs::remove_file(files::running_file(&folder));
    Ok(())
}

/// Talks to the engine of this computer, or through it to another location.
struct Client { base: String, token: String, http: reqwest::Client }
impl Client {
    async fn call(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value> {
        let mut r = self.http.request(method.parse()?, format!("{}{path}", self.base)).bearer_auth(&self.token);
        if let Some(b) = body { r = r.header("Content-Type", "application/json").body(b.to_string()); }
        let answer = r.send().await.map_err(|_| anyhow!("The monitor on this computer does not answer."))?;
        let status = answer.status().as_u16();
        let v: Value = serde_json::from_str(&answer.text().await?).unwrap_or_default();
        if status >= 300 { bail!("{}", v["error"].as_str().unwrap_or("The monitor refused this.")); }
        Ok(v)
    }
}
/// The engine of this computer when it runs. This does not start one.
async fn local(folder: &std::path::Path) -> Result<Option<Client>> {
    let Some(running) = files::alive(folder).await else { return Ok(None) };
    Ok(Some(Client { base: format!("http://127.0.0.1:{}/v1", running.port), token: running.token, http: reqwest::Client::builder().no_proxy().timeout(std::time::Duration::from_secs(60)).build()? }))
}
async fn client(folder: &std::path::Path, at: Option<&str>) -> Result<Client> {
    // A service of the system owns its folder. The command must not start a second engine as another user.
    let running = match files::alive(folder).await { Some(r) => r, None if files::service::of_the_system(folder) => bail!("The monitor of this server is a service of the system. Run this command as root, for example with sudo."), None => files::ensure(folder).await? };
    let http = reqwest::Client::builder().no_proxy().timeout(std::time::Duration::from_secs(60)).build()?;
    let mut client = Client { base: format!("http://127.0.0.1:{}/v1", running.port), token: running.token, http };
    if let Some(at) = at {
        let list = client.call("GET", "/locations", None).await?;
        let one = place(&list, at)?;
        if one["self"] != true { client.base = format!("{}/at/{}/v1", client.base, one["id"].as_str().unwrap_or("")); }
    }
    Ok(client)
}

/// Makes the locations with these names the backups of a monitor. Each of them gets access to the monitors that name it, and to nothing else.
async fn set_backups(folder: &std::path::Path, main: &Client, monitor: &str, names: &[String]) -> Result<Value> {
    let root = client(folder, None).await?;
    let list = root.call("GET", "/locations", None).await?;
    let way = |l: &Value, path: &str| if l["self"] == true { path.to_owned() } else { format!("/at/{}/v1{path}", l["id"].as_str().unwrap_or("")) };
    let about = main.call("GET", "/node", None).await?;
    let mut chain: Vec<(Value, Value)> = vec![];
    for name in names {
        let l = place(&list, name)?;
        if l["id"] == about["id"] { bail!("{} runs this monitor already.", text(&l["name"])); }
        if chain.iter().any(|(other, _)| other["id"] == l["id"]) { bail!("{} is in the list two times.", text(&l["name"])); }
        let node = root.call("GET", &way(l, "/node"), None).await.map_err(|e| anyhow!("{}: {e}", text(&l["name"])))?;
        if node["engine"] != true { bail!("{} is not able to be a backup.", text(&l["name"])); }
        chain.push((l.clone(), node));
    }
    let near = |node: &Value| json!({ "id": node["id"], "at": node["at"] });
    for (i, (l, node)) in chain.iter().enumerate() {
        let access = json!({ "id": l["id"], "name": l["name"], "role": "backup", "kind": node["kind"] });
        main.call("POST", "/peers", Some(access.clone())).await?;
        // A later backup must be able to ask the earlier ones.
        for (first, _) in &chain[..i] { root.call("POST", &way(first, "/peers"), Some(access.clone())).await?; }
        let near: Vec<Value> = std::iter::once(near(&about)).chain(chain[..i].iter().map(|(_, n)| near(n))).collect();
        root.call("POST", &way(l, "/follows"), Some(json!({ "id": about["id"], "name": about["name"], "kind": about["kind"], "near": near }))).await?;
    }
    let backups: Vec<Value> = chain.iter().map(|(l, _)| json!({ "id": l["id"], "name": l["name"] })).collect();
    main.call("PATCH", &format!("/monitors/{monitor}"), Some(json!({ "backups": backups }))).await
}
fn place<'a>(list: &'a Value, name: &str) -> Result<&'a Value> {
    let found: Vec<&Value> = list["locations"].as_array().into_iter().flatten().filter(|l| l["id"] == name || l["name"].as_str().is_some_and(|n| n.eq_ignore_ascii_case(name))).collect();
    match found.as_slice() {
        [] => bail!("There is no location with the name \"{name}\". See `locations`."),
        [one] => Ok(one),
        _ => bail!("More than one location has the name \"{name}\". Use its id."),
    }
}
fn backups(m: &Value) -> String {
    let list: Vec<String> = m["backups"].as_array().into_iter().flatten().map(|b| format!("{}{}", text(&b["name"]), match b["state"].as_str() { Some("away") => " (does not answer)", Some("unreachable") => " (cannot reach the address)", _ => "" })).collect();
    if m["standbyOf"].is_object() { format!("in place of {}", text(&m["standbyOf"]["name"])) } else if list.is_empty() { String::new() } else { format!("then {}", list.join(", then ")) }
}

fn definition(a: &Add) -> Result<Value> {
    let target = a.target.clone().unwrap_or_default();
    let web = target.starts_with("http://") || target.starts_with("https://");
    let port = target.rsplit_once(':').and_then(|(h, p)| Some((h.to_owned(), p.parse::<u16>().ok()?))).filter(|(h, _)| !web && !h.contains(':'));
    let kind = a.kind.clone().unwrap_or_else(|| if web { "http" } else if port.is_some() { "tcp" } else if target.is_empty() { "heartbeat" } else { "http" }.into());
    if target.is_empty() && kind != "heartbeat" { bail!("Add an address, such as https://example.com."); }
    let every = a.every.unwrap_or(60);
    let ms = every * 1000;
    let mut v = match kind.as_str() {
        "http" | "api" | "website" | "mcp" => json!({ "url": if web { target.clone() } else { format!("https://{target}") }, "interval": ms }),
        "tcp" | "port" => { let (h, p) = port.ok_or_else(|| anyhow!("Use host:port, such as db.example.com:5432."))?; json!({ "host": h, "portConfig": { "port": p }, "interval": ms }) }
        "udp" => { let (h, p) = port.ok_or_else(|| anyhow!("Use host:port."))?; json!({ "host": h, "udpConfig": { "port": p }, "interval": ms }) }
        "dns" => json!({ "dnsConfig": { "host": target, "recordType": "A" }, "interval": ms }),
        "heartbeat" | "cron" => json!({ "period": every }),
        // A certificate changes seldom, so without a choice it is checked each hour.
        "ssl" => { let host = target.trim_start_matches("https://").trim_end_matches('/'); match a.every { Some(_) => json!({ "host": host, "interval": ms }), None => json!({ "host": host }) } }
        _ => json!({ "host": target, "interval": ms }),
    };
    let host = target.split("://").last().unwrap_or("").split(['/', ':']).next().unwrap_or("").trim_start_matches("www.").to_owned();
    v["type"] = json!(kind);
    v["name"] = json!(a.name.clone().unwrap_or(if host.is_empty() { "Job".into() } else { host }));
    v["failAfter"] = json!(a.fail_after);
    if let Some(text) = &a.contains { v["assertions"] = json!([{ "type": "body", "operator": "contains", "value": text }]); }
    Ok(v)
}
fn word(m: &Value) -> String {
    if m["paused"] == true { return "paused".into(); }
    if m["offline"] == true { return "not watched, no internet".into(); }
    match &m["last"] { Value::Null => "waiting".into(), _ if m["unknown"] == true => "not watched".into(), l if l["ok"] == true => match l["latencyMs"].as_i64() { Some(ms) => format!("up, {ms} ms"), None => "up".into() }, l => format!("down: {}", l["reason"].as_str().unwrap_or("")) }
}
fn table(rows: Vec<Vec<String>>) {
    let width = |i: usize| rows.iter().map(|r| r[i].chars().count()).max().unwrap_or(0);
    let widths: Vec<usize> = (0..rows.first().map(Vec::len).unwrap_or(0)).map(width).collect();
    for r in &rows { println!("{}", r.iter().zip(&widths).map(|(t, w)| format!("{t}{}", " ".repeat(w - t.chars().count()))).collect::<Vec<_>>().join("  ").trim_end()); }
}
fn text(v: &Value) -> String { v.as_str().unwrap_or("").to_owned() }

/// An agent that a person named (`mcp --agent "Fixer 1"`). It is not in the settings of an app, so only its access changes.
async fn named(folder: &std::path::Path, id: &str) -> Result<(Client, Value)> {
    let Some(c) = local(folder).await? else { bail!("No monitors run on this computer, so no agent has access here.") };
    let all = c.call("GET", "/agents", None).await?["agents"].as_array().cloned().unwrap_or_default();
    if let Some(one) = all.iter().find(|a| text(&a["name"]).to_lowercase() == id.trim().to_lowercase()) { return Ok((c, one.clone())); }
    let others: Vec<String> = all.iter().filter(|a| a["endedAt"].is_null()).map(|a| text(&a["name"])).filter(|n| connect::listed(n).is_none()).collect();
    let apps = connect::apps().iter().map(|a| a.id).collect::<Vec<_>>().join(", ");
    bail!("No agent has the name {}. Apps: {apps}.{}", id.trim(), if others.is_empty() { String::new() } else { format!(" Agents: {}.", others.join(", ")) })
}

async fn run(cli: Cli) -> Result<()> {
    let folder = cli.data.clone().unwrap_or_else(files::default_folder);
    let show = |v: &Value, plain: &dyn Fn(&Value)| if cli.json { println!("{}", serde_json::to_string_pretty(v).unwrap_or_default()) } else { plain(v) };
    match cli.command {
        Command::Serve(options) => return serve(folder, options).await,
        Command::Bot { .. } | Command::Desk { .. } => return Ok(()), // `main` ran it.
        Command::Mcp { agent } => return mcp::Server::new(folder, agent, computer())?.run().await,
        Command::Connect { app: Some(id), dry_run, .. } if connect::listed(&id).is_none() => {
            let (c, one) = named(&folder, &id).await?;
            let (name, ended) = (text(&one["name"]), !one["endedAt"].is_null());
            let change = if ended { format!("Give {name} its access back") } else { format!("{name} has access already") };
            if dry_run { show(&json!({ "change": change }), &|v| println!("{}", text(&v["change"]))); return Ok(()); }
            if ended { c.call("POST", "/agents", Some(json!({ "name": name, "again": true }))).await?; }
            show(&json!({ "id": name, "state": "connected" }), &|_| if ended { println!("{name} has access again. Start it again to use it.") } else { println!("{change}.") });
            return Ok(());
        }
        Command::Disconnect { app: id, dry_run } if connect::listed(&id).is_none() => {
            let (c, one) = named(&folder, &id).await?;
            let (name, ended) = (text(&one["name"]), !one["endedAt"].is_null());
            let change = if ended { format!("{name} has no access already") } else { format!("End the access of {name}") };
            if dry_run { show(&json!({ "change": change }), &|v| println!("{}", text(&v["change"]))); return Ok(()); }
            if !ended { c.call("DELETE", &format!("/agents/{}", text(&one["id"])), None).await?; }
            show(&json!({ "id": name, "state": "none" }), &|_| println!("{name} has no access to cState any more. To give it back: cstate-monitor connect \"{name}\""));
            return Ok(());
        }
        Command::Connect { app: Some(id), dry_run: true, .. } => { let change = connect::find(&id)?.plan(false)?; show(&json!({ "change": change }), &|v| println!("{}", text(&v["change"]))); return Ok(()); }
        Command::Disconnect { app: id, dry_run: true } => { let change = connect::find(&id)?.plan(true)?; show(&json!({ "change": change }), &|v| println!("{}", text(&v["change"]))); return Ok(()); }
        Command::Connect { app, replace, .. } => {
            let engine = local(&folder).await?;
            let Some(id) = app else {
                let agents = match &engine { Some(c) => c.call("GET", "/agents", None).await.unwrap_or_default(), None => Value::Null };
                let agents = agents["agents"].as_array().cloned().unwrap_or_default();
                let rows = connect::apps().iter().filter(|a| a.present() || a.state() != "none").map(|a| a.row(&agents)).collect::<Result<Vec<_>>>()?;
                show(&json!(rows), &|v| {
                    let rows = v.as_array().cloned().unwrap_or_default();
                    let others: Vec<Vec<String>> = agents.iter().filter(|a| connect::listed(&text(&a["name"])).is_none()).map(|a| vec![text(&a["name"]), if a["endedAt"].is_null() { "connected" } else { "access ended" }.into()]).collect();
                    if rows.is_empty() && others.is_empty() { println!("No AI app found. cState can connect Claude Code, Codex, OpenCode, Claude and Cursor."); }
                    table(rows.iter().map(|r| vec![text(&r["id"]), match text(&r["state"]).as_str() { "connected" if r["agent"]["ended"] == true => "access ended", "connected" => "connected", "none" => "not connected", _ => "another server has the name cstate" }.into()]).chain(others).collect());
                });
                return Ok(());
            };
            let (app, now) = (connect::find(&id)?, connect::find(&id)?.state());
            if !app.present() { bail!("{} is not on this computer.", app.name); }
            if now == "other" && !replace { bail!("{} has another server with the name cstate. To replace it, add --replace.", app.name); }
            // An access that a person ended comes back only here, because this is the choice of a person.
            if let Some(c) = &engine { c.call("POST", "/agents", Some(json!({ "name": app.name, "again": true }))).await?; }
            if now != "connected" || replace { app.add()?; }
            if app.state() != "connected" { bail!("{} did not keep the change.", app.name); }
            show(&json!({ "id": app.id, "state": "connected" }), &|_| println!("{} is connected. {}", app.name, if app.restart { format!("Quit {} and open it again.", app.name) } else { "New sessions can use it.".into() }));
            return Ok(());
        }
        Command::Disconnect { app: id, .. } => {
            let (app, engine) = (connect::find(&id)?, local(&folder).await?);
            match app.state() { "other" => bail!("The server cstate in {} is not from cState, so it stays.", app.name), "connected" => app.drop()?, _ => {} }
            // The token ends too, so a session that still runs loses its access now.
            if let Some(c) = &engine {
                let agents = c.call("GET", "/agents", None).await?;
                let one = agents["agents"].as_array().into_iter().flatten().find(|a| a["endedAt"].is_null() && a["name"].as_str().is_some_and(|n| n.eq_ignore_ascii_case(app.name))).map(|a| text(&a["id"]));
                if let Some(id) = one { c.call("DELETE", &format!("/agents/{id}"), None).await?; }
            }
            show(&json!({ "id": app.id, "state": "none" }), &|_| println!("{} has no access to cState any more.", app.name));
            return Ok(());
        }
        Command::Ensure => { println!("{}", serde_json::to_string(&files::ensure(&folder).await?)?); return Ok(()); }
        Command::Attach { id } => return cstate_core::engine::terminal::show(&folder, id).await,
        Command::Hold { id, cols, rows, folder: place } => return cstate_core::engine::terminal::hold(&folder, &id, cols, rows, place).await,
        Command::Stop => { println!("{}", if files::stop(&folder).await { "The monitor stopped. Nothing is watched from this computer now." } else { "No monitor runs here." }); return Ok(()); }
        Command::Service { action } => {
            match action {
                Service::Install { options: o, reset } => {
                    let mut extra = vec![];
                    for (flag, value) in [("--name", o.name), ("--public-url", o.public_url)] { if let Some(v) = value { extra.extend([flag.to_owned(), v]); } }
                    for r in o.relay { extra.extend(["--relay".to_owned(), r]); }
                    if o.public_only { extra.push("--public-only".into()); }
                    if o.local_only { extra.push("--local-only".into()); }
                    // An update installs the service again. Options from before must not get lost then, above all --public-only.
                    let kept = extra.is_empty() && !reset;
                    if kept { extra = files::service::options(); }
                    files::service::install(&folder, &extra).await?;
                    println!("The monitor runs, and it starts again with this computer.");
                    if kept && !extra.is_empty() { println!("It keeps its options: {}. To remove them, use --reset.", extra.join(" ")); }
                }
                // systemd keeps the folder of a service without a fixed user behind a link, so name the real one.
                Service::Uninstall => { files::service::uninstall(&folder).await?; println!("The monitor does not run any more. Its history and its key stay in {}.", folder.canonicalize().unwrap_or(folder).display()); }
                Service::Status => println!("{}", if files::service::installed() { "installed" } else { "not installed" }),
            }
            return Ok(());
        }
        _ => {}
    }
    let c = client(&folder, cli.at.as_deref()).await?;
    match cli.command {
        Command::Add(a) => {
            let v = c.call("POST", "/monitors", Some(definition(&a)?)).await?;
            let id = text(&v["monitor"]["id"]);
            if v["monitor"]["type"] == "heartbeat" {
                let beat = c.call("GET", &format!("/monitors/{id}/heartbeat"), None).await?;
                show(&beat, &|b| println!("Added {id}. Call this address at the end of the job:\n{}", text(&b["url"])));
            } else {
                if !a.backup.is_empty() && let Err(e) = set_backups(&folder, &c, &id, &a.backup).await { eprintln!("Added {id} without a backup: {e}"); }
                let first = c.call("POST", &format!("/monitors/{id}/run"), None).await?;
                show(&first, &|f| println!("Added {id}: {}.", word(&f["monitor"])));
            }
        }
        Command::List => show(&c.call("GET", "/monitors", None).await?, &|v| {
            let list = v["monitors"].as_array().cloned().unwrap_or_default();
            if list.is_empty() { println!("No monitors yet. Add one: cstate monitor add https://example.com"); }
            table(list.iter().map(|m| vec![text(&m["id"]), text(&m["target"]), word(m), backups(m)]).collect());
        }),
        Command::Check { target } => {
            let v = c.call("POST", "/check", Some(definition(&Add { target: Some(target), name: None, kind: None, every: None, fail_after: 1, contains: None, backup: vec![] })?)).await?;
            show(&v, &|v| println!("{}", if v["ok"] == true { format!("up, {} ms", v["latencyMs"]) } else { format!("down: {}", text(&v["reason"])) }));
            if v["ok"] != true { std::process::exit(2); }
        }
        Command::Run { id } => show(&c.call("POST", &format!("/monitors/{id}/run"), None).await?, &|v| println!("{}", word(&v["monitor"]))),
        Command::Pause { id } => { c.call("POST", &format!("/monitors/{id}/pause"), None).await?; println!("Paused {id}."); }
        Command::Resume { id } => { c.call("POST", &format!("/monitors/{id}/resume"), None).await?; println!("Resumed {id}."); }
        Command::Backup { id, places, none } if none || !places.is_empty() => { set_backups(&folder, &c, &id, &places).await?; println!("{}", if none { format!("{id} has no backup now.") } else { format!("When this location does not answer, {id} goes to {}.", places.join(", then to ")) }); }
        Command::Backup { id, .. } => show(&c.call("GET", "/monitors", None).await?["monitors"].as_array().into_iter().flatten().find(|m| m["id"] == id.as_str()).cloned().ok_or_else(|| anyhow!("There is no monitor {id}."))?, &|m| { let b = backups(m); println!("{}", if b.is_empty() { "No backup. Add one: cstate monitor backup <monitor> <location>".into() } else { b }) }),
        Command::Remove { id } => { c.call("DELETE", &format!("/monitors/{id}"), None).await?; println!("Removed {id}. Its history stays."); }
        Command::History { id } => show(&c.call("GET", &format!("/monitors/{id}/metrics"), None).await?, &|v| {
            println!("{}: {}", text(&v["name"]), v["availability"].as_f64().map(|a| format!("{a:.3}% up of the watched time")).unwrap_or("no watched time yet".into()));
            table(v["days"].as_array().into_iter().flatten().map(|d| { let (o, u) = (d["observedMs"].as_f64().unwrap_or(0.0), d["upMs"].as_f64().unwrap_or(0.0));
                vec![text(&d["date"]), if o > 0.0 { format!("{:.2}%", u / o * 100.0) } else { "–".into() }, format!("watched {:.1} h", o / 3_600_000.0), format!("{} checks, {} failed", d["checks"], d["failures"])] }).collect());
        }),
        Command::Incidents => show(&c.call("GET", "/records", None).await?, &|v| {
            let list = v["records"].as_array().cloned().unwrap_or_default();
            if list.is_empty() { println!("No incidents."); }
            table(list.iter().take(30).map(|r| vec![text(&r["date"]), text(&r["state"]), text(&r["title"]), text(&r["summary"])]).collect());
        }),
        Command::Status => { let v = c.call("GET", "/status", None).await?; let n = c.call("GET", "/monitors", None).await?["monitors"].as_array().map(Vec::len).unwrap_or(0);
            show(&v, &|v| println!("{} runs {n} {}. cState Monitor {}.\nDevice id: {}", text(&v["name"]), if n == 1 { "monitor" } else { "monitors" }, text(&v["engine"]), v["id"].as_str().unwrap_or("none, the direct connection is off"))); }
        Command::Locations => show(&c.call("GET", "/locations", None).await?, &|v| table(v["locations"].as_array().into_iter().flatten().map(|l| vec![text(&l["name"]), if l["self"] == true { "this computer".into() } else { l["path"].as_str().unwrap_or("not connected").into() }, text(&l["id"])]).collect())),
        Command::Invite { server, teammate, role } => {
            let v = c.call("POST", "/invites", Some(json!({ "purpose": if server { "location" } else { "device" }, "role": role.unwrap_or_else(|| if teammate { "editor" } else { "admin" }.into()), "person": if teammate { json!("new") } else { Value::Null } }))).await?;
            show(&v, &|v| {
                let code = text(&v["code"]);
                if server { println!("Run this on the server in the next 10 minutes:\n\n  curl -fsSL https://cstate.app/install.sh | sh -s -- {code}\n"); }
                else {
                    if let Ok(qr) = qrcode::QrCode::with_error_correction_level(code.to_uppercase(), qrcode::EcLevel::L) { println!("{}", qr.render::<qrcode::render::unicode::Dense1x2>().dark_color(qrcode::render::unicode::Dense1x2::Light).light_color(qrcode::render::unicode::Dense1x2::Dark).build()); }
                    println!("Scan it with cState on the phone, or paste this code there in the next 10 minutes:\n{code}");
                }
                if v["reachable"] != true { println!("\nNo relay answers, so only a device in the same network can use it."); }
            });
        }
        Command::Join { code, visit } => {
            let v = c.call("POST", "/join", Some(json!({ "code": code, "purpose": if visit { "device" } else { "location" } }))).await?;
            show(&v, &|v| println!("{}", if visit { format!("Connected to {}.", text(&v["name"])) } else { format!("Connected. {} now manages the monitors on this computer.", text(&v["name"])) }));
        }
        Command::Remote { action } => {
            let about = c.call("GET", "/remote", None).await?;
            let find = |name: &str| -> Result<Value> {
                let found: Vec<&Value> = about["devices"].as_array().into_iter().flatten().filter(|d| d["id"] == name || d["name"].as_str().is_some_and(|n| n.eq_ignore_ascii_case(name))).collect();
                match found.as_slice() { [one] => Ok((*one).clone()), [] => bail!("No own device has the name \"{name}\". See `devices`."), _ => bail!("More than one device has the name \"{name}\". Use its id.") }
            };
            match action {
                None => show(&about, &|v| {
                    let list = v["devices"].as_array().cloned().unwrap_or_default();
                    if list.is_empty() { println!("No own device is connected. Make a code: cstate-monitor invite"); }
                    let levels = |d: &Value| { let l: Vec<String> = d["levels"].as_array().into_iter().flatten().map(text).collect(); if l.is_empty() { "nothing".into() } else { l.join(", ") } };
                    table(list.iter().map(|d| vec![text(&d["name"]), levels(d), text(&d["id"])]).collect());
                }),
                Some(Remote::Allow { device, levels }) => {
                    let d = find(&device)?;
                    let mut all: Vec<String> = d["levels"].as_array().into_iter().flatten().map(text).collect();
                    all.extend(if levels.is_empty() { vec!["terminal".into(), "ports".into()] } else { levels });
                    all.sort(); all.dedup();
                    c.call("PUT", &format!("/remote/devices/{}", text(&d["id"])), Some(json!({ "levels": all }))).await?;
                    println!("{} can use here: {}.", text(&d["name"]), all.join(", "));
                }
                Some(Remote::Deny { device }) => { let d = find(&device)?; c.call("PUT", &format!("/remote/devices/{}", text(&d["id"])), Some(json!({ "levels": [] }))).await?; println!("{} can control nothing here now.", text(&d["name"])); }
                Some(Remote::Stop) => { c.call("DELETE", "/remote/sessions", None).await?; println!("All sessions ended."); }
            }
        }
        Command::Devices { remove: Some(id) } => { c.call("DELETE", &format!("/peers/{id}"), None).await?; println!("Removed. The device has no access now."); }
        Command::Devices { remove: None } => show(&c.call("GET", "/peers", None).await?, &|v| {
            let list = v["peers"].as_array().cloned().unwrap_or_default();
            if list.is_empty() { println!("No other device can use this location."); }
            table(list.iter().map(|p| vec![text(&p["name"]), text(&p["role"]), text(&p["id"])]).collect());
        }),
        _ => unreachable!(),
    }
    Ok(())
}
