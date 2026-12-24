//! `demo`: a complete server with sample data, a status site from Hugo and a mailbox, all on this computer.
use std::{
    convert::Infallible,
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use http_body_util::Full;
use hyper::{Method, Request, Response as Answer, body::Bytes, body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use tokio::{
    net::TcpListener,
    process::{Child, Command},
    signal::unix::{SignalKind, signal},
};

use super::{
    site::on_file,
    smtp_capture::{SmtpCapture, smtp_capture},
};
use crate::{
    api::{store::StateStore, team::TeamAccess},
    prelude::*,
};

const PASSWORD: &str = "Local-demo-only-2026!";
const ROLES: [&str; 4] = ["owner", "editor", "responder", "viewer"];

/// The checkout of the Hugo theme: from the settings, or the folder `cstate-pages` beside MonitorBot.
fn theme_folder() -> Result<PathBuf> {
    let is_theme = |theme: &PathBuf| theme.join("exampleSite/config.yml").exists();
    let found = match env::get("MONITORBOT_THEME_ROOT").filter(|root| !root.is_empty()) {
        Some(root) => Some(files::resolve([root])).filter(is_theme),
        // The program stands somewhere inside of the checkout of MonitorBot, or a person started it from there.
        None => [std::env::current_exe(), std::env::current_dir()].into_iter().flatten().find_map(|start| start.ancestors().map(|folder| folder.join("cstate-pages")).find(is_theme)),
    };
    found.ok_or_else(|| Error::new("Keep the cstate theme checkout beside monitorbot, or set MONITORBOT_THEME_ROOT."))
}
/// `fs.mkdtempSync(path.join(os.tmpdir(), prefix))`
fn temporary(prefix: &str) -> Result<PathBuf> {
    const LETTERS: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let parent = ["TMPDIR", "TMP", "TEMP"].into_iter().filter_map(env::get).find(|path| !path.is_empty()).unwrap_or_else(|| "/tmp".into());
    let name: String = crypto::random(6).iter().map(|byte| char::from(LETTERS[usize::from(*byte) % LETTERS.len()])).collect();
    let made = files::normal(&Path::new(&parent).join(format!("{prefix}{name}")));
    fs::DirBuilder::new().mode(0o700).create(&made).map_err(|error| on_file(error, "mkdtemp", &made))?;
    Ok(made)
}
fn copy(from: &Path, to: &Path) -> Result<()> {
    fs::create_dir_all(to).map_err(|error| on_file(error, "mkdir", to))?;
    for entry in fs::read_dir(from).map_err(|error| on_file(error, "scandir", from))? {
        let (source, target) = (entry?.path(), to.to_path_buf());
        let target = target.join(source.file_name().unwrap_or_default());
        let kind = fs::symlink_metadata(&source)?.file_type();
        if kind.is_dir() {
            copy(&source, &target)?;
        } else if kind.is_symlink() {
            let link = fs::read_link(&source)?;
            std::os::unix::fs::symlink(if link.is_absolute() { link } else { files::normal(&from.join(link)) }, &target)?;
        } else {
            fs::copy(&source, &target).map_err(|error| on_file(error, "cp", &source))?;
        }
    }
    Ok(())
}
fn write(file: &Path, text: &str, mode: u32) -> Result<()> {
    let written = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(mode).open(file).and_then(|mut open| open.write_all(text.as_bytes()));
    written.map_err(|error| on_file(error, "open", file))
}

/// A server that a monitor can check. `POST /target?healthy=false` makes it fail, and `/mail` shows the caught mail.
struct Fixture {
    healthy: Cell<bool>,
    smtp: SmtpCapture,
    closed: Signal,
}
impl Fixture {
    async fn listen(self: Rc<Self>, port: f64) -> Result<()> {
        if port.fract() != 0.0 || !(0.0..65536.0).contains(&port) {
            throw!("options.port should be >= 0 and < 65536. Received type number ({}).", V::from(port));
        }
        let server = TcpListener::bind(("127.0.0.1", port as u16)).await.map_err(|error| {
            let used = error.kind() == std::io::ErrorKind::AddrInUse;
            if used { Error::new(format!("listen EADDRINUSE: address already in use 127.0.0.1:{port}")).code("EADDRINUSE") } else { error.into() }
        })?;
        spawn(async move {
            loop {
                let Ok(Ok((socket, _))) = self.closed.guard(async { Ok(server.accept().await) }).await else {
                    if self.closed.aborted() {
                        return;
                    }
                    continue;
                };
                let fixture = self.clone();
                spawn(async move {
                    let (closed, answer) = (fixture.closed.clone(), service_fn(move |request| std::future::ready(Ok::<_, Infallible>(fixture.answer(&request)))));
                    let _ = closed.guard(async { Ok(http1::Builder::new().serve_connection(TokioIo::new(socket), answer).await) }).await;
                });
            }
        });
        Ok(())
    }
    fn answer(&self, request: &Request<Incoming>) -> Answer<Full<Bytes>> {
        let made = |status: u16, headers: &[(&str, &str)], body: String| {
            let mut answer = Answer::new(Full::new(Bytes::from(body)));
            *answer.status_mut() = hyper::StatusCode::from_u16(status).unwrap_or_default();
            for (name, value) in headers {
                if let (Ok(name), Ok(value)) = (hyper::header::HeaderName::from_bytes(name.as_bytes()), hyper::header::HeaderValue::from_str(value)) {
                    answer.headers_mut().insert(name, value);
                }
            }
            answer
        };
        let path = request.uri().path();
        if path == "/mail" {
            let mail = self.smtp.messages().join("\n\n--- captured message ---\n\n");
            return made(200, &[("Content-Type", "text/plain; charset=utf-8"), ("Cache-Control", "no-store")], if mail.is_empty() { "No messages captured.".into() } else { mail });
        }
        if path == "/target" && request.method() == Method::POST {
            let healthy = url::form_urlencoded::parse(request.uri().query().unwrap_or_default().as_bytes()).find(|(name, _)| name == "healthy").map(|(_, value)| value.into_owned());
            self.healthy.set(healthy.as_deref() != Some("false"));
        }
        let healthy = self.healthy.get();
        made(if healthy { 200 } else { 503 }, &[("Content-Type", "application/json")], obj! { "healthy": healthy }.json())
    }
    fn close(&self) {
        self.closed.abort();
        self.smtp.close();
    }
}

/// The places of one demo.
struct Demo {
    theme: PathBuf,
    directory: PathBuf,
    site: PathBuf,
    port: f64,
    site_url: String,
    token: String,
}
impl Demo {
    /// Writes the settings and the sample data. Answers what the person needs to know.
    async fn fill(&self) -> Result<V> {
        let Demo { directory, site, port, .. } = self;
        let on = |name: &str| env::get(name).as_deref() == Some("true");
        let (sign_in, remote, fixture_port) = (on("MONITORBOT_DEMO_SIGNIN"), on("MONITORBOT_DEMO_WORKERS"), port + 2.0);
        let monitor = obj! { "id": "demo-api", "type": "http", "name": "Public API", "url": format!("http://127.0.0.1:{fixture_port}/health"), "enabled": false, "interval": 30000 };
        let workers = V::from_iter(["local-a", "local-b"].into_iter().filter(|_| remote).map(|id| obj! { "id": id, "location": format!("Local demo {id}"), "token": crypto::random_hex(32) }));
        if remote {
            monitor.set("workers", workers.map(|worker| worker.get("id")));
        }
        write(&directory.join("monitorbot.json"), &obj! { "runningMethod": "server", "checkInterval": 30000, "monitors": arr![monitor] }.json_pretty(), 0o600)?;
        write(&directory.join("demo.yml"), &format!("params:\n  upstreamComponents: true\n  publicMetrics: true\n  subscriptions:\n    backend: http://localhost:{port}\n"), 0o666)?;
        let data = site.join("data");
        fs::create_dir_all(&data).map_err(|error| on_file(error, "mkdir", &data))?;
        let stamp = js::now();
        let points = arr![25, 32, V::Null, 28, 30].list().into_iter().enumerate().map(|(index, value)| obj! { "at": iso(stamp - (4.0 - index as f64) * 60_000.0), "value": value });
        let series = obj! { "id": "demo-latency", "title": "Local demo latency", "unit": "ms", "public": true, "source": "demo fixture", "intervalSeconds": 60, "points": V::from_iter(points) };
        write(&data.join("metrics.json"), &obj! { "schemaVersion": 1, "series": arr![series] }.json_pretty(), 0o666)?;
        if sign_in {
            let team = TeamAccess::new(StateStore::new(directory.join("private"), false)?, V::obj())?;
            for role in ROLES {
                team.user(&obj! { "username": role, "name": format!("Demo {role}"), "role": role, "password": PASSWORD }, &V::Undefined, true).await?;
            }
        }
        let upstream = obj! { "id": "demo-provider", "name": "Provider API", "source": "Local fixture", "url": "https://provider.example.invalid/", "status": "down", "observedAt": now_iso(), "maxAgeSeconds": 3600, "public": true };
        write(&data.join("upstreams.json"), &obj! { "schemaVersion": 1, "components": arr![upstream] }.json(), 0o666)?;
        let front = obj! {
            "id": "demo-maintenance", "title": "Local maintenance fixture", "date": now_iso(), "section": "issue", "recordKind": "maintenance", "informational": true, "resolved": true,
            "severity": "notice", "affected": arr!["Website"], "scheduledStart": iso(js::now() - 60_000.0), "scheduledEnd": iso(js::now() + 3_600_000.0)
        };
        write(&site.join("content/issues/demo-maintenance.md"), &format!("---\n{}\n---\n\nLocal demonstration only.\n", front.json()), 0o666)?;
        let known = obj! {
            ..remote.then(|| obj! { "workers": &workers }), ..sign_in.then(|| obj! { "signIn": obj! { "users": V::from_iter(ROLES), "password": PASSWORD } }),
            "directory": directory.display().to_string(), "dashboard": format!("http://localhost:{port}/dashboard"), "site": &self.site_url,
            "mail": format!("http://localhost:{fixture_port}/mail"), "token": &self.token, "target": format!("http://127.0.0.1:{fixture_port}/target")
        };
        write(&directory.join("demo.json"), &known.json_pretty(), 0o600)?;
        self.settings(&workers, sign_in);
        Ok(known)
    }
    /// The server runs in this program, so its settings go into the environment of this program.
    fn settings(&self, workers: &V, sign_in: bool) {
        let place = |name: &str| self.directory.join(name).display().to_string();
        let origin = url::Url::parse(&self.site_url).map(|url| url.origin().ascii_serialization()).unwrap_or_default();
        for (name, value) in [
            ("MONITORBOT_CONFIG", place("monitorbot.json")),
            ("MONITORBOT_STATE_DIR", place("private")),
            ("MONITORBOT_API_ENABLED", "true".into()),
            ("MONITORBOT_DASHBOARD", "true".into()),
            ("MONITORBOT_API_HOST", "127.0.0.1".into()),
            ("MONITORBOT_API_PORT", V::from(self.port).text()),
            ("MONITORBOT_API_TOKENS", arr![obj! { "token": &self.token, "scopes": arr!["read", "write", "control"] }].json()),
            ("MONITORBOT_WORKERS", workers.json()),
            ("MONITORBOT_LOCAL_SIGNIN", sign_in.to_string()),
            ("MONITORBOT_SESSION_SECURE", "false".into()),
            ("MONITORBOT_IDENTITY_PROXY_ENABLED", "false".into()),
            ("MONITORBOT_INBOUND_HOOKS", "[]".into()),
            ("MONITORBOT_OUTBOUND_HOOKS", "[]".into()),
            ("MONITORBOT_ALERT_SOURCES", "[]".into()),
            ("RUNNING_METHOD", "server".into()),
            ("TESTMODE", "false".into()),
            ("DEPLOYMENT_METHOD", "local".into()),
            ("LOCAL_CSTATE_PATH", self.site.display().to_string()),
            ("MONITORBOT_SUBSCRIPTIONS_ENABLED", "true".into()),
            ("MONITORBOT_EMAIL_FROM", "demo@localhost.test".into()),
            ("MONITORBOT_PUBLIC_SITE_URL", self.site_url.clone()),
            ("MONITORBOT_PUBLIC_ORIGINS", arr![origin].json()),
            ("MONITORBOT_VAPID_PUBLIC_KEY", String::new()),
            ("MONITORBOT_VAPID_PRIVATE_KEY", String::new()),
            ("MONITORBOT_METRIC_SOURCES", "[]".into()),
            ("MONITORBOT_METRIC_POLL_SECONDS", "0".into()),
            ("MONITORBOT_METRIC_AUTO_PUBLISH", "false".into()),
            ("MONITORBOT_UPSTREAM_SOURCES", "[]".into()),
            ("MONITORBOT_UPSTREAM_POLL_SECONDS", "0".into()),
            ("MONITORBOT_UPSTREAM_AUTO_PUBLISH", "false".into()),
            ("MONITORBOT_SLACK_ENABLED", "false".into()),
            ("MONITORBOT_MAIL_SOURCES", "[]".into()),
        ] {
            env::set(name, &value);
        }
    }
    fn hugo(&self) -> std::io::Result<Child> {
        let theme = |part: Option<&std::ffi::OsStr>| part.unwrap_or_default().to_owned();
        let config = format!("{},{}", self.site.join("config.yml").display(), self.directory.join("demo.yml").display());
        let mut command = Command::new("hugo");
        command.arg("server").arg("--source").arg(&self.site).arg("--config").arg(config);
        command.arg("--themesDir").arg(theme(self.theme.parent().map(Path::as_os_str))).arg("--theme").arg(theme(self.theme.file_name()));
        command.args(["--bind", "127.0.0.1", "--port", &V::from(self.port + 1.0).text(), "--baseURL", &self.site_url, "--appendPort=false", "--disableFastRender"]).kill_on_drop(true).spawn()
    }
}
/// SIGTERM to one process.
fn end(process: u32) {
    if let Ok(process) = i32::try_from(process) {
        // SAFETY: a signal to a process of this program or to this program.
        unsafe { libc::kill(process, libc::SIGTERM) };
    }
}

pub async fn demo() -> Result<i32> {
    let theme = theme_folder()?;
    let directory = temporary("cstate-demo-")?;
    let port = env::get("MONITORBOT_DEMO_PORT").filter(|port| !port.is_empty()).map_or(8135.0, |port| text::number(&port));
    let demo = Demo { site: directory.join("site"), site_url: format!("http://localhost:{}/", port + 1.0), token: crypto::random_hex(32), theme, directory, port };
    copy(&demo.theme.join("exampleSite"), &demo.site)?;
    let fixture = Rc::new(Fixture { healthy: Cell::new(true), smtp: smtp_capture().await?, closed: Signal::new() });
    let (mut interrupt, mut terminate) = (signal(SignalKind::interrupt())?, signal(SignalKind::terminate())?);
    let stop = || {
        fixture.close();
        log_info!("Demo stopped. Temporary evidence remains at {}", demo.directory.display());
    };
    let prepared = async {
        fixture.clone().listen(port + 2.0).await?;
        let known = demo.fill().await?;
        env::set("MONITORBOT_SMTP_URL", &fixture.smtp.url);
        Ok::<V, Error>(known)
    };
    let known = tokio::select! {
        known = prepared => known.inspect_err(|_| stop())?,
        _ = interrupt.recv() => { stop(); return Ok(0); }
        _ = terminate.recv() => { stop(); return Ok(0); }
    };
    let hugo = demo.hugo();
    log_info!("{}", known.json_pretty());
    log_info!("Local demo only. All writes stay in its temporary site; SMTP captures mail without relaying. The example monitor starts paused.");
    let mut hugo = match hugo {
        Ok(hugo) => hugo,
        Err(error) => {
            log_error!("spawn hugo {}", Error::from(error).code.unwrap_or_default());
            stop();
            return Ok(1);
        }
    };
    std::env::set_current_dir(&demo.directory).map_err(|error| on_file(error, "chdir", &demo.directory))?;
    let mut server = Some(crate::index::run().boxed_local());
    let (mut site_runs, mut stopping, mut code, mut limit) = (true, false, 0, f64::INFINITY);
    while server.is_some() || site_runs {
        let run = async {
            match &mut server {
                Some(server) => server.await,
                None => std::future::pending().await,
            }
        };
        // The end of one part ends the other one. A signal reaches the server by itself.
        let (failed, by_signal) = tokio::select! {
            biased;
            _ = interrupt.recv() => (None, true),
            _ = terminate.recv() => (None, true),
            state = hugo.wait(), if site_runs => { site_runs = false; (Some(state.ok().and_then(|state| state.code()).unwrap_or(1)), false) }
            ended = run => { server = None; (Some(ended), false) }
            () = js::sleep((limit - js::now()).min(60_000.0)), if stopping => (None, false),
        };
        if !stopping && (by_signal || failed.is_some()) {
            stopping = true;
            limit = js::now() + 5000.0;
            code = failed.map_or(0, |code| if code == 0 { 1 } else { code });
            if let Some(process) = hugo.id() {
                end(process);
            }
            if !by_signal && server.is_some() {
                end(std::process::id());
            }
            stop();
        }
        if stopping && js::now() >= limit {
            let _ = hugo.start_kill();
            server = None;
            limit = f64::INFINITY;
        }
    }
    Ok(code)
}
