//! Puts files on the status site: into a folder, a Git checkout, an FTP server, or a repository on GitHub or GitLab.
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    time::Duration,
};

use tokio::{
    io::AsyncReadExt,
    process::Command,
    sync::{Mutex, oneshot},
    time::Instant,
};

use crate::{
    config::config::config,
    integrations::repository::{RepositoryPublisher, validate_content_path},
    prelude::*,
};

/// Publications wait in line, so a server that stops answering must not hold the line for ever.
const PUBLISH_TIMEOUT: f64 = 60_000.0;
thread_local!(static LINE: Rc<Mutex<()>> = Rc::default());

/// A Git address can hold a token: `https://user:token@host`. It must not reach a log, a state file or an API answer.
pub fn hide_credentials(text: &str) -> String {
    re!(r#"(\w:\/\/)[^/@\s'"]+@"#, "g").swap(text, "$1***@")
}

#[derive(Clone)]
pub struct Deployer {
    method: String,
    pub(crate) publish_timeout: f64,
    pub(crate) ftp_port: u16,
}
impl Deployer {
    pub fn new() -> Result<Rc<Deployer>> {
        let method = config()?.dig("deployment.method").text();
        if !matches!(method.as_str(), "github" | "gitlab" | "ftp" | "git" | "local") {
            throw!("Unknown deployment method.");
        }
        Ok(Rc::new(Deployer { method, publish_timeout: PUBLISH_TIMEOUT, ftp_port: 21 }))
    }
    /// Puts one file on the status site. `create`: a file that is there already is an error with status 409.
    pub async fn deploy(&self, content: &str, file_path: &str, create: bool) -> Result<()> {
        // A publication that started goes on, also when nobody waits for it any more.
        let (done, result) = oneshot::channel();
        let (work, line) = (self.clone().perform(content.into(), file_path.into(), create), LINE.with(Clone::clone));
        spawn(async move {
            let _turn = line.lock().await;
            let _ = done.send(work.await);
        });
        result.await.unwrap_or_else(|_| Err(Error::new("The deployment stopped.")))
    }
    async fn perform(self, content: String, file_path: String, create: bool) -> Result<()> {
        if config()?.get("testMode").truthy() {
            log_info!("--- Test Mode Deployment ---");
            log_info!("Would deploy to: {file_path}");
            log_info!("Content:");
            log_info!("{content}");
            log_info!("--- End Test Mode Deployment ---");
            return Ok(());
        }
        let result = match self.method.as_str() {
            "ftp" => self.ftp(&content, &file_path, create).await,
            "git" => self.git(&content, &file_path, create).await,
            "local" => local(&content, &file_path, create).inspect_err(|error| log_error!("Local deployment error: Error: {error}")),
            _ => self.repository(&content, &file_path, create).await,
        };
        result.inspect_err(|error| log_error!("Deployment error: {}", hide_credentials(&error.message)))
    }
    async fn repository(&self, content: &str, file_path: &str, create: bool) -> Result<()> {
        let setting = |name: &str| env::get(&format!("{}_{name}", self.method.to_uppercase()));
        let publisher = RepositoryPublisher::new(&self.method, setting("API_URL"), setting("REPOSITORY"), setting("BRANCH"), setting("TOKEN"))?;
        publisher.publish(content, validate_content_path(file_path)?, create).await
    }

    async fn ftp(&self, content: &str, remote_path: &str, create: bool) -> Result<()> {
        for name in ["FTP_HOST", "FTP_USER", "FTP_PASSWORD", "FTP_REMOTE_PATH"] {
            if env::text(name).is_empty() {
                throw!("{name} is required for FTP deployment.");
            }
        }
        let normal = posix_normal(remote_path);
        let normal = normal.trim_start_matches('/');
        if normal.is_empty() || normal.starts_with("../") {
            throw!("Invalid FTP deployment path: {remote_path}");
        }
        let target = posix_normal(&format!("{}/{normal}", env::text("FTP_REMOTE_PATH")));
        let work = async {
            let mut client = ftp::Client::connect(&env::text("FTP_HOST"), self.ftp_port, &env::text("FTP_USER"), &env::text("FTP_PASSWORD")).await?;
            if create && let Some(existing) = client.read(&target).await? {
                need!(existing == content, UNMANAGED, 409);
                return Ok(());
            }
            client.make_directories(posix_parent(&target)).await?;
            client.write(&target, content.as_bytes()).await?;
            log_info!("Successfully deployed to {target} via FTP");
            Ok(())
        };
        let limit = Duration::from_millis(self.publish_timeout as u64);
        tokio::time::timeout(limit, work).await.unwrap_or_else(|_| Err(Error::new(format!("The FTP server did not finish within {} seconds.", self.publish_timeout / 1000.0))))
    }

    async fn git(&self, content: &str, file_path: &str, create: bool) -> Result<()> {
        let base = checkout_path()?;
        if !base.is_dir() {
            throw!("Cannot use simple-git on a directory that does not exist");
        }
        let git = Git { directory: &base, timeout: Duration::from_millis(self.publish_timeout as u64) };
        let work = async {
            let file = target_path(&base, file_path)?;
            if create && file.exists() {
                same_content(&file, content)?;
            }
            make_parent(&file)?;
            match write_file(&file, content, create) {
                // Somebody made the file in this moment: compare it, and do not replace it.
                Err(error) if create && error.has_code("EEXIST") => same_content(&file, content)?,
                written => written?,
            }
            let file = file.to_string_lossy();
            git.run(&["add", &file]).await?;
            if !text::trim(&git.run(&["diff", "--cached", "--", &file]).await?).is_empty() {
                git.run(&["-c", "core.abbrev=40", "commit", "-m", "Automated incident update", &file]).await?;
            }
            let (remote, branch) = (env::get("GIT_REMOTE"), env::get("GIT_BRANCH"));
            git.publish(remote.as_deref(), branch.as_deref()).await?;
            log_info!("Successfully deployed via Git to {}", hide_credentials(remote.as_deref().unwrap_or("undefined")));
            Ok(())
        };
        work.await.map_err(|error: Error| Error { status: error.status, code: error.code, ..Error::new(hide_credentials(&error.message)) })
    }
}

const UNMANAGED: &str = "An unmanaged content file already exists.";

fn local(content: &str, file_path: &str, create: bool) -> Result<()> {
    let file = target_path(&checkout_path()?, file_path)?;
    make_parent(&file)?;
    if create && file.exists() {
        return same_content(&file, content);
    }
    write_file(&file, content, create)?;
    log_info!("Successfully deployed to {} locally", file.display());
    Ok(())
}
fn checkout_path() -> Result<PathBuf> {
    let setting = env::text("LOCAL_CSTATE_PATH");
    if setting.is_empty() {
        throw!("LOCAL_CSTATE_PATH is required for local and git deployment. Set TESTMODE=true for dry runs.");
    }
    Ok(files::resolve([setting]))
}
/// The absolute path of the file. It must stay inside of `base`, and no link may lead to another place.
fn target_path(base: &Path, file_path: &str) -> Result<PathBuf> {
    if file_path.is_empty() || file_path.starts_with('/') {
        throw!("Deployment filePath must be a relative path inside LOCAL_CSTATE_PATH.");
    }
    let target = files::resolve([base, Path::new(file_path)]);
    let Some(inside) = target.strip_prefix(base).ok().filter(|_| target == base || base != Path::new("/")) else { throw!("Deployment path escapes LOCAL_CSTATE_PATH: {file_path}") };
    let mut cursor = base.to_path_buf();
    for part in std::iter::once(None).chain(inside.components().map(Some)) {
        cursor.extend(part);
        match fs::symlink_metadata(&cursor) {
            Ok(state) if state.is_symlink() => throw!("Deployment paths must not contain symlinks."),
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(file_error(&error, "lstat", &cursor)),
            _ => {}
        }
    }
    Ok(target)
}
fn make_parent(file: &Path) -> Result<()> {
    let folder = file.parent().unwrap_or(file);
    if folder.exists() && folder.is_dir() { Ok(()) } else { fs::create_dir_all(folder).map_err(|error| file_error(&error, "mkdir", folder)) }
}
fn same_content(file: &Path, content: &str) -> Result<()> {
    let known = fs::read(file).map_err(|error| if error.raw_os_error() == Some(libc::EISDIR) { system_error(&error, "read") } else { file_error(&error, "open", file) })?;
    need!(String::from_utf8_lossy(&known) == content, UNMANAGED, 409);
    Ok(())
}
fn write_file(file: &Path, content: &str, create: bool) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    let options = if create { options.write(true).create_new(true) } else { options.write(true).create(true).truncate(true) };
    let mut handle = options.open(file).map_err(|error| file_error(&error, "open", file))?;
    handle.write_all(content.as_bytes()).map_err(|error| system_error(&error, "write"))
}
fn file_error(error: &io::Error, call: &str, path: &Path) -> Error {
    let error = system_error(error, call);
    Error { message: format!("{} '{}'", error.message, path.display()), ..error }
}
/// `ENOENT: no such file or directory, open`
fn system_error(error: &io::Error, call: &str) -> Error {
    let (code, reason) = reason_of(error);
    Error::new(format!("{code}: {reason}, {call}")).code(code)
}
fn reason_of(error: &io::Error) -> (String, String) {
    let (code, reason) = match error.raw_os_error().unwrap_or_default() {
        libc::EPERM => ("EPERM", "operation not permitted"),
        libc::EROFS => ("EROFS", "read-only file system"),
        libc::ELOOP => ("ELOOP", "too many symbolic links encountered"),
        libc::ENAMETOOLONG => ("ENAMETOOLONG", "name too long"),
        libc::EMFILE => ("EMFILE", "too many open files"),
        libc::EDQUOT => ("EDQUOT", "disk quota exceeded"),
        libc::EPIPE => ("EPIPE", "broken pipe"),
        libc::EHOSTUNREACH => ("EHOSTUNREACH", "host is unreachable"),
        libc::ENETUNREACH => ("ENETUNREACH", "network is unreachable"),
        libc::EADDRNOTAVAIL => ("EADDRNOTAVAIL", "address not available"),
        libc::ECONNABORTED => ("ECONNABORTED", "software caused connection abort"),
        _ => {
            let known = Error::from(io::Error::from(error.kind()));
            return match (known.code, known.message.split_once(": ")) {
                (Some(code), Some((_, reason))) => (code, reason.into()),
                _ => ("EIO".into(), error.to_string()),
            };
        }
    };
    (code.into(), reason.into())
}
/// `path.posix.normalize(path)`
fn posix_normal(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." if parts.last().is_some_and(|last| *last != "..") => drop(parts.pop()),
            ".." if path.starts_with('/') => {}
            part => parts.push(part),
        }
    }
    let (start, end) = (if path.starts_with('/') { "/" } else { "" }, if path.ends_with('/') { "/" } else { "" });
    match (parts.join("/"), start) {
        (all, "/") if all.is_empty() => "/".into(),
        (all, _) if all.is_empty() => format!(".{end}"),
        (all, _) => format!("{start}{all}{end}"),
    }
}
/// `path.posix.dirname(path)`
fn posix_parent(path: &str) -> &str {
    match path.trim_end_matches('/').rfind('/') {
        Some(0) => "/",
        Some(at) => &path[..at],
        None if path.starts_with('/') => "/",
        None => ".",
    }
}

struct Git<'a> {
    directory: &'a Path,
    /// For how long a command may stay silent.
    timeout: Duration,
}
impl Git<'_> {
    /// Somebody else can commit to the status repository. Then the push is refused, now and every time after, until this
    /// checkout has their commits. So take them in once and push again.
    async fn publish(&self, remote: Option<&str>, branch: Option<&str>) -> Result<()> {
        let to: Vec<&str> = [remote, branch].into_iter().flatten().filter(|text| !text.is_empty()).collect();
        let push = [&["push"][..], &to, &["--verbose", "--porcelain"]].concat();
        let Err(error) = self.run(&push).await else { return Ok(()) };
        if !re!("rejected|non-fast-forward|fetch first", "i").test(&error.message) || Some(text::trim(&self.run(&["rev-parse", "--abbrev-ref", "HEAD"]).await?)) != branch {
            return Err(error);
        }
        self.run(&[&["fetch", "--no-tags"][..], &to].concat()).await?;
        if let Err(reason) = self.run(&["rebase", "FETCH_HEAD"]).await {
            let _ = self.run(&["rebase", "--abort"]).await;
            throw!("The status repository has other changes that do not fit with this one. Update LOCAL_CSTATE_PATH by hand: {}", reason.message);
        }
        self.run(&push).await.map(drop)
    }
    /// The output of a command. It fails when Git ends with an error and tells why.
    async fn run(&self, parts: &[&str]) -> Result<String> {
        refuse_programs(parts)?;
        let own = |name: &str| {
            let name = text::trim(name).to_lowercase();
            name.starts_with("git_") || matches!(name.as_str(), "editor" | "pager" | "prefix" | "ssh_askpass" | "visual")
        };
        let mut command = Command::new("git");
        command.args(parts).current_dir(self.directory).env_clear().envs(env::all().into_iter().filter(|(name, _)| !own(name))).env("GIT_TEST_DISALLOW_ABBREVIATED_OPTIONS", "true");
        command.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).kill_on_drop(true);
        // Without a terminal, neither Git nor SSH can stop to ask for a password. A server that a shell started in the background
        // ignores SIGINT, and Git would inherit that and could not be stopped after a timeout.
        // SAFETY: `signal` and `setsid` are safe between fork and exec, and they touch no memory of this program.
        unsafe {
            command.pre_exec(|| {
                (1..32).for_each(|signal| _ = libc::signal(signal, libc::SIG_DFL));
                if libc::setsid() < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
            })
        };
        let mut child = command.spawn().map_err(|error| Error::new(format!("Error: spawn git {}", reason_of(&error).0)))?;
        let (Some(mut stdout), Some(mut stderr)) = (child.stdout.take(), child.stderr.take()) else { throw!("Error: spawn git EIO") };
        let (mut out, mut problems, mut open) = (Vec::new(), Vec::new(), (true, true));
        let (mut ended, mut silent, mut until) = (None, false, Instant::now() + self.timeout);
        while ended.is_none() || open != (false, false) {
            tokio::select! {
                read = stdout.read_buf(&mut out), if open.0 => {
                    open.0 = read.is_ok_and(|count| count > 0);
                    until = if ended.is_none() { Instant::now() + self.timeout } else { until };
                }
                read = stderr.read_buf(&mut problems), if open.1 => {
                    open.1 = read.is_ok_and(|count| count > 0);
                    until = if ended.is_none() { Instant::now() + self.timeout } else { until };
                }
                status = child.wait(), if ended.is_none() => {
                    ended = Some(status.ok().and_then(|status| status.code()).unwrap_or_default());
                    // A program that Git started can keep the output open.
                    until = Instant::now() + Duration::from_millis(50);
                }
                () = tokio::time::sleep_until(until), if ended.is_some() || !silent => {
                    if ended.is_some() {
                        break;
                    }
                    silent = true;
                    if let Some(id) = child.id() {
                        // SAFETY: the child still runs or waits to be collected, so the number is its own.
                        unsafe { libc::kill(id as i32, libc::SIGINT) };
                    }
                }
            }
        }
        if silent {
            throw!("block timeout reached");
        }
        if ended.unwrap_or_default() != 0 && !problems.is_empty() {
            out.extend_from_slice(&problems);
            return Err(Error::new(String::from_utf8_lossy(&out)));
        }
        Ok(String::from_utf8_lossy(&out).into_owned())
    }
}
/// A remote or a branch that is really an option could make Git start another program.
fn refuse_programs(parts: &[&str]) -> Result<()> {
    for option in parts.iter().skip(1).take_while(|part| **part != "--").filter(|part| part.starts_with("--")) {
        let name = option.split('=').next().unwrap_or_default();
        if name.contains("--upload-pack") || name.contains("--receive-pack") {
            throw!("Use of --upload-pack or --receive-pack is not permitted without enabling allowUnsafePack");
        }
        if parts[0] == "push" && name == "--exec" {
            throw!("Use of push with option --exec is not permitted without enabling allowUnsafePack");
        }
        if name.contains("--template") {
            throw!("Use of --template is not permitted without enabling allowUnsafeTemplateDir");
        }
    }
    Ok(())
}

/// The part of FTP that a publication needs, with passive data connections. A connection that the server drops after the sign-in
/// gives no error of its own: the time limit of the publication ends it.
mod ftp {
    use std::{net::IpAddr, time::Duration};

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
        time::timeout,
    };

    use super::reason_of;
    use crate::{fetch::lookup, prelude::*};

    const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
    /// How long one of several addresses of a host may take.
    const ATTEMPT_TIMEOUT: Duration = Duration::from_millis(500);
    const MAX_CONTENT: usize = 150_000;

    struct Reply {
        code: u16,
        text: String,
    }
    impl Reply {
        fn failed(&self) -> bool {
            matches!(self.code / 100, 4 | 5)
        }
        fn is_start(&self) -> bool {
            matches!(self.code, 125 | 150)
        }
        fn error(&self) -> Error {
            Error::new(self.text.as_str()).code(self.code.to_string())
        }
        fn checked(self) -> Result<Reply> {
            if self.failed() { Err(self.error()) } else { Ok(self) }
        }
        /// The folder of `257 "/folder" is the current directory`.
        fn folder(&self) -> Option<String> {
            re!(r#""(.+)"(?: |$)"#).exec(&self.text).map(|found| found.s(1).to_string())
        }
    }
    fn net_error(call: &str, error: &std::io::Error, to: &str) -> Error {
        let (code, _) = reason_of(error);
        Error::new(format!("{call} {code}{to}")).code(code)
    }
    async fn dial(host: &str, port: u16) -> Result<TcpStream> {
        let addresses = match host.parse::<IpAddr>() {
            Ok(address) => vec![address],
            Err(_) => lookup(host).await?,
        };
        let mut failure = Error::new(format!("getaddrinfo ENOTFOUND {host}")).code("ENOTFOUND");
        for (at, address) in addresses.iter().enumerate() {
            let limit = if at + 1 < addresses.len() { ATTEMPT_TIMEOUT } else { CONNECT_TIMEOUT };
            failure = match timeout(limit, TcpStream::connect((*address, port))).await {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(error)) => net_error("connect", &error, &format!(" {address}:{port}")),
                Err(_) => Error::new(format!("connect ETIMEDOUT {address}:{port}")).code("ETIMEDOUT"),
            };
        }
        // Several failures make one error without a text.
        Err(if addresses.len() > 1 { Error { message: String::new(), name: "AggregateError", ..failure } } else { failure })
    }

    pub struct Client {
        control: TcpStream,
        received: Vec<u8>,
        ready: bool,
    }
    impl Client {
        pub async fn connect(host: &str, port: u16, user: &str, password: &str) -> Result<Client> {
            let control = timeout(CONNECT_TIMEOUT, dial(host, port)).await.map_err(|_| Error::new("Timeout while connecting to server"))??;
            let mut client = Client { control, received: Vec::new(), ready: false };
            client.last_reply().await?.checked()?;
            if client.order(&format!("USER {user}")).await?.code != 230 {
                client.order(&format!("PASS {password}")).await?;
            }
            client.ask("FEAT").await?;
            client.order("TYPE I").await?;
            client.ready = true;
            Ok(client)
        }
        async fn send(&mut self, line: &str) {
            // When this fails, the next read tells it.
            let _ = self.control.write_all(format!("{line}\r\n").as_bytes()).await;
        }
        async fn reply(&mut self) -> Result<Reply> {
            loop {
                let text: String = self.received.iter().map(|byte| char::from(*byte)).collect();
                if let Some(found) = re!(r"(?:^|\r?\n)(\d{3}) [^\r\n]*\r?\n").exec(&text) {
                    let used = text[..found.end].chars().count();
                    self.received.drain(..used);
                    let code = found.s(1);
                    let lines = Re::new(&format!(r"(^|\r?\n){code}(?: |\-)"), "g").swap(&text[..found.end], "$1");
                    return Ok(Reply { code: code.parse().unwrap_or_default(), text: text::trim(&lines).to_string() });
                }
                match self.control.read_buf(&mut self.received).await {
                    Ok(count) if count > 0 => {}
                    Err(error) if !self.ready => return Err(net_error("read", &error, "")),
                    _ => std::future::pending().await,
                }
            }
        }
        /// The next reply that ends a command.
        async fn last_reply(&mut self) -> Result<Reply> {
            loop {
                let reply = self.reply().await?;
                if reply.code / 100 != 1 {
                    return Ok(reply);
                }
            }
        }
        async fn ask(&mut self, line: &str) -> Result<Reply> {
            self.send(line).await;
            self.last_reply().await
        }
        /// As `ask`, and a refusal is an error.
        async fn order(&mut self, line: &str) -> Result<Reply> {
            self.ask(line).await?.checked()
        }
        async fn passive(&mut self) -> Result<TcpStream> {
            let reply = self.order("PASV").await?;
            let Some(found) = re!(r"([\d]+),([\d]+),([\d]+),([\d]+),([-\d]+),([-\d]+)").exec(&reply.text) else { throw!("Unable to parse PASV server response") };
            let given = [1, 2, 3, 4].map(|at| found.s(at)).join(".");
            let part = |at: usize| found.s(at).parse::<i64>().unwrap_or(-1);
            let port = u16::try_from(part(5).saturating_mul(256).saturating_add(part(6))).unwrap_or_default();
            let mut hosts = vec![given];
            // A server behind a router can name an address that only its own network knows.
            hosts.extend(self.control.peer_addr().ok().map(|peer| peer.ip().to_string()).filter(|peer| *peer != hosts[0]));
            let mut failure = Error::new("Unable to make data connection");
            for host in hosts {
                failure = match timeout(CONNECT_TIMEOUT, dial(&host, port)).await {
                    Ok(Ok(data)) => return Ok(data),
                    Ok(Err(error)) => Error::new(format!("Unable to make data connection( {error:?})")),
                    Err(_) => Error::new("Timed out while making data connection"),
                };
            }
            self.ask("ABOR").await?;
            Err(failure)
        }
        /// The text of a file, or nothing when the server has no such file.
        pub async fn read(&mut self, path: &str) -> Result<Option<String>> {
            let absent = |error: Error| if error.has_code("550") { Ok(None) } else { Err(Error::new("FTP lookup failed.")) };
            let mut data = match self.passive().await {
                Ok(data) => data,
                Err(error) => return absent(error),
            };
            self.send(&format!("RETR {path}")).await;
            match self.reply().await?.checked() {
                Err(error) => return absent(error),
                Ok(reply) if !reply.is_start() => std::future::pending().await,
                Ok(_) => {}
            }
            let (mut content, mut open, mut finished, mut broken) = (Vec::new(), true, false, None);
            while open || !finished {
                tokio::select! {
                    count = data.read_buf(&mut content), if open => match count {
                        Ok(count) => open = count > 0,
                        Err(error) => (open, broken) = (false, Some(net_error("read", &error, ""))),
                    },
                    reply = self.reply(), if !finished => {
                        let reply = reply?;
                        if let Some(error) = broken.take() {
                            return Err(error);
                        }
                        finished = !reply.checked()?.is_start();
                    }
                }
                if content.len() > MAX_CONTENT {
                    throw!("FTP content exceeds managed size limit.");
                }
            }
            self.ask("MODE S").await?;
            Ok(Some(String::from_utf8_lossy(&content).into_owned()))
        }
        pub async fn make_directories(&mut self, path: &str) -> Result<()> {
            let reply = self.ask("PWD").await?;
            let start = if reply.code == 502 { self.order("CWD .").await?.folder().ok_or_else(|| reply.error()) } else { reply.checked()?.folder().ok_or_else(|| Error::named("TypeError", "Cannot read properties of null (reading '1')")) }?;
            let back = format!("CWD {start}");
            let inside = path.strip_prefix('/');
            if inside.is_some() {
                self.order("CWD /").await?;
            }
            let inside = inside.unwrap_or(path);
            let mut exists = true;
            for part in inside.strip_suffix('/').unwrap_or(inside).split('/') {
                if exists {
                    let reply = self.ask(&format!("CWD {part}")).await?;
                    if !reply.failed() {
                        continue;
                    }
                    if reply.code != 550 {
                        self.ask(&back).await?;
                        return Err(reply.error());
                    }
                    exists = false;
                }
                let reply = self.ask(&format!("MKD {part}")).await?;
                if reply.failed() {
                    self.ask(&back).await?;
                    return Err(reply.error());
                }
                self.ask(&format!("CWD {part}")).await?;
            }
            self.order(&back).await.map(drop)
        }
        pub async fn write(&mut self, path: &str, content: &[u8]) -> Result<()> {
            let mut data = self.passive().await?;
            self.send(&format!("STOR {path}")).await;
            if !self.reply().await?.checked()?.is_start() {
                return Ok(());
            }
            let send = async {
                let written = data.write_all(content).await;
                let _ = data.shutdown().await;
                written
            };
            tokio::pin!(send);
            let (mut sending, mut broken) = (true, None);
            loop {
                tokio::select! {
                    written = &mut send, if sending => (sending, broken) = (false, written.err()),
                    reply = self.reply() => {
                        let reply = reply?;
                        if let Some(error) = &broken {
                            return Err(net_error("write", error, ""));
                        }
                        if !reply.checked()?.is_start() {
                            return Ok(());
                        }
                    }
                }
            }
        }
    }
}
