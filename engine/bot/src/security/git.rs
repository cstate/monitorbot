use std::{
    ffi::CString,
    fs,
    io::Write,
    mem::MaybeUninit,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use futures_util::{StreamExt, future::try_join, stream};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    process::{Child, Command},
};

use super::{inventory::{is_binary, named}, lockfiles::is_lockfile, util::security_error};
use crate::prelude::*;

// ---------- programs ----------
/// One run of a program with the rules of `execFile`: a time limit, a limit for its output, and a stop.
pub(super) struct Exec<'a> {
    pub program: &'a str,
    pub args: &'a [&'a str],
    pub cwd: Option<&'a Path>,
    /// None: the environment of MonitorBot.
    pub env: Option<Vec<(String, String)>>,
    pub input: Option<&'a [u8]>,
    pub timeout: f64,
    pub max_output: usize,
    pub signal: Option<&'a Signal>,
}
pub(super) struct ExecError {
    /// The text that Node gives to such an error.
    pub message: String,
    pub stderr: String,
    /// The exit code, when the program ended by itself.
    pub exit: Option<i32>,
}
/// A program that runs, in a process group of its own. Git starts more programs (ssh, git-remote-https, index-pack), and a stop must end them all.
struct Running {
    child: Option<Child>,
    group: i32,
}
/// How long a program may clean up after a stop. Git removes a half clone and its lock files in this time.
const GRACE: Duration = Duration::from_secs(3);
impl Running {
    fn signal(group: i32, signal: i32) {
        if group > 1 {
            // SAFETY: a plain system call with numbers only.
            unsafe { libc::kill(-group, signal) };
        }
    }
    async fn end(mut child: Child, group: i32) {
        Running::signal(group, libc::SIGTERM);
        let _ = tokio::time::timeout(GRACE, child.wait()).await;
        Running::signal(group, libc::SIGKILL);
        let _ = child.wait().await;
    }
    async fn stop(&mut self) {
        if let Some(child) = self.child.take() {
            Running::end(child, self.group).await;
        }
    }
}
/// The work around it was dropped, so nobody waits for the program any more.
impl Drop for Running {
    fn drop(&mut self) {
        let Some(child) = self.child.take() else { return };
        Running::signal(self.group, libc::SIGTERM);
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(Running::end(child, self.group));
        }
    }
}
fn spawn_error(program: &str, error: &std::io::Error) -> String {
    let code = match error.raw_os_error() {
        Some(libc::E2BIG) => return "spawn E2BIG".into(),
        Some(libc::ENOMEM) => return "spawn ENOMEM".into(),
        Some(libc::EMFILE) => "EMFILE",
        Some(libc::ENFILE) => "ENFILE",
        Some(libc::EAGAIN) => "EAGAIN",
        Some(libc::EACCES) => "EACCES",
        _ => "ENOENT",
    };
    format!("spawn {program} {code}")
}
/// Reads to the end. False when there is more than `limit`.
async fn drain(mut from: impl AsyncRead + Unpin, into: &RefCell<Vec<u8>>, limit: usize) -> bool {
    let mut part = vec![0; 64 * 1024];
    while let Ok(count @ 1..) = from.read(&mut part).await {
        let mut all = into.borrow_mut();
        let left = limit - all.len();
        all.extend(&part[..count.min(left)]);
        if count > left {
            return false;
        }
    }
    true
}
/// Runs a program to its end and answers what it wrote.
pub(super) async fn exec(run: Exec<'_>) -> std::result::Result<Vec<u8>, ExecError> {
    let (out, err) = (RefCell::new(Vec::new()), RefCell::new(Vec::new()));
    let fail = |message: Option<String>, exit: Option<i32>| {
        let stderr = String::from_utf8_lossy(&err.borrow()).into_owned();
        ExecError { message: message.unwrap_or_else(|| format!("Command failed: {}\n{stderr}", [&[run.program], run.args].concat().join(" "))), stderr, exit }
    };
    let aborted = || Some("The operation was aborted".to_string());
    if run.signal.is_some_and(Signal::aborted) {
        return Err(fail(aborted(), None));
    }
    let mut command = Command::new(run.program);
    command.args(run.args).env_clear().envs(run.env.unwrap_or_else(|| env::all().into_iter().collect()));
    command.stdin(if run.input.is_some() { Stdio::piped() } else { Stdio::null() }).stdout(Stdio::piped()).stderr(Stdio::piped()).process_group(0).kill_on_drop(true);
    if let Some(cwd) = run.cwd {
        command.current_dir(cwd);
    }
    let mut child = command.spawn().map_err(|error| fail(Some(spawn_error(run.program, &error)), None))?;
    let (Some(stdout), Some(stderr), stdin, group) = (child.stdout.take(), child.stderr.take(), child.stdin.take(), child.id().unwrap_or(0) as i32) else { return Err(fail(None, None)) };
    let mut running = Running { child: Some(child), group };
    let feed = async {
        if let (Some(mut stdin), Some(input)) = (stdin, run.input) {
            // A program that ends early closes its input. Its exit code has the reason.
            let _ = stdin.write_all(input).await;
        }
        Ok(())
    };
    let ended = async {
        let reading = async {
            tokio::select! {
                biased;
                false = drain(stdout, &out, run.max_output) => Err("stdout"),
                false = drain(stderr, &err, run.max_output) => Err("stderr"),
                else => Ok(()),
            }
        };
        try_join(reading, feed).await?;
        Ok::<_, &str>(match &mut running.child {
            Some(child) => child.wait().await.ok(),
            None => None,
        })
    };
    let stopped = async {
        match run.signal {
            Some(signal) => signal.wait().await,
            None => std::future::pending().await,
        }
    };
    let result = tokio::select! {
        biased;
        () = stopped => Err(aborted()),
        done = ended => match done {
            Ok(status) => Ok(status),
            Err(stream) => Err(Some(format!("{stream} maxBuffer length exceeded"))),
        },
        () = js::sleep(run.timeout) => Err(None),
    };
    let status = match result {
        Ok(status) => {
            running.child = None;
            status
        }
        Err(message) => {
            // After the time limit the program itself can be done, while one that it started holds the output open.
            let status = running.child.as_mut().and_then(|child| child.try_wait().ok().flatten());
            running.stop().await;
            if message.is_some() {
                return Err(fail(message, None));
            }
            status
        }
    };
    match status {
        Some(status) if status.success() => Ok(out.take()),
        status => Err(fail(None, status.and_then(|status| status.code()))),
    }
}
/// `os.tmpdir()`
pub(super) fn temp_directory() -> PathBuf {
    let at = ["TMPDIR", "TMP", "TEMP"].iter().map(|name| env::text(name)).find(|at| !at.is_empty()).unwrap_or_else(|| "/tmp".into());
    PathBuf::from(if at.len() > 1 { at.strip_suffix('/').unwrap_or(&at) } else { &at })
}

// ---------- git ----------
#[derive(Default)]
pub struct GitOptions<'a> {
    pub cwd: Option<&'a Path>,
    /// Null when the command does not talk to a server.
    pub repo: V,
    pub secret: &'a str,
    pub signal: Option<&'a Signal>,
}

fn address(repo: &V) -> Result<url::Url> {
    url::Url::parse(&repo.get("url").text()).map_err(|_| Error::named("TypeError", "Invalid URL").code("ERR_INVALID_URL"))
}
/// The checkout is untrusted input. Hooks are off, submodules and LFS are never fetched, and git never asks for a password.
fn environment(repo: &V, secret: &str, extra: Option<(&str, String)>) -> Result<Vec<(String, String)>> {
    let mut out: Vec<(String, String)> = env::get("PATH").map(|path| ("PATH".into(), path)).into_iter().collect();
    let home = Some(env::text("HOME")).filter(|home| !home.is_empty()).unwrap_or_else(|| "/tmp".into());
    let fixed = [
        ("HOME", &*home), ("GIT_TERMINAL_PROMPT", "0"), ("GIT_LFS_SKIP_SMUDGE", "1"), ("GIT_CONFIG_NOSYSTEM", "1"), ("GIT_LITERAL_PATHSPECS", "1"),
        ("GIT_ALLOW_PROTOCOL", "https:ssh:file"), ("LC_ALL", "C"),
    ];
    out.extend(fixed.map(|(name, value)| (name.into(), value.into())));
    out.extend(extra.map(|(name, value)| (name.into(), value)));
    let mut config: Vec<(String, String)> = [("core.hooksPath", "/dev/null"), ("submodule.recurse", "false"), ("protocol.file.allow", "user"), ("core.fsmonitor", "false"), ("advice.detachedHead", "false")].map(|(name, value)| (name.into(), value.into())).into();
    let kind = repo.get("auth_kind");
    if kind == "token" && !secret.is_empty() {
        // The token travels in the environment, never on a command line and never into .git/config.
        let login = if secret.contains(':') { secret.to_string() } else { format!("x-access-token:{secret}") };
        config.push(("http.extraHeader".into(), format!("Authorization: Basic {}", crypto::base64(login))));
    }
    if kind == "app" && !secret.is_empty() {
        // A GitHub App installation token. The user name is x-access-token. The header is limited to the GitHub host.
        config.push((format!("http.{}/.extraHeader", address(repo)?.origin().ascii_serialization()), format!("Authorization: Basic {}", crypto::base64(format!("x-access-token:{secret}")))));
    }
    out.push(("GIT_CONFIG_COUNT".into(), config.len().to_string()));
    for (at, (name, value)) in config.into_iter().enumerate() {
        out.push((format!("GIT_CONFIG_KEY_{at}"), name));
        out.push((format!("GIT_CONFIG_VALUE_{at}"), value));
    }
    Ok(out)
}

pub fn remote_url(repo: &V) -> Result<String> {
    let url = repo.get("url").text();
    Ok(if repo.get("auth_kind") == "local" { format!("file://{}", files::resolve([url]).display()) } else { url })
}
/// The host that receives the credentials, with its protocol. A folder on this server has none.
pub fn remote_host(repo: &V) -> String {
    if repo.get("auth_kind") == "local" {
        return String::new();
    }
    if let Some(short) = re!("^[^/@]+@([^:/]+):").exec(repo.get("url").s()) {
        return format!("ssh://{}", short.s(1).to_lowercase());
    }
    address(repo).map_or_else(|_| String::new(), |url| format!("{}://{}{}", url.scheme(), url.host_str().unwrap_or_default().to_lowercase(), url.port().map_or_else(String::new, |port| format!(":{port}"))))
}
pub fn validate_remote(repo: &V) -> Result<()> {
    let check = |valid: bool, message: &str| if valid { Ok(()) } else { Err(security_error(400, message)) };
    let (kind, address) = (repo.get("auth_kind"), repo.get("url").text());
    if kind == "app" {
        return check(re!(r"^https:\/\/github\.com\/[\w.-]+\/[\w.-]+\.git$").test(&address), "A GitHub repository uses an https://github.com/owner/name.git address.");
    }
    if kind == "local" {
        let folder = Path::new(&address);
        check(folder.is_absolute(), "A local repository needs an absolute path.")?;
        return check(folder.join(".git").exists() || folder.join("HEAD").exists(), "That folder is not a git repository.");
    }
    check(re!(r"^(?:https:\/\/|ssh:\/\/|git@)[\w.@:/~+-]+$").test(&address), "Use an HTTPS or SSH git URL.")?;
    check(kind != "ssh" || address.starts_with("ssh://") || address.starts_with("git@"), "An SSH repository needs an ssh:// or git@ URL.")?;
    check(kind != "token" || address.starts_with("https://"), "A token needs an HTTPS URL.")
}

fn make_directory(at: &Path) -> Result<()> {
    fs::create_dir_all(at).map_err(|error| named(error, "mkdir", at))
}
/// The free bytes of the disk that holds a folder, and the least that must stay free.
fn room(at: &Path) -> Result<(f64, f64)> {
    let path = CString::new(at.as_os_str().as_encoded_bytes()).map_err(|_| Error::new("The path is not valid."))?;
    let mut state = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the path ends with a zero byte, and the state is read only after the call filled it.
    let state = unsafe {
        if libc::statfs(path.as_ptr(), state.as_mut_ptr()) != 0 {
            return Err(named(std::io::Error::last_os_error(), "statfs", at));
        }
        state.assume_init()
    };
    let block = state.f_bsize as f64;
    Ok((state.f_bavail as f64 * block, (state.f_blocks as f64 * block * 0.05).min(1e9)))
}
fn is_commit(hash: &str) -> bool {
    hash.len() == 40 && hash.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}
/// The rows of `ls-tree -z`: the words before the tab, and the name.
fn tree(listing: &str) -> impl Iterator<Item = (Vec<&str>, &str)> {
    listing.split('\0').filter_map(|row| row.split_once('\t')).map(|(state, name)| (state.split(' ').filter(|word| !word.is_empty()).collect(), name))
}

pub struct Git {
    timeout: f64,
    binary: String,
    max_checkout_mb: f64,
}
impl Default for Git {
    fn default() -> Git {
        Git::new()
    }
}
impl Git {
    pub fn new() -> Git {
        let max = text::number(&env::text("MONITORBOT_SECURITY_MAX_CHECKOUT_MB"));
        Git { timeout: 120_000.0, binary: "git".into(), max_checkout_mb: if max == 0.0 || max.is_nan() { 5000.0 } else { max } }
    }
    /// Runs the work and stops it when the disk gets full or the checkout too large. The work gets a signal of its own.
    ///
    /// A repository must not fill the disk, because the whole service needs room to save its state. This looks at the free space
    /// while git writes, and stops git when the checkout grows too large.
    pub async fn guard<T, F: Future<Output = Result<T>>>(&self, directory: &Path, signal: Option<&Signal>, work: impl FnOnce(Signal) -> F) -> Result<T> {
        let parent = directory.parent().unwrap_or(directory);
        make_directory(parent)?;
        let (start, _) = room(parent)?;
        let look = || match room(parent) {
            Ok((free, least)) if free < least => Some("The disk of this server is almost full, so the repository was not read.".to_string()),
            Ok((free, _)) if start - free > self.max_checkout_mb * 1e6 => {
                Some(format!("The repository is larger than {} MB. Set MONITORBOT_SECURITY_MAX_CHECKOUT_MB to allow more.", js::json::number(self.max_checkout_mb)))
            }
            _ => None,
        };
        let refuse = |reason: String| security_error(507, reason).code("checkout_too_large");
        if let Some(reason) = look() {
            return Err(refuse(reason));
        }
        let (limited, mut reason) = (Signal::new(), None);
        let stopped = async {
            match signal {
                Some(signal) => signal.wait().await,
                None => std::future::pending().await,
            }
        };
        if let Some(signal) = signal.filter(|signal| signal.aborted()) {
            limited.abort_with(signal.error());
        }
        let work = work(limited.clone());
        tokio::pin!(work, stopped);
        let done = loop {
            tokio::select! {
                biased;
                () = &mut stopped, if !limited.aborted() => limited.abort_with(signal.map_or_else(|| limited.error(), Signal::error)),
                done = &mut work => break done,
                () = js::sleep(200.0), if reason.is_none() => {
                    reason = look();
                    if reason.is_some() {
                        limited.abort();
                    }
                }
            }
        };
        match (done, reason) {
            (Err(_), Some(reason)) => {
                remove_all(directory)?;
                Err(refuse(reason))
            }
            (done, _) => done,
        }
    }
    pub async fn available(&self) -> bool {
        exec(Exec { program: &self.binary, args: &["--version"], cwd: None, env: None, input: None, timeout: f64::INFINITY, max_output: 1024 * 1024, signal: None }).await.is_ok()
    }
    fn exec<'a>(&'a self, args: &'a [&'a str], options: &GitOptions<'a>, env: Vec<(String, String)>) -> Exec<'a> {
        Exec { program: &self.binary, args, cwd: options.cwd, env: Some(env), input: None, timeout: self.timeout, max_output: 16 * 1024 * 1024, signal: options.signal }
    }
    pub async fn git(&self, args: &[&str], options: GitOptions<'_>) -> Result<String> {
        let secret = options.secret;
        let key = if options.repo.get("auth_kind") == "ssh" && !secret.is_empty() { Some(key_file(secret)?) } else { None };
        let _remove = key.clone().map(|file| OnDrop(move || drop(remove_file(&file))));
        let extra = key.map(|file| ("GIT_SSH_COMMAND", format!("ssh -i {} -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=accept-new", file.display())));
        let env = environment(&options.repo, secret, extra)?;
        let error = match exec(self.exec(args, &options, env)).await {
            Ok(out) => return Ok(String::from_utf8_lossy(&out).into_owned()),
            Err(error) => error,
        };
        let shown = if error.stderr.is_empty() { &error.message } else { &error.stderr };
        let lines: Vec<&str> = shown.split('\n').filter(|line| !line.is_empty()).collect();
        let mut text = lines[lines.len().saturating_sub(2)..].join(" ");
        // No token may reach an error text: not the one in use, alone or as `login:token`, and nothing shaped like a GitHub token.
        for value in [secret, secret.split_once(':').map_or(secret, |(_, token)| token)] {
            if text::len(value) >= 8 {
                text = text.replace(value, "***");
            }
        }
        text = re!(r"Authorization: Basic \S+", "g").swap(text, "Authorization: ***");
        text = re!(r"\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,})\b", "g").swap(text, "***");
        text = re!(r"\/\/[^/@\s]+:[^/@\s]+@", "g").swap(text, "//***@");
        Err(security_error(502, format!("git failed: {}", text::cut(&text, 300))))
    }

    /// Latest commit of a branch on the remote, with no clone.
    pub async fn head(&self, repo: &V, secret: &str) -> Result<String> {
        let branch = repo.get("default_branch").text();
        let name = format!("refs/heads/{branch}");
        let out = self.git(&["ls-remote", &remote_url(repo)?, &name], GitOptions { repo: repo.clone(), secret, ..GitOptions::default() }).await?;
        let found = text::trim(&out).split('\n').find_map(|line| {
            let mut words = line.split('\t');
            let hash = words.next()?;
            (words.next()? == name).then(|| hash.to_string())
        });
        found.ok_or_else(|| security_error(404, format!("Branch {branch} was not found.")).code("branch_missing"))
    }

    /// Shallow clone or update. Answers the hash of the commit that is in the folder now.
    pub async fn fetch(&self, repo: &V, secret: &str, directory: &Path, signal: Option<&Signal>) -> Result<String> {
        self.guard(directory, signal, |limited| async move { self.update(repo, secret, directory, &limited).await }).await
    }
    async fn update(&self, repo: &V, secret: &str, directory: &Path, signal: &Signal) -> Result<String> {
        let (url, branch, at) = (remote_url(repo)?, repo.get("default_branch").text(), directory.to_string_lossy());
        if repo.get("auth_kind") == "local" {
            return self.borrow(repo, directory, signal).await;
        }
        let options = |cwd| GitOptions { cwd, repo: repo.clone(), secret, signal: Some(signal) };
        if directory.join(".git").exists() {
            self.git(&["fetch", "--depth", "1", "--no-tags", "--no-recurse-submodules", &url, &branch], options(Some(directory))).await?;
            self.git(&["reset", "--hard", "FETCH_HEAD"], options(Some(directory))).await?;
            self.git(&["clean", "-fdx"], options(Some(directory))).await?;
        } else {
            make_directory(directory.parent().unwrap_or(directory))?;
            self.git(&["clone", "--depth", "1", "--no-tags", "--single-branch", "--no-recurse-submodules", "--branch", &branch, "--", &url, &at], options(None)).await?;
        }
        let commit = self.git(&["rev-parse", "HEAD"], GitOptions { cwd: Some(directory), signal: Some(signal), ..GitOptions::default() }).await?;
        Ok(text::trim(&commit).to_string())
    }

    /// A folder on this computer. The checkout borrows its objects, so a repository of many gigabytes is not copied.
    /// A file that no scan reads becomes an empty hole of the same size: the scan still sees that it exists.
    async fn borrow(&self, repo: &V, directory: &Path, signal: &Signal) -> Result<String> {
        let (source, branch, at) = (files::resolve([repo.get("url").text()]), repo.get("default_branch").text(), directory.to_string_lossy());
        let source = source.to_string_lossy();
        let options = || GitOptions { cwd: Some(directory), repo: repo.clone(), secret: "", signal: Some(signal) };
        if !directory.join(".git").exists() {
            make_directory(directory.parent().unwrap_or(directory))?;
            self.git(&["clone", "--shared", "--no-checkout", "--no-tags", "--single-branch", "--no-recurse-submodules", "--branch", &branch, "--", &source, &at], GitOptions { cwd: None, ..options() }).await?;
        }
        self.git(&["fetch", "--quiet", "--no-tags", "--no-recurse-submodules", &source, &branch], options()).await?;
        let commit = text::trim(&self.git(&["rev-parse", "FETCH_HEAD"], options()).await?).to_string();
        // mode, type, hash, size, then a tab and the name
        let listing = self.git(&["ls-tree", "-r", "-l", "-z", "--full-tree", &commit], options()).await?;
        let mut holes = Vec::new();
        for (state, name) in tree(&listing) {
            let (&[mode, kind, _, size], base) = (&state[..], name.rsplit('/').next().unwrap_or(name)) else { continue };
            let size = text::number(size);
            if kind == "blob" && mode != "120000" && (size > 512.0 * 1024.0 || size > 0.0 && is_binary(base)) && !(size <= 8.0 * 1024.0 * 1024.0 && is_lockfile(base)) {
                holes.push((name, size));
            }
        }
        self.git(&["update-ref", "--no-deref", "HEAD", &commit], options()).await?;
        self.git(&["read-tree", "--reset", &commit], options()).await?;
        if !holes.is_empty() {
            let names: String = holes.iter().map(|(name, _)| format!("{name}\0")).collect();
            let run = Exec { input: Some(names.as_bytes()), max_output: 1024 * 1024, ..self.exec(&["update-index", "-z", "--skip-worktree", "--stdin"], &options(), environment(repo, "", None)?) };
            exec(run).await.map_err(|error| security_error(502, format!("git failed: {}", text::cut(&error.message, 300))))?;
        }
        self.git(&["checkout-index", "--all", "--force", "--quiet"], options()).await?;
        self.git(&["clean", "-fdxq"], options()).await?;
        for (name, size) in holes {
            let file = files::normal(&directory.join(name));
            // When this fails, the scan does not know this file.
            let _ = hole(&file, size as u64);
        }
        Ok(commit)
    }

    /// Pull request checks. A small repository of its own holds the objects of the commits to check.
    /// The commits are fetched by hash, one level deep, and nothing is checked out.
    pub async fn fetch_commits(&self, repo: &V, secret: &str, directory: &Path, shas: &[&str], signal: Option<&Signal>) -> Result<()> {
        if !shas.iter().all(|sha| is_commit(sha)) {
            return Err(security_error(400, "That is not a commit hash."));
        }
        if !directory.join(".git").exists() {
            make_directory(directory)?;
            self.git(&["init", "--quiet"], GitOptions { cwd: Some(directory), signal, ..GitOptions::default() }).await?;
        }
        let url = remote_url(repo)?;
        let mut args = vec!["fetch", "--quiet", "--depth", "1", "--no-tags", "--no-recurse-submodules", &url];
        for sha in shas {
            if !args[7..].contains(sha) {
                args.push(sha);
            }
        }
        let args = &args;
        self.guard(directory, signal, |limited| async move { self.git(args, GitOptions { cwd: Some(directory), repo: repo.clone(), secret, signal: Some(&limited) }).await }).await?;
        Ok(())
    }

    /// Write the regular files of a commit into a folder. `entries`: `[{ from, to }]`: read `from` at the commit, write it as `to`.
    /// Symlinks, submodules, files over the size limit and unsafe names are skipped. Answers `{ written, skipped }`: the paths and a count.
    pub async fn materialize(&self, directory: &Path, commit: &str, entries: &V, target: &Path, max_bytes: f64, big_names: &dyn Fn(&str) -> bool, signal: Option<&Signal>) -> Result<V> {
        if !is_commit(commit) {
            return Err(security_error(400, "That is not a commit hash."));
        }
        let safe = |name: &V| !name.s().is_empty() && !name.s().contains('\0') && !name.s().split('/').any(|part| matches!(part, ".." | ".git" | ""));
        let wanted: Vec<(String, String)> = entries.list().iter().map(|entry| (entry.get("from"), entry.get("to"))).filter(|(from, to)| safe(from) && safe(to)).map(|(from, to)| (from.text(), to.text())).collect();
        let (written, skipped) = (V::arr(), Cell::new(entries.len() - wanted.len()));
        remove_all(target)?;
        make_directory(target)?;
        let answer = || obj! { "written": &written, "skipped": skipped.get() };
        if wanted.is_empty() {
            return Ok(answer());
        }
        let mut args = vec!["ls-tree", "-r", "-z", "--full-tree", commit, "--"];
        args.extend(wanted.iter().map(|(from, _)| &**from));
        let listing = self.git(&args, GitOptions { cwd: Some(directory), signal, ..GitOptions::default() }).await?;
        let regular: std::collections::HashSet<&str> = tree(&listing).filter(|(state, _)| state.get(1) == Some(&"blob") && matches!(state[0], "100644" | "100755")).map(|(_, name)| name).collect();
        let (env, root) = (environment(&V::Null, "", None)?, files::resolve([target]));
        let write = async |from: &str, to: &str| -> Option<()> {
            regular.get(from)?;
            let object = format!("{commit}:{from}");
            let options = GitOptions { cwd: Some(directory), signal, ..GitOptions::default() };
            let data = exec(Exec { max_output: 9 * 1024 * 1024, ..self.exec(&["cat-file", "blob", &object], &options, env.clone()) }).await.ok()?;
            if data.len() as f64 > max_bytes && !big_names(to) {
                return None;
            }
            let file = files::normal(&root.join(to));
            if file == root || !file.starts_with(&root) {
                return None;
            }
            fs::create_dir_all(file.parent()?).ok()?;
            fs::write(&file, data).ok()?;
            written.push(to);
            Some(())
        };
        stream::iter(&wanted).for_each_concurrent(8, |(from, to)| {
            let work = write(from, to);
            let skipped = &skipped;
            async move {
                if work.await.is_none() {
                    skipped.set(skipped.get() + 1);
                }
            }
        }).await;
        Ok(answer())
    }
}
fn hole(file: &Path, size: u64) -> Result<()> {
    fs::create_dir_all(file.parent().unwrap_or(file))?;
    remove_file(file)?;
    Ok(fs::File::create_new(file)?.set_len(size)?)
}
/// The key of an SSH repository in a file that only this account can read. The caller removes it.
fn key_file(secret: &str) -> Result<PathBuf> {
    let folder = Some(env::text("TMPDIR")).filter(|at| !at.is_empty()).unwrap_or_else(|| "/tmp".into());
    let file = files::normal(&Path::new(&folder).join(format!("monitorbot-key-{}-{}-{}", std::process::id(), js::now(), crypto::random_hex(6))));
    let mut handle = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&file).map_err(|error| named(error, "open", &file))?;
    handle.write_all(secret.as_bytes())?;
    if !secret.ends_with('\n') {
        handle.write_all(b"\n")?;
    }
    Ok(file)
}
