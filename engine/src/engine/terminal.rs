//! Terminals that go on without the phone. Each shell has a holder: a small process of its own that owns the terminal and
//! remembers its picture. The holder is in its own session, so an update of this program does not end the shell.
//! What a person types is never kept. The picture has what the screen shows, and it lives in memory only.

use super::Refusal;
use crate::live::{self, Frame};
use crate::time::now_ms;
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::num::NonZeroU16;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::io::unix::AsyncFd;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc;

/// Lines above the screen that the holder remembers, and those that the phone gets when it comes back.
const HISTORY: usize = 2_000;
const HISTORY_SENT: usize = 500;
/// Output that the phone has not confirmed. More than this, or this much for a second, and it gets a new picture later.
const WINDOW: u64 = 256 * 1024;
const SLOW: u64 = 16 * 1024;
const MOST: usize = 20;
/// The owner of a terminal window on this computer. A phone has the id of its key.
const LOCAL: &str = "local";

fn folder(data: &Path) -> PathBuf { data.join("terminals") }
fn socket(data: &Path, id: &str) -> PathBuf { folder(data).join(format!("{id}.sock")) }
/// The file that opens a terminal in a window of this Mac.
fn window(data: &Path, id: &str) -> PathBuf { folder(data).join(format!("{id}.command")) }
fn is_id(id: &str) -> bool { (8..=32).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric()) }

// MARK: the side of the engine

fn ids(data: &Path) -> Vec<String> {
    std::fs::read_dir(folder(data)).into_iter().flatten().flatten().filter_map(|f| f.file_name().to_str()?.strip_suffix(".sock").map(str::to_owned)).filter(|id| is_id(id)).collect()
}
async fn ask(data: &Path, id: &str, hello: Value) -> Result<Value> {
    let work = async {
        let mut holder = UnixStream::connect(socket(data, id)).await?;
        live::write_json(&mut holder, b'H', &hello).await?;
        match live::read(&mut holder, live::MAX_FRAME).await? { Some((b'R', bytes)) => Ok(serde_json::from_slice(&bytes)?), _ => bail!("The terminal does not answer.") }
    };
    tokio::time::timeout(Duration::from_secs(3), work).await?
}
/// The open terminals, the newest first.
pub async fn list(data: &Path) -> Vec<Value> {
    // All at once. A holder that hangs costs its three seconds one time only.
    let mut asked = tokio::task::JoinSet::new();
    for id in ids(data) {
        let data = data.to_owned();
        asked.spawn(async move {
            match ask(&data, &id, json!({ "kind": "about" })).await {
                Ok(about) => Some(about),
                // A holder that a restart of the computer ended leaves its socket.
                Err(_) => { if UnixStream::connect(socket(&data, &id)).await.is_err() { let _ = std::fs::remove_file(socket(&data, &id)); let _ = std::fs::remove_file(window(&data, &id)); } None }
            }
        });
    }
    let mut list: Vec<Value> = asked.join_all().await.into_iter().flatten().collect();
    list.sort_by_key(|t| -t["started"].as_i64().unwrap_or(0));
    list
}
pub async fn end(data: &Path, id: &str) -> Result<(), Refusal> {
    if !is_id(id) || ask(data, id, json!({ "kind": "end" })).await.is_err() { return Err(Refusal(404, "This terminal is closed.".into())); }
    Ok(())
}
/// Opens a terminal in a window of this Mac. The window takes it over, and the phone can take it back.
pub async fn open(data: &Path, id: &str) -> Result<(), Refusal> {
    if !cfg!(target_os = "macos") { return Err(Refusal(404, "Only a Mac can open a window for a terminal.".into())); }
    if !is_id(id) || ask(data, id, json!({ "kind": "about" })).await.is_err() { return Err(Refusal(404, "This terminal is closed.".into())); }
    let quoted = |p: &Path| format!("'{}'", p.display().to_string().replace('\'', "'\\''"));
    let text = format!("#!/bin/sh\nexec {} attach {id} --data {}\n", quoted(&std::env::current_exe().map_err(anyhow::Error::from)?), quoted(data));
    let file = window(data, id);
    let _ = std::fs::remove_file(&file);
    {
        use std::{io::Write, os::unix::fs::OpenOptionsExt};
        std::fs::OpenOptions::new().write(true).create_new(true).mode(0o700).open(&file).and_then(|mut f| f.write_all(text.as_bytes())).map_err(anyhow::Error::from)?;
    }
    // macOS opens it with the terminal app that the person chose for such files.
    let done = tokio::process::Command::new("/usr/bin/open").arg(&file).output().await.map_err(anyhow::Error::from)?;
    if done.status.success() { return Ok(()); }
    let _ = std::fs::remove_file(&file);
    Err(Refusal(500, "The Mac could not open a window for this terminal.".into()))
}
/// A connection to the holder of a terminal, with a new shell when there is no id. Then the frames of the phone go through as they are.
/// `owner` and `by` are the id and the name of the device. A gentle hello does not take the terminal from another device.
pub async fn attach(data: &Path, hello: &Value, owner: &str, by: &str) -> Result<(UnixStream, Value), Refusal> {
    let size = |key: &str, other: u16| hello[key].as_u64().map_or(other, |n| n.clamp(2, 500) as u16);
    let (cols, rows) = (size("cols", 80), size("rows", 24));
    let (id, new) = match hello["id"].as_str() {
        Some(id) if is_id(id) => (id.to_owned(), false),
        Some(_) => return Err(Refusal(404, "This terminal is closed.".into())),
        None => (start(data, cols, rows, hello["folder"].as_str()).await?, true),
    };
    let gone = |_| Refusal(404, "This terminal is closed.".into());
    let mut holder = UnixStream::connect(socket(data, &id)).await.map_err(gone)?;
    live::write_json(&mut holder, b'H', &json!({ "kind": "attach", "cols": cols, "rows": rows, "owner": owner, "by": by, "gentle": hello["gentle"] == true })).await?;
    let about = match tokio::time::timeout(Duration::from_secs(5), live::read(&mut holder, 64 * 1024)).await {
        Ok(Ok(Some((b'R', about)))) => about,
        Ok(Ok(Some((b'E', why)))) => return Err(Refusal(409, serde_json::from_slice::<Value>(&why).ok().and_then(|w| w["error"].as_str().map(str::to_owned)).unwrap_or_else(|| "This terminal is open on another device now.".into()))),
        _ => return Err(Refusal(404, "This terminal is closed.".into())),
    };
    let mut about: Value = serde_json::from_slice(&about).unwrap_or_default();
    about["new"] = json!(new);
    // The phone then offers to go on in a window of the Mac.
    about["opens"] = json!(cfg!(target_os = "macos"));
    Ok((holder, about))
}
async fn start(data: &Path, cols: u16, rows: u16, place: Option<&str>) -> Result<String, Refusal> {
    super::files::prepare(&folder(data))?;
    if ids(data).len() >= MOST && list(data).await.len() >= MOST { return Err(Refusal(429, "Too many terminals are open. End one first.".into())); }
    let id = crate::random_token(10);
    let mut command = tokio::process::Command::new(std::env::current_exe().map_err(anyhow::Error::from)?);
    command.args(["hold", &id, "--cols", &cols.to_string(), "--rows", &rows.to_string(), "--data"]).arg(data);
    if let Some(place) = place.filter(|p| Path::new(p).is_dir()) { command.args(["--folder", place]); }
    let log = std::fs::OpenOptions::new().create(true).append(true).open(data.join("engine.log")).map_err(anyhow::Error::from)?;
    command.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(log).current_dir("/");
    // Its own session. launchd ends the group of this program when it stops, and the shell must go on.
    unsafe { command.pre_exec(|| if libc::setsid() < 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }); }
    let mut holder = command.spawn().context("The terminal could not start")?;
    let file = socket(data, &id);
    // A busy computer can need some seconds to start a program.
    for _ in 0..330 {
        tokio::time::sleep(Duration::from_millis(30)).await;
        if UnixStream::connect(&file).await.is_ok() { tokio::spawn(async move { let _ = holder.wait().await; }); return Ok(id); }
        if let Ok(Some(_)) = holder.try_wait() { break; }
    }
    Err(Refusal(500, "The terminal could not start.".into()))
}

// MARK: the picture

#[derive(Default)]
struct Title(Option<String>);
impl vt100::Callbacks for Title {
    fn set_window_title(&mut self, _: &mut vt100::Screen, title: &[u8]) { self.0 = Some(String::from_utf8_lossy(title).chars().filter(|c| !c.is_control()).take(120).collect()); }
}
struct Picture {
    parser: vt100::Parser<Title>,
    /// The normal screen from the moment when a program such as vim opened the second one. The library forgets it.
    first: Option<String>,
    /// The start of a sequence whose end did not arrive yet.
    rest: Vec<u8>,
}
fn cells(n: u16) -> NonZeroU16 { NonZeroU16::new(n).unwrap_or(NonZeroU16::MIN) }
/// Where the last whole character or control sequence ends.
fn whole(all: &[u8]) -> usize {
    let from = all.len().saturating_sub(4096);
    if let Some(at) = all[from..].iter().rposition(|&b| b == 0x1b).map(|i| i + from) {
        let tail = &all[at + 1..];
        let open = match tail.first() {
            None => true,
            Some(b'[') => !tail[1..].iter().any(|b| (0x40..=0x7e).contains(b)),
            Some(b']' | b'P' | b'_' | b'^') => !tail.contains(&0x07),
            Some(b'(' | b')' | b'#' | b'%' | b' ') => tail.len() < 2,
            _ => false,
        };
        if open { return at; }
    }
    for back in 1..=all.len().min(3) {
        let b = all[all.len() - back];
        if b & 0xc0 == 0x80 { continue; }
        let needs = if b >= 0xf0 { 4 } else if b >= 0xe0 { 3 } else if b >= 0xc0 { 2 } else { 1 };
        return if needs > back { all.len() - back } else { all.len() };
    }
    all.len()
}
impl Picture {
    fn new(cols: u16, rows: u16) -> Self { Self { parser: vt100::Parser::new_with_callbacks(cells(rows), cells(cols), HISTORY, Title::default()), first: None, rest: vec![] } }
    fn feed(&mut self, bytes: &[u8]) {
        let mut all = std::mem::take(&mut self.rest);
        all.extend(bytes);
        self.rest = all.split_off(whole(&all));
        let mut from = 0;
        while let Some(at) = all[from..].windows(3).position(|w| w == b"\x1b[?").map(|i| i + from) {
            self.parser.process(&all[from..at]);
            let end = all[at + 3..].iter().position(|b| (0x40..=0x7e).contains(b)).map_or(all.len(), |i| at + 4 + i);
            let opens = all[end - 1] == b'h' && all[at + 3..end - 1].split(|&b| b == b';').any(|n| [&b"1049"[..], b"1047", b"47"].contains(&n));
            let before = (opens && !self.parser.screen().alternate_screen()).then(|| self.parser.screen().state_formatted());
            self.parser.process(&all[at..end]);
            if before.is_some() { self.first = before; }
            from = end;
        }
        self.parser.process(&all[from..]);
        if !self.parser.screen().alternate_screen() { self.first = None; }
    }
    fn resize(&mut self, cols: u16, rows: u16) { self.parser.screen_mut().set_size(cells(rows), cells(cols)); }
    /// Everything that a new terminal needs to look like this one.
    fn snapshot(&mut self) -> Vec<u8> {
        let mut out = b"\x1bc\x1b[3J".to_vec();
        if let Some(first) = &self.first { out.extend(first.as_bytes()); out.extend(b"\x1b[?1049h"); } else { self.history(&mut out); }
        out.extend(self.parser.screen().state_formatted().as_bytes());
        out.extend(&self.rest);
        out
    }
    fn history(&mut self, out: &mut Vec<u8>) {
        let screen = self.parser.screen_mut();
        let (rows, cols) = (usize::from(screen.size().0.get()), screen.size().1.get());
        let mut left = screen.scrollback_len().min(HISTORY_SENT);
        if left == 0 { return; }
        while left > 0 {
            screen.set_scrollback(left);
            for row in 0..rows.min(left) { line(screen, row as u16, cols, out); out.extend(b"\x1b[m\r\n"); }
            left -= rows.min(left);
        }
        screen.set_scrollback(0);
        // Moves the last lines above the screen, because the picture clears it.
        out.extend(std::iter::repeat_n(b"\r\n", rows.saturating_sub(1)).flatten());
    }
}
fn line(screen: &vt100::Screen, row: u16, cols: u16, out: &mut Vec<u8>) {
    let last = (0..cols).rev().find(|&c| screen.cell(row, c).is_some_and(|c| c.has_contents() || c.bgcolor() != vt100::Color::Default)).map_or(0, |c| c + 1);
    let mut style = String::from("\x1b[0m");
    for col in 0..last {
        let Some(cell) = screen.cell(row, col) else { break };
        if cell.is_wide_continuation() { continue; }
        let mut now = String::from("\x1b[0");
        for (on, code) in [(cell.bold(), ";1"), (cell.dim(), ";2"), (cell.italic(), ";3"), (cell.underline(), ";4"), (cell.inverse(), ";7")] { if on { now += code; } }
        for (color, base) in [(cell.fgcolor(), 38), (cell.bgcolor(), 48)] {
            match color { vt100::Color::Default => {} vt100::Color::Idx(i) => now += &format!(";{base};5;{i}"), vt100::Color::Rgb(r, g, b) => now += &format!(";{base};2;{r};{g};{b}") }
        }
        now.push('m');
        if now != style { out.extend(now.as_bytes()); style = now; }
        out.extend(if cell.has_contents() { cell.contents().as_bytes() } else { b" " });
    }
}

// MARK: the holder

struct Client { number: u64, owner: String, by: String, out: mpsc::UnboundedSender<Frame>, sent: u64, confirmed: u64, waits: VecDeque<(u64, Instant)>, behind: bool }
fn taken(by: &str) -> Frame { (b'E', json!({ "code": "busy", "error": format!("This terminal is open on {} now.", if by.is_empty() { "another device" } else { by }) }).to_string().into_bytes()) }
/// A name from another device, without anything that a terminal would run.
fn clean(name: &str) -> String { name.chars().filter(|c| !c.is_control()).take(80).collect() }
impl Client {
    fn send(&mut self, kind: u8, bytes: Vec<u8>) { self.sent += bytes.len() as u64; self.waits.push_back((self.sent, Instant::now())); let _ = self.out.send((kind, bytes)); }
    fn confirm(&mut self, count: u64) { self.confirmed = self.confirmed.max(count.min(self.sent)); while self.waits.front().is_some_and(|w| w.0 <= self.confirmed) { self.waits.pop_front(); } }
    fn is_slow(&self) -> bool { let open = self.sent - self.confirmed; open > WINDOW || open > SLOW && self.waits.front().is_some_and(|w| w.1.elapsed() > Duration::from_secs(1)) }
}
enum Event { Hello(Value, UnixStream), Frame(u64, Frame), Gone(u64) }

fn shell() -> (String, String) {
    let user = unsafe { let entry = libc::getpwuid(libc::getuid()); if entry.is_null() { None } else { let text = |p: *const libc::c_char| std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned(); Some((text((*entry).pw_shell), text((*entry).pw_dir))) } };
    let (shell, home) = user.unwrap_or_default();
    let shell = if Path::new(&shell).is_file() { shell } else { "/bin/sh".into() };
    (shell, if Path::new(&home).is_dir() { home } else { "/".into() })
}
/// This user can have a terminal at all. The service of a Linux server has a user without a shell and without a home.
pub fn is_possible() -> bool { let (shell, home) = shell(); home != "/" && !shell.ends_with("nologin") && !shell.ends_with("/false") }

fn name_of(pid: i32) -> Option<String> {
    if cfg!(target_os = "macos") {
        #[cfg(target_os = "macos")] {
            let mut name = [0u8; 128];
            let n = unsafe { libc::proc_name(pid, name.as_mut_ptr().cast(), name.len() as u32) };
            return (n > 0).then(|| String::from_utf8_lossy(&name[..n as usize]).into_owned());
        }
    }
    std::fs::read_to_string(format!("/proc/{pid}/comm")).ok().map(|n| n.trim().to_owned()).filter(|n| !n.is_empty())
}
fn folder_of(pid: i32) -> Option<String> {
    if cfg!(target_os = "macos") {
        #[cfg(target_os = "macos")] {
            let mut info: libc::proc_vnodepathinfo = unsafe { std::mem::zeroed() };
            let size = std::mem::size_of_val(&info) as i32;
            let n = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDVNODEPATHINFO, 0, (&raw mut info).cast(), size) };
            if n != size { return None; }
            let path = unsafe { std::ffi::CStr::from_ptr((&raw const info.pvi_cdir.vip_path).cast()) }.to_string_lossy().into_owned();
            return (!path.is_empty()).then_some(path);
        }
    }
    std::fs::read_link(format!("/proc/{pid}/cwd")).ok().map(|p| p.display().to_string())
}

/// Runs one shell until it ends. `cstate-monitor hold` is this.
pub async fn hold(data: &Path, id: &str, cols: u16, rows: u16, place: Option<String>) -> Result<()> {
    if !is_id(id) { bail!("This is not the id of a terminal."); }
    let (shell, home) = shell();
    let mut size = libc::winsize { ws_row: rows, ws_col: cols, ws_xpixel: 0, ws_ypixel: 0 };
    let (mut master, mut slave) = (0, 0);
    if unsafe { libc::openpty(&mut master, &mut slave, std::ptr::null_mut(), std::ptr::null_mut(), &mut size) } != 0 { return Err(std::io::Error::last_os_error()).context("The system has no terminal left"); }
    let (master, slave) = unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
    unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC); libc::fcntl(master.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK); }

    let mut command = std::process::Command::new(&shell);
    command.arg0(format!("-{}", shell.rsplit('/').next().unwrap_or("sh"))).current_dir(place.filter(|p| Path::new(p).is_dir()).unwrap_or_else(|| home.clone()));
    for (key, _) in std::env::vars() { if key.starts_with("CSTATE_") || key.starts_with("XPC_") || ["INVOCATION_ID", "JOURNAL_STREAM", "STATE_DIRECTORY"].contains(&key.as_str()) { command.env_remove(key); } }
    command.env("TERM", "xterm-256color").env("COLORTERM", "truecolor").env("TERM_PROGRAM", "cState").env("HOME", &home).env("SHELL", &shell);
    if ["LANG", "LC_ALL", "LC_CTYPE"].iter().all(|k| std::env::var_os(k).is_none()) { command.env("LANG", if cfg!(target_os = "macos") { "en_US.UTF-8" } else { "C.UTF-8" }); }
    command.stdin(slave.try_clone()?).stdout(slave.try_clone()?).stderr(slave.try_clone()?);
    unsafe { command.pre_exec(|| { if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 { return Err(std::io::Error::last_os_error()); } Ok(()) }); }
    let mut child = tokio::process::Command::from(command).spawn().with_context(|| format!("{shell} did not start"))?;
    drop(slave);
    let pid = child.id().unwrap_or(0) as i32;

    let file = socket(data, id);
    let listener = UnixListener::bind(&file)?;
    { use std::os::unix::fs::PermissionsExt; std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))?; }
    // The descriptor belongs to `master` and stays open as long as it.
    let master = unsafe { AsyncFd::register(master) }.map_err(std::io::Error::from)?;
    let fd = master.as_raw_fd();
    let started = now_ms();
    let mut picture = Picture::new(cols, rows);
    let (mut client, mut count, mut input, mut open): (Option<Client>, u64, VecDeque<u8>, bool) = (None, 0, VecDeque::new(), true);
    let (tell, mut events) = mpsc::unbounded_channel::<Event>();
    let front = || unsafe { libc::tcgetpgrp(fd) };
    let busy = || { let f = front(); f > 0 && f != pid };
    let folder = || folder_of(if busy() { front() } else { pid }).or_else(|| folder_of(pid)).unwrap_or_default();
    // A program can set the title. Without one it is the program that runs, or the folder.
    let title = |picture: &Picture| picture.parser.callbacks().0.clone().filter(|t| !t.trim().is_empty()).or_else(|| if busy() { name_of(front()) } else { None })
        .unwrap_or_else(|| { let f = folder(); if f == home { "Home".into() } else { f.rsplit('/').next().filter(|n| !n.is_empty()).unwrap_or("Terminal").to_owned() } });
    let mut shown = String::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut clock = tokio::time::interval(Duration::from_secs(2));
    clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let status = loop {
        tokio::select! {
            ready = master.readable(), if open => {
                let mut ready = ready?;
                match ready.try_io(|m| fill(m.as_raw_fd(), &mut buffer)) {
                    Ok(Ok(0)) => open = false,
                    Ok(Ok(n)) => {
                        picture.feed(&buffer[..n]);
                        if let Some(c) = client.as_mut().filter(|c| !c.behind) { if c.is_slow() { c.behind = true; } else { c.send(b'D', buffer[..n].to_vec()); } }
                    }
                    Ok(Err(e)) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    // Linux answers with an error when the last program of the terminal ended.
                    Ok(Err(_)) => open = false,
                    Err(_) => {}
                }
            }
            ready = master.writable(), if open && !input.is_empty() => {
                let mut ready = ready?;
                let part = input.make_contiguous();
                match ready.try_io(|m| { let n = unsafe { libc::write(m.as_raw_fd(), part.as_ptr().cast(), part.len().min(1024)) }; if n < 0 { Err(std::io::Error::last_os_error()) } else { Ok(n as usize) } }) {
                    Ok(Ok(n)) => { input.drain(..n); }
                    Ok(Err(e)) if e.kind() != std::io::ErrorKind::Interrupted => input.clear(),
                    _ => {}
                }
            }
            Ok((mut stream, _)) = listener.accept() => {
                let tell = tell.clone();
                tokio::spawn(async move {
                    if let Ok(Ok(Some((b'H', bytes)))) = tokio::time::timeout(Duration::from_secs(5), live::read(&mut stream, 64 * 1024)).await { let _ = tell.send(Event::Hello(serde_json::from_slice(&bytes).unwrap_or_default(), stream)); }
                });
            }
            Some(event) = events.recv() => match event {
                Event::Hello(hello, mut stream) => {
                    let about = json!({ "id": id, "title": title(&picture), "folder": folder(), "started": started, "busy": busy(), "attached": client.is_some(), "on": client.as_ref().map(|c| &c.by) });
                    if hello["kind"] == "end" {
                        let _ = live::write_json(&mut stream, b'R', &about).await;
                        for target in [-front(), -pid] { if target < -1 { unsafe { libc::kill(target, libc::SIGHUP); } } }
                        tokio::spawn(async move { tokio::time::sleep(Duration::from_secs(2)).await; unsafe { libc::kill(-pid, libc::SIGKILL); } });
                    } else if let Some(other) = client.as_ref().filter(|c| hello["kind"] == "attach" && hello["gentle"] == true && hello["owner"].as_str() != Some(&c.owner)) {
                        let (kind, why) = taken(&other.by);
                        let _ = live::write(&mut stream, kind, &why).await;
                    } else if hello["kind"] == "attach" {
                        let (owner, by) = (hello["owner"].as_str().unwrap_or("").to_owned(), clean(hello["by"].as_str().unwrap_or("")));
                        if let Some(old) = client.take() { let _ = old.out.send(taken(&by)); }
                        count += 1;
                        let number = count;
                        let (mut from, mut to) = stream.into_split();
                        let (out, mut frames) = mpsc::unbounded_channel::<Frame>();
                        tokio::spawn(async move { while let Some((kind, bytes)) = frames.recv().await { if live::write(&mut to, kind, &bytes).await.is_err() { break; } } });
                        let tell = tell.clone();
                        tokio::spawn(async move {
                            while let Ok(Some(frame)) = live::read(&mut from, 1024 * 1024).await { if tell.send(Event::Frame(number, frame)).is_err() { return; } }
                            let _ = tell.send(Event::Gone(number));
                        });
                        let mut new = Client { number, owner, by, out, sent: 0, confirmed: 0, waits: VecDeque::new(), behind: false };
                        let _ = new.out.send((b'R', about.to_string().into_bytes()));
                        resize(fd, &mut picture, &hello);
                        new.send(b'N', picture.snapshot());
                        client = Some(new);
                        shown.clear();
                        // A program on the second screen draws itself again. The picture misses a few of its settings.
                        if picture.parser.screen().alternate_screen() && busy() { unsafe { libc::kill(-front(), libc::SIGWINCH); } }
                    } else { let _ = live::write_json(&mut stream, b'R', &about).await; }
                }
                Event::Frame(number, (kind, bytes)) => if let Some(c) = client.as_mut().filter(|c| c.number == number) { match kind {
                    b'D' => if input.len() + bytes.len() <= 1024 * 1024 { input.extend(bytes); },
                    b'Z' => if let Ok(size) = serde_json::from_slice::<Value>(&bytes) { resize(fd, &mut picture, &size); },
                    b'K' => if let Ok(raw) = <[u8; 8]>::try_from(bytes.as_slice()) {
                        c.confirm(u64::from_be_bytes(raw));
                        if c.behind && c.confirmed >= c.sent { c.behind = false; c.send(b'N', picture.snapshot()); }
                    },
                    _ => {}
                } },
                Event::Gone(number) => if client.as_ref().is_some_and(|c| c.number == number) { client = None; },
            },
            _ = clock.tick() => if client.is_some() { let now = title(&picture); if now != shown { if let Some(c) = &client { let _ = c.out.send((b'T', json!({ "title": now }).to_string().into_bytes())); } shown = now; } },
            status = child.wait() => break status?,
        }
    };
    let _ = std::fs::remove_file(&file);
    let _ = std::fs::remove_file(window(data, id));
    // The last words of the shell.
    let mut last = vec![];
    loop { let n = unsafe { libc::read(fd, buffer.as_mut_ptr().cast(), buffer.len()) }; if n <= 0 || last.len() > 1024 * 1024 { break; } last.extend(&buffer[..n as usize]); }
    if let Some(mut c) = client.take() {
        if !last.is_empty() && !c.behind { c.send(b'D', last); }
        let _ = c.out.send((b'X', json!({ "status": status.code() }).to_string().into_bytes()));
        drop(c);
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    Ok(())
}
/// Reads what is there now. macOS gives a terminal's output in pieces of 1 KB, so one read at a time is slow.
fn fill(fd: i32, buffer: &mut [u8]) -> std::io::Result<usize> {
    let mut all = 0;
    while all < buffer.len() {
        let n = unsafe { libc::read(fd, buffer[all..].as_mut_ptr().cast(), buffer.len() - all) };
        if n < 0 && all == 0 { return Err(std::io::Error::last_os_error()); }
        if n <= 0 { break; }
        all += n as usize;
    }
    Ok(all)
}
fn resize(fd: i32, picture: &mut Picture, size: &Value) {
    let read = |k: &str| size[k].as_u64().filter(|n| (2..=500).contains(n)).map(|n| n as u16);
    let (Some(cols), Some(rows)) = (read("cols"), read("rows")) else { return };
    picture.resize(cols, rows);
    unsafe { libc::ioctl(fd, libc::TIOCSWINSZ, &libc::winsize { ws_row: rows, ws_col: cols, ws_xpixel: 0, ws_ypixel: 0 }); }
}

// MARK: a window on this computer

/// The terminal window sends each key as it is. It gets its old settings back at the end.
struct Raw(libc::termios);
impl Raw {
    fn start() -> Result<Self> {
        let mut old: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::isatty(0) == 0 || libc::isatty(1) == 0 || libc::tcgetattr(0, &mut old) != 0 } { bail!("Open this in a terminal window."); }
        let mut raw = old;
        unsafe { libc::cfmakeraw(&mut raw); libc::tcsetattr(0, libc::TCSANOW, &raw); }
        Ok(Self(old))
    }
}
impl Drop for Raw { fn drop(&mut self) { unsafe { libc::tcsetattr(0, libc::TCSANOW, &self.0); } } }
/// Leaves the second screen and turns off what a program such as vim turned on: the mouse, the paste marks and the key modes.
const CALM: &[u8] = b"\x1b[?1049l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?2004l\x1b[?1l\x1b>\x1b[?25h\x1b[0m";
fn window_size() -> Value {
    let mut size: libc::winsize = unsafe { std::mem::zeroed() };
    unsafe { libc::ioctl(1, libc::TIOCGWINSZ, &mut size); }
    json!({ "cols": if size.ws_col < 2 { 80 } else { size.ws_col }, "rows": if size.ws_row < 2 { 24 } else { size.ws_row } })
}
fn print(bytes: &[u8]) -> Result<()> { use std::io::Write; let mut out = std::io::stdout().lock(); out.write_all(bytes)?; Ok(out.flush()?) }
enum Left { Over, Taken(String), Lost }

/// Shows a terminal in the window that runs this, the newest one without an id. `cstate-monitor attach` is this.
/// When the window closes, the shell goes on.
pub async fn show(data: &Path, id: Option<String>) -> Result<()> {
    let id = match id { Some(id) => id, None => list(data).await.first().and_then(|t| t["id"].as_str().map(str::to_owned)).context("No terminal is open.")? };
    if !is_id(&id) { bail!("This is not the id of a terminal."); }
    let _ = std::fs::remove_file(window(data, &id));
    let raw = Raw::start()?;
    let (keys, mut typed) = mpsc::unbounded_channel::<Vec<u8>>();
    // A thread of its own, because a read of a terminal waits until somebody types.
    std::thread::spawn(move || { let mut part = [0u8; 16 * 1024]; loop {
        let n = unsafe { libc::read(0, part.as_mut_ptr().cast(), part.len()) };
        if n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted { continue; }
        if n <= 0 || keys.send(part[..n as usize].to_vec()).is_err() { return; }
    } });
    let last = loop {
        let left = visit(data, &id, &mut typed).await;
        print(CALM)?;
        match left? {
            Left::Over => break "The shell ended.",
            Left::Lost => break "This terminal is closed.",
            Left::Taken(why) => {
                print(format!("\r\n\x1b[7m {why} Press Return to take it back. \x1b[0m\r\n").as_bytes())?;
                // Return takes it back. Control-C, Control-D or q leaves.
                let back = loop { match typed.recv().await { Some(k) if k.contains(&b'\r') => break true, Some(k) if k.iter().any(|b| [3, 4, b'q'].contains(b)) => break false, Some(_) => {} None => break false } };
                if !back { break "The terminal goes on without this window."; }
            }
        }
    };
    drop(raw);
    println!("\n{last}");
    Ok(())
}
async fn visit(data: &Path, id: &str, typed: &mut mpsc::UnboundedReceiver<Vec<u8>>) -> Result<Left> {
    let Ok(mut holder) = UnixStream::connect(socket(data, id)).await else { return Ok(Left::Lost) };
    let mut sized = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change())?;
    let mut hello = window_size();
    hello["kind"] = json!("attach");
    hello["owner"] = json!(LOCAL);
    hello["by"] = json!(if cfg!(target_os = "macos") { "the Mac" } else { "the computer" });
    live::write_json(&mut holder, b'H', &hello).await?;
    let (mut from, mut to) = holder.into_split();
    // A frame can come in parts, so its reader must not stop in the middle.
    let (give, mut frames) = mpsc::channel::<Frame>(16);
    tokio::spawn(async move { while let Ok(Some(frame)) = live::read(&mut from, live::MAX_FRAME).await { if give.send(frame).await.is_err() { return; } } });
    let mut used = 0u64;
    loop {
        tokio::select! {
            frame = frames.recv() => match frame {
                Some((b'N' | b'D', bytes)) => { print(&bytes)?; used += bytes.len() as u64; if live::write(&mut to, b'K', &used.to_be_bytes()).await.is_err() { return Ok(Left::Lost); } }
                Some((b'T', bytes)) => if let Some(title) = serde_json::from_slice::<Value>(&bytes).ok().as_ref().and_then(|v| v["title"].as_str()) { print(format!("\x1b]0;{}\x07", clean(title)).as_bytes())?; },
                Some((b'E', bytes)) => return Ok(Left::Taken(clean(serde_json::from_slice::<Value>(&bytes).unwrap_or_default()["error"].as_str().unwrap_or("This terminal is open on another device now.")))),
                Some((b'X', _)) => return Ok(Left::Over),
                Some(_) => {}
                None => return Ok(Left::Lost),
            },
            keys = typed.recv() => match keys { Some(keys) => if live::write(&mut to, b'D', &keys).await.is_err() { return Ok(Left::Lost); }, None => return Ok(Left::Lost) },
            _ = sized.recv() => { let _ = live::write_json(&mut to, b'Z', &window_size()).await; }
        }
    }
}
