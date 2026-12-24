//! Asks for a password in the terminal and shows nothing of it.
use std::io::{IsTerminal, Write};

use tokio::signal::unix::{SignalKind, signal};

use crate::prelude::*;

/// The terminal without echo. It gets its old state back when this value goes away, on every way out.
struct Silent(libc::termios);
impl Silent {
    fn new() -> Result<Silent> {
        // SAFETY: `termios` is plain data that `tcgetattr` fills, and both calls only read and write it.
        unsafe {
            let mut old: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(0, &raw mut old) != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            let mut quiet = old;
            // Every key comes at once, also Ctrl+C, and a read never waits.
            quiet.c_lflag &= !(libc::ECHO | libc::ICANON | libc::ISIG | libc::IEXTEN);
            quiet.c_iflag &= !(libc::ICRNL | libc::IXON);
            quiet.c_cc[libc::VMIN] = 0;
            quiet.c_cc[libc::VTIME] = 0;
            if libc::tcsetattr(0, libc::TCSADRAIN, &raw const quiet) != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            Ok(Silent(old))
        }
    }
}
impl Drop for Silent {
    fn drop(&mut self) {
        // SAFETY: gives back the state that `tcgetattr` answered.
        unsafe { libc::tcsetattr(0, libc::TCSADRAIN, &raw const self.0) };
    }
}
pub fn is_terminal() -> bool {
    std::io::stdin().is_terminal()
}
fn show(text: &str) {
    let mut out = std::io::stdout();
    let _ = out.write_all(text.as_bytes()).and_then(|()| out.flush());
}
fn read_keys() -> Vec<u8> {
    let mut part = [0u8; 1024];
    // SAFETY: the buffer is as long as the length says.
    let count = unsafe { libc::read(0, part.as_mut_ptr().cast(), part.len()) };
    part[..usize::try_from(count).unwrap_or(0)].to_vec()
}

/// The line that a person types. The keys work as in a shell.
#[derive(Default)]
struct Line {
    chars: Vec<char>,
    at: usize,
}
enum Key {
    Enter,
    Stop,
    End,
    Other,
}
impl Line {
    /// Takes one key from the front of `keys`. None when only a part of it came.
    fn take(&mut self, keys: &mut Vec<u8>) -> Option<Key> {
        let first = *keys.first()?;
        let mut used = 1;
        match first {
            b'\r' | b'\n' => {
                keys.drain(..1);
                return Some(Key::Enter);
            }
            3 => return Some(Key::Stop),
            4 if self.chars.is_empty() => return Some(Key::End),
            4 => self.remove(self.at, self.at + 1),
            1 => self.at = 0,
            2 => self.at = self.at.saturating_sub(1),
            5 => self.at = self.chars.len(),
            6 => self.at = (self.at + 1).min(self.chars.len()),
            8 | 127 => self.remove(self.at.saturating_sub(1), self.at),
            11 => self.chars.truncate(self.at),
            21 => self.remove(0, self.at),
            23 => {
                let before = &self.chars[..self.at];
                let word = before.iter().rposition(|c| !c.is_whitespace()).map_or(0, |end| before[..end].iter().rposition(|c| c.is_whitespace()).map_or(0, |space| space + 1));
                self.remove(word, self.at);
            }
            27 => {
                // An arrow or another key that sends a few characters.
                if keys.len() > 1 && matches!(keys[1], b'[' | b'O') {
                    let end = keys[2..].iter().position(|byte| (0x40..=0x7e).contains(byte))?;
                    used = end + 3;
                    match &keys[2..used] {
                        b"D" => self.at = self.at.saturating_sub(1),
                        b"C" => self.at = (self.at + 1).min(self.chars.len()),
                        b"H" | b"1~" | b"7~" => self.at = 0,
                        b"F" | b"4~" | b"8~" => self.at = self.chars.len(),
                        b"3~" => self.remove(self.at, self.at + 1),
                        _ => {}
                    }
                }
            }
            0..=31 if first != b'\t' => {}
            _ => {
                used = match first {
                    0xf0.. => 4,
                    0xe0.. => 3,
                    0xc0.. => 2,
                    _ => 1,
                };
                let text = String::from_utf8_lossy(keys.get(..used)?).into_owned();
                for c in text.chars() {
                    self.chars.insert(self.at, c);
                    self.at += 1;
                }
            }
        }
        keys.drain(..used);
        Some(Key::Other)
    }
    fn remove(&mut self, from: usize, to: usize) {
        self.chars.drain(from..to.min(self.chars.len()).max(from));
        self.at = from;
    }
}

pub async fn ask(message: &str) -> Result<String> {
    let color = |code: &str, text: &str, off: &str| if env::text("NO_COLOR").is_empty() { format!("\x1b[{code}m{text}\x1b[{off}m") } else { text.to_string() };
    let message = color("1", message, "22");
    let (mut stop, mut end, mut gone) = (signal(SignalKind::interrupt())?, signal(SignalKind::terminate())?, signal(SignalKind::hangup())?);
    let silent = Silent::new()?;
    show(&format!("{} {message} {}\x1b[?25l", color("34", "?", "39"), color("2", "[input is masked]", "22")));
    let (mut line, mut keys) = (Line::default(), Vec::new());
    let typed = async {
        loop {
            keys.extend(read_keys());
            while let Some(key) = line.take(&mut keys) {
                match key {
                    Key::Enter => return Ok(()),
                    Key::Stop => return Err("SIGINT"),
                    Key::End => return Err("0 null"),
                    Key::Other => {}
                }
            }
            js::sleep(15.0).await;
        }
    };
    let done = tokio::select! {
        done = typed => done,
        _ = stop.recv() => Err("null SIGINT"),
        _ = end.recv() => Err("null SIGTERM"),
        _ = gone.recv() => Err("null SIGHUP"),
    };
    if done.is_ok() {
        show(&format!("\r\x1b[2K{} {message} ", color("32", "✔", "39")));
    }
    show("\n\x1b[?25h");
    drop(silent);
    match done {
        Ok(()) => Ok(line.chars.into_iter().collect()),
        Err(reason) => Err(Error::named("ExitPromptError", format!("User force closed the prompt with {reason}"))),
    }
}
