//! Files and the standard input of the commands.
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
};

use crate::{prelude::*, setup::site::on_file};

pub enum Input {
    Stdin,
    File(PathBuf),
}
impl Input {
    pub fn stdin() -> Input {
        Input::Stdin
    }
    /// The file, or the standard input when the name is empty.
    pub fn of(name: &str) -> Input {
        if name.is_empty() { Input::Stdin } else { Input::File(name.into()) }
    }
    /// Everything, or an error as soon as there is more than `limit`.
    pub async fn read(self, limit: usize, message: &str) -> Result<Vec<u8>> {
        // The wait for a pipe must not stop the other work, so it is on a thread of its own.
        let read = move || -> std::result::Result<Vec<u8>, (std::io::Error, &'static str, PathBuf)> {
            let mut raw = Vec::new();
            let most = (limit as u64).saturating_add(1);
            match self {
                Input::Stdin => std::io::stdin().lock().take(most).read_to_end(&mut raw).map_err(|error| (error, "read", PathBuf::new()))?,
                Input::File(file) => match fs::File::open(&file) {
                    Ok(open) if open.metadata().is_ok_and(|state| state.is_dir()) => return Err((std::io::ErrorKind::IsADirectory.into(), "read", PathBuf::new())),
                    Ok(open) => open.take(most).read_to_end(&mut raw).map_err(|error| (error, "read", PathBuf::new()))?,
                    Err(error) => return Err((error, "open", file)),
                },
            };
            Ok(raw)
        };
        let raw = tokio::task::spawn_blocking(read).await.map_err(|error| Error::new(error.to_string()))?.map_err(|(error, action, file)| if file == Path::new("") { with_action(error, action) } else { on_file(error, action, &file) })?;
        if raw.len() > limit {
            throw!("{message}");
        }
        Ok(raw)
    }
    /// `fs.readFileSync(name || 0, 'utf8')`
    pub async fn text(self) -> Result<String> {
        Ok(String::from_utf8_lossy(&self.read(usize::MAX - 1, "").await?).into_owned())
    }
}
fn with_action(error: std::io::Error, action: &str) -> Error {
    let mut error = Error::from(error);
    error.message = format!("{}, {action}", error.message);
    error
}
/// Writes a new file for this account only. A file that is there already is an error.
pub fn write_new(file: &Path, text: &str) -> Result<()> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let written = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(file).and_then(|mut open| open.write_all(text.as_bytes()));
    written.map_err(|error| on_file(error, "open", file))
}
