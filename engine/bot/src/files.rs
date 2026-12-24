//! Files that hold private state: whole or not at all, and only for this account.
use std::{
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
};

use crate::prelude::*;

/// `fs.mkdirSync(directory, { recursive: true, mode: 0o700 })`
pub fn make_private_directory(directory: &Path) -> Result<()> {
    Ok(fs::DirBuilder::new().recursive(true).mode(0o700).create(directory)?)
}
/// `fs.rmSync(file, { force: true })`: a file that is not there is no error.
pub fn remove_file(file: &Path) -> Result<()> {
    match fs::remove_file(file) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.into()),
        _ => Ok(()),
    }
}
/// `fs.rmSync(directory, { recursive: true, force: true })`
pub fn remove_all(at: &Path) -> Result<()> {
    match fs::symlink_metadata(at) {
        Err(_) => Ok(()),
        Ok(state) if state.is_dir() => Ok(fs::remove_dir_all(at)?),
        Ok(_) => remove_file(at),
    }
}
pub fn is_symlink(at: &Path) -> bool {
    fs::symlink_metadata(at).is_ok_and(|state| state.is_symlink())
}
/// Writes `<file>.tmp` (mode 0600) and gives it the name of the file, so a stop never leaves half a file.
pub fn write_atomic(file: &Path, data: &[u8], sync: bool) -> Result<()> {
    let mut temp = file.as_os_str().to_owned();
    temp.push(".tmp");
    let temp = PathBuf::from(temp);
    remove_file(&temp)?;
    let write = || -> std::io::Result<()> {
        let mut handle = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&temp)?;
        handle.write_all(data)?;
        if sync {
            handle.sync_all()?;
        }
        fs::rename(&temp, file)
    };
    write().map_err(|error| {
        let _ = fs::remove_file(&temp);
        error.into()
    })
}
/// `path.resolve(...parts)`: an absolute path without `.` and `..`. Links stay as they are.
pub fn resolve(parts: impl IntoIterator<Item = impl AsRef<Path>>) -> PathBuf {
    let mut all = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    parts.into_iter().for_each(|part| all.push(part));
    normal(&all)
}
/// `path.normalize(path)`
pub fn normal(at: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in at.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir if matches!(out.components().next_back(), Some(Component::Normal(_))) => {
                out.pop();
            }
            Component::ParentDir if out.has_root() => {}
            other => out.push(other),
        }
    }
    out
}
