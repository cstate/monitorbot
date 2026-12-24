//! A renewable lease in the state directory. It works across containers, where process numbers mean nothing.
//! It is the lease of `proper-lockfile`, which the Node version uses: a folder `process.lock` with a fresh time.
//! So the two versions never run on one state directory together.
use std::{
    cell::Cell,
    fs,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use crate::prelude::*;

const STALE: Duration = Duration::from_secs(10);
const UPDATE: f64 = 2000.0;
pub struct Lock {
    file: PathBuf,
    held: Cell<bool>,
    /// The time that this program gave the folder last. Another time means that another program took the lease.
    ours: Cell<SystemTime>,
}
impl Lock {
    pub fn unlock(&self) {
        if self.held.replace(false) {
            let _ = fs::remove_dir(&self.file);
        }
    }
}
impl Drop for Lock {
    fn drop(&mut self) {
        self.unlock();
    }
}
fn changed(file: &Path) -> std::io::Result<SystemTime> {
    fs::metadata(file)?.modified()
}
fn touch(file: &Path) -> std::io::Result<SystemTime> {
    let now = SystemTime::now();
    fs::File::open(file)?.set_times(fs::FileTimes::new().set_accessed(now).set_modified(now))?;
    changed(file)
}
/// Takes the lease and renews it every 2 seconds, until `unlock` or until the lock is dropped.
pub fn lock_state(directory: &Path) -> Result<Rc<Lock>> {
    let file = directory.join("process.lock");
    if is_symlink(&file) {
        throw!("State lock must not be a symlink.");
    }
    for attempt in 0.. {
        match fs::create_dir(&file) {
            Ok(()) => break,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let fresh = changed(&file).is_ok_and(|changed| changed.elapsed().map_or(true, |age| age < STALE));
                if fresh || attempt > 0 {
                    throw!("Another MonitorBot process owns this state directory. A crashed lease expires after 10 seconds.");
                }
                match fs::remove_dir(&file) {
                    Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
                    _ => {}
                }
            }
            Err(error) => return Err(error.into()),
        }
    }
    let ours = Cell::new(touch(&file)?);
    let lock = Rc::new(Lock { file, held: Cell::new(true), ours });
    let weak = Rc::downgrade(&lock);
    spawn(async move {
        loop {
            js::sleep(UPDATE).await;
            let Some(lock) = weak.upgrade().filter(|lock| lock.held.get()) else { return };
            // After a long sleep of the computer another program can hold the lease. Two programs must never write one state.
            let lost = match changed(&lock.file) {
                Ok(time) => time != lock.ours.get(),
                Err(error) => error.kind() == std::io::ErrorKind::NotFound,
            };
            if lost {
                log_error!("Another program took the state directory, so MonitorBot stops.");
                std::process::exit(1);
            }
            if let Ok(time) = touch(&lock.file) {
                lock.ours.set(time);
            }
        }
    });
    Ok(lock)
}
