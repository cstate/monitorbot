//! Tasks, waits and stops. The whole program runs on one thread, so nothing changes between two `await`s, as on Node.
use std::{
    cell::{Cell, RefCell},
    future::Future,
    rc::Rc,
    time::Duration,
};

use futures_util::FutureExt;

use crate::error::{Error, Result};

pub async fn sleep(ms: f64) {
    tokio::time::sleep(Duration::from_millis(ms.max(0.0) as u64)).await;
}
/// Starts work that nobody waits for. A mistake in it ends that work only, and it shows in the log.
pub fn spawn(work: impl Future<Output = ()> + 'static) {
    tokio::task::spawn_local(async move {
        if let Err(cause) = std::panic::AssertUnwindSafe(work).catch_unwind().await {
            crate::log_error!("Internal error: {}", reason(&*cause));
        }
    });
}
pub fn reason(cause: &(dyn std::any::Any + Send)) -> String {
    cause.downcast_ref::<String>().cloned().or_else(|| cause.downcast_ref::<&str>().map(ToString::to_string)).unwrap_or_else(|| "unknown".into())
}
/// Lets the other tasks run, as `await new Promise(resolve => setImmediate(resolve))`.
pub async fn yield_now() {
    tokio::task::yield_now().await;
}
/// The result of the work, or an error after `ms`.
pub async fn with_timeout<T>(ms: f64, message: &str, work: impl Future<Output = Result<T>>) -> Result<T> {
    match tokio::time::timeout(Duration::from_millis(ms.max(0.0) as u64), work).await {
        Ok(done) => done,
        Err(_) => Err(Error::named("TimeoutError", message)),
    }
}

/// `AbortController` and `AbortSignal` in one.
#[derive(Clone, Default)]
pub struct Signal(Rc<Inner>);
#[derive(Default)]
struct Inner {
    aborted: Cell<bool>,
    reason: RefCell<Option<Error>>,
    wake: tokio::sync::Notify,
}
impl Signal {
    pub fn new() -> Signal {
        Signal::default()
    }
    pub fn abort(&self) {
        self.0.aborted.set(true);
        self.0.wake.notify_waiters();
    }
    pub fn abort_with(&self, reason: Error) {
        self.0.reason.replace(Some(reason));
        self.abort();
    }
    pub fn aborted(&self) -> bool {
        self.0.aborted.get()
    }
    pub fn error(&self) -> Error {
        self.0.reason.borrow().clone().unwrap_or_else(|| Error::named("AbortError", "This operation was aborted"))
    }
    /// `signal.throwIfAborted()`
    pub fn check(&self) -> Result<()> {
        if self.aborted() { Err(self.error()) } else { Ok(()) }
    }
    /// Waits until somebody aborts.
    pub async fn wait(&self) {
        while !self.aborted() {
            let wake = self.0.wake.notified();
            if self.aborted() {
                return;
            }
            wake.await;
        }
    }
    /// The work, or an error as soon as somebody aborts. The work then stops at its current `await`.
    pub async fn guard<T>(&self, work: impl Future<Output = Result<T>>) -> Result<T> {
        self.check()?;
        tokio::select! {
            biased;
            () = self.wait() => Err(self.error()),
            done = work => done,
        }
    }
}

/// `this.running = true; try { … } finally { this.running = false; }`
#[derive(Default)]
pub struct Flag(Cell<bool>);
pub struct Held<'a>(&'a Cell<bool>);
impl Flag {
    pub fn get(&self) -> bool {
        self.0.get()
    }
    pub fn set(&self, value: bool) {
        self.0.set(value);
    }
    /// On until the answer is dropped.
    pub fn hold(&self) -> Held<'_> {
        self.0.set(true);
        Held(&self.0)
    }
}
impl Drop for Held<'_> {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

/// Runs `work` for every item, at most `limit` at the same time, and keeps the order. The first error stops the rest.
/// A slow item holds up no other one: the next item starts as soon as any ends.
pub async fn map_limit<I, T, F: Future<Output = Result<T>>>(items: impl IntoIterator<Item = I>, limit: usize, work: impl Fn(I) -> F) -> Result<Vec<T>> {
    use futures_util::{StreamExt, TryStreamExt, stream};
    let work = items.into_iter().map(work).enumerate().map(|(at, one)| async move { Ok::<_, Error>((at, one.await?)) });
    let mut rows: Vec<(usize, T)> = stream::iter(work).buffer_unordered(limit.max(1)).try_collect().await?;
    rows.sort_by_key(|row| row.0);
    Ok(rows.into_iter().map(|row| row.1).collect())
}
