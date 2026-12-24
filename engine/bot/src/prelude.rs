//! What every module uses.
pub use std::{cell::Cell, cell::RefCell, future::Future, rc::Rc};

pub use futures_util::{FutureExt, future::LocalBoxFuture};

pub use crate::{
    arr, crypto,
    env::{self, Env},
    error::{Error, Result},
    fetch::{Fetch, Headers, Init, Redirect, Response, fetch},
    files::{self, is_symlink, make_private_directory, remove_all, remove_file, write_atomic},
    js::{self, Flag, Found, Re, Signal, V, date, iso, now_iso, rt::map_limit, spawn, text, v},
    log_error, log_info, log_warn, need, obj, re, throw,
};

/// `notify(event, subject, memberIds)`: tells people outside of this program. It never waits and never fails.
pub type Notify = Rc<dyn Fn(&str, &V, &V)>;
/// Work that runs when the value goes away, as `finally`.
pub struct OnDrop<F: FnMut()>(pub F);
impl<F: FnMut()> Drop for OnDrop<F> {
    fn drop(&mut self) {
        (self.0)();
    }
}
