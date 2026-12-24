//! Errors with the fields that the Node code gives them: a status for the API, a code, and the name of the class.
use std::{fmt, io};

use crate::js::V;

pub type Result<T> = std::result::Result<T, Error>;

/// `status` 0 is an error without a status. The API answers such an error with 500 and a general text, so nothing private gets out.
#[derive(Clone)]
pub struct Error {
    pub status: u16,
    pub message: String,
    pub code: Option<String>,
    /// The class on Node: `Error`, `ApiError`, `SecurityError`, `BudgetError`, `ChatDeliveryError`…
    pub name: &'static str,
    /// Other fields that the code puts on an error, such as `checkResult` and `retryAfter`. Undefined when there are none.
    pub data: V,
}
impl Error {
    /// `new Error(message)`
    pub fn new(message: impl Into<String>) -> Error {
        Error::named("Error", message)
    }
    pub fn named(name: &'static str, message: impl Into<String>) -> Error {
        Error { status: 0, message: message.into(), code: None, name, data: V::Undefined }
    }
    /// `new ApiError(status, message)`
    pub fn api(status: u16, message: impl Into<String>) -> Error {
        Error { status, ..Error::named("ApiError", message) }
    }
    pub fn status(mut self, status: u16) -> Error {
        self.status = status;
        self
    }
    pub fn code(mut self, code: impl Into<String>) -> Error {
        self.code = Some(code.into());
        self
    }
    /// `error[key] = value`
    pub fn with(mut self, key: &str, value: impl Into<V>) -> Error {
        if !self.data.is_obj() {
            self.data = V::obj();
        }
        self.data.set(key, value);
        self
    }
    /// `error[key]`
    pub fn get(&self, key: &str) -> V {
        self.data.get(key)
    }
    /// `error instanceof Name`
    pub fn is(&self, name: &str) -> bool {
        self.name == name
    }
    /// `error.code === code`
    pub fn has_code(&self, code: &str) -> bool {
        self.code.as_deref() == Some(code)
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}
impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.name, self.message)
    }
}
impl std::error::Error for Error {}
impl From<io::Error> for Error {
    fn from(error: io::Error) -> Error {
        use io::ErrorKind as Kind;
        let (code, text) = match error.kind() {
            Kind::PermissionDenied if error.raw_os_error() == Some(1) => ("EPERM", "operation not permitted"),
            Kind::NotFound => ("ENOENT", "no such file or directory"),
            Kind::AlreadyExists => ("EEXIST", "file already exists"),
            Kind::PermissionDenied => ("EACCES", "permission denied"),
            Kind::ConnectionRefused => ("ECONNREFUSED", "connection refused"),
            Kind::ConnectionReset => ("ECONNRESET", "connection reset"),
            Kind::TimedOut => ("ETIMEDOUT", "timed out"),
            Kind::StorageFull => ("ENOSPC", "no space left on device"),
            Kind::NotADirectory => ("ENOTDIR", "not a directory"),
            Kind::IsADirectory => ("EISDIR", "illegal operation on a directory"),
            Kind::DirectoryNotEmpty => ("ENOTEMPTY", "directory not empty"),
            _ => return Error::new(error.to_string()).code("EIO"),
        };
        Error::new(format!("{code}: {text}")).code(code)
    }
}

/// `requireValue(condition, message, status = 400, code)` and `need(…)`. The message is made only when it is needed.
#[macro_export]
macro_rules! need {
    ($yes:expr, $message:expr $(,)?) => { $crate::need!($yes, $message, 400) };
    ($yes:expr, $message:expr, $status:expr $(,)?) => { if !($yes) { return Err($crate::error::Error::api($status, $message)); } };
    ($yes:expr, $message:expr, $status:expr, $code:expr $(,)?) => { if !($yes) { return Err($crate::error::Error::api($status, $message).code($code)); } };
}
/// `throw new Error(message)`
#[macro_export]
macro_rules! throw {
    ($($message:tt)+) => { return Err($crate::error::Error::new(format!($($message)+))) };
}
