//! MonitorBot in Rust. The folders and files have the names of the Node version in the folder above, and each file does the
//! work of its namesake: a change there belongs here too. Both read and write the same settings, state files and API.
#![recursion_limit = "512"]
#![allow(clippy::too_many_arguments, clippy::type_complexity)]

pub mod crypto;
pub mod env;
#[macro_use]
pub mod error;
pub mod fetch;
pub mod files;
#[macro_use]
pub mod js;
pub mod prelude;

pub mod api;
pub mod cli;
pub mod client;
pub mod config;
pub mod desk;
pub mod imports;
pub mod index;
pub mod integrations;
pub mod mcp_tools;
pub mod migrations;
pub mod monitoring;
pub mod monitors;
pub mod response;
pub mod security;
pub mod setup;
pub mod utils;
pub mod workers;

/// `console.log`
#[macro_export]
macro_rules! log_info { ($($text:tt)*) => { $crate::write_log(false, &format!($($text)*)) }; }
/// `console.warn`
#[macro_export]
macro_rules! log_warn { ($($text:tt)*) => { $crate::write_log(true, &format!($($text)*)) }; }
/// `console.error`
#[macro_export]
macro_rules! log_error { ($($text:tt)*) => { $crate::write_log(true, &format!($($text)*)) }; }
/// One line for the log. A log that nobody reads any more must not stop the program, as `println!` would.
pub fn write_log(error: bool, text: &str) {
    use std::io::Write;
    let _ = if error { writeln!(std::io::stderr(), "{text}") } else { writeln!(std::io::stdout(), "{text}") };
}

/// Runs the work of a program on this thread until it is done.
pub fn block_on<T>(work: impl std::future::Future<Output = T>) -> std::io::Result<T> {
    fetch::install_crypto();
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    Ok(tokio::task::LocalSet::new().block_on(&runtime, work))
}
