//! The shared core of cState: device keys, direct connections and merging.
//! With the `engine` feature it also runs monitors. The apps link it without that feature.

pub mod ffi;
pub mod live;
pub mod merge;
pub mod net;
pub mod time;

#[cfg(feature = "engine")]
pub mod engine;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// A random token for URLs, files and invitations. `bytes` of entropy, in lower-case base32.
pub fn random_token(bytes: usize) -> String {
    let mut raw = vec![0u8; bytes];
    getrandom::fill(&mut raw).expect("the system has no random numbers");
    data_encoding::BASE32_NOPAD.encode(&raw).to_lowercase()
}

/// Compares two secrets without telling how much of them is equal.
pub fn same_secret(a: &str, b: &str) -> bool {
    use sha2::{Digest, Sha256};
    let (a, b) = (Sha256::digest(a.as_bytes()), Sha256::digest(b.as_bytes()));
    a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
