//! Tokens and AI keys are encrypted at rest. The key is `MONITORBOT_SECURITY_KEY`, or a random
//! 32-byte file (`security.key`, mode 0600) that MonitorBot makes in the security directory.
//! The notification channels keep their own file, `connectors.key`, in the state directory.
use std::{fs, io::Write, os::unix::fs::OpenOptionsExt, path::Path};

use ring::aead;

use crate::prelude::*;

#[derive(Clone)]
pub struct Key(pub(super) Vec<u8>);

pub fn load_key(directory: &Path, env: &Env, name: &str) -> Result<Key> {
    if let Some(text) = env("MONITORBOT_SECURITY_KEY").filter(|text| !text.is_empty()) {
        if text::len(&text) < 32 {
            throw!("MONITORBOT_SECURITY_KEY needs at least 32 characters.");
        }
        return Ok(Key(crypto::sha256(text)));
    }
    let file = directory.join(name);
    if is_symlink(&file) {
        throw!("{name} must not be a symlink.");
    }
    if file.exists() {
        return Ok(Key(crypto::from_base64(fs::read_to_string(&file)?.trim())));
    }
    let key = crypto::random(32);
    fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&file)?.write_all((crypto::base64(&key) + "\n").as_bytes())?;
    Ok(Key(key))
}
fn cipher(key: &Key) -> Result<aead::LessSafeKey> {
    aead::UnboundKey::new(&aead::AES_256_GCM, &key.0).map(aead::LessSafeKey::new).map_err(|_| Error::named("RangeError", "Invalid key length"))
}
/// `v1:<iv>:<tag>:<text>` in base64, as AES-256-GCM.
pub fn seal(key: &Key, text: &str) -> Result<String> {
    let iv = crypto::random(12);
    let mut body = text.as_bytes().to_vec();
    let nonce = aead::Nonce::try_assume_unique_for_key(&iv).map_err(|_| Error::new("Invalid nonce."))?;
    let tag = cipher(key)?.seal_in_place_separate_tag(nonce, aead::Aad::empty(), &mut body).map_err(|_| Error::new("The text was not encrypted."))?;
    Ok(["v1".into(), crypto::base64(&iv), crypto::base64(tag.as_ref()), crypto::base64(&body)].join(":"))
}
pub fn open(key: &Key, sealed: &str) -> Result<String> {
    let parts: Vec<&str> = sealed.split(':').collect();
    if parts[0] != "v1" {
        throw!("Unknown secret format.");
    }
    let part = |at: usize| crypto::from_base64(parts.get(at).unwrap_or(&""));
    let wrong = || Error::new("Unsupported state or unable to authenticate data");
    let nonce = aead::Nonce::try_assume_unique_for_key(&part(1)).map_err(|_| wrong())?;
    let mut body = [part(3), part(2)].concat();
    let text = cipher(key)?.open_in_place(nonce, aead::Aad::empty(), &mut body).map_err(|_| wrong())?;
    Ok(String::from_utf8_lossy(text).into())
}
pub fn hint(value: &str) -> String {
    format!("…{}", text::slice(value, -4, None))
}
