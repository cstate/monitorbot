//! Hashes, signatures, random values and the two notations for bytes.
use data_encoding::{BASE64, BASE64URL_NOPAD, HEXLOWER};
use ring::{digest, hmac, rand::SecureRandom};

pub fn sha256(data: impl AsRef<[u8]>) -> Vec<u8> {
    digest::digest(&digest::SHA256, data.as_ref()).as_ref().to_vec()
}
/// `createHash('sha256').update(data).digest('hex')`
pub fn sha256_hex(data: impl AsRef<[u8]>) -> String {
    HEXLOWER.encode(&sha256(data))
}
pub fn sha1_hex(data: impl AsRef<[u8]>) -> String {
    HEXLOWER.encode(digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, data.as_ref()).as_ref())
}
pub fn hmac_sha256(key: impl AsRef<[u8]>, parts: &[&[u8]]) -> Vec<u8> {
    let mut context = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, key.as_ref()));
    parts.iter().for_each(|part| context.update(part));
    context.sign().as_ref().to_vec()
}
/// `createHmac('sha256', key).update(…).digest('hex')`
pub fn hmac_sha256_hex(key: impl AsRef<[u8]>, parts: &[&[u8]]) -> String {
    HEXLOWER.encode(&hmac_sha256(key, parts))
}
/// `randomBytes(count)`
pub fn random(count: usize) -> Vec<u8> {
    let mut out = vec![0; count];
    ring::rand::SystemRandom::new().fill(&mut out).expect("the system gives random numbers");
    out
}
pub fn random_hex(count: usize) -> String {
    HEXLOWER.encode(&random(count))
}
pub fn random_base64url(count: usize) -> String {
    base64url(random(count))
}
/// `randomUUID()`
pub fn uuid() -> String {
    let mut bytes = random(16);
    bytes[6] = bytes[6] & 0x0f | 0x40;
    bytes[8] = bytes[8] & 0x3f | 0x80;
    let hex = HEXLOWER.encode(&bytes);
    format!("{}-{}-{}-{}-{}", &hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..])
}
pub fn hex(data: impl AsRef<[u8]>) -> String {
    HEXLOWER.encode(data.as_ref())
}
/// `Buffer.from(data).toString('base64')`
pub fn base64(data: impl AsRef<[u8]>) -> String {
    BASE64.encode(data.as_ref())
}
/// `Buffer.from(data).toString('base64url')`
pub fn base64url(data: impl AsRef<[u8]>) -> String {
    BASE64URL_NOPAD.encode(data.as_ref())
}
/// `Buffer.from(text, 'base64')` and `'base64url'`: both alphabets, and it steps over everything else.
pub fn from_base64(text: &str) -> Vec<u8> {
    let (mut out, mut bits, mut held) = (Vec::with_capacity(text.len() * 3 / 4), 0u32, 0);
    for byte in text.bytes() {
        let six = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            _ => continue,
        };
        bits = bits << 6 | u32::from(six);
        held += 6;
        if held >= 8 {
            held -= 8;
            out.push((bits >> held) as u8);
        }
    }
    out
}
/// `timingSafeEqual(sha256(a), sha256(b))`: the time does not tell where two texts differ.
pub fn same(a: impl AsRef<[u8]>, b: impl AsRef<[u8]>) -> bool {
    sha256(a).iter().zip(sha256(b)).fold(0, |all, (a, b)| all | (a ^ b)) == 0
}
