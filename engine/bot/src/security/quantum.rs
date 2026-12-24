//! Does a server offer a key exchange that a quantum computer cannot open later? Two small probes on a plain socket.
//! They need no TLS or SSH library, so the answer does not depend on what this program supports.
use std::time::Duration;

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

use crate::prelude::*;

fn u16s(value: u16) -> Vec<u8> {
    value.to_be_bytes().to_vec()
}
/// The bytes with their length in front, in `size` bytes.
fn vec(bytes: &[u8], size: usize) -> Vec<u8> {
    [&(bytes.len() as u32).to_be_bytes()[4 - size..], bytes].concat()
}
fn extension(kind: u16, bytes: &[u8]) -> Vec<u8> {
    [u16s(kind), vec(bytes, 2)].concat()
}
fn list(values: &[u16]) -> Vec<u8> {
    vec(&values.iter().flat_map(|value| value.to_be_bytes()).collect::<Vec<_>>(), 2)
}
const X25519MLKEM768: u16 = 0x11ec;
/// The fixed random value of a HelloRetryRequest (RFC 8446, 4.1.3).
const RETRY: &str = "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c";

/// A TLS 1.3 hello that offers one group only and sends no key for it. A server that knows the group asks for the key.
fn hello(host: &str) -> Vec<u8> {
    let name = extension(0, &vec(&[vec![0], vec(host.as_bytes(), 2)].concat(), 2));
    let extensions = [name, extension(10, &list(&[X25519MLKEM768])), extension(13, &list(&[0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0806])), extension(43, &vec(&u16s(0x0304), 1)), extension(51, &vec(&[], 2))].concat();
    let body = [u16s(0x0303), crypto::random(32), vec(&crypto::random(32), 1), list(&[0x1301, 0x1302, 0x1303]), vec![1, 0], vec(&extensions, 2)].concat();
    [vec![22, 3, 1], vec(&[vec![1], vec(&body, 3)].concat(), 2)].concat()
}
/// What `read` says about the bytes so far.
enum Read {
    More,
    Answer(V),
    /// Say this once, and look again.
    Say(&'static [u8]),
}
async fn talk(ip: &str, port: u16, first: &[u8], mut read: impl FnMut(&[u8]) -> Read) -> V {
    let work = async {
        let mut socket = TcpStream::connect((ip, port)).await.ok()?;
        socket.write_all(first).await.ok()?;
        let (mut bytes, mut chunk) = (Vec::new(), vec![0; 65536]);
        loop {
            let count = socket.read(&mut chunk).await.ok().filter(|count| *count > 0)?;
            bytes.extend_from_slice(&chunk[..count]);
            if bytes.len() > 65536 {
                return None;
            }
            loop {
                match read(&bytes) {
                    Read::More => break,
                    Read::Answer(value) => return Some(value),
                    Read::Say(words) => socket.write_all(words).await.ok()?,
                }
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(6), work).await.ok().flatten().unwrap_or(V::Null)
}
/// true, false, or null when the server gave no clear answer.
pub async fn tls_quantum(ip: &str, host: &str, port: u16) -> V {
    talk(ip, port, &hello(host), |bytes| {
        if bytes.len() < 7 {
            return Read::More;
        }
        // 40 handshake failure and 47 illegal parameter: no common group. 70 protocol version: no TLS 1.3 at all.
        if bytes[0] == 21 {
            return Read::Answer(if [40, 47, 70, 71].contains(&bytes[6]) { v(false) } else { V::Null });
        }
        if bytes[0] != 22 || bytes[5] != 2 {
            return Read::Answer(V::Null);
        }
        match bytes.get(11..43) {
            None => Read::More,
            Some(random) => Read::Answer(if crypto::hex(random) == RETRY { v(true) } else { V::Null }),
        }
    })
    .await
}
/// The list of key exchanges that an SSH server sends before any sign-in, or null.
pub async fn ssh_exchanges(ip: &str, port: u16) -> V {
    let mut greeted = false;
    talk(ip, port, &[], |bytes| {
        let Some(line) = bytes.iter().position(|byte| *byte == b'\n') else { return Read::More };
        if !bytes.starts_with(b"SSH-") {
            return Read::Answer(V::Null);
        }
        if !greeted {
            greeted = true;
            return Read::Say(b"SSH-2.0-cState\r\n");
        }
        let packet = &bytes[line + 1..];
        let Some(head) = packet.get(..26) else { return Read::More };
        if head[5] != 20 {
            return Read::Answer(V::Null);
        }
        let size = u32::from_be_bytes([head[22], head[23], head[24], head[25]]) as usize;
        if size > 8192 {
            return Read::Answer(V::Null);
        }
        match packet.get(26..26 + size) {
            None => Read::More,
            Some(names) => Read::Answer(names.iter().map(|byte| char::from(*byte)).collect::<String>().into()),
        }
    })
    .await
}
pub fn quantum_ssh(exchanges: &V) -> V {
    v(re!("mlkem|sntrup").test(exchanges.text_or_empty()))
}
