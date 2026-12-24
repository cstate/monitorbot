//! TLS for the checks. The certificate is judged in the order and with the words of OpenSSL, because the reason of a failed check is
//! stored and shown. The handshake itself is the work of rustls.
// The engine uses ring as well: it needs no C++ and no CMake on any of our targets.
#![allow(deprecated)]

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, Mutex, OnceLock},
};

use rustls::{
    ClientConfig, DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, ring::default_provider},
    pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
};
use tokio::io::{AsyncRead, AsyncWrite};
use x509_parser::{prelude::{FromDer, GeneralName, ParsedExtension, X509Certificate, X509Name, X509Version}, public_key::PublicKey};

use super::probe::{errno_name, ip_of};
use crate::prelude::*;

pub(crate) trait Wire: AsyncRead + AsyncWrite + Unpin {}
impl<T: AsyncRead + AsyncWrite + Unpin> Wire for T {}

type Verdict = std::result::Result<(), &'static str>;
const EXPIRED: &str = "certificate has expired";
const EARLY: &str = "certificate is not yet valid";
const BAD_SIGNATURE: &str = "certificate signature failure";
const WEAK_KEY: &str = "EE certificate key too weak";
const SELF_SIGNED: &str = "self-signed certificate";
const FIRST: &str = "unable to verify the first certificate";

// ---------- certificates ----------
/// The next part of a DER text: its tag, its content, the whole part, and the rest.
fn part(data: &[u8]) -> Option<(u8, &[u8], &[u8], &[u8])> {
    let (&tag, &first) = (data.first()?, data.get(1)?);
    let (size, start) = if first < 128 {
        (usize::from(first), 2)
    } else {
        let count = usize::from(first & 127);
        if count == 0 || count > 4 {
            return None;
        }
        (data.get(2..2 + count)?.iter().fold(0, |size, byte| size << 8 | usize::from(*byte)), 2 + count)
    };
    Some((tag, data.get(start..start + size)?, &data[..start + size], &data[start + size..]))
}
#[derive(Default)]
struct Authority {
    key: Option<Vec<u8>>,
    serial: Option<Vec<u8>>,
    issuer: Option<Vec<u8>>,
}
/// What the rules need of a certificate.
#[derive(Default)]
struct Cert {
    der: Vec<u8>,
    subject: Vec<u8>,
    issuer: Vec<u8>,
    serial: Vec<u8>,
    key_id: Option<Vec<u8>>,
    authority: Option<Authority>,
    signed: Vec<u8>,
    algorithm: Vec<u8>,
    signature: Vec<u8>,
    key_algorithm: Vec<u8>,
    key: Vec<u8>,
    /// The kind of the key, and the kind of key that the signature needs.
    kinds: (u8, u8),
    weak_key: bool,
    weak_digest: bool,
    from: i64,
    to: i64,
    first_version: bool,
    usage: Option<u16>,
    /// The extended usage names a server.
    server: Option<bool>,
    netscape: Option<u8>,
    basic: Option<(bool, Option<u32>)>,
    unknown_critical: bool,
    proxy: bool,
}
/// The text of a string in a certificate.
fn words(tag: u32, data: &[u8]) -> Option<String> {
    Some(match tag {
        12 => String::from_utf8_lossy(data).into(),
        18 | 19 | 20 | 22 | 26 => data.iter().map(|byte| char::from(*byte)).collect(),
        30 => String::from_utf16_lossy(&data.chunks_exact(2).map(|pair| u16::from_be_bytes([pair[0], pair[1]])).collect::<Vec<_>>()),
        28 => data.chunks_exact(4).filter_map(|four| char::from_u32(u32::from_be_bytes([four[0], four[1], four[2], four[3]]))).collect(),
        _ => return None,
    })
}
/// A name in the form in which two names are compared: lower case, and one space between words.
fn canonical(name: &X509Name) -> Vec<u8> {
    let mut form = Vec::new();
    let mut add = |bytes: &[u8]| {
        form.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        form.extend_from_slice(bytes);
    };
    for set in name.iter_rdn() {
        add(b"");
        for entry in set.iter() {
            add(entry.attr_type().as_bytes());
            match words(entry.attr_value().tag().0, entry.attr_value().data) {
                Some(text) => add(text.split_ascii_whitespace().collect::<Vec<_>>().join(" ").to_ascii_lowercase().as_bytes()),
                None => add(entry.attr_value().data),
            }
        }
    }
    form
}
/// RSA 1, elliptic curves 2, Ed25519 3, Ed448 4, DSA 5.
fn kind(id: &str) -> u8 {
    match id {
        "1.3.101.112" => 3,
        "1.3.101.113" => 4,
        _ if id.starts_with("1.2.840.113549.1.1.") => 1,
        _ if id.starts_with("1.2.840.10045.") => 2,
        _ if id.starts_with("1.2.840.10040.") || id.starts_with("2.16.840.1.101.3.4.3.") => 5,
        _ => 0,
    }
}
/// The strength of an RSA key in bits, as NIST counts it. OpenSSL asks for 112.
fn rsa_strength(bits: f64) -> f64 {
    let size = bits * std::f64::consts::LN_2;
    let strength = (1.923 * size.cbrt() * size.ln().powi(2).cbrt() - 4.69) / std::f64::consts::LN_2;
    ((strength + 4.0) / 8.0).floor() * 8.0
}
impl Cert {
    fn read(der: &[u8]) -> Option<Cert> {
        let (_, content, ..) = part(der)?;
        let (_, _, signed, rest) = part(content)?;
        let (_, algorithm, _, rest) = part(rest)?;
        let (_, x) = X509Certificate::from_der(der).ok()?;
        let key = part(part(x.public_key().raw)?.1)?.1;
        let id = x.signature_algorithm.algorithm.to_id_string();
        let public = x.public_key().parsed();
        let mut cert = Cert {
            der: der.into(),
            subject: canonical(x.subject()),
            issuer: canonical(x.issuer()),
            serial: x.raw_serial().into(),
            signed: signed.into(),
            algorithm: algorithm.into(),
            signature: part(rest)?.1.get(1..)?.into(),
            key_algorithm: key.into(),
            key: x.public_key().subject_public_key.data.to_vec(),
            kinds: (kind(&x.public_key().algorithm.algorithm.to_id_string()), kind(&id)),
            weak_key: match &public {
                Ok(PublicKey::RSA(key)) => rsa_strength(key.key_size() as f64) < 112.0,
                Ok(PublicKey::EC(key)) => key.key_size() < 224,
                _ => false,
            },
            // MD2, MD5 and SHA-1. The PSS form without parameters means SHA-1 too.
            weak_digest: matches!(id.as_str(), "1.2.840.113549.1.1.2" | "1.2.840.113549.1.1.4" | "1.2.840.113549.1.1.5" | "1.2.840.10045.4.1" | "1.2.840.10040.4.3")
                || id == "1.2.840.113549.1.1.10" && !algorithm.windows(9).any(|bytes| bytes.starts_with(&[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2])),
            from: x.validity().not_before.timestamp(),
            to: x.validity().not_after.timestamp(),
            first_version: x.version() == X509Version::V1,
            ..Cert::default()
        };
        for extension in x.extensions() {
            let known = match extension.parsed_extension() {
                ParsedExtension::SubjectKeyIdentifier(key) => {
                    cert.key_id = Some(key.0.into());
                    false
                }
                ParsedExtension::AuthorityKeyIdentifier(from) => {
                    let name = from.authority_cert_issuer.iter().flatten().find_map(|name| if let GeneralName::DirectoryName(name) = name { Some(canonical(name)) } else { None });
                    cert.authority = Some(Authority { key: from.key_identifier.as_ref().map(|key| key.0.into()), serial: from.authority_cert_serial.map(Into::into), issuer: name });
                    false
                }
                ParsedExtension::KeyUsage(usage) => {
                    cert.usage = Some(usage.flags);
                    true
                }
                ParsedExtension::ExtendedKeyUsage(usage) => {
                    // The two others are the old names of Microsoft and Netscape for a server.
                    cert.server = Some(usage.server_auth || usage.other.iter().any(|id| matches!(id.to_id_string().as_str(), "1.3.6.1.4.1.311.10.3.3" | "2.16.840.1.113730.4.1")));
                    true
                }
                ParsedExtension::NSCertType(kind) => {
                    cert.netscape = Some(u8::from(kind.ssl_server()) | u8::from(kind.ssl_ca()) << 1 | u8::from(kind.ssl_ca() || kind.smime_ca() || kind.object_signing_ca()) << 2);
                    true
                }
                ParsedExtension::BasicConstraints(basic) => {
                    cert.basic = Some((basic.ca, basic.path_len_constraint));
                    true
                }
                ParsedExtension::SubjectAlternativeName(_) | ParsedExtension::NameConstraints(_) | ParsedExtension::CertificatePolicies(_) | ParsedExtension::PolicyMappings(_)
                | ParsedExtension::PolicyConstraints(_) | ParsedExtension::InhibitAnyPolicy(_) | ParsedExtension::CRLDistributionPoints(_) => true,
                _ => match extension.oid.to_id_string().as_str() {
                    "1.3.6.1.5.5.7.1.14" => {
                        cert.proxy = true;
                        true
                    }
                    id => matches!(id, "1.3.6.1.5.5.7.1.7" | "1.3.6.1.5.5.7.1.8"),
                },
            };
            cert.unknown_critical |= extension.critical && !known;
        }
        Some(cert)
    }
    fn self_issued(&self) -> bool {
        self.subject == self.issuer
    }
    fn self_signed(&self) -> bool {
        self.self_issued() && self.issued(self)
    }
    /// The names, the key identifiers and the kind of the key fit. The signature is checked later.
    fn issued(&self, other: &Cert) -> bool {
        self.subject == other.issuer
            && self.kinds.0 == other.kinds.1
            && other.authority.as_ref().is_none_or(|from| {
                let differs = |wanted: &Option<Vec<u8>>, own: Option<&Vec<u8>>| wanted.as_ref().zip(own).is_some_and(|(wanted, own)| wanted != own);
                !differs(&from.key, self.key_id.as_ref()) && !differs(&from.serial, Some(&self.serial)) && !differs(&from.issuer, Some(&self.issuer))
            })
    }
    /// 0 is no authority, 1 is one, and the higher numbers are the ways in which old certificates say it.
    fn authority_kind(&self) -> u8 {
        const SIGNS: u16 = 1 << 5;
        if self.usage.is_some_and(|usage| usage & SIGNS == 0) {
            return 0;
        }
        match self.basic {
            Some((ca, _)) => u8::from(ca),
            None if self.first_version && self.self_signed() => 3,
            None if self.usage.is_some() => 4,
            None => if self.netscape.is_some_and(|kind| kind & 4 != 0) { 5 } else { 0 },
        }
    }
    fn fits_server(&self, authority: bool) -> bool {
        // A server signs, or it takes or agrees on a key.
        const SERVES: u16 = 1 | 1 << 2 | 1 << 4;
        if self.server == Some(false) {
            return false;
        }
        if authority {
            let kind = self.authority_kind();
            return kind != 0 && (kind != 5 || self.netscape.is_some_and(|kind| kind & 2 != 0));
        }
        self.netscape.is_none_or(|kind| kind & 1 != 0) && self.usage.is_none_or(|usage| usage & SERVES != 0)
    }
    fn time(&self, now: i64) -> Verdict {
        if self.from > now { Err(EARLY) } else if self.to <= now { Err(EXPIRED) } else { Ok(()) }
    }
    fn signature_of(&self, issuer: &Cert) -> Option<bool> {
        let list = default_provider().signature_verification_algorithms.all;
        let mut fits = list.iter().filter(|way| way.signature_alg_id().as_ref() == self.algorithm && way.public_key_alg_id().as_ref() == issuer.key_algorithm).peekable();
        fits.peek()?;
        Some(fits.any(|way| way.verify_signature(&issuer.key, &self.signed, &self.signature).is_ok()))
    }
}

// ---------- the authorities of this computer ----------
/// The certificates that this computer trusts, by their name.
type Store = HashMap<Vec<u8>, Vec<Arc<Cert>>>;

fn store() -> &'static Store {
    static STORE: OnceLock<Store> = OnceLock::new();
    STORE.get_or_init(|| {
        const BUNDLES: [&str; 5] = ["/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", "/etc/ssl/ca-bundle.pem", "/etc/ssl/cert.pem"];
        let own = env::get("SSL_CERT_FILE").filter(|path| !path.is_empty());
        let bundle = own.into_iter().chain(BUNDLES.map(String::from)).find_map(|path| std::fs::read(path).ok());
        let extra = env::get("NODE_EXTRA_CA_CERTS").filter(|path| !path.is_empty()).and_then(|path| std::fs::read(path).ok());
        let mut store = Store::new();
        for pem in bundle.iter().chain(&extra) {
            for der in CertificateDer::pem_slice_iter(pem).filter_map(std::result::Result::ok) {
                if let Some(cert) = Cert::read(&der) {
                    store.entry(cert.subject.clone()).or_default().push(Arc::new(cert));
                }
            }
        }
        store
    })
}
/// The issuer among the candidates: the first one that is valid now, else the one that ends last.
fn best<'a>(candidates: impl Iterator<Item = &'a Arc<Cert>>, cert: &Cert, now: i64) -> Option<Arc<Cert>> {
    let mut late: Option<&Arc<Cert>> = None;
    for candidate in candidates.filter(|candidate| candidate.issued(cert)) {
        if candidate.time(now).is_ok() {
            return Some(candidate.clone());
        }
        if late.is_none_or(|late| candidate.to > late.to) {
            late = Some(candidate);
        }
    }
    late.cloned()
}

// ---------- the verdict ----------
/// Judges a chain, first certificate first. Each problem replaces the one before it, as Node shows only the last one.
fn judge(peer: &[Vec<u8>], store: &Store, now: i64) -> Verdict {
    const UNREADABLE: &str = "unspecified certificate verification error";
    let mut rest = peer.iter().map(|der| Cert::read(der).map(Arc::new)).collect::<Option<Vec<_>>>().ok_or(UNREADABLE)?;
    let mut chain = vec![rest.first().ok_or(UNREADABLE)?.clone()];
    let mut verdict: Verdict = if chain[0].weak_key { Err(WEAK_KEY) } else { Ok(()) };

    // The chain: an authority of this computer when one fits, else the next certificate that the server sent.
    let (mut sent, mut from_peer, mut trusted) = (1, true, false);
    while chain.len() < 102 {
        let last = chain[chain.len() - 1].clone();
        if let Some(issuer) = store.get(&last.issuer).and_then(|list| best(list.iter(), &last, now)) {
            let root = issuer.self_signed();
            let copy = last.self_signed();
            if !copy || issuer.der == last.der {
                if copy {
                    chain.pop();
                    sent -= 1;
                }
                chain.push(issuer);
                if root {
                    trusted = true;
                    break;
                }
                from_peer = false;
                continue;
            }
        }
        if !from_peer {
            break;
        }
        let unused = |candidate: &&Arc<Cert>| last.self_issued() && chain.len() == 1 || !chain.iter().any(|used| used.der == candidate.der);
        let next = if last.self_signed() { None } else { best(rest.iter().filter(unused), &last, now) };
        let Some(next) = next else { break };
        rest.retain(|other| !Arc::ptr_eq(other, &next));
        chain.push(next);
        sent += 1;
    }
    let top = &chain[chain.len() - 1];
    if !trusted && verdict.is_ok() {
        verdict = Err(match (top.self_signed(), chain.len()) {
            (true, 1) => SELF_SIGNED,
            (true, _) => "self-signed certificate in certificate chain",
            (false, count) if count > sent => "unable to get issuer certificate",
            _ => "unable to get local issuer certificate",
        });
    }

    // Extensions and the length of the chain.
    let mut path = 0;
    for (at, cert) in chain.iter().enumerate() {
        if cert.unknown_critical {
            verdict = Err("unhandled critical extension");
        }
        if cert.proxy {
            verdict = Err("proxy certificates not allowed, please set the appropriate flag");
        }
        let kind = cert.authority_kind();
        if at > 0 && (kind == 0 || at + 1 < chain.len() && kind != 1) {
            verdict = Err("invalid CA certificate");
        }
        if !cert.fits_server(at > 0) {
            verdict = Err("unsuitable certificate purpose");
        }
        if at > 1 && cert.basic.and_then(|(_, limit)| limit).is_some_and(|limit| path > limit) {
            verdict = Err("path length constraint exceeded");
        }
        if at > 0 && !cert.self_issued() {
            path += 1;
        }
    }
    // Keys and digests. The signature of the last certificate does not count.
    for (at, cert) in chain.iter().enumerate() {
        if at > 0 && cert.weak_key {
            verdict = Err("CA certificate key too weak");
        }
        if at + 1 < chain.len() && cert.weak_digest {
            verdict = Err("CA signature digest algorithm too weak");
        }
    }
    // Signatures and times, from the last certificate to the first one. A last certificate that has no issuer is only a key for the one below.
    let mut top_time = top.self_signed();
    if !top_time && chain.len() == 1 {
        verdict = Err(FIRST);
        top_time = true;
    }
    for at in (0..chain.len()).rev() {
        if at + 1 == chain.len() {
            if top_time {
                top.time(now).unwrap_or_else(|problem| verdict = Err(problem));
            }
            continue;
        }
        let (cert, issuer) = (&chain[at], &chain[at + 1]);
        if issuer.usage.is_some_and(|usage| usage & 1 << 5 == 0) {
            verdict = Err("key usage does not include certificate signing");
        }
        // A signature that this program cannot check never passes. When the chain is refused already, the first reason stays.
        match cert.signature_of(issuer) {
            Some(true) => {}
            None if verdict.is_err() => {}
            Some(false) if issuer.weak_key => {}
            _ => verdict = Err(BAD_SIGNATURE),
        }
        cert.time(now).unwrap_or_else(|problem| verdict = Err(problem));
    }
    // The names that an authority may sign.
    for at in (0..chain.len()).rev().filter(|at| *at == 0 || !chain[*at].self_issued()) {
        for above in chain[at + 1..].iter().rev() {
            constraints(&chain[at], above, at == 0).unwrap_or_else(|problem| verdict = Err(problem));
        }
    }
    verdict
}

// ---------- name constraints ----------
fn constraints(cert: &Cert, above: &Cert, first: bool) -> Verdict {
    let (Ok((_, cert)), Ok((_, above))) = (X509Certificate::from_der(&cert.der), X509Certificate::from_der(&above.der)) else { return Ok(()) };
    let Some(limits) = above.name_constraints().ok().flatten() else { return Ok(()) };
    let names = cert.subject_alternative_name().ok().flatten();
    let names = names.iter().flat_map(|names| &names.value.general_names);
    let mut all: Vec<GeneralName> = Vec::new();
    if cert.subject().iter_rdn().next().is_some() {
        all.push(GeneralName::DirectoryName(cert.subject().clone()));
    }
    all.extend(cert.subject().iter_email().filter_map(|entry| entry.as_str().ok()).map(GeneralName::RFC822Name));
    let has_dns = names.clone().any(|name| matches!(name, GeneralName::DNSName(_)));
    all.extend(names.cloned());
    if first && !has_dns {
        // Without a DNS name the common name counts, when it looks like one.
        all.extend(cert.subject().iter_common_name().filter_map(|entry| entry.as_str().ok()).filter(|name| re!("^[A-Za-z0-9_-]+(\\.[A-Za-z0-9_-]+)+$").test(name)).map(GeneralName::DNSName));
    }
    for name in &all {
        let same = |base: &&GeneralName| std::mem::discriminant(*base) == std::mem::discriminant(name);
        let allowed: Vec<_> = limits.value.permitted_subtrees.iter().flatten().map(|tree| &tree.base).filter(same).collect();
        let mut fits = allowed.is_empty();
        for base in allowed {
            fits = fits || within(name, base)?;
        }
        if !fits {
            return Err("permitted subtree violation");
        }
        for base in limits.value.excluded_subtrees.iter().flatten().map(|tree| &tree.base).filter(same) {
            if within(name, base)? {
                return Err("excluded subtree violation");
            }
        }
    }
    Ok(())
}
/// `name` lies in the part of the tree that `base` names.
fn within(name: &GeneralName, base: &GeneralName) -> std::result::Result<bool, &'static str> {
    let ends = |name: &str, base: &str| name.len() >= base.len() && name.is_char_boundary(name.len() - base.len()) && name[name.len() - base.len()..].eq_ignore_ascii_case(base);
    Ok(match (name, base) {
        (GeneralName::DNSName(name), GeneralName::DNSName(base)) => base.is_empty() || ends(name, base) && (name.len() == base.len() || base.starts_with('.') || name[..name.len() - base.len()].ends_with('.')),
        (GeneralName::RFC822Name(name), GeneralName::RFC822Name(base)) => {
            let Some((user, host)) = name.rsplit_once('@') else { return Err("unsupported or invalid name syntax") };
            match base.rsplit_once('@') {
                Some((only, at)) => (only.is_empty() || only == user) && at.eq_ignore_ascii_case(host),
                None if base.starts_with('.') => ends(host, base),
                None => base.eq_ignore_ascii_case(host) || base.is_empty(),
            }
        }
        (GeneralName::IPAddress(ip), GeneralName::IPAddress(base)) => {
            if !matches!(ip.len(), 4 | 16) || !matches!(base.len(), 8 | 32) {
                return Err("unsupported or invalid name syntax");
            }
            base.len() == ip.len() * 2 && (0..ip.len()).all(|at| (ip[at] ^ base[at]) & base[at + ip.len()] == 0)
        }
        (GeneralName::DirectoryName(name), GeneralName::DirectoryName(base)) => canonical(name).starts_with(&canonical(base)),
        (GeneralName::URI(name), GeneralName::URI(base)) => {
            let Some((_, rest)) = name.split_once("://") else { return Err("unsupported or invalid name syntax") };
            let host = rest.split(['/', ':']).next().unwrap_or("");
            if host.is_empty() {
                return Err("unsupported or invalid name syntax");
            }
            if base.starts_with('.') { ends(host, base) } else { base.eq_ignore_ascii_case(host) || base.is_empty() }
        }
        _ => return Err("unsupported name constraint type"),
    })
}

// ---------- the name of the server ----------
/// A name of the certificate for people. A text with odd characters is written as JSON.
fn shown(name: &[u8], utf8: bool) -> String {
    let safe = |byte: u8| !matches!(byte, b'"' | b'\\' | b',' | b'\'') && if utf8 { byte >= b' ' && byte != 0x7f } else { (b' '..=b'~').contains(&byte) };
    if name.iter().all(|byte| safe(*byte)) {
        return String::from_utf8_lossy(name).into();
    }
    let mut text = vec![b'"'];
    for &byte in name {
        match byte {
            b'\\' | b'"' => text.extend([b'\\', byte]),
            b' '..=b'~' if byte != b',' => text.push(byte),
            128.. if utf8 => text.push(byte),
            _ => text.extend(format!("\\u00{byte:02x}").bytes()),
        }
    }
    text.push(b'"');
    String::from_utf8_lossy(&text).into()
}
/// A name as `CN=a,O=b`, last part first.
fn directory(name: &X509Name) -> String {
    let short = |id: &str| -> Option<&'static str> {
        Some(match id {
            "2.5.4.3" => "CN", "2.5.4.4" => "SN", "2.5.4.5" => "serialNumber", "2.5.4.6" => "C", "2.5.4.7" => "L", "2.5.4.8" => "ST", "2.5.4.9" => "street", "2.5.4.10" => "O", "2.5.4.11" => "OU",
            "2.5.4.12" => "title", "2.5.4.42" => "GN", "2.5.4.17" => "postalCode", "2.5.4.97" => "organizationIdentifier", "0.9.2342.19200300.100.1.1" => "UID", "0.9.2342.19200300.100.1.25" => "DC",
            "1.2.840.113549.1.9.1" => "emailAddress",
            _ => return None,
        })
    };
    let sets: Vec<_> = name.iter_rdn().collect();
    let list = sets.iter().rev().map(|set| {
        let entries: Vec<_> = set.iter().map(|entry| {
            let (id, value) = (entry.attr_type().to_id_string(), entry.attr_value());
            match (short(&id), words(value.tag().0, value.data)) {
                (Some(name), Some(text)) => {
                    let count = text.chars().count();
                    let text: String = text.chars().enumerate().map(|(at, one)| {
                        let special = matches!(one, ',' | '+' | '"' | '\\' | '<' | '>' | ';') || at == 0 && matches!(one, '#' | ' ') || at + 1 == count && one == ' ';
                        if special { format!("\\{one}") } else { one.to_string() }
                    }).collect();
                    format!("{name}={text}")
                }
                _ => format!("{id}=#{:02X}{:02X}{}", value.tag().0, value.data.len(), value.data.iter().map(|byte| format!("{byte:02X}")).collect::<String>()),
            }
        }).collect();
        entries.join("+")
    });
    list.collect::<Vec<_>>().join(",")
}
/// The names of the first certificate as Node shows them, the DNS names, and the addresses.
fn names_of(cert: &X509Certificate) -> (Option<String>, Vec<String>, Vec<IpAddr>) {
    let (mut dns, mut ips) = (Vec::new(), Vec::new());
    let Some(names) = cert.subject_alternative_name().ok().flatten() else { return (None, dns, ips) };
    let list = names.value.general_names.iter().map(|name| match name {
        GeneralName::DNSName(name) => {
            dns.push(name.bytes().map(char::from).collect());
            format!("DNS:{}", shown(name.as_bytes(), false))
        }
        GeneralName::Invalid(tag, name) if tag.0 == 2 => {
            dns.push(name.iter().map(|byte| char::from(*byte)).collect());
            format!("DNS:{}", shown(name, false))
        }
        GeneralName::RFC822Name(name) => format!("email:{}", shown(name.as_bytes(), false)),
        GeneralName::URI(name) => format!("URI:{}", shown(name.as_bytes(), false)),
        GeneralName::DirectoryName(name) => format!("DirName:{}", shown(directory(name).as_bytes(), true)),
        GeneralName::IPAddress(bytes) => {
            let text = if let Ok(four) = <[u8; 4]>::try_from(*bytes) {
                ips.push(Ipv4Addr::from(four).into());
                Ipv4Addr::from(four).to_string()
            } else if let Ok(all) = <[u8; 16]>::try_from(*bytes) {
                ips.push(Ipv6Addr::from(all).into());
                Ipv6Addr::from(all).segments().map(|group| format!("{group:X}")).join(":")
            } else {
                format!("<invalid length={}>", bytes.len())
            };
            format!("IP Address:{text}")
        }
        GeneralName::RegisteredID(id) => format!("Registered ID:{}", id.to_id_string()),
        GeneralName::X400Address(_) => "X400Name:<unsupported>".into(),
        GeneralName::EDIPartyName(_) => "EdiPartyName:<unsupported>".into(),
        _ => "othername:<unsupported>".into(),
    });
    let text = list.collect::<Vec<_>>().join(", ");
    (Some(text).filter(|text| !text.is_empty()), dns, ips)
}
/// `tls.checkServerIdentity(host, certificate)`
fn check_name(host: &str, der: &[u8]) -> std::result::Result<(), String> {
    let short = |host: &str| host.strip_suffix('.').unwrap_or(host).to_string();
    let wrong = |reason: String| Err(format!("Hostname/IP does not match certificate's altnames: {reason}"));
    let Ok((_, cert)) = X509Certificate::from_der(der) else { return wrong("Cert does not contain a DNS name".into()) };
    let parsed = url::Host::parse(host);
    let host = short(host);
    let bare = host.strip_prefix('[').and_then(|host| host.strip_suffix(']')).filter(|host| ip_of(host).is_some_and(|address| address.ip.is_ipv6())).unwrap_or(&host);
    let ip = ip_of(bare);
    if ip.is_none() && re!("[\\x00\\t\\n\\r #%/:<>?@\\[\\]\\\\^|]").test(&host) {
        return wrong("Host contains a forbidden host code point".into());
    }
    let (text, dns, ips) = names_of(&cert);
    if let Some(ip) = ip {
        let list = || ips.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ");
        return if ips.contains(&ip.ip) { Ok(()) } else { wrong(format!("IP: {host} is not in the cert's list: {}", list())) };
    }
    let ascii = match parsed {
        Ok(url::Host::Domain(name)) => name,
        Ok(_) => return wrong("Host is a non-canonical IP address".into()),
        Err(_) => String::new(),
    };
    let split = |host: &str| short(host).to_ascii_lowercase().split('.').map(String::from).collect::<Vec<_>>();
    let parts = split(&ascii);
    let fits = |pattern: &String| {
        let wanted = split(pattern);
        if pattern.is_empty() || parts.len() != wanted.len() || wanted.iter().any(|part| part.is_empty() || part.bytes().any(|byte| !(0x21..=0x7f).contains(&byte))) || parts[1..] != wanted[1..] {
            return false;
        }
        match wanted[0].split('*').collect::<Vec<_>>()[..] {
            [_] => parts[0] == wanted[0],
            _ if wanted[0].contains("xn--") => parts[0] == wanted[0],
            // `*.com` is not allowed, nor are two wildcards.
            [start, end] => wanted.len() > 2 && start.len() + end.len() <= parts[0].len() && parts[0].starts_with(start) && parts[0].ends_with(end),
            _ => false,
        }
    };
    if !dns.is_empty() {
        return if dns.iter().any(fits) { Ok(()) } else { wrong(format!("Host: {host}. is not in the cert's altnames: {}", text.unwrap_or_default())) };
    }
    // The common name counts only when the certificate names no host in the new way.
    let common: Vec<String> = cert.subject().iter_common_name().filter_map(|entry| words(entry.attr_value().tag().0, entry.attr_value().data)).collect();
    if common.iter().all(String::is_empty) && common.len() < 2 {
        return wrong("Cert does not contain a DNS name".into());
    }
    if common.iter().any(fits) { Ok(()) } else { wrong(format!("Host: {host}. is not cert's CN: {}", common.join(","))) }
}

// ---------- the connection ----------
/// Keeps the certificates of the server and checks that the server owns the key. The chain is judged after the handshake, as on Node.
#[derive(Debug)]
struct Witness {
    provider: Arc<CryptoProvider>,
    chain: Mutex<Vec<Vec<u8>>>,
}
impl Witness {
    fn signed(&self, message: &[u8], cert: &CertificateDer<'_>, signed: &DigitallySignedStruct) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        let bad = || rustls::Error::InvalidCertificate(rustls::CertificateError::BadSignature);
        let cert = Cert::read(cert).ok_or_else(bad)?;
        let ways = self.provider.signature_verification_algorithms.mapping.iter().find(|(scheme, _)| *scheme == signed.scheme).ok_or_else(bad)?.1;
        let fits = |way: &&&dyn rustls::pki_types::SignatureVerificationAlgorithm| way.public_key_alg_id().as_ref() == cert.key_algorithm;
        if ways.iter().filter(fits).any(|way| way.verify_signature(&cert.key, message, signed.signature()).is_ok()) { Ok(HandshakeSignatureValid::assertion()) } else { Err(bad()) }
    }
    fn sent(&self) -> Vec<Vec<u8>> {
        self.chain.lock().map(|chain| chain.clone()).unwrap_or_default()
    }
}
impl ServerCertVerifier for Witness {
    fn verify_server_cert(&self, first: &CertificateDer<'_>, others: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if let Ok(mut chain) = self.chain.lock() {
            *chain = std::iter::once(first).chain(others).map(|cert| cert.to_vec()).collect();
        }
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, signed: &DigitallySignedStruct) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.signed(message, cert, signed)
    }
    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, signed: &DigitallySignedStruct) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.signed(message, cert, signed)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}
/// The words of OpenSSL for a problem of the protocol. The number at the start names the thread there, so it is always the same here.
fn protocol_text(error: &rustls::Error) -> String {
    use rustls::{Error as Tls, InvalidMessage as Message};
    let line = |code: u32, place: &str, reason: &str, file: &str, more: &str| format!("005347FF01000000:error:{code:08X}:SSL routines:{place}:{reason}:../deps/openssl/openssl/ssl/{file}:{more}\n");
    match error {
        Tls::AlertReceived(alert) => {
            let number = u8::from(*alert);
            let reason = match number {
                10 => "ssl/tls alert unexpected message", 20 => "ssl/tls alert bad record mac", 21 => "tlsv1 alert decryption failed", 22 => "tlsv1 alert record overflow",
                30 => "ssl/tls alert decompression failure", 40 => "ssl/tls alert handshake failure", 41 => "ssl/tls alert no certificate", 42 => "ssl/tls alert bad certificate",
                43 => "ssl/tls alert unsupported certificate", 44 => "ssl/tls alert certificate revoked", 45 => "ssl/tls alert certificate expired", 46 => "ssl/tls alert certificate unknown",
                47 => "ssl/tls alert illegal parameter", 48 => "tlsv1 alert unknown ca", 49 => "tlsv1 alert access denied", 50 => "tlsv1 alert decode error", 51 => "tlsv1 alert decrypt error",
                60 => "tlsv1 alert export restriction", 70 => "tlsv1 alert protocol version", 71 => "tlsv1 alert insufficient security", 80 => "tlsv1 alert internal error",
                86 => "tlsv1 alert inappropriate fallback", 90 => "tlsv1 alert user cancelled", 100 => "tlsv1 alert no renegotiation", 109 => "tlsv13 alert missing extension",
                110 => "tlsv1 unsupported extension", 111 => "tlsv1 certificate unobtainable", 112 => "tlsv1 unrecognized name", 113 => "tlsv1 bad certificate status response",
                114 => "tlsv1 bad certificate hash value", 115 => "tlsv1 alert unknown psk identity", 116 => "tlsv13 alert certificate required", 120 => "tlsv1 alert no application protocol",
                _ => "",
            };
            let code = 1000 + u32::from(number);
            let reason = if reason.is_empty() { format!("reason({code})") } else { reason.into() };
            line(0x0A00_0000 + code, "ssl3_read_bytes", &reason, "record/rec_layer_s3.c:918", &format!("SSL alert number {number}"))
        }
        Tls::InvalidMessage(Message::MessageTooLarge) => line(0x0A00_0092, "tls_validate_record_header", "data length too long", "record/methods/tlsany_meth.c:121", ""),
        Tls::InvalidMessage(Message::InvalidContentType | Message::UnknownProtocolVersion | Message::InvalidEmptyPayload) => {
            line(0x0A00_010B, "tls_validate_record_header", "wrong version number", "record/methods/tlsany_meth.c:78", "")
        }
        Tls::InvalidMessage(_) => line(0x0A00_009F, "tls_process_server_hello", "length mismatch", "statem/statem_clnt.c:1483", ""),
        Tls::InappropriateMessage { .. } => line(0x0A00_00F4, "ssl3_read_bytes", "unexpected message", "record/rec_layer_s3.c:855", ""),
        Tls::InappropriateHandshakeMessage { .. } => line(0x0A00_00F4, "ossl_statem_client_read_transition", "unexpected message", "statem/statem_clnt.c:423", ""),
        Tls::PeerIncompatible(_) => line(0x0A00_0102, "ssl_choose_client_version", "unsupported protocol", "statem/statem_lib.c:2407", ""),
        Tls::InvalidCertificate(_) => line(0x0A00_007B, "tls_process_cert_verify", "bad signature", "statem/statem_lib.c:591", ""),
        other => format!("{other}\n"),
    }
}
/// An error of a connection in the words of Node. `call`: `read` or `write`.
pub(crate) fn wire_error(call: &str, error: &std::io::Error) -> Error {
    if let Some(inner) = error.get_ref().and_then(|inner| inner.downcast_ref::<rustls::Error>()) {
        return Error::new(protocol_text(inner)).code("EPROTO");
    }
    let code = errno_name(error);
    Error::new(format!("{call} {code}")).code(code)
}
/// The end of a certificate, in seconds.
pub(crate) type Until = i64;

/// Makes the connection safe. `name`: the name that the server gets, if any. `host`: the name that the certificate must have.
pub(crate) async fn secure<S: Wire>(stream: S, name: &str, host: &str, https: bool) -> Result<(tokio_rustls::client::TlsStream<S>, Until)> {
    let provider = Arc::new(default_provider());
    let witness = Arc::new(Witness { provider: provider.clone(), chain: Mutex::default() });
    let config = ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions().map_err(|error| Error::new(protocol_text(&error)))?;
    let mut config = config.dangerous().with_custom_certificate_verifier(witness.clone()).with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    // An address is no name for this, so the server gets none.
    let server = ServerName::try_from(name.to_string()).unwrap_or(ServerName::IpAddress(Ipv4Addr::LOCALHOST.into()));
    config.enable_sni = matches!(server, ServerName::DnsName(_));
    let done = tokio_rustls::TlsConnector::from(Arc::new(config)).connect(server, stream).await;
    let chain = witness.sent();
    let verdict = || judge(&chain, store(), (js::now() / 1000.0) as i64).map_err(|problem| {
        let system = env::get("NODE_USE_SYSTEM_CA").is_some_and(|value| value == "1");
        let advice = if matches!(problem, SELF_SIGNED | FIRST) && !system { "; if the root CA is installed locally, try running Node.js with --use-system-ca" } else { "" };
        Error::new(format!("{problem}{advice}"))
    });
    let cut = || Error::new("Client network socket disconnected before secure TLS connection was established").code("ECONNRESET");
    let stream = match done {
        Ok(stream) => stream,
        Err(error) => {
            let tls = error.get_ref().and_then(|inner| inner.downcast_ref::<rustls::Error>());
            // A key that is too weak stops the handshake here. The reason is then the certificate.
            if matches!(tls, Some(rustls::Error::InvalidCertificate(_))) {
                verdict()?;
            }
            if tls.is_none() && error.kind() == std::io::ErrorKind::UnexpectedEof {
                return Err(cut());
            }
            let mut error = wire_error("read", &error);
            // Without a request behind it, Node does not report a problem that OpenSSL has no words for.
            if !https && error.message.contains(":reason(") {
                return Err(cut());
            }
            if https && tls.is_some() {
                error.message = format!("write EPROTO {}", error.message);
            }
            return Err(error);
        }
    };
    verdict()?;
    let first = chain.first().map_or(&[][..], Vec::as_slice);
    check_name(host, first).map_err(|text| Error::new(text).code("ERR_TLS_CERT_ALTNAME_INVALID"))?;
    let until = X509Certificate::from_der(first).map_or(0, |(_, cert)| cert.validity().not_after.timestamp());
    Ok((stream, until))
}
/// Says goodbye to the server and does not wait for it.
pub(crate) fn close<S: Wire + 'static>(mut stream: S) {
    use tokio::io::AsyncWriteExt;
    spawn(async move {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), stream.shutdown()).await;
    });
}
