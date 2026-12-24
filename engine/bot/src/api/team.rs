use std::{collections::HashMap, num::NonZeroU32};

use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
use ring::pbkdf2;

use crate::{
    api::{
        access::{ROLES, authorize, capabilities, role_scopes},
        store::StateStore,
    },
    prelude::*,
};

const COOKIE: &str = "cstate_session";
const SESSION_LIFE: f64 = 8.0 * 3_600_000.0;

/// `scrypt(password, salt, 32, { N: 32768, r: 8, p: 1 })`. It works for about 100 ms, so it has a thread of its own.
async fn derive(password: &V, salt: Vec<u8>) -> Result<Vec<u8>> {
    let password = password.s().to_string();
    let made = tokio::task::spawn_blocking(move || {
        let mut hash = vec![0; 32];
        scrypt::scrypt(password.as_bytes(), &salt, &scrypt::Params::new(15, 8, 1).ok()?, &mut hash).ok()?;
        Some(hash)
    });
    made.await.ok().flatten().ok_or_else(|| Error::new("The password hash was not made."))
}

// ---------- the sealed text of a session cookie, as @hapi/iron 7 makes it ----------
const SEAL_PREFIX: &str = "Fe26.2";
/// `password` is a text of at least 32 characters. The salt is used as the text that it is, not as the bytes it stands for.
fn seal_key(password: &str, salt: &str) -> Result<[u8; 32]> {
    if text::len(password) < 32 {
        throw!("Password string too short (min 32 characters required)");
    }
    let mut key = [0; 32];
    pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA1, NonZeroU32::MIN, salt.as_bytes(), password.as_bytes(), &mut key);
    Ok(key)
}
fn seal_mac(password: &str, salt: &str, base: &str) -> Result<String> {
    Ok(crypto::base64url(crypto::hmac_sha256(seal_key(password, salt)?, &[base.as_bytes()])))
}
fn seal(value: &V, password: &str, life: f64) -> Result<String> {
    let (salt, iv, ends) = (crypto::random_hex(32), crypto::random(16), js::json::number(js::now() + life));
    let cipher = cbc::Encryptor::<aes::Aes256>::new_from_slices(&seal_key(password, &salt)?, &iv).map_err(|_| Error::new("Invalid initialization vector"))?;
    let sealed = cipher.encrypt_padded_vec::<Pkcs7>(value.json().as_bytes());
    let base = [SEAL_PREFIX, "", &salt, &crypto::base64url(&iv), &crypto::base64url(sealed), &ends].join("*");
    let salt = crypto::random_hex(32);
    let mac = seal_mac(password, &salt, &base)?;
    Ok([base, salt, mac].join("*"))
}
/// None when the text is not whole, not from this password, or too old.
fn unseal(sealed: &str, password: &str) -> Option<V> {
    let parts: Vec<&str> = sealed.split('*').collect();
    let [prefix, _, salt, iv, body, ends, mac_salt, mac] = parts[..] else { return None };
    if prefix != SEAL_PREFIX || !ends.is_empty() && (!re!(r"^\d+$").test(ends) || text::number(ends) <= js::now()) {
        return None;
    }
    if !crypto::same(seal_mac(password, mac_salt, &parts[..6].join("*")).ok()?, mac) {
        return None;
    }
    let cipher = cbc::Decryptor::<aes::Aes256>::new_from_slices(&seal_key(password, salt).ok()?, &crypto::from_base64(iv)).ok()?;
    V::parse_bytes(&cipher.decrypt_padded_vec::<Pkcs7>(&crypto::from_base64(body)).ok()?).ok()
}

fn public_user(user: &V) -> V {
    obj! {
        "id": user.get("id"), "username": user.get("username"), "name": user.get("name"), "role": user.get("role"), "disabled": user.get("disabled").truthy(), "memberId": user.get("memberId").or(V::Null),
        "security": user.get("security").truthy() || user.get("role") == "owner", "scopes": capabilities(&obj! { "role": user.get("role"), "security": user.get("security") })
    }
}
fn known_role(role: &V) -> Option<&'static [&'static str]> {
    role_scopes(&role.text())
}

pub struct TeamAccess {
    store: Rc<StateStore>,
    pub config: V,
    /// The sign-in attempts of an address with a name: how many, and until when they count.
    attempts: RefCell<HashMap<String, (u32, f64)>>,
}
impl TeamAccess {
    pub fn new(store: Rc<StateStore>, config: V) -> Result<Rc<TeamAccess>> {
        let data = store.data();
        data.or_set("users", V::obj);
        data.or_set("sessions", V::obj);
        data.or_set("audit", V::arr);
        let config = if config.is_undefined() { V::obj() } else { config };
        let proxy = config.get("proxy");
        if proxy.get("enabled").truthy() {
            let (secret, users) = (proxy.get("secret"), proxy.get("users"));
            let safe = secret.is_str() && secret.len() >= 32 && users.truthy() && !users.is_str();
            if safe && users.values().iter().find(|user| known_role(&user.get("role")).is_none()).is_some_and(V::is_null) {
                return Err(Error::named("TypeError", "Cannot read properties of null (reading 'role')"));
            }
            let ready = safe && users.values().iter().all(|user| known_role(&user.get("role")).is_some());
            need!(ready, "Identity proxy needs a 32-character shared secret and explicit role mappings.");
        }
        Ok(Rc::new(TeamAccess { store, config, attempts: RefCell::default() }))
    }
    async fn change<T>(&self, action: impl FnOnce() -> Result<T>) -> Result<T> {
        self.store
            .exclusive(async {
                let before = self.store.data();
                self.store.set_data(obj! { ..&before, "users": before.get("users").deep(), "sessions": before.get("sessions").deep(), "audit": before.get("audit").spread() });
                action().and_then(|result| self.store.save().map(|()| result)).inspect_err(|_| self.store.set_data(before))
            })
            .await
    }
    fn log(&self, entry: V) {
        let log = self.store.get("audit");
        log.push(entry);
        self.store.set("audit", log.slice(-2000, None));
    }
    fn named(&self, username: &V) -> V {
        self.store.get("users").values().into_iter().find(|user| user.get("username") == *username).unwrap_or_default()
    }
    pub fn list(&self) -> V {
        self.store.get("users").values().iter().map(public_user).collect()
    }
    pub async fn user(&self, input: &V, principal: &V, bootstrap: bool) -> Result<V> {
        if !bootstrap {
            authorize(principal, "admin")?;
        }
        let (username, role, name, given) = (input.get("username"), input.get("role"), input.get("name"), input.get("password"));
        need!(re!("^[a-z0-9][a-z0-9._-]{0,79}$").test(username.text_or_empty()), "Username must be a lowercase identifier.");
        need!(ROLES.contains(&role.text().as_str()), "Choose owner, editor, responder, viewer or agent.");
        need!(name.is_str() && !text::trim(name.s()).is_empty() && name.len() <= 200, "User needs a name.");
        need!(self.named(&username).truthy() || given.truthy(), "New users need a password.");
        let mut password = V::Undefined;
        if !given.is_undefined() {
            need!(given.is_str() && given.len() >= 12 && given.s().len() <= 1024, "Use a password of 12–1024 bytes.");
            let salt = crypto::random(16);
            password = obj! { "salt": crypto::base64(&salt), "hash": crypto::base64(derive(&given, salt).await?), "algorithm": "scrypt-v1" };
        }
        self.change(|| {
            let (users, current) = (self.store.get("users"), self.named(&username));
            let flag = |name: &str| if input.get(name).is_undefined() { current.get(name).truthy() } else { input.get(name) == true };
            let member = if input.get("memberId").is_undefined() { current.get("memberId") } else { input.get("memberId") };
            let user = obj! {
                ..&current, "id": current.get("id").or_else(|| crypto::uuid().into()), "username": &username, "name": text::trim(name.s()), "role": &role, "disabled": flag("disabled"),
                "memberId": member.or(V::Null), "security": flag("security"), "password": password.or(current.get("password")), "version": current.get("version").or(0).num() + 1.0
            };
            let id = user.get("id");
            if current.get("role") == "owner" && (role != "owner" || user.get("disabled").truthy()) {
                let other = users.values().iter().any(|user| user.get("id") != id && user.get("role") == "owner" && user.get("disabled").falsy());
                need!(other, "Keep an active owner; provision a recovery owner locally first.", 409);
            }
            users.set(id.text(), &user);
            let sessions = self.store.get("sessions");
            for (key, session) in sessions.entries() {
                if session.get("userId") == id {
                    sessions.delete(&key);
                }
            }
            self.log(obj! { "at": now_iso(), "principal": principal.get("id").or("local-setup"), "action": "user.updated", "subject": id });
            Ok(public_user(&user))
        })
        .await
    }
    fn cookie(&self, value: &str, age: u32) -> String {
        format!("{COOKIE}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={age}{}", if self.config.get("secureCookie") != false { "; Secure" } else { "" })
    }
    /// Answers `{ user, cookie }`. `client` is the address that the attempts count for.
    pub async fn login(&self, input: &V, client: &str) -> Result<V> {
        let (username, password) = (input.get("username"), input.get("password"));
        need!(self.config.get("enabled").truthy(), "Local sign-in is disabled.", 404);
        need!(username.is_str() && password.is_str() && username.len() <= 80 && password.s().len() <= 1024, "Invalid sign-in.", 401);
        {
            let (key, now, mut attempts) = (format!("{client}:{username}"), js::now(), self.attempts.borrow_mut());
            attempts.retain(|_, (_, until)| *until > now);
            need!(attempts.len() < 10000 || attempts.contains_key(&key), "Sign-in temporarily unavailable.", 429);
            let (count, _) = attempts.entry(key).or_insert((0, now + 60000.0));
            *count += 1;
            need!(*count <= 5, "Too many sign-in attempts; wait a minute.", 429);
        }
        // A name that is not known takes the same time as a wrong password.
        let user = self.named(&username);
        let bytes = |name: &str, empty: usize| {
            let stored = user.get("password").get(name);
            if stored.truthy() { crypto::from_base64(stored.s()) } else { vec![0; empty] }
        };
        let (computed, expected) = (derive(&password, bytes("salt", 16)).await?, bytes("hash", 32));
        need!(user.truthy() && user.get("disabled").falsy() && expected.len() == computed.len() && crypto::same(&computed, &expected), "Invalid sign-in.", 401);
        let id = self
            .change(|| {
                self.store.data().or_set("sessionKey", || crypto::random_base64url(48).into());
                let (sessions, now) = (self.store.get("sessions"), js::now());
                for (key, session) in sessions.entries() {
                    if session.get("expires").num() <= now {
                        sessions.delete(&key);
                    }
                }
                need!(sessions.len() < 1000, "Session capacity reached.", 503);
                let id = crypto::random_base64url(32);
                sessions.set(crypto::sha256_hex(&id), obj! { "userId": user.get("id"), "version": user.get("version"), "expires": now + SESSION_LIFE });
                Ok(id)
            })
            .await?;
        let sealed = seal(&obj! { "id": id }, self.store.get("sessionKey").s(), SESSION_LIFE)?;
        Ok(obj! { "user": public_user(&user), "cookie": self.cookie(&sealed, 8 * 3600) })
    }
    /// The signed-in user of a request, or null.
    pub async fn principal(&self, headers: &Headers) -> Result<V> {
        if self.config.get("enabled").falsy() {
            return Ok(V::Null);
        }
        let (cookies, key) = (re!(r";\s*").split(headers.text("cookie")), self.store.get("sessionKey"));
        let cookie = cookies.iter().find_map(|cookie| cookie.strip_prefix(COOKIE)?.strip_prefix('=')).unwrap_or("");
        if cookie.is_empty() || key.falsy() {
            return Ok(V::Null);
        }
        let Some(value) = unseal(cookie, key.s()) else { return Ok(V::Null) };
        let session_id = crypto::sha256_hex(value.get("id").text_or_empty());
        let session = self.store.get("sessions").get(&session_id);
        let user = self.store.get("users").by(&session.get("userId"));
        if session.falsy() || session.get("expires").num() <= js::now() || user.falsy() || user.get("disabled").truthy() || user.get("version") != session.get("version") {
            return Ok(V::Null);
        }
        Ok(obj! { ..public_user(&user), "sessionId": session_id })
    }
    pub async fn logout(&self, principal: &V) -> Result<V> {
        self.change(|| {
            let session = principal.get("sessionId");
            if session.truthy() {
                self.store.get("sessions").delete(&session.text());
            }
            Ok(obj! { "cookie": self.cookie("", 0) })
        })
        .await
    }
    /// The user that a trusted proxy names, or null. `remote` is the address of the connection itself.
    pub fn proxy(&self, headers: &Headers, remote: &str) -> Result<V> {
        let config = self.config.get("proxy");
        if config.get("enabled").falsy() {
            return Ok(V::Null);
        }
        let address = remote.strip_prefix("::ffff:").unwrap_or(remote);
        if !config.get("trustedAddresses").or_else(|| arr!["127.0.0.1", "::1"]).includes(address) {
            return Ok(V::Null);
        }
        let (given, secret) = (headers.text("x-cstate-proxy-key"), config.get("secret"));
        if secret.falsy() || given.is_empty() || !crypto::same(given, secret.s()) {
            return Ok(V::Null);
        }
        let identity = headers.get("x-auth-request-user").map_or(V::Undefined, V::from);
        let binding = config.get("users").get(&identity.text());
        let Some(scopes) = known_role(&binding.get("role")) else { return Ok(V::Null) };
        Ok(obj! {
            "id": format!("proxy:{identity}"), "name": binding.get("name").or(identity), "role": binding.get("role"), "memberId": binding.get("memberId").or(V::Null),
            "scopes": scopes.iter().copied().collect::<V>()
        })
    }
    pub async fn audit(&self, entry: &V) -> Result<()> {
        self.change(|| {
            self.log(obj! { "at": now_iso(), ..entry });
            Ok(())
        })
        .await
    }
}
