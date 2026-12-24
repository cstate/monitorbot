use super::delivery::{Deliver, delivery_with, send_chat};
use crate::{api::events::sign, prelude::*};

const TIMEOUT: f64 = 15000.0;

pub fn create_subscriber_delivery(targets: V) -> Deliver {
    subscriber_delivery_with(env::process(), crate::fetch::net(), targets)
}
fn subscriber_delivery_with(env: Env, fetch: Fetch, targets: V) -> Deliver {
    let direct = delivery_with(env.clone(), fetch.clone());
    Rc::new(move |message, subscriber| {
        let (env, fetch, targets, direct) = (env.clone(), fetch.clone(), targets.clone(), direct.clone());
        async move {
            let (channel, link, id) = (subscriber.get("channel"), message.get("manageURL"), message.get("id"));
            if channel == "email" || channel == "sms" {
                let link = if link.truthy() { format!("\n\nManage or unsubscribe: {}", link.text()) } else { String::new() };
                let text = format!("{}{link}", message.get("body").text());
                return direct(obj! { ..&message, "channel": channel, "body": text }, subscriber).await;
            }
            if channel == "web-push" {
                let payload = obj! { "title": message.get("title"), "body": message.get("body"), "url": env("MONITORBOT_PUBLIC_SITE_URL").map_or(V::Undefined, V::from) };
                return web_push::send(&fetch, &env, &subscriber.get("subscription"), &payload.json()).await;
            }
            let wanted = subscriber.get("targetId");
            let target = targets.find(|target| target.get("id") == wanted);
            if target.is_undefined() {
                throw!("Subscriber delivery target is no longer configured.");
            }
            if target.get("kind") != "webhook" {
                return send_chat(&target, &message, &fetch, &env).await;
            }
            let raw = obj! { "id": &id, "type": message.get("type"), "data": message.get("event") }.json();
            let (id, stamp) = (id.text(), format!("{}", (js::now() / 1000.0).floor()));
            let signature = sign(target.get("secret").s(), &stamp, &id, raw.as_bytes());
            let init = Init::post(raw).header("Content-Type", "application/json").header("X-CState-Delivery", id).header("X-CState-Timestamp", stamp).header("X-CState-Signature", signature);
            if !fetch(target.get("url").text(), init.redirect(Redirect::Error).timeout(TIMEOUT)).await?.ok() {
                throw!("Subscriber webhook delivery failed.");
            }
            Ok(())
        }
        .boxed_local()
    })
}

/// A new pair of keys for browser push: `{ publicKey, privateKey }` in base64url.
pub fn generate_vapid_keys() -> V {
    web_push::generate_keys()
}

/// Browser push: the message is encrypted for one browser (RFC 8291, RFC 8188), and a signed token tells the push service who sends it (RFC 8292).
mod web_push {
    use ring::{aead, agreement, rand::SystemRandom, signature};

    use crate::prelude::*;

    const TTL: &str = "3600";
    /// The size of a record. A record holds its data, one byte that marks the end, and a tag of 16 bytes.
    const RECORD: usize = 4096;
    const VALID_SECONDS: f64 = 12.0 * 60.0 * 60.0;

    pub async fn send(fetch: &Fetch, env: &Env, subscription: &V, payload: &str) -> Result<()> {
        let (endpoint, key, auth) = (subscription.get("endpoint"), subscription.dig("keys.p256dh"), subscription.dig("keys.auth"));
        if endpoint.falsy() {
            throw!("You must pass in a subscription with at least an endpoint.");
        }
        if !endpoint.is_str() {
            throw!("The subscription endpoint must be a string with a valid URL.");
        }
        if key.falsy() || auth.falsy() {
            throw!("To send a message with a payload, the subscription must have 'auth' and 'p256dh' keys.");
        }
        let body = encrypt(&key, &auth, payload.as_bytes())?;
        let mut init = Init::post(body).header("TTL", TTL).header("Content-Type", "application/octet-stream").header("Content-Encoding", "aes128gcm");
        let mut url = url::Url::parse(endpoint.s()).map_err(|_| Error::named("TypeError", "Invalid URL"))?;
        if endpoint.s().starts_with("https://android.googleapis.com/gcm/send") {
            log_warn!("Attempt to send push notification to GCM endpoint, but no GCM key is defined. Please use setGCMApiKey() or add 'gcmAPIKey' as an option.");
        } else {
            let port = url.port().map_or(String::new(), |port| format!(":{port}"));
            let audience = format!("{}://{}{port}", url.scheme(), url.host_str().unwrap_or_default());
            let [subject, public, private] = ["SUBJECT", "PUBLIC_KEY", "PRIVATE_KEY"].map(|name| env(&format!("MONITORBOT_VAPID_{name}")).unwrap_or_default());
            init = init.header("Authorization", authorization(&audience, &subject, &public, &private)?);
        }
        // The message always goes out over HTTPS.
        let _ = url.set_scheme("https");
        let response = fetch(url.to_string(), init.header("Urgency", "normal").redirect(Redirect::Manual).timeout(super::TIMEOUT)).await?;
        if !response.ok() {
            return Err(Error::named("WebPushError", "Received unexpected response code").with("statusCode", response.status));
        }
        Ok(())
    }

    /// The content of the request: a header with the salt and the key of this message, then the records.
    fn encrypt(key: &V, auth: &V, data: &[u8]) -> Result<Vec<u8>> {
        if !key.is_str() {
            throw!("The subscription p256dh value must be a string.");
        }
        let receiver = crypto::from_base64(key.s());
        if receiver.len() != 65 {
            throw!("The subscription p256dh value should be 65 bytes long.");
        }
        if !auth.is_str() {
            throw!("The subscription auth key must be a string.");
        }
        let auth = crypto::from_base64(auth.s());
        if auth.len() < 16 {
            throw!("The subscription auth key should be at least 16 bytes long");
        }
        let failed = |_| Error::new("Public key is not valid for specified curve");
        let own = agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &SystemRandom::new()).map_err(failed)?;
        let sender = own.compute_public_key().map_err(failed)?;
        let secret = agreement::agree_ephemeral(own, &agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, &receiver), |shared| crypto::hmac_sha256(&auth, &[shared])).map_err(failed)?;
        let secret = crypto::hmac_sha256(secret, &[b"WebPush: info\0", &receiver, sender.as_ref(), &[1]]);
        let salt = crypto::random(16);
        let mixed = crypto::hmac_sha256(&salt, &[&secret]);
        let key = crypto::hmac_sha256(&mixed, &[b"Content-Encoding: aes128gcm\0\x01"]);
        let base = crypto::hmac_sha256(&mixed, &[b"Content-Encoding: nonce\0\x01"]);
        let cipher = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_128_GCM, &key[..16]).map_err(failed)?);

        let mut out = salt;
        out.extend((RECORD as u32).to_be_bytes());
        out.push(sender.as_ref().len() as u8);
        out.extend(sender.as_ref());
        let count = data.len().div_ceil(RECORD - 17);
        for (at, part) in data.chunks(RECORD - 17).enumerate() {
            let mut nonce = [0; 12];
            nonce.copy_from_slice(&base[..12]);
            nonce[4..].iter_mut().zip((at as u64).to_be_bytes()).for_each(|(byte, count)| *byte ^= count);
            let mut record = part.to_vec();
            record.push(if at + 1 == count { 2 } else { 1 });
            cipher.seal_in_place_append_tag(aead::Nonce::assume_unique_for_key(nonce), aead::Aad::empty(), &mut record).map_err(failed)?;
            out.extend(record);
        }
        Ok(out)
    }

    fn authorization(audience: &str, subject: &str, public: &str, private: &str) -> Result<String> {
        if subject.is_empty() {
            throw!("No subject set in vapidDetails.subject.");
        }
        let Ok(address) = url::Url::parse(subject) else { throw!("Vapid subject is not a valid URL. {subject}") };
        if !["https", "mailto"].contains(&address.scheme()) {
            throw!("Vapid subject is not an https: or mailto: URL. {subject}");
        }
        if address.host_str() == Some("localhost") {
            log_warn!("Vapid subject points to a localhost web URI, which is unsupported by Apple's push notification server and will result in a BadJwtToken error when sending notifications.");
        }
        let is_base64 = |key: &str| re!(r"^[A-Za-z0-9\-_]+$").test(key);
        if public.is_empty() {
            throw!("No key set vapidDetails.publicKey");
        }
        if !is_base64(public) {
            throw!("Vapid public key must be a URL safe Base 64 (without \"=\")");
        }
        let public_key = crypto::from_base64(public);
        if public_key.len() != 65 {
            throw!("Vapid public key should be 65 bytes long when decoded.");
        }
        if private.is_empty() {
            throw!("No key set in vapidDetails.privateKey");
        }
        if !is_base64(private) {
            throw!("Vapid private key must be a URL safe Base 64 (without \"=\")");
        }
        let private_key = crypto::from_base64(private);
        if private_key.len() != 32 {
            throw!("Vapid private key should be 32 bytes long when decoded.");
        }
        let random = SystemRandom::new();
        let Ok(pair) = signature::EcdsaKeyPair::from_private_key_and_public_key(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &private_key, &public_key, &random) else { throw!("The VAPID keys do not belong together.") };
        let claims = obj! { "aud": audience, "exp": (js::now() / 1000.0).floor() + VALID_SECONDS, "sub": subject };
        let token = format!("{}.{}", crypto::base64url(r#"{"typ":"JWT","alg":"ES256"}"#), crypto::base64url(claims.json()));
        let Ok(signed) = pair.sign(&random, token.as_bytes()) else { throw!("The VAPID token was not signed.") };
        Ok(format!("vapid t={token}.{}, k={public}", crypto::base64url(signed.as_ref())))
    }

    pub fn generate_keys() -> V {
        let made = signature::EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new()).expect("the system gives random numbers");
        // In this form the private number stands at byte 36, and the public key is the last 65 bytes.
        let made = made.as_ref();
        obj! { "publicKey": crypto::base64url(&made[made.len() - 65..]), "privateKey": crypto::base64url(&made[36..68]) }
    }
}
