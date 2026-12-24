use crate::{prelude::*, security::github::signature_matches};

// cState Cloud calls MonitorBot with the token of a role. This header adds who the person is:
// X-CState-Person holds base64url JSON {id, name, email, exp}, and X-CState-Person-Signature signs that text
// with MONITORBOT_CLOUD_WEBHOOK_SECRET. The rights stay those of the token. Only the name and the on-call member change.
const MAX_LIFE: f64 = 5.0 * 60.0;

pub fn person_from(headers: &Headers, secret: &str) -> V {
    let pass = headers.text("x-cstate-person");
    if secret.is_empty() || pass.is_empty() || pass.len() > 2000 || !signature_matches(secret, pass.as_bytes(), headers.get("x-cstate-person-signature")) {
        return V::Null;
    }
    let Ok(person) = V::parse_bytes(&crypto::from_base64(pass)) else { return V::Null };
    let (seconds, exp) = (js::now() / 1000.0, person.get("exp"));
    if person.falsy() || !re!(r"^\d{1,18}$").test(person.get("id").text()) || !exp.is_finite() || exp.num() < seconds || exp.num() > seconds + MAX_LIFE {
        return V::Null;
    }
    obj! { "id": format!("cloud:{}", person.get("id")), "name": text::cut(text::trim(&person.get("name").text_or_empty()), 100), "email": text::trim(&person.get("email").text_or_empty()).to_lowercase() }
}
/// The person as a principal. The on-call member is the one with the same email address.
pub fn as_person(principal: &V, person: &V, members: &V) -> V {
    if person.falsy() || principal.falsy() {
        return principal.clone();
    }
    let email = person.get("email");
    let member = if email.truthy() { members.values().into_iter().find(|member| member.get("email").as_str().is_some_and(|own| email == text::trim(own).to_lowercase())).unwrap_or_default() } else { V::Undefined };
    obj! { ..principal, "id": person.get("id"), "name": person.get("name").or(member.get("name")).or(person.get("id")), "memberId": member.get("id").or(principal.get("memberId")).or(V::Null), "viaCloud": true }
}
