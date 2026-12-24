use crate::{
    api::{events::EventDispatcher, store::StateStore},
    integrations::chat_alerts::{chat_text, is_chat, send_chat_message, target_problem},
    js::date,
    prelude::*,
};

/// Sends one notification to one member, or an error.
pub type Deliver = Rc<dyn Fn(V, V) -> LocalBoxFuture<'static, Result<()>>>;
/// Sends one payload to cState Cloud and tells if it arrived.
pub type CloudSend = Rc<dyn Fn(V) -> LocalBoxFuture<'static, bool>>;
pub type CloudEvents = Rc<dyn Fn(&str, &V)>;

const TIMEOUT: f64 = 15000.0;

fn xml(value: &str) -> String {
    re!(r#"[<>&"']"#, "g").replace(value, |c| match c.s(0) { "<" => "&lt;", ">" => "&gt;", "&" => "&amp;", "\"" => "&quot;", _ => "&apos;" }.into())
}
/// HTTPS, or plain HTTP to this computer.
fn is_safe(url: &url::Url) -> bool {
    url.scheme() == "https" || url.scheme() == "http" && ["localhost", "127.0.0.1", "[::1]"].contains(&url.host_str().unwrap_or_default())
}
fn invalid_url() -> Error {
    Error::named("TypeError", "Invalid URL").code("ERR_INVALID_URL")
}
/// `env[name]`, but None for an empty text.
pub(super) fn filled(env: &Env, name: &str) -> Option<String> {
    env(name).filter(|value| !value.is_empty())
}

pub fn create_delivery() -> Deliver {
    delivery_with(env::process(), crate::fetch::net())
}
pub(super) fn delivery_with(env: Env, fetch: Fetch) -> Deliver {
    // The settings of the mail server are read once, with the first mail.
    let smtp: Rc<RefCell<Option<Rc<mail::Server>>>> = Rc::default();
    Rc::new(move |notification, member| deliver(env.clone(), fetch.clone(), smtp.clone(), notification, member).boxed_local())
}
async fn post(fetch: &Fetch, url: &str, init: Init) -> Result<()> {
    let target = url::Url::parse(url).map_err(|_| invalid_url())?;
    if !is_safe(&target) {
        throw!("Use HTTPS for notification delivery.");
    }
    if !fetch(target.to_string(), init.redirect(Redirect::Error).timeout(TIMEOUT)).await?.ok() {
        throw!("Notification provider rejected delivery.");
    }
    Ok(())
}
async fn deliver(env: Env, fetch: Fetch, smtp: Rc<RefCell<Option<Rc<mail::Server>>>>, notification: V, member: V) -> Result<()> {
    let (title, page) = (notification.get("title"), notification.get("pageId"));
    let body = notification.get("body").or_else(|| v(format!("{}\n{}", title.text(), if page.truthy() { format!("Page: {}", page.text()) } else { "cState MonitorBot".into() }))).text();
    let twilio = |kind: &str| match (filled(&env, "TWILIO_ACCOUNT_SID"), filled(&env, "TWILIO_AUTH_TOKEN"), filled(&env, "TWILIO_FROM")) {
        (Some(sid), Some(token), Some(from)) => Ok((sid, token, from)),
        _ => Err(Error::new(format!("Configure the {kind} provider."))),
    };
    let call = |sid: &str, token: &str, action: &str, fields: &[(&str, &str)]| {
        let init = Init::post(text::form(fields)).header("Authorization", format!("Basic {}", crypto::base64(format!("{sid}:{token}")))).header("Content-Type", "application/x-www-form-urlencoded");
        (format!("https://api.twilio.com/2010-04-01/Accounts/{}/{action}.json", text::encode_component(sid)), init)
    };
    match notification.get("channel").s() {
        "email" => {
            let known = smtp.borrow().clone();
            let server = match known {
                Some(server) => server,
                None => {
                    let Some(url) = filled(&env, "MONITORBOT_SMTP_URL") else { throw!("Configure MONITORBOT_SMTP_URL.") };
                    let server = Rc::new(mail::Server::parse(&url)?);
                    smtp.replace(Some(server.clone()));
                    server
                }
            };
            let Some(from) = filled(&env, "MONITORBOT_EMAIL_FROM") else { throw!("Configure MONITORBOT_EMAIL_FROM.") };
            server.send(&mail::Mail::new(&from, &member.get("email").text_or_empty(), &title.text_or_empty(), &body)).await
        }
        "push" => {
            let token = filled(&env, &member.dig("push.tokenEnv").text());
            if !title.is_str() {
                throw!("A push needs a title.");
            }
            // A header takes only ASCII: each unit of JavaScript becomes one space.
            let title: String = title.text().chars().flat_map(|c| if (' '..='~').contains(&c) { vec![c] } else { vec![' '; c.len_utf16()] }).collect();
            let mut init = Init::post(body).header("Title", title.trim_matches(' ')).header("Priority", if notification.get("type") == "page.triggered" { "urgent" } else { "default" });
            if let Some(token) = token {
                init = init.header("Authorization", format!("Bearer {token}"));
            }
            post(&fetch, &member.dig("push.url").text(), init.header("Content-Type", "text/plain;charset=UTF-8")).await
        }
        "sms" => {
            let (sid, token, from) = twilio("SMS")?;
            let (url, init) = call(&sid, &token, "Messages", &[("To", &member.get("phone").text()), ("From", &from), ("Body", &body)]);
            post(&fetch, &url, init).await
        }
        "phone" => {
            let (sid, token, from) = twilio("voice")?;
            let (url, init) = call(&sid, &token, "Calls", &[("To", &member.get("phone").text()), ("From", &from), ("Twiml", &format!("<Response><Say>{}</Say></Response>", xml(&body)))]);
            post(&fetch, &url, init).await
        }
        _ => throw!("Unknown delivery channel."),
    }
}

/// One plain message to a managed subscriber. Alerts go through api/events.rs instead.
pub async fn send_chat(target: &V, event: &V, fetch: &Fetch, env: &Env) -> Result<()> {
    if is_chat(target) {
        if let Some(problem) = target_problem(&target.with(&obj! { "id": target.get("id").or("chat") }), env) {
            throw!("Chat target is not usable: {problem}.");
        }
        let fetch = fetch.clone();
        let patient: Fetch = Rc::new(move |url, init| fetch(url, init.timeout(TIMEOUT)));
        return send_chat_message(target, &chat_text(target, &event.get("title").or_else(|| event.get("type")).text()), &patient, env).await;
    }
    if target.get("kind") != "webhook" {
        throw!("Unknown chat integration.");
    }
    if !fetch(target.get("url").text(), Init::json(event).redirect(Redirect::Error).timeout(TIMEOUT)).await?.ok() {
        throw!("Chat delivery failed.");
    }
    Ok(())
}

pub async fn send_x(target: &V, event: &V, fetch: &Fetch, env: &Env) -> Result<()> {
    let Some(token) = filled(env, &target.get("tokenEnv").text()) else { throw!("Configure an X OAuth user access token.") };
    // X applies its current text/weighted-length rules. Provider rejection remains a failed durable delivery; this module never
    // silently claims a published post.
    let text = event.get("title").or_else(|| event.dig("data.title")).or_else(|| event.get("type"));
    let init = Init::post(obj! { "text": text }.json()).header("Authorization", format!("Bearer {token}")).header("Content-Type", "application/json");
    let response = fetch("https://api.x.com/2/tweets".into(), init.redirect(Redirect::Error).timeout(TIMEOUT)).await?;
    if !response.ok() {
        throw!("X rejected the status post.");
    }
    if response.json().await?.dig("data.id").falsy() {
        throw!("X did not confirm a post id.");
    }
    Ok(())
}

/// Hosted-backend webhook for asks and pages. The signature covers the exact body.
/// Delivery never blocks or fails its caller: one attempt plus bounded retries, then the event is dropped.
///
/// None without an address and a secret. The answer sends one payload and tells if it arrived. Node: retries 2, backoff 1000, timeout 5000.
pub fn create_cloud_webhook(url: &str, secret: &str, dry_run: bool, retries: u32, backoff: f64) -> Result<Option<CloudSend>> {
    cloud_webhook_with(crate::fetch::net(), url, secret, dry_run, retries, backoff)
}
fn cloud_webhook_with(fetch: Fetch, url: &str, secret: &str, dry_run: bool, retries: u32, backoff: f64) -> Result<Option<CloudSend>> {
    if url.is_empty() && secret.is_empty() {
        return Ok(None);
    }
    let Ok(target) = url::Url::parse(url) else { throw!("Cloud webhook needs a valid URL.") };
    if !is_safe(&target) || !target.username().is_empty() || target.password().is_some_and(|password| !password.is_empty()) {
        throw!("Cloud webhook needs an HTTPS URL without credentials.");
    }
    if text::len(secret) < 32 {
        throw!("Cloud webhook needs a secret of at least 32 characters.");
    }
    let (target, secret) = (target.to_string(), secret.to_string());
    Ok(Some(Rc::new(move |payload: V| {
        if dry_run {
            return async { false }.boxed_local();
        }
        let body = payload.json();
        let init = Init::post(body.clone()).header("Content-Type", "application/json").header("X-CState-Signature", format!("sha256={}", crypto::hmac_sha256_hex(&secret, &[body.as_bytes()])));
        let (init, event) = (init.redirect(Redirect::Error).timeout(5000.0), payload.get("event").text());
        let (fetch, target) = (fetch.clone(), target.clone());
        async move {
            for attempt in 0..=retries {
                if attempt > 0 {
                    js::sleep(backoff * 2f64.powi(attempt as i32 - 1)).await;
                }
                // Retry; destination details never enter logs.
                if fetch(target.clone(), init.clone()).await.is_ok_and(|response| response.ok()) {
                    return true;
                }
            }
            log_error!("Cloud webhook delivery failed for {}; the event was dropped.", re!(r"[^\w.]", "g").swap(event, ""));
            false
        }
        .boxed_local()
    })))
}
fn send_later(send: &CloudSend, payload: V) {
    let sending = send(payload);
    spawn(async move {
        sending.await;
    });
}
/// Optional fields of a security push. Only short plain strings pass; the hosted backend reads them to open the right screen.
fn security_fields(subject: &V) -> V {
    let [severity, finding, response, state, repo] = ["severity", "findingId", "responseId", "state", "repo"].map(|key| subject.get(key));
    let is_id = |id: &V| id.is_str() && re!(r"^[\w-]{1,80}$").test(id.s());
    obj! {
        ..(["critical", "high", "medium", "low", "info"].contains(&severity.s())).then(|| obj! { "severity": severity }),
        ..is_id(&finding).then(|| obj! { "findingId": finding }),
        ..is_id(&response).then(|| obj! { "responseId": &response }),
        ..(response.truthy() && state.is_str() && re!(r"^[a-z]{1,20}$").test(state.s())).then(|| obj! { "state": state }),
        ..(repo.is_str() && repo.truthy() && text::len(repo.s()) <= 100).then(|| obj! { "repo": repo }),
    }
}
/// Checks and incidents for the hosted backend, which pushes them to the apps and emails the people who turned email on.
/// An incident that a check opened says the same as the check, so only the check goes out. Maintenance is no alert.
pub fn cloud_events(send: Option<CloudSend>) -> CloudEvents {
    let Some(send) = send else { return Rc::new(|_, _| {}) };
    fn short(value: &V, max: usize) -> String {
        text::cut(text::trim(value.s()), max).to_string()
    }
    Rc::new(move |kind, data| {
        let (id, title, state) = (data.get("id"), data.get(if kind == "monitor.state.changed" { "name" } else { "title" }), data.get("state"));
        let title = short(&title, 300);
        let payload = if kind == "monitor.state.changed" && data.get("ok").is_bool() {
            let event = if data.get("ok").truthy() { "monitor.recovered" } else { "monitor.down" };
            obj! { "event": event, "id": format!("{}:{}", id.text(), js::now()), "title": v(title).or(&id), "monitorId": id }
        } else if kind == "record.published" && data.get("recordType") == "incident" && (data.get("kind").is_undefined() || ["incident", "outage"].contains(&data.get("kind").s())) && data.get("automated").falsy() && state != "archived" && !title.is_empty() {
            let opened = state == "active" && if data.has("previousState") { data.get("previousState") != "active" } else { data.get("revision") == 1 };
            let resolved = state == "completed" && data.get("previousState") != "completed";
            let (severity, affected) = (short(&data.get("severity"), 20), data.get("affected"));
            obj! {
                "event": if opened { "incident.opened" } else if resolved { "incident.resolved" } else { "incident.updated" },
                "id": format!("{}:{}", id.text(), data.get("revision").nullish_else(|| v(js::now())).text()), "title": title, "recordId": id, "detail": short(&data.get("summary"), 2000),
                ..(!severity.is_empty()).then(|| obj! { "severity": severity }),
                ..(affected.is_arr() && !affected.is_empty()).then(|| obj! { "affected": affected.map(|name| v(short(name, 100))).filter(V::truthy).slice(0, Some(20)) }),
            }
        } else {
            return;
        };
        send_later(&send, obj! { ..payload, "target": "all", "user_emails": arr![] });
    })
}
/// Maps ask/page changes to the hosted-backend payload. Member emails are the only addresses this service knows.
pub fn cloud_notifier(send: Option<CloudSend>, members: Rc<dyn Fn() -> V>) -> Notify {
    let Some(send) = send else { return Rc::new(|_, _, _| {}) };
    Rc::new(move |event, subject, member_ids| {
        let (page, all) = (event.starts_with("page."), members());
        let ids: Vec<String> = if page { member_ids.or_else(|| subject.get("recipients")).list().iter().map(V::text).collect() } else { all.keys().iter().map(ToString::to_string).collect() };
        let emails: V = ids.iter().map(|id| all.get(id).get("email")).filter(V::truthy).collect();
        let (detail, record) = (subject.get("detail"), subject.get("recordId"));
        let has_detail = detail.truthy();
        send_later(&send, obj! {
            "event": event, "id": subject.get("id"), "title": subject.get("title"), "detail": detail.or(""),
            ..(!page).then(|| obj! { "hasDetail": has_detail }), ..record.truthy().then(|| obj! { "recordId": record }), ..security_fields(subject),
            "target": if page { "oncall" } else { "all" }, "user_emails": emails.unique()
        });
    })
}
/// Asks and pages reach the native apps through cState Cloud, and chat channels and signed webhooks through the outbox.
/// The outbox never gets the detail of an ask or a page: it can hold commands. Security events enter the outbox themselves.
pub fn team_notifier(cloud: Notify, events: Rc<EventDispatcher>, store: Rc<StateStore>, members: Rc<dyn Fn() -> V>) -> Notify {
    Rc::new(move |event, subject, member_ids| {
        if event != "page.acknowledged" {
            cloud(event, subject, member_ids);
        }
        if !re!(r"^(ask|page)\.").test(event) || events.dry_run {
            return;
        }
        let name = |id: &V| members().by(id).get("name").or(id);
        let [agent, by_page, by_ask] = ["agent", "acknowledgedBy", "answeredBy"].map(|key| subject.get(key));
        let shared = obj! { "id": subject.get("id"), "title": subject.get("title"), ..agent.truthy().then(|| obj! { "agent": agent }) };
        let data = if event.starts_with("page.") {
            obj! {
                ..shared, "status": subject.get("status"), "monitorId": subject.get("monitorId").or_null(), "people": member_ids.or_else(|| subject.get("recipients")).list().iter().map(name).collect::<V>(),
                "escalated": member_ids.truthy(), ..by_page.truthy().then(|| obj! { "by": name(&by_page) })
            }
        } else {
            obj! {
                ..shared, "kind": subject.get("kind"), "state": subject.get("state"), "device": subject.get("device").or_null(), "hasDetail": subject.get("detail").truthy(),
                "expiresAt": iso(date::time_of(&subject.get("expiresAt"))), ..by_ask.truthy().then(|| obj! { "by": by_ask })
            }
        };
        let (event, events, store) = (event.to_string(), events.clone(), store.clone());
        spawn(async move {
            let queued = store.exclusive(async {
                events.enqueue(&event, &data).await?;
                store.save()
            });
            if let Err(error) = queued.await {
                log_error!("The {event} alert was not queued: {}", error.message);
            }
        });
    })
}

/// Plain text mails: the address of the server, the message and the session.
mod mail {
    use std::time::Duration;

    use lettre::transport::smtp::{
        authentication::{Credentials, Mechanism},
        client::{AsyncSmtpConnection, TlsParameters},
        extension::{ClientId, Extension},
    };

    use super::addresses::{self, Address};
    use crate::prelude::*;

    /// `smtp://user:password@host:port?name=…`, or `smtps://` for TLS from the start.
    pub struct Server {
        host: String,
        port: u16,
        tls: bool,
        auth: Option<(String, String)>,
        name: String,
        method: String,
        server_name: Option<String>,
        check_certificate: bool,
        ignore_tls: bool,
        require_tls: bool,
        optional_tls: bool,
        /// Milliseconds for the connection, for the greeting, and for each answer after that.
        waits: [f64; 3],
    }
    impl Server {
        pub fn parse(address: &str) -> Result<Server> {
            let address = address.trim_matches(|c| c <= ' ');
            // `smtp:host` is `smtp://host`.
            let address = re!(r"^([a-zA-Z][a-zA-Z0-9+.-]*:)(?!//)([\s\S]+)$").swap(address, "$1//$2");
            let url = url::Url::parse(&address).map_err(|_| super::invalid_url())?;
            let decoded = |part: &str| text::decode_component(part).unwrap_or_else(|| part.to_string());
            let host = match url.host_str().unwrap_or_default() {
                "" => String::new(),
                host if host.starts_with('[') => host.trim_matches(['[', ']']).to_string(),
                host => {
                    let host = decoded(host);
                    let known = if re!(r"[\x00-\x20#/:<>?@\[\\\]^|\x7f]").test(&host) { None } else { url::Host::parse(&host).ok() };
                    known.ok_or_else(super::invalid_url)?.to_string()
                }
            };
            // The first value of a name counts. The text "true" and a number other than 0 are on.
            let option = |name: &str| url.query_pairs().find(|(key, _)| key == name).map(|(_, value)| value.to_string()).filter(|value| !value.is_empty());
            let is_on = |name: &str| option(name).is_some_and(|value| value != "false" && text::number(&value) != 0.0);
            let tls = match url.scheme() {
                "smtp" => false,
                "smtps" => true,
                _ => is_on("secure") || option("secure").is_none() && url.port() == Some(465),
            };
            let port = url.port().filter(|port| *port > 0).or_else(|| option("port").and_then(|port| port.parse().ok()).filter(|port| *port > 0));
            let (user, password) = (decoded(url.username()), decoded(url.password().unwrap_or_default()));
            let require_tls = is_on("requireTLS");
            Ok(Server {
                host: Some(host).filter(|host| !host.is_empty()).or_else(|| option("host")).unwrap_or_else(|| "localhost".into()),
                port: port.unwrap_or(if tls { 465 } else { 587 }),
                tls,
                auth: (!user.is_empty() || !password.is_empty()).then_some((user, password)),
                name: re!(r"[\r\n]+", "g").swap(option("name").unwrap_or_else(own_name), ""),
                method: option("authMethod").unwrap_or_default().trim().to_uppercase(),
                server_name: option("tls.servername").or_else(|| option("servername")),
                check_certificate: option("tls.rejectUnauthorized").as_deref() != Some("false"),
                ignore_tls: !require_tls && is_on("ignoreTLS"),
                require_tls,
                optional_tls: !require_tls && is_on("opportunisticTLS"),
                waits: ["connectionTimeout", "greetingTimeout", "socketTimeout"].map(|name| option(name).map(|ms| text::number(&ms)).filter(|ms| *ms > 0.0).unwrap_or(super::TIMEOUT)),
            })
        }
        fn tls_settings(&self) -> Result<TlsParameters> {
            let name = self.server_name.clone().unwrap_or_else(|| self.host.clone());
            TlsParameters::builder(name).dangerous_accept_invalid_certs(!self.check_certificate).dangerous_accept_invalid_hostnames(!self.check_certificate).build().map_err(failed)
        }
        /// One connection for one mail.
        pub async fn send(&self, mail: &Mail) -> Result<()> {
            let [connect, greeting, answer] = self.waits;
            let limit = |ms: f64| Duration::from_millis(ms as u64);
            crate::fetch::install_crypto();
            let hello = ClientId::Domain(self.name.clone());
            let tls = if self.tls { Some(self.tls_settings()?) } else { None };
            let open = || async {
                let opened = AsyncSmtpConnection::connect_tokio1((self.host.as_str(), self.port), Some(limit(connect)), &hello, tls.clone(), None);
                js::with_timeout(connect + greeting, "Greeting never received", async { opened.await.map_err(failed) }).await
            };
            let mut server = open().await?;
            let mut login_allowed = true;
            if !self.tls && !self.ignore_tls && (server.can_starttls() || self.require_tls) {
                let settings = self.tls_settings()?;
                if let Err(error) = js::with_timeout(answer, "Timeout", async { Ok(server.starttls(settings, &hello).await) }).await? {
                    if !self.optional_tls || !error.is_permanent() && !error.is_transient() {
                        return Err(failed(error));
                    }
                    // The server refused. Go on without encryption, and then no password goes out.
                    server = open().await?;
                    login_allowed = false;
                }
            }
            let known = |mechanism| server.server_info().supports_feature(Extension::Authentication(mechanism));
            let offered: Vec<Mechanism> = [Mechanism::Plain, Mechanism::Login].into_iter().filter(|mechanism| known(*mechanism)).collect();
            if let (Some((user, password)), true, Some(first)) = (&self.auth, login_allowed, offered.first()) {
                if user.is_empty() || password.is_empty() {
                    throw!("Missing credentials for \"{first}\"");
                }
                let mechanism = match self.method.as_str() { "PLAIN" => Mechanism::Plain, "LOGIN" => Mechanism::Login, _ => *first };
                js::with_timeout(answer, "Timeout", async { server.auth(&[mechanism], &Credentials::new(user.clone(), password.clone())).await.map_err(failed) }).await?;
            }
            if mail.to.is_empty() {
                throw!("No recipients defined");
            }
            if let Some(wrong) = std::iter::once(&mail.from).chain(&mail.to).find(|address| address.contains(['\r', '\n', '<', '>'])) {
                throw!("Invalid address {}", v(wrong).json());
            }
            let wide = server.server_info().supports_feature(Extension::SmtpUtfEight) && std::iter::once(&mail.from).chain(&mail.to).any(|address| !address.is_ascii());
            js::with_timeout(answer, "Timeout", async { server.command(format!("MAIL FROM:<{}>{}\r\n", mail.from, if wide { " SMTPUTF8" } else { "" })).await.map_err(failed) }).await?;
            let mut accepted = 0;
            for to in &mail.to {
                let reply = js::with_timeout(answer, "Timeout", async { Ok(server.command(format!("RCPT TO:<{to}>\r\n")).await) }).await?;
                match reply {
                    Ok(_) => accepted += 1,
                    Err(error) if error.is_permanent() || error.is_transient() => {}
                    Err(error) => return Err(failed(error)),
                }
            }
            if accepted == 0 {
                throw!("Can't send mail - all recipients were rejected");
            }
            js::with_timeout(answer, "Timeout", async { server.command("DATA\r\n").await.map_err(failed) }).await?;
            js::with_timeout(answer, "Timeout", async { server.message(&mail.raw).await.map_err(failed) }).await?;
            Ok(())
        }
    }
    fn failed(error: lettre::transport::smtp::Error) -> Error {
        Error::new(error.to_string())
    }
    /// The name for EHLO: the name of this computer when it has a domain.
    fn own_name() -> String {
        let name = ClientId::default().to_string();
        if !name.contains('.') || name.starts_with('[') {
            "[127.0.0.1]".into()
        } else if re!(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$").test(&name) {
            format!("[{name}]")
        } else {
            name
        }
    }

    /// A message with its envelope. `raw` has the headers and the text.
    pub struct Mail {
        pub from: String,
        pub to: Vec<String>,
        pub raw: Vec<u8>,
    }
    impl Mail {
        pub fn new(from: &str, to: &str, subject: &str, body: &str) -> Mail {
            let (from, to) = (addresses::parse(from), addresses::parse(to));
            let (from_header, senders) = write_addresses(&from);
            let (to_header, recipients) = write_addresses(&to);
            let sender = senders.into_iter().next().unwrap_or_default();
            let plain = !re!(r"[\x00-\x08\x0b\x0c\x0e-\x1f\u0080-\u{10ffff}]").test(body);
            let long = body.len() > 128 * 1024 || body.split(['\n', '\r']).any(|line| line.len() > 76);
            let (encoding, content) = if plain && !long {
                ("7bit", body.to_string())
            } else if mostly_latin(body) {
                ("quoted-printable", quoted_printable(body.as_bytes()))
            } else {
                ("base64", crypto::base64(body).as_bytes().chunks(76).map(|line| String::from_utf8_lossy(line)).collect::<Vec<_>>().join("\r\n"))
            };
            let id = format!("<{}@{}>", [4, 2, 2, 2, 6].map(crypto::random_hex).join("-"), Some(sender.as_str()).filter(|sender| !sender.is_empty()).unwrap_or("localhost").rsplit('@').next().unwrap_or_default());
            let headers = [
                ("From", from_header),
                ("To", to_header),
                ("Subject", header_text(&re!(r"\r?\n|\r", "g").swap(subject, " "))),
                ("Message-ID", id),
                ("Content-Transfer-Encoding", encoding.into()),
                ("Date", chrono::Utc::now().format("%a, %d %b %Y %H:%M:%S +0000").to_string()),
                ("MIME-Version", "1.0".into()),
                ("Content-Type", "text/plain; charset=utf-8".into()),
            ];
            let lines: Vec<String> = headers.into_iter().filter(|(_, value)| !text::trim(value).is_empty()).map(|(name, value)| fold(&format!("{name}: {value}"))).collect();
            // Every line ends with CRLF, whatever the text had.
            let raw = re!(r"\r\n|\r|\n", "g").swap(format!("{}\r\n\r\n{content}", lines.join("\r\n")), "\r\n");
            Mail { from: sender.trim().into(), to: recipients.iter().map(|to| to.trim().into()).collect(), raw: raw.into_bytes() }
        }
    }
    /// The value of the header, and every address in it once.
    fn write_addresses(list: &[Address]) -> (String, Vec<String>) {
        fn write(list: &[Address], unique: &mut Vec<String>) -> String {
            let mut out = Vec::new();
            for entry in list {
                if let Some(group) = &entry.group {
                    out.push(format!("{}:{};", name(&entry.name), text::trim(&write(group, unique))));
                } else if !entry.address.is_empty() {
                    let address = addresses::normalize(&entry.address);
                    // Outside of angle brackets a comma or a semicolon in an address would read as one more recipient.
                    out.push(match entry.name.as_str() {
                        "" if re!(r#"^[^\s"(),:;<>@\[\\\]]+@[^\s"(),:;<>@\[\\\]]+$"#).test(&address) => address.clone(),
                        "" => format!("<{address}>"),
                        text => format!("{} <{address}>", name(text)),
                    });
                    if !unique.contains(&address) {
                        unique.push(address);
                    }
                }
            }
            out.join(", ")
        }
        fn name(name: &str) -> String {
            if re!(r"^[\w ]*$").test(name) {
                name.into()
            } else if re!(r"^[\x20-\x7e]*$").test(name) {
                addresses::quote(name)
            } else {
                encoded_word(name)
            }
        }
        let mut unique = Vec::new();
        (write(list, &mut unique), unique)
    }
    /// Whether a text has more latin letters than other characters outside of ASCII: then it stays readable as quoted-printable.
    fn mostly_latin(text: &str) -> bool {
        let (mut latin, mut other) = (0, 0);
        for c in text.chars() {
            if c.is_ascii_alphabetic() {
                latin += 1;
            } else if c >= '\u{80}' || c < ' ' && !['\t', '\n', '\r'].contains(&c) {
                other += c.len_utf16();
            }
        }
        other < latin
    }
    fn header_text(value: &str) -> String {
        if re!(r#"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f"\u0080-\u{10ffff}]"#).test(value) { encoded_word(value) } else { value.into() }
    }
    /// `=?UTF-8?Q?…?=`, in parts that leave room for 52 characters.
    fn encoded_word(value: &str) -> String {
        let (kind, parts) = if mostly_latin(value) {
            let value: String = escape(value.as_bytes(), None).chars().map(|c| match c {
                ' ' => "_".into(),
                'a'..='z' | 'A'..='Z' | '0'..='9' | '!' | '*' | '+' | '-' | '/' | '=' => c.to_string(),
                c => format!("={:02X}", c as u32),
            }).collect();
            ("Q", if value.len() > 40 { split_escaped(&value) } else { vec![value] })
        } else if crypto::base64(value).len() > 30 {
            let mut parts = vec![String::new()];
            for c in value.chars() {
                match parts.last_mut() {
                    Some(last) if last.is_empty() || last.len() + c.len_utf8() <= 30 => last.push(c),
                    _ => parts.push(c.into()),
                }
            }
            ("B", parts.iter().map(crypto::base64).collect())
        } else {
            ("B", vec![crypto::base64(value)])
        };
        let words = format!("=?UTF-8?{kind}?{}", parts.join(&format!("?= =?UTF-8?{kind}?")));
        if words.ends_with("?=") { words } else { words + "?=" }
    }
    /// Parts of at most 40 characters that cut no `=XX` and no character of UTF-8.
    fn split_escaped(mut rest: &str) -> Vec<String> {
        let mut out = Vec::new();
        while !rest.is_empty() {
            let mut end = rest.len().min(40);
            if let Some(found) = re!(r"=[0-9A-F]?$", "i").exec(&rest[..end]) {
                end = found.start;
            }
            let widest = if end > 0 { end } else { rest.len().min(40) };
            while end > 0 {
                let next = rest.get(end..end + 3).filter(|next| next.starts_with('=')).and_then(|next| u8::from_str_radix(&next[1..], 16).ok());
                if !next.is_some_and(|byte| (0x80..0xc2).contains(&byte)) {
                    break;
                }
                end = end.saturating_sub(3);
            }
            let end = if end > 0 { end } else { widest };
            out.push(rest[..end].to_string());
            rest = &rest[end..];
        }
        out
    }
    /// Folds a header before the last space that fits into 76 characters.
    fn fold(line: &str) -> String {
        let units: Vec<u16> = line.encode_utf16().collect();
        let is_space = |unit: &u16| char::from_u32(u32::from(*unit)).is_some_and(addresses::is_space);
        let (mut out, mut at): (Vec<u16>, usize) = (Vec::new(), 0);
        while at < units.len() {
            if units.len() - at < 76 {
                out.extend(&units[at..]);
                break;
            }
            let part = &units[at..at + 76];
            let mut end = part.len();
            // The run of spaces in front of the last word.
            let run = part.iter().rposition(is_space).map(|last| part[..last].iter().rposition(|unit| !is_space(unit)).map_or(0, |before| before + 1));
            match run {
                Some(start) if start > 0 => end = start,
                _ => end += units[at + end..].iter().take_while(|unit| !is_space(unit)).count(),
            }
            out.extend(&units[at..at + end]);
            at += end;
            if at < units.len() {
                out.extend("\r\n".encode_utf16());
            }
        }
        String::from_utf16_lossy(&out)
    }

    /// `=XX` for what quoted-printable cannot show, and for a space at the end of a line. `next` is the byte after the data.
    fn escape(data: &[u8], next: Option<u8>) -> String {
        let mut out = String::with_capacity(data.len() * 2);
        for (at, byte) in data.iter().enumerate() {
            let ends = matches!(data.get(at + 1).copied().or(next), None | Some(b'\n' | b'\r'));
            match byte {
                b' ' | b'\t' if ends => out.push_str(&format!("={byte:02X}")),
                b'\t' | b'\n' | b'\r' | b' '..=b'<' | b'>'..=b'~' => out.push(char::from(*byte)),
                _ => out.push_str(&format!("={byte:02X}")),
            }
        }
        out
    }
    fn quoted_printable(data: &[u8]) -> String {
        const SLICE: usize = 64 * 1024;
        // Spaces at the end wait until it is clear that nothing follows.
        let end = data.iter().rposition(|byte| ![b' ', b'\t'].contains(byte)).map_or(0, |last| last + 1);
        let end = if data.len() - end > SLICE { data.len() } else { end };
        let (mut out, mut line) = (String::new(), String::new());
        for part in [&data[..end], &data[end..]] {
            for (at, slice) in part.chunks(SLICE).enumerate() {
                let whole = wrap(&(line + &escape(slice, part.get((at + 1) * SLICE).copied())));
                // The last line stays open: only what follows shows if it needs a soft break.
                let open = whole.rfind('\n').map_or(0, |last| last + 1);
                out.push_str(&whole[..open]);
                line = whole[open..].to_string();
            }
        }
        out + &line
    }
    /// Soft line breaks for lines over 76 characters. The text is ASCII.
    fn wrap(text: &str) -> String {
        const MAX: usize = 76;
        const MARGIN: usize = 25;
        if text.len() <= MAX {
            return text.into();
        }
        let (mut out, mut at) = (String::with_capacity(text.len() + text.len() / 50), 0);
        while at < text.len() {
            let mut line = &text[at..text.len().min(at + MAX)];
            let tail = line.len().saturating_sub(MARGIN);
            let broken = line.find("\r\n").map(|found| found + 2).or_else(|| line.ends_with('\n').then_some(line.len())).or_else(|| line[tail..].rfind('\n').filter(|found| !line[tail + found..].contains('\r')).map(|found| tail + found + 1));
            if let Some(end) = broken {
                out.push_str(&line[..end]);
                at += end;
                continue;
            }
            if let Some(found) = line[tail..].rfind([' ', '\t', '.', ',', '!', '?']).filter(|_| line.len() > MAX - MARGIN) {
                line = &line[..tail + found + 1];
            } else if re!(r"=[\da-f]{0,2}$", "i").test(line) {
                if let Some(found) = re!(r"=[\da-f]?$", "i").exec(line) {
                    line = &line[..found.start];
                }
                // A character of UTF-8 stays on one line.
                while line.len() > 3 && line.len() < text.len() - at && !re!(r"^(?:=[\da-f]{2}){1,4}$", "i").test(line) {
                    let Some(code) = re!(r"=([\da-f]{2})$", "i").exec(line).and_then(|found| u8::from_str_radix(found.s(1), 16).ok()).filter(|code| *code >= 128) else { break };
                    line = &line[..line.len() - 3];
                    if code >= 0xc0 {
                        break;
                    }
                }
            }
            if line.is_empty() {
                line = &text[at..text.len().min(at + MAX)];
            }
            let more = at + line.len() < text.len() && !line.ends_with('\n');
            if more && line.len() == MAX {
                line = &line[..MAX - if re!(r"=[\da-f]{2}$", "i").test(line) { 3 } else { 1 }];
            }
            out.push_str(line);
            at += line.len();
            if more {
                out.push_str("=\r\n");
            }
        }
        out
    }
}

/// The address fields of a mail, with the rules of nodemailer: what a person typed is read as far as it can be, and an address
/// is never taken out of a quoted text or a comment.
mod addresses {
    use crate::prelude::*;

    /// A mailbox, or a group with its members.
    #[derive(Default)]
    pub struct Address {
        pub address: String,
        pub name: String,
        pub group: Option<Vec<Address>>,
    }
    pub fn is_space(c: char) -> bool {
        c.is_whitespace() && c != '\u{85}' || c == '\u{feff}'
    }
    pub fn quote(value: &str) -> String {
        format!("\"{}\"", re!(r#"["\\]"#, "g").replace(value, |found| format!("\\{}", found.s(0))))
    }
    pub fn parse(field: &str) -> Vec<Address> {
        fn tidy(list: &mut [Address]) {
            for entry in list {
                match &mut entry.group {
                    Some(group) => tidy(group),
                    None => entry.address = normalize(&entry.address),
                }
            }
        }
        let mut list = read(field);
        tidy(&mut list);
        list
    }

    // ---------- the form for the header and the envelope ----------
    pub fn normalize(address: &str) -> String {
        let address = re!(r"[\x00-\x1F\x7F<>]+", "g").swap(address, " ");
        let address = text::trim(&address);
        let Some(at) = domain_at(address).filter(|_| !address.is_empty()) else { return if address.is_empty() { String::new() } else { local_part(address) } };
        let (user, domain) = (&address[..at], &address[at + 1..]);
        format!("{}@{}", local_part(user), domain_name(&domain.to_lowercase(), !user.is_ascii()))
    }
    fn local_part(user: &str) -> String {
        let atoms = re!(r"^[A-Za-z0-9!#$%&'*+\-/=?^_`{|}~\u0080-\u{10ffff}]+(?:\.[A-Za-z0-9!#$%&'*+\-/=?^_`{|}~\u0080-\u{10ffff}]+)*$");
        if atoms.test(user) || re!(r#"^"(?:[^"\\]|\\[\s\S])*"$"#).test(user) { user.into() } else { quote(user) }
    }
    /// The domain in ASCII, or in Unicode when the part before the @ needs it anyway. What is no domain stays as it is.
    fn domain_name(domain: &str, unicode: bool) -> String {
        if let Some(ascii) = (!re!(r"[/\\?#%\x00-\x20\x7F]").test(domain)).then(|| url::Host::parse(domain).ok()).flatten().map(|host| host.to_string()) {
            let readable = if unicode { url::quirks::domain_to_unicode(&ascii) } else { String::new() };
            return if readable.is_empty() { ascii } else { readable };
        }
        let labels: Vec<&str> = domain.split(['.', '\u{3002}', '\u{ff0e}', '\u{ff61}']).collect();
        if unicode || domain.is_ascii() || domain.chars().count() > 253 || labels.iter().any(|label| label.chars().count() > 63) {
            return domain.into();
        }
        labels.into_iter().map(|label| if label.is_ascii() { label.into() } else { format!("xn--{}", punycode(label)) }).collect::<Vec<String>>().join(".")
    }
    /// RFC 3492
    fn punycode(label: &str) -> String {
        let points: Vec<u32> = label.chars().map(u32::from).collect();
        let mut out: String = label.chars().filter(char::is_ascii).collect();
        let basic = out.len() as u32;
        let (mut done, mut code, mut delta, mut bias) = (basic, 128, 0u32, 72);
        if basic > 0 {
            out.push('-');
        }
        while let Some(next) = points.iter().copied().filter(|point| *point >= code).min() {
            delta = delta.saturating_add((next - code).saturating_mul(done + 1));
            code = next;
            for point in &points {
                if *point < code {
                    delta += 1;
                }
                if *point == code {
                    let (mut rest, mut place) = (delta, 36);
                    loop {
                        let limit = (place as i64 - bias as i64).clamp(1, 26) as u32;
                        let digit = if rest < limit { rest } else { limit + (rest - limit) % (36 - limit) };
                        out.push(char::from(if digit < 26 { b'a' + digit as u8 } else { b'0' + digit as u8 - 26 }));
                        if rest < limit {
                            break;
                        }
                        rest = (rest - limit) / (36 - limit);
                        place += 36;
                    }
                    delta = if done == basic { delta / 700 } else { delta / 2 };
                    delta += delta / (done + 1);
                    let mut steps = 0;
                    while delta > 455 {
                        delta /= 35;
                        steps += 36;
                    }
                    bias = steps + 36 * delta / (delta + 38);
                    delta = 0;
                    done += 1;
                }
            }
            delta += 1;
            code += 1;
        }
        out
    }
    /// The @ in front of the domain. A domain in brackets can hold an @ of its own.
    fn domain_at(address: &str) -> Option<usize> {
        re!(r"@(\[[^\[\]\\]*\])$").exec(address).map(|found| found.start).or_else(|| address.rfind('@'))
    }

    // ---------- tokens ----------
    struct Token {
        operator: bool,
        /// The next character follows without a space.
        glued: bool,
        value: String,
    }
    #[derive(Default)]
    struct Reader {
        tokens: Vec<Token>,
        /// The last token is a text that still grows.
        open: bool,
        closer: Option<char>,
        escaped: bool,
        in_literal: bool,
        after_at: bool,
        in_group: bool,
        inner: Inner,
    }
    /// What is open inside of angle brackets or a comment.
    #[derive(Default)]
    struct Inner {
        quoted: bool,
        comments: usize,
        literal: bool,
        escaped: bool,
    }
    impl Reader {
        fn operator(&mut self, c: char, glued: bool, closer: Option<char>) {
            self.open = false;
            self.tokens.push(Token { operator: true, glued, value: c.into() });
            // A comment does not part the @ from the [ after it.
            if c != '(' && c != ')' {
                self.after_at = false;
            }
            self.closer = closer;
            self.inner = Inner::default();
        }
        fn take(&mut self, c: char, next: Option<char>) {
            // The colon of `user@[IPv6:…]` starts no group. A separator ends the brackets, so an open one cannot swallow the next address.
            if !self.escaped && self.closer.is_none() {
                if !self.in_literal && c == '[' && self.after_at {
                    self.in_literal = true;
                } else if self.in_literal && matches!(c, ']' | ',' | ';') {
                    self.in_literal = false;
                }
            }
            let mut nested = false;
            if self.closer == Some('>') {
                nested = self.is_inside(c);
                if !nested && c == ';' && self.in_group {
                    self.open = false;
                    self.closer = None;
                    self.inner = Inner::default();
                }
            } else if self.closer == Some(')') && !self.escaped {
                if c == '(' {
                    self.inner.comments += 1;
                } else if c == ')' && self.inner.comments > 0 {
                    self.inner.comments -= 1;
                    nested = true;
                }
            }
            if !self.escaped {
                if self.closer == Some(c) && !nested {
                    return self.operator(c, next.is_some_and(|next| !matches!(next, ' ' | '\t' | '\r' | '\n' | ',' | ';')), None);
                }
                if self.closer.is_none() && !(self.in_literal && c == ':') && matches!(c, '"' | '(' | '<' | ',' | ':' | ';') {
                    self.in_group = c == ':' || c != ';' && self.in_group;
                    return self.operator(c, false, match c { '"' => Some('"'), '(' => Some(')'), '<' => Some('>'), _ => None });
                }
                if matches!(self.closer, Some('"' | ')')) && c == '\\' {
                    self.escaped = true;
                    return;
                }
            }
            if !self.open {
                self.tokens.push(Token { operator: false, glued: false, value: String::new() });
                self.open = true;
            }
            let c = if c == '\n' { ' ' } else { c };
            if c >= ' ' || c == '\t' {
                if let Some(last) = self.tokens.last_mut() {
                    last.value.push(c);
                }
                if self.closer.is_none() && c != ' ' && c != '\t' {
                    self.after_at = c == '@';
                }
            }
            self.escaped = false;
        }
        /// Whether the character is inside of a quoted text, a comment or brackets, which the closing `>` must not be read from.
        fn is_inside(&mut self, c: char) -> bool {
            let inner = &mut self.inner;
            if std::mem::take(&mut inner.escaped) {
                return true;
            }
            if inner.quoted {
                inner.escaped = c == '\\';
                inner.quoted = c != '"';
            } else if inner.comments > 0 {
                inner.escaped = c == '\\';
                match c {
                    '(' => inner.comments += 1,
                    ')' => inner.comments -= 1,
                    _ => {}
                }
            } else if inner.literal {
                inner.literal = c != ']';
            } else if c == '"' {
                inner.quoted = true;
            } else if c == '(' {
                inner.comments = 1;
            } else if c == '[' && self.after_at {
                inner.literal = true;
            } else {
                if !is_space(c) {
                    self.after_at = c == '@';
                }
                return false;
            }
            true
        }
    }
    fn tokenize(field: &str) -> Vec<Token> {
        let mut reader = Reader::default();
        let mut chars = field.chars().peekable();
        while let Some(c) = chars.next() {
            reader.take(c, chars.peek().copied());
        }
        for token in reader.tokens.iter_mut().filter(|token| !token.operator) {
            token.value = text::trim(&token.value).to_string();
        }
        reader.tokens.retain(|token| !token.value.is_empty());
        reader.tokens
    }

    // ---------- one address ----------
    struct Text {
        value: String,
        quoted: bool,
        /// Where the @ after a quoted local part is.
        local: Option<usize>,
    }
    impl From<String> for Text {
        fn from(value: String) -> Text {
            Text { value, quoted: false, local: None }
        }
    }
    #[derive(Default)]
    struct Parts {
        address: Vec<String>,
        comment: Vec<String>,
        text: Vec<Text>,
        /// The text came out of a comment. It can name a mailbox, but it is never one.
        from_comment: bool,
    }
    impl Parts {
        fn text(&self) -> String {
            self.text.iter().map(|text| text.value.as_str()).collect::<Vec<_>>().join(" ")
        }
    }
    fn collect(tokens: &[Token]) -> Parts {
        let mut parts = Parts::default();
        let (mut state, mut in_quotes, mut pure_quoted) = ('t', false, false);
        for (at, token) in tokens.iter().enumerate() {
            if token.operator {
                in_quotes = token.value == "\"" && !in_quotes;
                state = match token.value.as_str() { "<" => '<', "(" => '(', _ => 't' };
                continue;
            }
            let before = at.checked_sub(1).map(|at| &tokens[at]);
            let is_quote = |token: &Token| token.operator && token.value == "\"";
            // An empty quoted text leaves no token of its own, only its two quotes.
            let after_empty = before.is_some_and(|before| is_quote(before) && before.glued) && at > 1 && is_quote(&tokens[at - 2]);
            let starts_at = token.value.starts_with('@');
            // A comment stands for a space: it joins two parts only beside an @.
            let joins = |held: Option<&str>| held.is_some_and(|held| before.is_some_and(|before| before.glued && (!before.operator || before.value != ")" || held.ends_with('@') || starts_at)));
            if state == 't' {
                match parts.text.last_mut() {
                    Some(last) if joins(Some(&last.value)) => {
                        if !in_quotes {
                            if pure_quoted && starts_at {
                                last.local = Some(last.value.len());
                            }
                            pure_quoted = false;
                        }
                        last.quoted |= in_quotes;
                        last.value.push_str(&token.value);
                    }
                    _ => {
                        parts.text.push(Text { value: token.value.clone(), quoted: in_quotes || after_empty, local: (after_empty && starts_at).then_some(0) });
                        pure_quoted = in_quotes;
                    }
                }
            } else {
                let list = if state == '<' { &mut parts.address } else { &mut parts.comment };
                match list.last_mut() {
                    Some(last) if joins(Some(last)) => last.push_str(&token.value),
                    _ => list.push(token.value.clone()),
                }
            }
        }
        if parts.text.is_empty() && !parts.comment.is_empty() {
            parts.text = std::mem::take(&mut parts.comment).into_iter().map(Text::from).collect();
            parts.from_comment = true;
        }
        parts
    }
    /// The content of angle brackets without its comments and without an old route (`<@relay:user@example.com>`).
    fn without_comments(address: &str) -> (String, Vec<String>) {
        let (mut comments, mut comment, mut depth) = (Vec::new(), String::new(), 0);
        let (mut out, mut closer, mut space, mut quoted, mut route) = (String::new(), None, false, false, None);
        let mut chars = address.chars();
        while let Some(c) = chars.next() {
            if depth > 0 {
                match c {
                    '\\' => comment.push(chars.next().unwrap_or(c)),
                    ')' if depth == 1 => {
                        depth = 0;
                        comments.push(text::trim(&std::mem::take(&mut comment)).to_string());
                        space = !out.ends_with('@');
                    }
                    _ => {
                        depth = if c == '(' { depth + 1 } else if c == ')' { depth - 1 } else { depth };
                        comment.push(c);
                    }
                }
                continue;
            }
            if space && c != '(' {
                space = false;
                if c != '@' && c != '<' && !is_space(c) {
                    out.push(' ');
                }
            }
            if let Some(end) = closer {
                if c == '\\' && end == '"' {
                    out.push(c);
                    out.extend(chars.next());
                    continue;
                }
                closer = closer.filter(|end| *end != c);
            } else {
                match c {
                    '"' => {
                        closer = Some('"');
                        quoted = true;
                    }
                    ':' if route.is_none() && !quoted && text::trim_start(&out).starts_with('@') => route = Some(out.len() + 1),
                    '[' => closer = Some(']'),
                    '(' => {
                        depth = 1;
                        continue;
                    }
                    // What stands in front of a second < is dropped.
                    '<' => {
                        out.clear();
                        comments.clear();
                        quoted = false;
                        route = None;
                        continue;
                    }
                    _ => {}
                }
            }
            out.push(c);
        }
        if let Some(mailbox) = route.and_then(|route| out.get(route..)).filter(|rest| rest.contains('@')) {
            out = mailbox.to_string();
        }
        if depth > 0 {
            comments.push(text::trim(&comment).to_string());
        }
        comments.retain(|comment| !comment.is_empty());
        (text::trim(&out).to_string(), comments)
    }
    fn is_address(value: &str) -> bool {
        re!(r"^[^@\s]+@[^@\s]+$").test(value) || re!(r"^[^@\s]+@\[[^\[\]\\\s]*\]$").test(value)
    }
    /// Puts the quotes back on a local part that needs them, so nobody splits the domain off at the wrong @.
    fn quote_local(address: &str) -> String {
        let Some(at) = domain_at(address) else { return address.into() };
        let user = &address[..at];
        if re!(r#"^[^\s"(),:;<>@\[\\\]]+$"#).test(user) || re!(r#"^"(?:[^"\\]|\\[\s\S])*"$"#).test(user) { address.into() } else { format!("{}@{}", quote(user), &address[at + 1..]) }
    }
    /// The value without the spaces beside the @.
    fn join_at(value: &str, at: Option<usize>) -> String {
        at.map_or_else(|| value.into(), |at| format!("{}@{}", text::trim_end(&value[..at]), text::trim_start(&value[at + 1..])))
    }
    /// The same for the @ in front of the domain, when it is clear which one that is.
    fn collapse(value: &str) -> String {
        if let Some(quoted) = re!(r#"^"(?:[^"\\]|\\[\s\S])*""#).exec(value) {
            let rest = text::trim_start(&value[quoted.end..]);
            if rest.starts_with('@') && !rest[1..].contains('@') {
                return join_at(value, Some(value.len() - rest.len()));
            }
        }
        let at = value.find('@').filter(|at| !value[at + 1..].contains('@') && !value[at + 1..].contains('"'));
        join_at(value, at)
    }
    /// The mailbox out of angle brackets that hold more than one. The rest becomes the name.
    fn recover(address: String, name: String) -> (String, String) {
        let address = collapse(&address);
        if !address.contains(is_space) {
            return (address, name);
        }
        let (found, rest) = if let Some(quoted) = re!(r#"^("(?:[^"\\]|\\[\s\S])*"@\S+)(?:\s+([\s\S]+))?$"#).exec(&address) {
            if quoted.s(2).is_empty() {
                return (address, name);
            }
            (quoted.s(1).to_string(), vec![quoted.s(2).to_string()])
        } else {
            let mut parts = re!(r"\s+").split(&address);
            let at = parts.iter().position(|part| is_address(part)).or_else(|| parts.iter().position(|part| re!(r"^[^@\s]+@\S+$").test(part)));
            // An address is never taken out of quotes.
            let Some(at) = at.filter(|_| !address.contains('"')) else { return (address, name) };
            (parts.remove(at), parts)
        };
        let name: Vec<String> = std::iter::once(name).chain(rest).filter(|part| !part.is_empty()).collect();
        (found, name.join(" "))
    }
    fn mailbox(tokens: &[Token]) -> Address {
        let mut parts = collect(tokens);
        let mut comments = Vec::new();
        for part in std::mem::take(&mut parts.address) {
            let (address, found) = without_comments(&part);
            comments.extend(found);
            parts.address.extend(Some(address).filter(|address| !address.is_empty()));
        }
        if parts.address.is_empty() && !parts.from_comment {
            let whole = parts.text.iter().enumerate().find_map(|(at, text)| {
                let domain = text.local.filter(|_| text.quoted).and_then(|local| text.value.get(local..));
                if domain.is_some_and(|domain| re!(r#"^@(?:[^@\s"]+|\[[^\[\]\\\s]*\])$"#).test(domain)) {
                    return Some((at, quote_local(&text.value)));
                }
                Some((at, collapse(&text.value))).filter(|(_, address)| !text.quoted && is_address(address))
            });
            if let Some((at, address)) = whole {
                parts.address.push(address);
                parts.text.remove(at);
            } else {
                // The looser reading: an address somewhere in the text.
                for text in parts.text.iter_mut().filter(|text| !text.quoted) {
                    let part = collapse(&text.value);
                    if let Some(found) = re!(r"\s*\b[^@\s]+@[^\s]+\b\s*").exec(&part) {
                        parts.address.push(text::trim(found.s(0)).to_string());
                        text.value = text::trim(&format!("{} {}", &part[..found.start], &part[found.end..])).to_string();
                        break;
                    }
                    text.value = text::trim(&text.value).to_string();
                }
            }
        }
        if parts.text.is_empty() {
            parts.text = std::mem::take(&mut parts.comment).into_iter().map(Text::from).collect();
        }
        if parts.address.len() > 1 {
            parts.text.extend(parts.address.drain(1..).map(Text::from));
        }
        let from_quotes = parts.address.is_empty() && parts.text.iter().any(|text| text.quoted);
        let (mut name, mut address) = (parts.text(), parts.address.join(" "));
        if from_quotes && name.contains('@') {
            address = quote_local(&join_at(&name, domain_at(&name)));
            name.clear();
        }
        let (address, mut name) = recover(address, name);
        if name.is_empty() && !comments.is_empty() {
            name = comments.join(" ");
            parts.from_comment = true;
        }
        let mut out = Address {
            address: if !address.is_empty() { address.clone() } else if parts.from_comment { String::new() } else { name.clone() },
            name: if name.is_empty() { address } else { name },
            group: None,
        };
        if out.address == out.name {
            if out.address.contains('@') { out.name.clear() } else { out.address.clear() }
        }
        out
    }

    // ---------- the list ----------
    /// `Joe Foo, PhD <joe@example.com>` is one mailbox.
    fn merge(list: Vec<Address>) -> Vec<Address> {
        let mut out: Vec<Address> = Vec::new();
        for entry in list.into_iter().rev() {
            match out.last_mut() {
                Some(next) if entry.address.is_empty() && !entry.name.is_empty() && entry.group.is_none() && !next.address.is_empty() && !next.name.is_empty() => next.name = format!("{}, {}", entry.name, next.name),
                _ => out.push(entry),
            }
        }
        out.reverse();
        out
    }
    fn read(field: &str) -> Vec<Address> {
        let tokens = tokenize(field);
        let (mut out, mut group, mut from): (Vec<Address>, Option<(String, Vec<Address>)>, usize) = (Vec::new(), None, 0);
        for at in 0..=tokens.len() {
            let operator = tokens.get(at).filter(|token| token.operator).map_or("", |token| token.value.as_str());
            if at < tokens.len() && !matches!(operator, "," | ";" | ":") {
                continue;
            }
            if operator == ":" {
                if group.is_none() {
                    group = Some((collect(&tokens[from..at]).text(), Vec::new()));
                }
                from = at + 1;
                continue;
            }
            if at > from {
                let address = mailbox(&tokens[from..at]);
                group.as_mut().map_or(&mut out, |(_, members)| members).push(address);
            }
            from = at + 1;
            if operator == ";" || at == tokens.len() {
                if let Some((name, members)) = group.take() {
                    out.push(Address { name, group: Some(merge(members)), ..Address::default() });
                }
            }
        }
        merge(out)
    }
}
