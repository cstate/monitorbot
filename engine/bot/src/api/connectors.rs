use std::cell::OnceCell;

use crate::{
    api::{
        access::service_access,
        events::{EventDispatcher, Target, signed_request},
        store::StateStore,
    },
    fetch::create_public_fetch,
    integrations::{chat_alerts::*, chat_events::*},
    prelude::*,
    security::crypto::{Key, load_key, open, seal},
};

const MAX_CONNECTORS: usize = 50;
const TOKEN_ENV: &str = "CONNECTOR_TOKEN";
struct Field {
    name: &'static str,
    label: &'static str,
    example: &'static str,
    secret: bool,
    required: bool,
}
const fn address(label: &'static str, example: &'static str) -> Field {
    Field { name: "url", label, example, secret: true, required: true }
}
/// A service that a person can add in an app. `fits` catches an address of another service. `help` says where the address is.
struct Service {
    kind: &'static str,
    name: &'static str,
    fields: &'static [Field],
    help: &'static str,
    link: Option<&'static str>,
    /// Whether the host and the path of an address belong to this service.
    fits: fn(&str, &str) -> bool,
}
const ANY: fn(&str, &str) -> bool = |_, _| true;
static SERVICES: [Service; 8] = [
    Service {
        kind: "slack",
        name: "Slack",
        fields: &[address("Webhook URL", "https://hooks.slack.com/services/…")],
        help: "In Slack, open your app, then Incoming Webhooks. Add a webhook to a channel and copy its URL.",
        link: Some("https://api.slack.com/apps"),
        fits: |host, _| re!(r"^hooks\.slack(-gov)?\.com$").test(host),
    },
    Service {
        kind: "discord",
        name: "Discord",
        fields: &[address("Webhook URL", "https://discord.com/api/webhooks/…")],
        help: "In Discord, open the channel settings, then Integrations and Webhooks. Copy the webhook URL.",
        link: None,
        fits: |host, path| re!(r"^(?:(?:ptb|canary)\.)?discord(?:app)?\.com$").test(host) && re!(r"^\/api\/(?:v\d+\/)?webhooks\/\d+\/[^/]+").test(path),
    },
    Service {
        kind: "teams",
        name: "Microsoft Teams",
        fields: &[address("Workflow URL", "https://…")],
        help: "In Teams, add the workflow that posts to a channel when a webhook request is received. Copy its URL.",
        link: None,
        fits: ANY,
    },
    Service {
        kind: "google-chat",
        name: "Google Chat",
        fields: &[address("Webhook URL", "https://chat.googleapis.com/v1/spaces/…")],
        help: "In Google Chat, open the space menu, then Apps & integrations and Webhooks. Copy the URL.",
        link: None,
        fits: |host, _| host == "chat.googleapis.com",
    },
    Service {
        kind: "telegram",
        name: "Telegram",
        fields: &[
            Field { name: "token", label: "Bot token", example: "123456789:AA…", secret: true, required: true },
            Field { name: "chat", label: "Chat id", example: "-1001234567890", secret: false, required: true },
        ],
        help: "Make a bot with @BotFather and add it to the chat. Paste its token and the chat id.",
        link: Some("https://t.me/BotFather"),
        fits: ANY,
    },
    Service {
        kind: "mattermost",
        name: "Mattermost",
        fields: &[address("Webhook URL", "https://chat.example.com/hooks/…")],
        help: "In Mattermost, open Integrations, then Incoming Webhooks. Copy the webhook URL.",
        link: None,
        fits: ANY,
    },
    Service {
        kind: "ntfy",
        name: "ntfy",
        fields: &[address("Topic address", "https://ntfy.sh/my-topic"), Field { name: "token", label: "Access token", example: "", secret: true, required: false }],
        help: "Paste the address of your topic. A protected topic also needs an access token.",
        link: None,
        fits: ANY,
    },
    Service {
        kind: "webhook",
        name: "Webhook",
        fields: &[address("URL", "https://example.com/hooks/cstate")],
        help: "cState sends signed JSON to this address with POST.",
        link: None,
        fits: ANY,
    },
];
impl Service {
    fn of(kind: &V) -> Option<&'static Service> {
        let kind = kind.text_or_nullish();
        SERVICES.iter().find(|service| service.kind == kind)
    }
    fn public(&self) -> V {
        let fields = self.fields.iter().map(|field| obj! { "name": field.name, "label": field.label, "example": field.example, "secret": field.secret, "required": field.required }).collect::<V>();
        let (help, link) = (obj! { "help": self.help }, self.link.map(|link| obj! { "link": link }));
        // The order of the keys is the one of the Node version.
        if self.fields.len() > 1 { obj! { "kind": self.kind, "name": self.name, ..help, ..link, "fields": fields } } else { obj! { "kind": self.kind, "name": self.name, "fields": fields, ..help, ..link } }
    }
}
fn groups() -> V {
    alert_groups().keys().iter().map(V::from).collect()
}
fn is_text(value: &V, max: usize) -> bool {
    value.as_str().is_some_and(|text| !text::trim(text).is_empty() && text::len(text) <= max)
}
/// What an app may see of a channel: everything without the secret.
fn summary(entry: &V) -> V {
    entry.without(&["secret"])
}

/// Notification channels that people add in the apps. The address and the token are secrets: they are encrypted in the state,
/// and no answer and no log line holds them. EventDispatcher sends to them, the same as to the channels of the server settings.
pub struct Connectors {
    me: std::rc::Weak<Connectors>,
    store: Rc<StateStore>,
    events: Rc<EventDispatcher>,
    fetch: Fetch,
    context: V,
    loaded: OnceCell<Key>,
}
impl Connectors {
    pub fn new(store: Rc<StateStore>, events: Rc<EventDispatcher>, site_url: V, dashboard_url: V) -> Result<Rc<Connectors>> {
        let guarded = create_public_fetch(env::get("MONITORBOT_CONNECTORS_PRIVATE").as_deref() == Some("true"));
        let made = Rc::new_cyclic(|me| Connectors {
            me: me.clone(),
            store,
            events,
            fetch: Rc::new(move |url, init| {
                let answer = guarded(url, init);
                async move { answer.await.map_err(stopped) }.boxed_local()
            }),
            context: obj! { "siteURL": site_url, "dashboardURL": dashboard_url },
            loaded: OnceCell::new(),
        });
        made.publish()?;
        Ok(made)
    }
    pub fn data(&self) -> V {
        self.store.get("connectors").or_else(V::obj)
    }
    fn key(&self) -> Result<Key> {
        if let Some(key) = self.loaded.get() {
            return Ok(key.clone());
        }
        let key = load_key(&self.store.directory, &env::process(), "connectors.key")?;
        Ok(self.loaded.get_or_init(|| key).clone())
    }
    fn unlock(&self, entry: &V) -> Result<V> {
        V::parse(&open(&self.key()?, &entry.get("secret").text())?)
    }

    fn target(&self, entry: &V, secrets: &V) -> Target {
        let (id, token, webhook) = (entry.get("id"), secrets.get("token"), entry.get("kind") == "webhook");
        let (me, own) = (self.me.clone(), id.clone());
        Target {
            entry: obj! {
                "id": id, "kind": entry.get("kind"), "url": secrets.get("url"), ..token.truthy().then(|| obj! { "tokenEnv": TOKEN_ENV }), ..entry.get("chat").truthy().then(|| obj! { "chat": entry.get("chat") }),
                ..webhook.then(|| obj! { "secret": secrets.get("signing") }), "events": entry.get("events"), "severity": entry.get("severity"), "managed": true
            },
            fetch: Some(self.fetch.clone()),
            env: token.truthy().then(|| token_env(&token)),
            settled: Some(Rc::new(move |ok, detail| {
                if let Some(me) = me.upgrade() {
                    me.settled(&own, ok, detail);
                }
            })),
        }
    }
    /// Tells the sender which channels are on. One that cannot be read stays off, and the others still work.
    fn publish(&self) -> Result<()> {
        let on = self.data().values().into_iter().filter(|entry| entry.get("enabled").truthy());
        let targets = on.filter_map(|entry| match self.unlock(&entry) {
            Ok(secrets) => Some(self.target(&entry, &secrets)),
            Err(_) => {
                log_error!("The notification channel \"{}\" cannot be read. Check the connectors key, or add the channel again.", entry.get("id"));
                None
            }
        });
        self.events.set_managed(targets.collect())
    }
    /// The dispatcher calls this inside its own state change and saves after it.
    fn settled(&self, id: &V, ok: bool, detail: &str) {
        let entry = self.data().by(id);
        if entry.truthy() {
            entry.set("last", obj! { "at": now_iso(), "ok": ok, ..(!ok).then(|| obj! { "detail": text::cut(detail, 200) }) });
        }
    }

    pub fn list(&self) -> V {
        obj! {
            "connectors": self.data().values().iter().map(summary).collect::<V>(),
            // Channels from the server settings. They show in the apps, and they change on the server only.
            "fixed": self.events.targets().filter(is_chat).map(|target| obj! { "id": target.get("id"), "kind": target.get("kind"), "name": provider_name(target) }),
            "kinds": SERVICES.iter().map(Service::public).collect::<V>(), "groups": groups(), "severities": SEVERITIES.iter().copied().collect::<V>(), "dryRun": self.events.dry_run
        }
    }
    fn find(&self, id: &V) -> Result<V> {
        let entry = self.data().by(id);
        need!(entry.truthy(), "This notification channel does not exist.", 404);
        Ok(entry)
    }

    /// Reads and checks what the person typed. An empty secret keeps the stored one. Answers the channel and its secrets.
    fn parse(&self, input: &V, entry: &V, stored: &V) -> Result<(V, V)> {
        let service = Service::of(&entry.get("kind")).ok_or_else(unknown_kind)?;
        let (webhook, secrets, next) = (service.kind == "webhook", stored.spread(), entry.spread());
        for field in service.fields {
            let (value, place) = (input.get(field.name), if field.secret { &secrets } else { &next });
            if !value.is_nullish() && value.as_str() != Some("") {
                need!(is_text(&value, 2000), format!("{} is not valid.", field.label));
                place.set(field.name, text::trim(value.s()));
            }
            need!(!field.required || place.get(field.name).truthy(), format!("{} is needed.", field.label));
        }
        let (name, enabled, events, severity) = (input.get("name"), input.get("enabled"), input.get("events"), input.get("severity"));
        if !name.is_undefined() {
            need!(is_text(&name, 60), "The name has 1 to 60 characters.");
            next.set("name", text::trim(name.s()));
        }
        if !enabled.is_undefined() {
            need!(enabled.is_bool(), "enabled is true or false.");
            next.set("enabled", enabled);
        }
        if !events.is_undefined() {
            let groups = groups();
            need!(events.is_arr() && !events.is_empty() && events.every(|name| groups.includes(name)), format!("Choose at least one kind of alert: {}.", groups.join(", ")));
            next.set("events", events.unique());
        }
        if !severity.is_undefined() {
            need!(severity.is_str() && SEVERITIES.contains(&severity.s()), format!("severity is one of {}.", SEVERITIES.join(", ")));
            next.set("severity", severity);
        }
        if secrets.get("url").truthy() {
            let Ok(url) = url::Url::parse(&secrets.get("url").text()) else { return Err(Error::api(400, "This is not a web address. Copy the whole address, from https:// on.")) };
            let host = url.host_str().unwrap_or("");
            need!((service.fits)(host, url.path()), format!("This is not a {} webhook address. It starts with {}", service.name, service.fields[0].example.replacen('…', "", 1)));
            if webhook {
                let private = !url.username().is_empty() || [url.password(), url.fragment()].into_iter().flatten().any(|part| !part.is_empty());
                need!(!private, "The address must not contain a password or a #fragment.");
                need!(url.scheme() == "https" || url.scheme() == "http" && ["localhost", "127.0.0.1", "[::1]"].contains(&host), "The address must start with https://.");
            }
            next.set("hint", host);
        } else {
            next.set("hint", next.get("chat"));
        }
        if webhook {
            secrets.or_set("signing", || crypto::random_base64url(32).into());
        } else {
            let target = self.target(&next, &secrets);
            if let Some(problem) = target_problem(&target.entry, &target.env.unwrap_or_else(no_env)) {
                let (first, rest) = problem.split_at(problem.chars().next().map_or(0, char::len_utf8));
                return Err(Error::api(400, format!("{}{}.", first.to_uppercase(), rest.replace(TOKEN_ENV, "The token"))));
            }
        }
        Ok((next, secrets))
    }

    async fn send(&self, entry: &V, secrets: &V) -> Result<()> {
        let Target { entry: target, env, .. } = self.target(entry, secrets);
        let sent = async {
            if is_chat(&target) {
                let message = chat_test_message(&target, &obj! { "at": js::now(), ..&self.context })?;
                return send_chat_message(&target, &message, &self.fetch, &env.unwrap_or_else(no_env)).await;
            }
            let item = obj! { "id": format!("test-{}", crypto::random_hex(8)), "type": "connector.test", "data": obj! { "title": "Test message from cState Monitor" } };
            let response = signed_request(&self.fetch, &target, &item, 10_000.0).await?;
            if response.ok() { Ok(()) } else { Err(chat_delivery_error(&format!("HTTP {}", response.status), false, None)) }
        };
        sent.await.map_err(|error| Error::api(422, explain(entry, &error)).code("test_failed"))
    }

    /// The test runs before the save, so a wrong address is never stored.
    pub async fn create(&self, input: &V, principal: &V) -> Result<V> {
        service_access(principal, "control")?;
        let service = Service::of(&input.get("kind")).ok_or_else(unknown_kind)?;
        let id = format!("channel-{}", crypto::random_hex(6));
        let entry = obj! {
            "id": id.as_str(), "kind": input.get("kind"), "name": service.name, "enabled": true, "events": groups(), "severity": DEFAULT_SEVERITY, "createdAt": now_iso()
        };
        let (next, secrets) = self.parse(input, &entry, &V::obj())?;
        let room = |all: &V| -> Result<()> {
            need!(all.len() < MAX_CONNECTORS, format!("There are {MAX_CONNECTORS} channels already."), 409);
            Ok(())
        };
        room(&self.data())?;
        if input.get("test") != false {
            self.send(&next, &secrets).await?;
            next.set("last", obj! { "at": now_iso(), "ok": true });
        }
        next.set("secret", seal(&self.key()?, &secrets.json())?);
        self.change(|all| {
            room(all)?;
            all.set(&id, &next);
            Ok(())
        })
        .await?;
        // The signing secret shows once, for the receiver of a webhook.
        Ok(obj! { "connector": summary(&next), ..(next.get("kind") == "webhook").then(|| obj! { "signingSecret": secrets.get("signing") }) })
    }
    pub async fn update(&self, id: &V, input: &V, principal: &V) -> Result<V> {
        service_access(principal, "control")?;
        let entry = self.find(id)?;
        let service = Service::of(&entry.get("kind")).ok_or_else(unknown_kind)?;
        let moved = service.fields.iter().any(|field| input.get(field.name).truthy());
        // A channel whose secret cannot be read can still be turned off.
        if !moved && input.get("enabled") == false {
            self.change(|all| {
                all.set(id.text(), obj! { ..self.find(id)?, "enabled": false });
                Ok(())
            })
            .await?;
            return Ok(obj! { "connector": summary(&self.find(id)?) });
        }
        let (next, secrets) = self.parse(input, &entry, &self.secrets_of(&entry)?)?;
        if moved && input.get("test") != false {
            self.send(&next, &secrets).await?;
            next.set("last", obj! { "at": now_iso(), "ok": true });
        }
        if moved {
            next.set("secret", seal(&self.key()?, &secrets.json())?);
        }
        self.change(|all| {
            let current = self.find(id)?;
            let last = if moved { next.get("last") } else { current.get("last") };
            all.set(id.text(), obj! { ..&next, "last": last, ..(!moved).then(|| obj! { "secret": current.get("secret") }) });
            Ok(())
        })
        .await?;
        Ok(obj! { "connector": summary(&self.find(id)?) })
    }
    fn secrets_of(&self, entry: &V) -> Result<V> {
        self.unlock(entry).map_err(|_| Error::api(409, "The server cannot read this channel. Remove it and add it again."))
    }
    pub async fn remove(&self, id: &V, principal: &V) -> Result<V> {
        service_access(principal, "control")?;
        self.find(id)?;
        self.change(|all| {
            all.delete(&id.text());
            Ok(())
        })
        .await?;
        Ok(obj! { "removed": true })
    }
    pub async fn test(&self, id: &V, principal: &V) -> Result<V> {
        service_access(principal, "control")?;
        let entry = self.find(id)?;
        let sent = async { self.send(&entry, &self.secrets_of(&entry)?).await }.await;
        self.store
            .exclusive(async {
                self.settled(id, sent.is_ok(), sent.as_ref().err().map_or("undefined", |error| &error.message));
                self.store.save()
            })
            .await?;
        sent?;
        Ok(obj! { "sent": true, "connector": summary(&self.find(id)?) })
    }
    /// Alerts that wait for a channel that is off or gone are dropped with it.
    async fn change(&self, action: impl FnOnce(&V) -> Result<()>) -> Result<()> {
        self.store
            .exclusive(async {
                let (before, queued, all) = (self.store.get("connectors"), self.store.get("events"), self.data().spread());
                action(&all)?;
                let kept = queued.filter(|event| {
                    let target = event.get("target");
                    !target.text().starts_with("channel-") || all.by(&target).get("enabled").truthy()
                });
                self.store.set("connectors", all);
                self.store.set("events", kept);
                self.store.save().inspect_err(|_| {
                    self.store.set("connectors", before);
                    self.store.set("events", queued);
                })?;
                self.publish()
            })
            .await
    }
}

fn token_env(token: &V) -> Env {
    let token = token.text();
    Rc::new(move |name| (name == TOKEN_ENV).then(|| token.clone()))
}
fn no_env() -> Env {
    Rc::new(|_| None)
}
fn unknown_kind() -> Error {
    Error::api(400, format!("kind is one of {}.", SERVICES.iter().map(|service| service.kind).collect::<Vec<_>>().join(", ")))
}
/// A request to a guarded address that takes too long ends as an abort on Node, and the log and the stored state show that code.
fn stopped(error: Error) -> Error {
    if error.is("TimeoutError") { Error::named("AbortError", "The operation was aborted").code("ABORT_ERR") } else { error }
}
/// `cause.code || code || name`. The cause of an abort is a timeout with the number 23.
fn reason(error: &Error) -> &str {
    if error.has_code("ABORT_ERR") { "23" } else { error.code.as_deref().unwrap_or(error.name) }
}
/// One sentence that says what to do. It never holds the address.
fn explain(entry: &V, error: &Error) -> String {
    let (kind, telegram) = (entry.get("kind"), entry.get("kind") == "telegram");
    let name = if kind == "webhook" { "The receiver" } else { Service::of(&kind).map_or("", |service| service.name) };
    let detail = if error.is("ChatDeliveryError") { error.message.clone() } else { re!(r"[^\w-]", "g").swap(reason(error), "") };
    let has = |pattern: &Re| pattern.test(&detail);
    if has(re!("PRIVATE_ADDRESS")) {
        return "This address is on a private network. cState Monitor sends only to public addresses.".into();
    }
    if has(re!("ENOTFOUND|EAI_AGAIN")) {
        return "No server has this address. Check it for a typing error.".into();
    }
    if has(re!("TimeoutError|ETIMEDOUT|ABORT", "i")) {
        return format!("{name} did not answer in time. Try again.");
    }
    if has(re!("network error")) || !has(re!("^HTTP")) {
        return format!("cState Monitor could not reach {name} ({}).", re!(r"^network error \((.*)\)$").swap(&detail, "$1"));
    }
    if has(re!("^HTTP (401|403|404|410)")) {
        return format!("{name} does not know this {}. It may be deleted. Copy it again. ({detail})", if telegram { "bot or chat" } else { "address" });
    }
    if has(re!("^HTTP 429")) {
        return format!("{name} gets too many messages now. Wait a minute, then try again.");
    }
    format!("{name} refused the test message ({detail}).")
}
