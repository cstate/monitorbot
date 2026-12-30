//! Every route of the API. The order of the checks counts: who calls, how often, from which site, then what for.
use std::collections::HashMap;

use crate::{
    api::{
        access::{allowed, authorize, role_scopes},
        alerts::Alerts,
        asks::Asks,
        clients::{TrustedProxies, client_address, client_group},
        components::ComponentService,
        connectors::Connectors,
        devices::DeviceAlerts,
        events::sign,
        http::{Reply, Request, failure, parse_json},
        limits::PlanLimits,
        person::{as_person, person_from},
        records::{RECORD_SECTIONS, RecordService, Write, content_path, fingerprint, normalize_record, record_markdown},
        runtime::{Lifecycle, MonitorRuntime},
        site_design::SiteDesignService,
        skills::Skills,
        store::StateStore,
        team::TeamAccess,
    },
    config::api::ApiConfig,
    imports::providers::{preview_import, providers, suggest_service_url},
    integrations::{alerts::AlertReceiver, mail::MailIntake, slack::SlackApp},
    migrations::service::MigrationService,
    monitoring::{public_metrics::PublicMetrics, upstreams::Upstreams, vendors::Vendors},
    prelude::*,
    response::{
        coordination::Coordination,
        maintenance::Maintenance,
        oncall::OnCall,
        schedule::{shifts, validate_schedule},
        subscribers::Subscribers,
    },
    security::{
        github::signature_matches,
        routes::{Call, MachineCall, route_machine, route_security},
        service::SecurityService,
    },
    workers::coordinator::WorkerCoordinator,
};

const DAY: f64 = 86_400_000.0;
const SCOPES: [&str; 9] = ["read", "write", "monitors", "control", "respond", "admin", "agent", "security", "ci"];
const API_SCHEMA: &str = include_str!("../../../../api/openapi.json");

/// The files of the dashboard: address, type and content.
macro_rules! assets {
    ($($name:literal $kind:literal),* $(,)?) => {
        &[$((concat!("/dashboard/", $name), $kind, include_bytes!(concat!("../../../../dashboard/", $name)))),*]
    };
}
const SCRIPT: &str = "text/javascript; charset=utf-8";
const INDEX: &[u8] = include_bytes!("../../../../dashboard/index.html");
static ASSETS: &[(&str, &str, &[u8])] = assets![
    "app.mjs" "", "operations.mjs" "", "form-tools.mjs" "", "monitor-form.mjs" "", "response-view.mjs" "", "team-view.mjs" "", "inbox-view.mjs" "", "channels-view.mjs" "",
    "skills-view.mjs" "", "oncall-manage.mjs" "", "ui.mjs" "", "security-view.mjs" "", "security-responses.mjs" "", "security-updates.mjs" "", "security-servers.mjs" "",
    "security-surface.mjs" "", "security-tests.mjs" "", "security-threats.mjs" "", "security-setup.mjs" "", "sw.js" "",
    "manifest.webmanifest" "application/manifest+json", "icon.svg" "image/svg+xml", "style.css" "text/css; charset=utf-8",
];

/// The parts of the program that the API talks to.
pub struct Services {
    pub config: ApiConfig,
    pub store: Rc<StateStore>,
    pub records: Rc<RecordService>,
    pub runtime: Rc<MonitorRuntime>,
    pub oncall: Rc<OnCall>,
    pub components: Rc<ComponentService>,
    pub site_design: Rc<SiteDesignService>,
    pub subscribers: Rc<Subscribers>,
    pub public_metrics: Rc<PublicMetrics>,
    pub coordination: Rc<Coordination>,
    pub maintenance: Rc<Maintenance>,
    pub slack: Rc<SlackApp>,
    pub upstreams: Rc<Upstreams>,
    pub vendors: Rc<Vendors>,
    pub team: Rc<TeamAccess>,
    pub workers: Rc<WorkerCoordinator>,
    pub asks: Rc<Asks>,
    pub skills: Rc<Skills>,
    pub security: Option<Rc<SecurityService>>,
    pub devices: Rc<DeviceAlerts>,
    pub connectors: Rc<Connectors>,
    pub limits: Rc<PlanLimits>,
    pub alerts: Rc<Alerts>,
}
struct Client {
    count: f64,
    until: f64,
}
pub struct ApiServer {
    s: Services,
    tokens: Vec<V>,
    hooks: Vec<V>,
    alert_receiver: AlertReceiver,
    mail_intake: MailIntake,
    migrations: MigrationService,
    clients: RefCell<HashMap<String, Client>>,
    trusted: TrustedProxies,
    rate: f64,
    /// `openapi.json` without the spaces.
    schema: String,
}

fn send(status: u16, value: &V) -> Result<Option<Reply>> {
    Ok(Some(Reply::json(status, value)))
}
/// The parts of an address after `/v1/security/`.
fn segments(pathname: &str) -> Result<Vec<String>> {
    pathname.split('/').skip(3).filter(|part| !part.is_empty()).map(|part| text::decode_component(part).ok_or_else(|| Error::named("URIError", "URI malformed"))).collect()
}
fn time_field(value: &V) -> f64 {
    date::parse(&value.text())
}

impl ApiServer {
    pub fn new(s: Services) -> Result<Rc<ApiServer>> {
        let config = &s.config;
        need!(config.tokens.is_arr(), "API tokens must be an array.");
        let tokens: Vec<V> = config
            .tokens
            .list()
            .iter()
            .enumerate()
            .map(|(at, token)| {
                let scopes = match token.get("role") {
                    role if role.truthy() => role_scopes(role.s()).map_or(V::Undefined, |scopes| scopes.iter().map(|scope| V::from(*scope)).collect()),
                    _ => token.get("scopes"),
                };
                obj! { ..token, "id": token.get("id").or_else(|| format!("token-{}", at + 1).into()), "scopes": scopes }
            })
            .collect();
        need!(
            (!tokens.is_empty() || config.team.get("enabled").truthy() || config.team.dig("proxy.enabled").truthy())
                && tokens.iter().all(|token| token.get("token").as_str().is_some_and(|text| text::len(text) >= 32) && token.get("scopes").is_arr() && token.get("scopes").every(|scope| scope.as_str().is_some_and(|scope| SCOPES.contains(&scope)))),
            "API tokens require at least 32 characters and explicit read/write/control scopes."
        );
        let hooks = config.hooks.list();
        need!(config.hooks.is_arr() && config.hooks.map(|hook| hook.get("id")).unique().len() == hooks.len(), "Hooks need unique ids.");
        for hook in &hooks {
            need!(re!("^[a-z0-9-]+$").test(hook.get("id").text()) && hook.get("secret").as_str().is_some_and(|secret| text::len(secret) >= 32), "Hooks need an id and a secret of at least 32 characters.");
            need!(matches!(hook.get("kind").s(), "generic" | "github" | "gitlab"), "Unknown hook kind.");
            need!(hook.get("kind") == "generic" || hook.get("repository").truthy() && hook.get("ref").truthy() && hook.get("monitors").is_arr(), "Git hooks need repository, ref, and fixed monitor ids.");
        }
        Ok(Rc::new(ApiServer {
            alert_receiver: AlertReceiver::new(s.records.clone(), s.oncall.clone(), config.integrations.clone())?,
            mail_intake: MailIntake::new(s.records.clone(), s.oncall.clone(), config.mail_sources.clone())?,
            migrations: MigrationService::new(s.store.clone(), s.records.clone(), s.runtime.clone(), s.subscribers.clone()),
            clients: RefCell::default(),
            trusted: TrustedProxies::new(&config.trusted_proxies)?,
            rate: if config.rate_limit != 0.0 && !config.rate_limit.is_nan() { config.rate_limit } else { 120.0 },
            schema: V::parse(API_SCHEMA)?.json(),
            tokens,
            hooks,
            s,
        }))
    }
    /// Answers one request, then writes who changed what to the audit log.
    pub async fn answer(self: Rc<Self>, request: Rc<Request>) -> Option<Reply> {
        let actor = RefCell::new(V::Undefined);
        let reply = match self.route(&request, &actor).await {
            Ok(reply) => reply,
            Err(error) => Some(Reply::json(if error.status == 0 { 500 } else { error.status }, &failure(&error))),
        };
        let mut reply = reply?;
        reply.headers.extend(request.always.take());
        let actor = actor.take();
        if actor.truthy() && matches!(request.method.as_str(), "POST" | "PATCH" | "DELETE" | "PUT") {
            let entry = obj! { "principal": actor.get("id"), "action": format!("{} {}", request.method, request.pathname), "status": reply.status };
            if actor.get("viaCloud").truthy() {
                entry.set("name", actor.get("name"));
            }
            let team = self.s.team.clone();
            spawn(async move {
                if team.audit(&entry).await.is_err() {
                    log_error!("Private audit checkpoint failed.");
                }
            });
        }
        Some(reply)
    }
    fn cloud_secret(&self) -> &str {
        let secret = &self.s.config.cloud_webhook_secret;
        if text::len(secret) >= 32 { secret } else { "" }
    }
    fn monitor(&self, id: &str, heartbeat: bool) -> V {
        self.s.runtime.monitors().find(|monitor| monitor.get("id") == id && (!heartbeat || monitor.get("type") == "heartbeat"))
    }
    fn monitor_room(&self, count: usize) -> Result<()> {
        let Some(cap) = self.s.limits.cap("monitors") else { return Ok(()) };
        need!((self.s.runtime.monitors().len() + count) as f64 <= cap, format!("Your plan includes {} monitors. Archive one, or change the plan in cState Cloud.", V::from(cap)), 409, "limit_monitors");
        Ok(())
    }

    async fn route(self: &Rc<Self>, request: &Rc<Request>, actor: &RefCell<V>) -> Result<Option<Reply>> {
        let (s, config, pathname) = (&self.s, &self.s.config, request.pathname.as_str());
        let max_body = config.max_body_bytes;
        let ip = client_address(&request.remote, &request.headers, &self.trusted);
        let authorization = request.headers.text("authorization");
        let worker_client = if pathname.starts_with("/v1/workers/") { s.workers.authenticate(authorization) } else { V::Undefined };
        // A runner or a server that sends reports has its own token and its own rate limit.
        let machine = s.security.as_ref().filter(|_| re!(r"^\/v1\/security\/(?:runner(?:\/|$)|servers\/report$)").test(pathname));
        let machine_client = machine.map_or(V::Undefined, |security| security.runners.authenticate(authorization).or_else(|| security.servers.authenticate(authorization)));
        // Who calls comes first, so requests without a valid token can never use up the limit of a person, a token or a job.
        let principal = if authorization.is_empty() {
            match s.team.principal(&request.headers).await? {
                person if person.truthy() => person,
                _ => s.team.proxy(&request.headers, &request.remote)?,
            }
        } else {
            let holder = self.tokens.iter().find(|token| crypto::same(authorization, format!("Bearer {}", token.get("token")))).cloned().unwrap_or_default();
            as_person(&holder, &person_from(&request.headers, self.cloud_secret()), &s.oncall.data().get("members"))
        };
        let heartbeat = re!(r"^\/v1\/heartbeats\/([a-z0-9-]+)\/([^/]+)(?:\/(start|success|fail))?$").exec(pathname);
        let beat = heartbeat.as_ref().map_or(V::Undefined, |found| self.monitor(found.s(1), true));
        let signed = re!(r"^\/v1\/(?:hooks\/[a-z0-9-]+|slack\/commands|auth\/login)$").test(pathname);
        let known = if machine_client.truthy() {
            Some(format!("machine:{}", machine_client.get("id")))
        } else if worker_client.truthy() {
            Some(format!("worker:{}:{ip}", worker_client.get("id")))
        } else if principal.truthy() {
            Some(format!("principal:{}", principal.get("id")))
        } else if heartbeat.as_ref().is_some_and(|found| beat.truthy() && crypto::same(beat.dig("site.secret").text(), found.s(2))) {
            Some(format!("heartbeat:{}", beat.get("id")))
        } else {
            None
        };
        let now = js::now();
        self.count(known.clone().unwrap_or_else(|| format!("{}{}", if signed { format!("{pathname} ") } else { String::new() }, client_group(&ip))), known.is_some(), now)?;

        let origin = request.headers.text("origin");
        let origin_url = url::Url::parse(origin).ok();
        let public_subscription = re!(r"^\/v1\/(?:public\/capabilities|subscriptions(?:\/manage|\/push)?)$").test(pathname);
        let host = request.headers.text("host");
        let same_origin = origin_url.as_ref().is_some_and(|url| {
            let own = format!("{}{}", url.host_str().unwrap_or(""), url.port().map_or(String::new(), |port| format!(":{port}")));
            (config.dashboard || public_subscription) && matches!(url.scheme(), "http" | "https") && own == host
        });
        let allowed_public_origin = public_subscription && !origin.is_empty() && config.subscriptions.get("publicOrigins").includes(origin);
        if allowed_public_origin {
            request.always.borrow_mut().extend([("access-control-allow-origin", origin.to_string()), ("vary", "Origin".into())]);
        }
        need!(origin.is_empty() || same_origin || allowed_public_origin, "Browser-origin requests are not enabled.", 403);
        if request.is("OPTIONS") && public_subscription && (same_origin || allowed_public_origin) {
            return Ok(Some(Reply::empty(204).header("access-control-allow-methods", "GET, POST, OPTIONS").header("access-control-allow-headers", "Content-Type").header("access-control-max-age", "600")));
        }
        // A stopped workspace (set by cState Cloud) answers reads only. Sign-in, sign-out, the limits update and the GitHub relay still work.
        // Reports about work that is already under way count too: the beat of a job, and the result or the undo of a runner.
        let report = known.as_ref().is_some_and(|known| known.starts_with("heartbeat:")) || machine_client.truthy() && re!(r"^\/v1\/security\/runner\/(?:undone|jobs\/[^/]+)$").test(pathname);
        need!(
            s.limits.state() != "stopped" || report || matches!(request.method.as_str(), "GET" | "HEAD" | "OPTIONS") || matches!(pathname, "/api/limits" | "/v1/auth/login" | "/v1/auth/logout" | "/v1/security/github/events"),
            "This workspace is stopped. Renew the plan in cState Cloud to use it again.",
            403,
            "limit_stopped"
        );
        if request.is("GET") && pathname == "/v1/public/capabilities" {
            return send(200, &obj! { "subscriptions": s.subscribers.capabilities() });
        }
        if public_subscription {
            need!(request.is("POST"), "Method not allowed.", 405);
            let parsed = request.json(max_body).await?;
            return send(200, &if pathname.ends_with("/manage") { s.subscribers.manage(&parsed).await? } else if pathname.ends_with("/push") { s.subscribers.push(&parsed).await? } else { s.subscribers.signup(&parsed).await? });
        }
        if config.dashboard {
            if let Some(reply) = dashboard(request) {
                return Ok(Some(reply));
            }
        }
        if let Some(found) = heartbeat.filter(|_| matches!(request.method.as_str(), "GET" | "HEAD" | "POST")) {
            need!(beat.truthy(), "Heartbeat not found.", 404);
            return send(200, &s.runtime.heartbeats.signal(&beat.get("site"), &found.v(2), &found.v(3)).await?);
        }
        // A decoy (security/guide.rs) answers like any wrong address, so nobody learns that it is one.
        if let Some(decoy) = re!(r"^\/d\/([A-Za-z0-9_-]{24})$").exec(pathname) {
            if let Some(security) = &s.security {
                let header = |name: &str| request.headers.get(name).map_or(V::Undefined, V::from);
                security.guide.opened(decoy.s(1), &obj! { "ip": request.remote.as_str(), "forwarded": header("x-forwarded-for"), "agent": header("user-agent") })?;
            }
            return send(404, &obj! { "error": "Not found" });
        }
        if request.is("POST") {
            if let Some(hook) = self.hooks.iter().find(|hook| pathname == format!("/v1/hooks/{}", hook.get("id"))) {
                return self.hook(request, hook, now).await;
            }
            if pathname == "/v1/slack/commands" {
                let raw = request.raw(max_body, re!(r"^application\/x-www-form-urlencoded(?:;|$)", "i")).await?;
                return send(200, &s.slack.receive(&raw, &request.headers).await?);
            }
            if pathname == "/v1/auth/login" {
                let result = s.team.login(&request.json(8192).await?, &ip).await?;
                actor.replace(result.get("user"));
                return Ok(Some(Reply::json(200, &obj! { "user": result.get("user") }).header("set-cookie", result.get("cookie").text())));
            }
        }
        if pathname == "/v1/auth/capabilities" && request.is("GET") {
            return send(200, &obj! { "localSignIn": s.team.config.get("enabled").truthy(), "identityProxy": s.team.config.dig("proxy.enabled").truthy(), "asks": true, "alerts": true, "skills": s.skills.enabled, "security": s.security.is_some() });
        }
        if matches!(pathname, "/v1/workers/pull" | "/v1/workers/results") {
            need!(worker_client.truthy(), "Worker authentication required.", 401);
            if pathname.ends_with("/pull") && request.is("GET") {
                return send(200, &s.workers.pull(&worker_client).await?);
            }
            need!(pathname.ends_with("/results") && request.is("POST"), "Method not allowed.", 405);
            return send(200, &s.workers.receive(&worker_client, &request.json(32768).await?).await?);
        }
        if let Some(security) = machine {
            need!(machine_client.truthy(), "This route needs the token of a runner or a server.", 401);
            request.hold(75.0);
            let read = |kind: &'static str, max: usize| {
                async move {
                    if kind == "json" {
                        return request.json(max).await;
                    }
                    Ok(V::from(String::from_utf8_lossy(&request.raw(max, re!(r"^text\/plain(?:;|$)", "i")).await?)))
                }
                .boxed_local()
            };
            let (status, body) = route_machine(security, MachineCall { method: &request.method, segments: segments(pathname)?, query: &request.query, read: &read, authorization, signal: request.left.clone() }).await?;
            return if request.left.aborted() { Ok(None) } else { send(status, &body) };
        }
        actor.replace(principal.clone());
        need!(principal.truthy(), "Bearer authentication required.", 401);
        // Plan limits. Cloud sends them signed. Every signed-in token can read them.
        if pathname == "/api/limits" {
            need!(request.is("PUT"), "Method not allowed.", 405);
            authorize(&principal, "admin")?;
            need!(!self.cloud_secret().is_empty(), "Plan limits need MONITORBOT_CLOUD_WEBHOOK_SECRET with 32 or more characters.", 404);
            let raw = request.raw(8192, re!(r"^application\/json(?:;|$)", "i")).await?;
            need!(signature_matches(self.cloud_secret(), &raw, request.headers.get("x-cstate-signature")), "Invalid limits signature.", 401);
            return send(200, &obj! { "limits": s.limits.put(&parse_json(&raw)?)? });
        }
        if request.is("GET") && pathname == "/v1/limits" {
            return send(200, &obj! { "limits": s.limits.get(), "usage": obj! { "monitors": s.runtime.monitors().len(), "security_repos": s.security.as_ref().map_or(0, |security| security.repo_count()) } });
        }
        if let Some(scope) = scope_of(request, &principal) {
            authorize(&principal, scope)?;
        }
        if re!(r"^\/v1\/security(?:\/|$)").test(pathname) {
            return self.security(request, &principal).boxed_local().await;
        }
        self.private(request, &principal, same_origin, max_body).boxed_local().await
    }
    /// The rate limit. A client without a valid token counts by its address.
    fn count(&self, key: String, known: bool, now: f64) -> Result<()> {
        let mut clients = self.clients.borrow_mut();
        clients.retain(|_, client| client.until > now);
        need!(known || clients.contains_key(&key) || clients.len() < 10000, "Too many clients.", 429);
        let client = clients.entry(key).or_insert(Client { count: 0.0, until: now + 60000.0 });
        client.count += 1.0;
        need!(client.count <= self.rate, "Rate limit exceeded.", 429);
        Ok(())
    }

    async fn security(&self, request: &Rc<Request>, principal: &V) -> Result<Option<Reply>> {
        let (s, config, pathname) = (&self.s, &self.s.config, request.pathname.as_str());
        // An admin can still learn why the Security view is empty.
        let Some(security) = &s.security else {
            need!(request.is("GET") && pathname == "/v1/security" && allowed(principal, "admin"), "Security scanning is off. Set MONITORBOT_SECURITY_ENABLED=true.", 404);
            return send(200, &obj! { "enabled": false, "repos": 0, "message": "Security scanning is off. Set MONITORBOT_SECURITY_ENABLED=true and restart MonitorBot." });
        };
        let segments = segments(pathname)?;
        // Events that cState Cloud relays from the GitHub App. They need an admin token and Cloud's signature over the raw body.
        if segments.len() == 2 && segments[0] == "github" && segments[1] == "events" {
            need!(request.is("POST"), "Method not allowed.", 405);
            authorize(principal, "admin")?;
            need!(!self.cloud_secret().is_empty(), "The GitHub relay needs MONITORBOT_CLOUD_WEBHOOK_SECRET with 32 or more characters.", 404);
            let raw = request.raw(config.max_body_bytes, re!(r"^application\/json(?:;|$)", "i")).await?;
            need!(signature_matches(self.cloud_secret(), &raw, request.headers.get("x-cstate-signature")), "Invalid signature.", 401);
            let delivery = request.headers.get("x-github-delivery").map_or(V::Undefined, V::from);
            return send(202, &security.github_event(&parse_json(&raw)?, &delivery).await?);
        }
        let mut body = V::obj();
        if matches!(request.method.as_str(), "POST" | "PATCH" | "PUT") && (request.headers.get("content-length") != Some("0") || !request.headers.text("content-type").is_empty()) {
            body = request.json(if segments.get(2).is_some_and(|part| part == "sarif") { config.max_import_bytes } else { config.max_body_bytes }).await?;
        }
        let console = match request.headers.text("x-forwarded-host") {
            "" => request.headers.text("host"),
            host => host,
        };
        let (status, body) = route_security(security, Call { method: &request.method, segments, query: &request.query, body, principal, console }).await?;
        send(status, &body)
    }

    /// The routes for a signed-in person, a token or an agent.
    async fn private(&self, request: &Rc<Request>, principal: &V, same_origin: bool, max_body: usize) -> Result<Option<Reply>> {
        let (s, config, pathname, query) = (&self.s, &self.s.config, request.pathname.as_str(), &request.query);
        let (get, post) = (request.is("GET"), request.is("POST"));
        let not_allowed = || Error::api(405, "Method not allowed.");
        let not_found = || Error::api(404, "Endpoint not found.");
        let who = || obj! { "id": principal.get("id"), "name": principal.get("name").or(principal.get("id")), "role": principal.get("role").or(V::Null), "memberId": principal.get("memberId").or(V::Null) };
        let secrets = || query.first("includeSecrets") == Some("true");
        if get && pathname == "/v1/auth/me" {
            return send(200, &obj! { "user": obj! { ..who(), "scopes": principal.get("scopes") } });
        }
        if post && pathname == "/v1/auth/logout" {
            let result = s.team.logout(principal).await?;
            return Ok(Some(Reply::json(200, &obj! { "signedOut": true }).header("set-cookie", result.get("cookie").text())));
        }
        if matches!(pathname, "/v1/team" | "/v1/team/audit") {
            authorize(principal, "admin")?;
            if get {
                return send(200, &if pathname.ends_with("/audit") { obj! { "audit": s.store.get("audit") } } else { obj! { "users": s.team.list() } });
            }
            need!(post && pathname == "/v1/team", "Method not allowed.", 405);
            return send(200, &obj! { "user": s.team.user(&request.json(8192).await?, principal, false).await? });
        }
        if re!(r"^\/v1\/metrics(?:\/|$)").test(pathname) {
            if get && pathname == "/v1/metrics" {
                let collectors = s.public_metrics.sources.map(|source| obj! { "id": source.get("id"), "title": source.get("title"), "kind": source.get("kind") });
                return send(200, &obj! { "series": s.public_metrics.list(), "collection": s.public_metrics.last_collection.borrow().clone(), "collectors": collectors });
            }
            need!(principal.get("scopes").includes("control"), "Metric changes require control scope.", 403);
            need!(post, "Method not allowed.", 405);
            let parsed = request.json(config.max_import_bytes).await?;
            return match pathname {
                "/v1/metrics" => send(200, &s.public_metrics.ingest(&parsed).await?),
                "/v1/metrics/publish" => send(200, &s.public_metrics.publish().await?),
                "/v1/metrics/from-monitors" => send(200, &s.public_metrics.from_monitors(&parsed).await?),
                "/v1/metrics/collect" => {
                    let range = V::obj();
                    for name in ["from", "to"] {
                        if parsed.get(name).truthy() {
                            range.set(name, time_field(&parsed.get(name)));
                        }
                    }
                    send(200, &s.public_metrics.collect(&parsed.get("id"), &range).await?)
                }
                _ => Err(not_found()),
            };
        }
        if re!(r"^\/v1\/subscribers(?:\/|$)").test(pathname) {
            s.subscribers.assert_enabled()?;
            if get && pathname == "/v1/subscribers" {
                return send(200, &obj! { "subscribers": s.subscribers.list(&obj! { "q": query.get("q").or(""), "status": query.get("status") }) });
            }
            if get && pathname == "/v1/subscribers/deliveries" {
                let shown = ["id", "subscriberId", "title", "type", "status", "attempts", "nextAttempt", "createdAt"];
                return send(200, &obj! { "deliveries": s.store.get("subscriberMessages").map(|message| V::from_entries(shown.map(|name| (name, message.get(name))))) });
            }
            if get && pathname == "/v1/subscribers/export" {
                return send(200, &obj! { "csv": s.subscribers.export_csv() });
            }
            let parsed = request.json(if pathname.ends_with("/import") { config.max_import_bytes } else { max_body }).await?;
            if post && pathname == "/v1/subscribers/import" {
                return send(200, &s.subscribers.import(&parsed).await?);
            }
            if post && pathname == "/v1/subscribers" {
                return send(201, &s.subscribers.managed(&parsed).await?);
            }
            let edit = re!(r"^\/v1\/subscribers\/([\w-]+)$").exec(pathname).filter(|_| request.is("PATCH")).ok_or_else(not_found)?;
            return send(200, &s.subscribers.update(&edit.v(1), &parsed).await?);
        }
        if let Some(found) = re!(r"^\/v1\/vendors(?:\/([a-z0-9-]+)(?:\/(draft))?)?$").exec(pathname) {
            let id = found.s(1);
            return match (request.method.as_str(), id, found.has(2)) {
                ("GET", "", _) => send(200, &s.vendors.list()),
                ("GET", "outages", false) => send(200, &s.vendors.outages(&query.first("month").unwrap_or_default())?),
                ("GET", _, true) => send(200, &obj! { "draft": s.vendors.draft(id)? }),
                ("POST", "", _) => {
                    self.monitor_room(1)?;
                    send(201, &obj! { "vendor": s.vendors.add(&request.json(max_body).await?, principal).await? })
                }
                ("DELETE", _, false) if !id.is_empty() => send(200, &s.vendors.remove(id).await?),
                _ => Err(Error::api(405, "Method not allowed.")),
            };
        }
        if pathname == "/v1/upstreams" || pathname.starts_with("/v1/upstreams/") {
            if get && pathname == "/v1/upstreams" {
                return send(200, &obj! { "components": s.upstreams.list(), "sources": s.upstreams.sources.map(|source| obj! { "id": source.get("id"), "name": source.get("name"), "kind": source.get("kind") }) });
            }
            need!(post, "Method not allowed.", 405);
            let parsed = request.json(max_body).await?;
            return match pathname {
                "/v1/upstreams" => send(200, &s.upstreams.ingest(&parsed).await?),
                "/v1/upstreams/collect" => send(200, &s.upstreams.collect(&parsed.get("id")).await?),
                "/v1/upstreams/publish" => send(200, &s.upstreams.publish().await?),
                _ => Err(not_found()),
            };
        }
        if pathname.starts_with("/v1/migrations/") {
            if get && pathname == "/v1/migrations/export" {
                return send(200, &self.migrations.export(secrets())?);
            }
            need!(post, "Method not allowed.", 405);
            let parsed = request.json(config.max_import_bytes).await?;
            return match pathname {
                "/v1/migrations/preview" => send(200, &self.migrations.preview(&parsed.get("document"))?),
                "/v1/migrations/apply" => send(200, &self.migrations.apply(&parsed.get("document"), &parsed.get("expectedHash"), principal).await?),
                _ => Err(not_found()),
            };
        }
        if post {
            if let Some(source) = re!(r"^\/v1\/mail\/([a-z0-9-]+)$").exec(pathname) {
                let raw = request.raw(2 * 1024 * 1024, re!(r"^message\/rfc822(?:;|$)", "i")).await?;
                return send(200, &self.mail_intake.receive(source.s(1), &raw).await?);
            }
            if let Some(source) = re!(r"^\/v1\/integrations\/([a-z0-9-]+)\/events$").exec(pathname) {
                let raw = request.raw(max_body, re!(r"^application\/json(?:;|$)", "i")).await?;
                let parsed = V::parse_bytes(&raw).map_err(|_| Error::api(400, "Invalid JSON."))?;
                return send(200, &self.alert_receiver.receive(source.s(1), &parsed, &crypto::sha256_hex(&raw)).await?);
            }
        }
        // A Mac or a server of the owner runs the check. This server posts for the page.
        if post && pathname == "/v1/checks" {
            return send(202, &self.take_check(&request.json(max_body).await?).await?);
        }
        if get && pathname == "/v1/openapi.json" {
            return Ok(Some(Reply::text(200, self.schema.clone())));
        }
        if get && pathname == "/v1/status" {
            return send(200, &obj! {
                "apiVersion": "1.1", "dryRun": s.records.dry_run, "running": s.runtime.running.get(), "lastRun": s.runtime.last_run.borrow().clone(), "scopes": principal.get("scopes"), "principal": who(),
                "recordTypes": RECORD_SECTIONS.iter().map(|(name, _)| V::from(*name)).collect::<V>(),
                "capabilities": obj! {
                    "subscriptions": s.subscribers.config.get("enabled").truthy(), "metrics": true, "team": s.team.config.get("enabled").truthy(), "asks": true, "alerts": true, "skills": s.skills.enabled, "security": s.security.is_some(),
                    "deviceAlerts": true, "connectors": true, "personPass": !self.cloud_secret().is_empty(), "oncallRemove": true, "coverDecline": true, "publish": true, "quiet": true, "vendors": true, "checks": true
                }
            });
        }
        if get && pathname == "/v1/components" {
            return send(200, &obj! { "systems": s.components.list() });
        }
        // How the public status page looks and links. Readers see it; write scope publishes it.
        if pathname == "/v1/site" {
            if get {
                return send(200, &s.site_design.get());
            }
            need!(request.is("PUT"), "Method not allowed.", 405);
            let parsed = request.json(max_body).await?;
            return send(200, &s.site_design.update(&parsed.get("design").nullish(&parsed)).await?);
        }
        if post && pathname == "/v1/components/sync" {
            return send(200, &s.components.sync(&request.json(max_body).await?.get("systems")).await?);
        }
        if let Some(found) = re!(r"^\/v1\/responses\/([a-z0-9-]+)(?:\/(postmortem))?$").exec(pathname) {
            if get {
                return send(200, &if found.has(2) { s.coordination.postmortem(&found.v(1))? } else { s.coordination.get(&found.v(1))? });
            }
            need!(request.is("PATCH") && !found.has(2), "Method not allowed.", 405);
            return send(200, &s.coordination.update(&found.v(1), &request.json(max_body).await?, principal).await?);
        }
        if let Some(found) = re!(r"^\/v1\/quiet(?:\/([a-z0-9-]+))?$").exec(pathname) {
            if get && !found.has(1) {
                return send(200, &obj! { "quiet": s.store.get("quiet").or_else(V::arr).filter(|one| one.get("until").num() > js::now()) });
            }
            if request.method == "DELETE" && found.has(1) {
                return send(200, &s.runtime.end_quiet(found.s(1)).await?);
            }
            need!(post && !found.has(1), "Method not allowed.", 405);
            return send(201, &obj! { "quiet": s.runtime.be_quiet(&request.json(max_body).await?, principal).await? });
        }
        if matches!(pathname, "/v1/maintenance" | "/v1/maintenance/calendar") {
            if get {
                return send(200, &if pathname.ends_with("/calendar") { s.maintenance.calendar()? } else { obj! { "maintenance": s.maintenance.list() } });
            }
            need!(post && pathname == "/v1/maintenance", "Method not allowed.", 405);
            return send(201, &s.maintenance.configure(&request.json(max_body).await?).await?);
        }
        // Agent paging: an agent asks, a responder answers. An agent reads only its own asks.
        if let Some(found) = re!(r"^\/v1\/asks(?:\/([a-z0-9-]+)(?:\/(answer))?)?$").exec(pathname) {
            let (ask, answer) = (found.v(1), found.has(2));
            if get && !answer {
                if !found.has(1) {
                    return send(200, &obj! { "asks": s.asks.list(&obj! { "state": query.get("state").or("pending") }, principal).await? });
                }
                let wait = query.first("wait").map_or(0.0, text::number);
                need!((0.0..=55.0).contains(&wait), "wait is 0 to 55 seconds.");
                if wait == 0.0 {
                    return send(200, &obj! { "ask": s.asks.get(&ask, principal, 0.0, None).await? });
                }
                // Hold the request past the normal idle limit. It ends when the client leaves.
                request.hold(wait + 10.0);
                let ask = s.asks.get(&ask, principal, wait, Some(&request.left)).await?;
                return if request.left.aborted() { Ok(None) } else { send(200, &obj! { "ask": ask }) };
            }
            need!(post && (!found.has(1) || answer), "Method not allowed.", 405);
            let parsed = request.json(max_body).await?;
            return if answer { send(200, &obj! { "ask": s.asks.answer(&ask, &parsed, principal).await? }) } else { send(201, &obj! { "ask": s.asks.create(&parsed, principal).await? }) };
        }
        if pathname == "/v1/pages" {
            need!(post, "Method not allowed.", 405);
            let page = s.oncall.page_on_call(&request.json(max_body).await?, principal).await?;
            s.team.audit(&obj! { "principal": principal.get("id"), "action": "page.triggered", "subject": page.get("id") }).await?;
            return send(201, &obj! { "page": page });
        }
        // Alerts for people: a script or an agent sends one, and it lands in their cState inbox.
        if let Some(found) = re!(r"^\/v1\/alerts(?:\/([a-z0-9-]+)(?:\/(acknowledge|resolve))?)?$").exec(pathname) {
            let (alert, action, by_key) = (found.v(1), found.get(2), found.get(1) == Some("resolve") && !found.has(2));
            if get && action.is_none() && !by_key {
                return if found.has(1) { send(200, &obj! { "alert": s.alerts.get(&alert, principal)? }) } else { send(200, &obj! { "alerts": s.alerts.list(&obj! { "state": query.get("state").or("open") }, principal)? }) };
            }
            need!(post && (!found.has(1) || action.is_some() || by_key), "Method not allowed.", 405);
            if action == Some("resolve") {
                return send(200, &obj! { "alert": s.alerts.resolve(&alert, principal).await? });
            }
            if action.is_some() {
                let length = text::number(request.headers.text("content-length"));
                let parsed = if length != 0.0 && !length.is_nan() || !request.headers.text("transfer-encoding").is_empty() { request.json(max_body).await? } else { V::obj() };
                return send(200, &obj! { "alert": s.alerts.acknowledge(&alert, &parsed, principal).await? });
            }
            let parsed = request.json(max_body).await?;
            if by_key {
                return send(200, &obj! { "alert": s.alerts.resolve_key(&parsed.get("key"), principal).await? });
            }
            let result = s.alerts.send(&parsed, principal).await?;
            return send(if result.get("created").truthy() { 201 } else { 200 }, &result.without(&["created"]));
        }
        if pathname == "/v1/devices/alerts" {
            if get {
                return send(200, &s.devices.list(principal)?);
            }
            need!(post, "Method not allowed.", 405);
            return send(202, &s.devices.report(&request.json(max_body).await?, principal).await?);
        }
        // Notification channels. A reader sees which ones exist; only control scope adds, tests, changes or removes them.
        if let Some(found) = re!(r"^\/v1\/connectors(?:\/([a-z0-9-]+)(?:\/(test))?)?$").exec(pathname) {
            let (connector, one, test) = (found.v(1), found.has(1), found.has(2));
            if get && !one {
                return send(200, &s.connectors.list());
            }
            if request.is("DELETE") && one && !test {
                return send(200, &s.connectors.remove(&connector, principal).await?);
            }
            need!(post && (!one || test) || request.is("PATCH") && one && !test, "Method not allowed.", 405);
            if test {
                return send(200, &s.connectors.test(&connector, principal).await?);
            }
            let parsed = request.json(16384).await?;
            return if one { send(200, &s.connectors.update(&connector, &parsed, principal).await?) } else { send(201, &s.connectors.create(&parsed, principal).await?) };
        }
        // Agent skills: every signed-in principal reads them. Only control scope (the owner role) writes.
        if let Some(found) = re!(r"^\/v1\/skills(?:\/([^/]+))?$").exec(pathname) {
            let (slug, one) = (found.v(1), found.has(1));
            if get {
                return if one {
                    send(200, &obj! { "skill": s.skills.get(&slug)? })
                } else {
                    send(200, &obj! { "enabled": s.skills.enabled, "environment": &s.skills.environment, "can_manage": s.skills.enabled && allowed(principal, "control"), "skills": s.skills.list()? })
                };
            }
            need!(one && matches!(request.method.as_str(), "PUT" | "DELETE"), "Method not allowed.", 405);
            if request.is("DELETE") {
                s.skills.remove(&slug)?;
                return Ok(Some(Reply::empty(204).header("cache-control", "no-store").header("x-content-type-options", "nosniff")));
            }
            return send(200, &obj! { "skill": s.skills.put(&slug, &request.json(3 * 1024 * 1024).await?)? });
        }
        if pathname.starts_with("/v1/oncall") {
            return self.oncall(request, principal, max_body).await;
        }
        if get && pathname == "/v1/workers" {
            return send(200, &s.workers.list());
        }
        if get && pathname == "/v1/monitors" {
            return send(200, &obj! { "monitors": s.runtime.list() });
        }
        if get && pathname == "/v1/monitors/export" {
            need!(principal.get("scopes").includes("control"), "Monitor export requires control scope.", 403);
            return send(200, &s.runtime.export(secrets())?);
        }
        if let Some(found) = re!(r"^\/v1\/monitors\/([a-z0-9-]+)$").exec(pathname).filter(|_| matches!(request.method.as_str(), "GET" | "PATCH" | "DELETE")) {
            authorize(principal, "monitors")?;
            return match request.method.as_str() {
                "GET" => send(200, &obj! { "monitor": s.runtime.definition(&found.v(1), false)? }),
                "DELETE" => send(200, &s.runtime.archive(&found.v(1)).await?),
                _ => send(200, &s.runtime.update(&found.v(1), &request.json(max_body).await?, principal).await?),
            };
        }
        if let Some(found) = re!(r"^\/v1\/monitors\/([a-z0-9-]+)\/(clone|archive|restore)$").exec(pathname).filter(|_| post) {
            let parsed = request.json(max_body).await?;
            if found.s(2) != "archive" {
                self.monitor_room(1)?;
            }
            return send(200, &match found.s(2) {
                "clone" => s.runtime.clone_monitor(&found.v(1), &parsed).await?,
                "restore" => s.runtime.restore(&found.v(1)).await?,
                _ => s.runtime.archive(&found.v(1)).await?,
            });
        }
        if let Some(found) = re!(r"^\/v1\/monitors\/([a-z0-9-]+)\/heartbeat$").exec(pathname).filter(|_| get) {
            let monitor = self.monitor(found.s(1), true);
            need!(monitor.truthy(), "Heartbeat not found.", 404);
            let path = format!("/v1/heartbeats/{}/{}", monitor.get("id"), monitor.dig("site.secret"));
            let base = if same_origin { request.headers.text("origin").trim_end_matches('/').to_string() } else { format!("http://{}", request.headers.text("host")) };
            return send(200, &obj! { "id": monitor.get("id"), "path": &path, "url": base + &path });
        }
        if get && pathname == "/v1/imports" {
            return send(200, &obj! { "providers": providers(), "suggestServiceURL": suggest_service_url() });
        }
        if post && pathname == "/v1/imports/preview" {
            let parsed = request.json(config.max_import_bytes).await?;
            return send(200, &preview_import(&parsed.get("source"), &parsed.get("export")).map_err(|error| Error::api(400, error.message))?);
        }
        if post && pathname == "/v1/monitors" {
            let parsed = request.json(config.max_import_bytes).await?;
            let incoming = if parsed.get("monitors").is_arr() { parsed.get("monitors") } else { arr![&parsed] };
            let archives = s.store.get("monitorArchives");
            self.monitor_room(incoming.filter(|monitor| !(monitor.truthy() && (self.monitor(monitor.get("id").s(), false).truthy() || archives.by(&monitor.get("id")).truthy()))).len())?;
            return send(201, &s.runtime.add_monitors(&parsed.get("monitors").or_else(|| arr![&parsed]), principal).await?);
        }
        if let Some(found) = re!(r"^\/v1\/monitors\/([a-z0-9-]+)\/(uptime|metrics)$").exec(pathname).filter(|_| get) {
            need!(self.monitor(found.s(1), false).truthy(), "Monitor not found.", 404);
            let from = query.first("from").map_or_else(|| js::now() - DAY, date::parse);
            let to = query.first("to").map_or_else(js::now, date::parse);
            need!(from.is_finite() && to.is_finite() && from < to, "Use ISO from/to timestamps.");
            return send(200, &s.runtime.metrics.read(found.s(1), from, to));
        }
        if let Some(found) = re!(r"^\/v1\/monitors\/([a-z0-9-]+)\/(run|pause|resume|enable|disable)$").exec(pathname).filter(|_| post) {
            let (monitor, action) = (found.v(1), found.s(2));
            return send(200, &match action {
                "run" => s.runtime.run(&monitor, None, false).await?,
                "enable" | "disable" => s.runtime.set_enabled(&monitor, action == "enable").await?,
                _ => s.runtime.pause(&monitor, action == "pause").await?,
            });
        }
        if post && pathname == "/v1/records/preview" {
            let parsed = request.json(max_body).await?;
            let previous = if parsed.get("id").truthy() { s.records.get(&parsed.get("id"))? } else { V::Undefined };
            let record = normalize_record(&parsed.get("record"), &previous, &V::Undefined)?;
            return send(200, &obj! { "record": &record, "markdown": record_markdown(&record), "filePath": content_path(&record), "preview": true });
        }
        let found = re!(r"^\/v1\/(records|incidents)(?:\/([a-z0-9-]+))?(?:\/(resolve))?$").exec(pathname).ok_or_else(not_found)?;
        let (incidents, id, one, resolve) = (found.s(1) == "incidents", found.v(2), found.has(2), found.has(3));
        if get && !resolve {
            if !one {
                return send(200, &obj! { "records": s.records.list().filter(|record| !incidents || record.get("recordType") == "incident") });
            }
            let record = s.records.get(&id)?;
            need!(!incidents || record.get("recordType") == "incident", "Incident not found.", 404);
            return Ok(Some(Reply::json(200, &obj! { "record": &record }).header("etag", format!("\"{}\"", record.get("revision")))));
        }
        if !(post && (!one || resolve) || request.is("PATCH") && one && !resolve) {
            return Err(not_allowed());
        }
        let raw = request.raw(max_body, re!(r"^application\/json(?:;|$)", "i")).await?;
        let (parsed, delivery) = (parse_json(&raw)?, request.headers.text("idempotency-key"));
        need!(re!(r"^[\w-]{1,100}$").test(delivery), "Supply an Idempotency-Key of 1–100 letters, digits, underscores or hyphens.");
        if one {
            need!(!incidents || s.records.get(&id)?.get("recordType") == "incident", "Incident not found.", 404);
        }
        if resolve {
            need!(s.records.get(&id)?.get("recordType") == "incident", "Only incidents use resolve.");
            parsed.set("state", "completed");
        }
        let owner = principal.get("token").or_else(|| format!("principal:{}", principal.get("id")).into()).text();
        let options = Write {
            id,
            forced_type: if incidents { "incident".into() } else { V::Undefined },
            expected_revision: text::number(&re!(r#"^"|"$"#, "g").swap(request.headers.text("if-match"), "")).into(),
            request_key: format!("api:{}:{delivery}", &crypto::sha256_hex(owner)[..16]).into(),
            fingerprint: fingerprint(&request.method, pathname, &raw).into(),
            principal: principal.clone(),
            ..Write::default()
        };
        let result = s.records.write(&parsed, options).await?;
        Ok(Some(Reply::json(if one || result.get("replayed").truthy() { 200 } else { 201 }, &result).header("etag", format!("\"{}\"", result.dig("record.revision")))))
    }

    async fn oncall(&self, request: &Rc<Request>, principal: &V, max_body: usize) -> Result<Option<Reply>> {
        let (oncall, pathname, query) = (&self.s.oncall, request.pathname.as_str(), &request.query);
        if request.is("GET") && pathname == "/v1/oncall" {
            return send(200, &oncall.list()?);
        }
        if request.is("GET") && pathname == "/v1/oncall/calendar" {
            let options = V::obj();
            for name in ["memberId", "scheduleId", "from", "to"] {
                if let Some(value) = query.first(name).filter(|value| !value.is_empty()) {
                    options.set(name, if name.ends_with("Id") { V::from(value) } else { date::parse(value).into() });
                }
            }
            return send(200, &oncall.calendar(&options)?);
        }
        if let Some(found) = re!(r"^\/v1\/oncall\/(members|schedules)\/([a-z0-9-]+)$").exec(pathname).filter(|_| request.is("DELETE")) {
            return send(200, &if found.s(1) == "members" { oncall.remove_member(&found.v(2), principal).await? } else { oncall.remove_schedule(&found.v(2), principal).await? });
        }
        need!(request.is("POST"), "Method not allowed.", 405);
        let parsed = request.json(max_body).await?;
        if let Some(found) = re!(r"^\/v1\/oncall\/(pages|covers)\/([a-z0-9-]+)\/(acknowledge|resolve|accept|decline|withdraw)$").exec(pathname) {
            let subject = found.v(2);
            match (found.s(1), found.s(3)) {
                ("pages", "acknowledge" | "resolve") => return send(200, &oncall.transition(&subject, &found.v(3), &parsed.get("memberId").or(principal.get("memberId")), principal).await?),
                ("covers", "accept") => return send(200, &oncall.accept_cover(&subject, principal).await?),
                ("covers", "decline") => return send(200, &oncall.decline_cover(&subject, principal).await?),
                ("covers", "withdraw") => return send(200, &oncall.withdraw_cover(&subject, principal).await?),
                _ => {}
            }
        }
        if pathname == "/v1/oncall/preview" {
            let (schedule, members) = (validate_schedule(&parsed)?, oncall.data().get("members"));
            need!(!parsed.get("members").is_empty() && parsed.get("members").every(|id| members.by(id).truthy()), "Choose existing members.");
            let now = js::now();
            return send(200, &obj! { "shifts": shifts(&obj! { ..schedule, "overrides": parsed.get("overrides").or_else(V::arr) }, now, now + 7.0 * DAY)? });
        }
        send(201, &match pathname.get("/v1/oncall/".len()..).unwrap_or("") {
            "members" => oncall.member(&parsed, principal).await?,
            "schedules" => oncall.schedule(&parsed, principal).await?,
            "routes" => oncall.routes(&parsed.get("routes"), principal).await?,
            "pages" => oncall.page(&parsed, principal).await?,
            "covers" => oncall.cover(&parsed, principal).await?,
            _ => return Err(Error::api(404, "Endpoint not found.")),
        })
    }

    /// A signed webhook of a build system or a script.
    async fn hook(&self, request: &Rc<Request>, hook: &V, now: f64) -> Result<Option<Reply>> {
        let (s, headers, kind, secret) = (&self.s, &request.headers, hook.get("kind"), hook.get("secret").text());
        // Authentication precedes JSON parsing. HMAC uses the exact transmitted bytes.
        let signature = headers.get(if kind == "github" { "x-hub-signature-256" } else { "x-cstate-signature" });
        if kind == "gitlab" {
            need!(crypto::same(headers.text("x-gitlab-token"), &secret), "Invalid webhook authentication.", 401);
        } else {
            need!(signature.is_some(), "Missing webhook signature.", 401);
        }
        let raw = request.raw(s.config.max_body_bytes, re!(r"^application\/json(?:;|$)", "i")).await?;
        let (parsed, delivery);
        if kind == "generic" {
            let (stamp, id) = (headers.text("x-cstate-timestamp"), headers.text("x-cstate-delivery"));
            need!(re!(r"^\d{10}$").test(stamp) && (now / 1000.0 - text::number(stamp)).abs() < 300.0 && re!(r"^[\w-]{1,100}$").test(id), "Missing or expired webhook timestamp/delivery.", 401);
            need!(crypto::same(signature.unwrap_or(""), sign(&secret, stamp, id, &raw)), "Invalid webhook signature.", 401);
            (parsed, delivery) = (parse_json(&raw)?, id.to_string());
        } else {
            need!(kind != "github" || crypto::same(signature.unwrap_or(""), format!("sha256={}", crypto::hmac_sha256_hex(&secret, &[&raw]))), "Invalid webhook signature.", 401);
            (parsed, delivery) = (parse_json(&raw)?, crypto::sha256_hex(&raw));
            need!(if kind == "github" { headers.get("x-github-event") == Some("push") } else { headers.get("x-gitlab-event") == Some("Push Hook") }, "Only push events are accepted.");
            need!(parsed.dig("repository.full_name").or(parsed.dig("project.path_with_namespace")) == hook.get("repository") && parsed.get("ref") == hook.get("ref"), "Repository/ref is not allowed.", 403);
        }
        let key = format!("hook:{}:{delivery}", hook.get("id"));
        let digest = fingerprint(&request.method, &request.pathname, &raw);
        let previous = s.store.get("deliveries").get(&key);
        if previous.truthy() && previous.get("expires").num() >= now {
            need!(previous.get("fingerprint") == digest, "Delivery was reused with different content.", 409);
            if previous.get("progress").falsy() || previous.dig("progress.finished").truthy() {
                return send(200, &obj! { ..previous.get("result"), "replayed": true });
            }
        }
        if kind != "generic" {
            return send(200, &self.run_hook(&key, &digest, &hook.get("monitors")).await?);
        }
        let action = parsed.get("action");
        need!(hook.get("actions").includes(&action), "Webhook action is not allowed.", 403);
        if action == "record.create" {
            let record = parsed.get("record");
            need!(hook.get("recordTypes").includes(record.get("recordType")), "Webhook record type is not allowed.", 403);
            need!(hook.get("affected").falsy() || record.get("affected").list().iter().all(|name| hook.get("affected").includes(name)), "Webhook system is not allowed.", 403);
            return send(200, &s.records.write(&record, Write { request_key: key.into(), fingerprint: digest.into(), ..Write::default() }).await?);
        }
        need!(action == "monitor.run" && hook.get("monitors").includes(parsed.get("monitor")), "Webhook monitor is not allowed.", 403);
        send(200, &self.run_hook(&key, &digest, &arr![parsed.get("monitor")]).await?)
    }
    async fn run_hook(&self, key: &str, digest: &str, ids: &V) -> Result<V> {
        let (store, ids) = (&self.s.store, ids.unique());
        let saved = store.get("deliveries").get(key);
        let existing = if saved.get("expires").num() >= js::now() { saved } else { V::Null };
        // Started checks are never repeated after a crash. Unstarted members of a
        // multi-monitor delivery remain resumable; completed results are retained.
        need!(existing.dig("progress.ids").falsy() || existing.dig("progress.ids").json() == ids.json(), "Webhook monitor configuration changed during a reserved delivery; inspect it before requesting another run.", 409);
        let started = existing.dig("progress.started");
        let remaining = ids.filter(|id| !started.includes(id));
        let delivery = RefCell::new(V::Undefined);
        let save = |next: V| -> Result<()> {
            let deliveries = store.get("deliveries");
            let previous = deliveries.get(key);
            deliveries.set(key, &next);
            if let Err(error) = store.save() {
                if previous.truthy() {
                    deliveries.set(key, previous);
                } else {
                    deliveries.delete(key);
                }
                return Err(error);
            }
            // Keep memory at the same dispatch/acknowledgement boundary as disk.
            delivery.replace(next);
            Ok(())
        };
        // `delivery` with one more entry in the list at `part.name`.
        let more = |part: &str, name: &str, entry: V| {
            let now = delivery.borrow().clone();
            let list = now.get(part).get(name).slice(0, None);
            list.push(entry);
            obj! { ..&now, [part]: obj! { ..now.get(part), [name]: list } }
        };
        let (save, more, delivery, ids) = (&save, &more, &delivery, &ids);
        let lifecycle = Lifecycle {
            before_start: Box::new(move || {
                store
                    .exclusive(async move {
                        store.prune_deliveries();
                        let previous = store.get("deliveries").get(key);
                        need!(previous.falsy() || previous.get("fingerprint") == digest, "Delivery was reused with different content.", 409);
                        if previous.truthy() {
                            delivery.replace(previous);
                            return Ok(());
                        }
                        store.make_delivery_room();
                        save(obj! {
                            "fingerprint": digest, "result": obj! { "accepted": true, "runs": arr![] },
                            "progress": obj! { "ids": ids, "started": arr![], "finished": false }, "expires": js::now() + DAY
                        })
                    })
                    .boxed_local()
            }),
            // The boundary after which an interrupted check is not repeated. A
            // failed save must not mark an unstarted check as dispatched in memory.
            before_each: Box::new(move |id| store.exclusive(async move { save(more("progress", "started", id)) }).boxed_local()),
            after_each: Box::new(move |entry| store.exclusive(async move { save(more("result", "runs", entry)) }).boxed_local()),
        };
        self.s.runtime.run(&remaining, Some(&lifecycle), false).await?;
        store
            .exclusive(async {
                let now = delivery.borrow().clone();
                let completed = now.dig("result.runs").map(|run| run.get("id"));
                let interrupted = now.dig("progress.started").filter(|id| !completed.includes(id));
                let result = now.get("result").spread();
                if !interrupted.is_empty() {
                    result.set("interrupted", interrupted);
                }
                save(obj! { ..&now, "progress": obj! { ..now.get("progress"), "finished": true }, "result": result })
            })
            .await?;
        let result = delivery.borrow().get("result");
        Ok(result)
    }
}

fn dashboard(request: &Request) -> Option<Reply> {
    let (get, pathname) = (request.is("GET"), request.pathname.as_str());
    if get && pathname == "/dashboard" {
        return Some(Reply::empty(302).header("location", "/dashboard/").header("cache-control", "no-store"));
    }
    if !get && !request.is("HEAD") {
        return None;
    }
    let (kind, body) = match pathname {
        "/dashboard" | "/dashboard/" => ("text/html; charset=utf-8", INDEX),
        _ => ASSETS.iter().find(|(name, ..)| *name == pathname).map(|(_, kind, body)| (if kind.is_empty() { SCRIPT } else { kind }, *body))?,
    };
    let mut reply = Reply::empty(200).header("content-type", kind).header("cache-control", "no-store");
    reply.body = hyper::body::Bytes::from_static(body);
    Some(reply)
}
impl ApiServer {
    async fn take_check(&self, input: &V) -> Result<V> {
        let short = |key: &str, max: usize| input.get(key).as_str().is_some_and(|text| !text::trim(text).is_empty() && text::len(text) <= max);
        let time = |key: &str| input.get(key).falsy() || date::parse(&input.get(key).text()).is_finite();
        need!(input.get("source").as_str().is_some_and(|id| re!("^[a-z0-9-]{8,64}$").test(id)), "source is a stable id of 8 to 64 characters: a-z, 0-9 and -.");
        need!(short("service", 200) && short("title", 200) && input.get("ok").is_bool(), "Send the service, a title and ok.");
        need!(matches!(input.get("publish").s(), "ask" | "auto"), "publish is ask or auto.");
        need!(time("since") && time("until") && text::len(&input.get("detail").or("").text()) <= 1000, "since and until are dates, and detail has up to 1000 characters.");
        if self.s.records.dry_run {
            return Ok(obj! { "accepted": true, "dryRun": true });
        }
        let answer = self.s.runtime.take_result(input).await?;
        Ok(obj! { "accepted": true, "dryRun": false, ..&answer })
    }
}
/// The scope that a route needs. None: the route checks it by itself. Security routes need "security" to read, and "admin" to change.
fn scope_of(request: &Request, principal: &V) -> Option<&'static str> {
    let (pathname, get) = (request.pathname.as_str(), request.is("GET"));
    let one = re!(r"^\/v1\/monitors\/[a-z0-9-]+(?:\/heartbeat)?$").test(pathname);
    if re!(r"^\/v1\/security(?:\/|$)").test(pathname) {
        return None;
    }
    if pathname == "/v1/auth/logout" {
        return Some("read");
    }
    if re!(r"^\/v1\/skills(?:\/[^/]+)?$").test(pathname) {
        return if get { None } else { Some("control") };
    }
    Some(if re!(r"^\/v1\/(?:asks|pages|devices|alerts)(?:\/|$)").test(pathname) {
        if re!(r"\/(?:answer|acknowledge)$").test(pathname) { "respond" } else { "agent" }
    } else if pathname == "/v1/status" && get && !allowed(principal, "read") {
        "agent"
    } else if re!(r"^\/v1\/(?:responses|oncall\/(?:pages|covers))(?:\/|$)").test(pathname) && !get {
        "respond"
    } else if re!(r"^\/v1\/(?:monitors|imports)(?:\/|$)").test(pathname) && pathname != "/v1/monitors/export" && (!get || one) {
        "monitors"
    } else if re!(r"^\/v1\/(?:subscribers|migrations|upstreams|vendors)(?:\/|$)").test(pathname)
        || pathname.starts_with("/v1/connectors/")
        || pathname == "/v1/connectors" && !get
        || re!(r"^\/v1\/monitors\/(?:export|[a-z0-9-]+)$").test(pathname)
        || pathname.ends_with("/heartbeat")
    {
        "control"
    } else if get {
        "read"
    } else if re!(r"^\/v1\/(monitors|imports|oncall|metrics)").test(pathname) {
        "control"
    } else {
        "write"
    })
}
