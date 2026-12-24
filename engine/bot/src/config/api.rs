//! The settings of the API, from the environment.
use std::path::{Path, PathBuf};

use crate::prelude::*;

fn json(name: &str, fallback: V) -> Result<V> {
    match env::get(name).filter(|text| !text.is_empty()) {
        Some(text) => V::parse(&text).map_err(|_| Error::new(format!("{name} must contain valid JSON."))),
        None => Ok(fallback),
    }
}
fn setting(name: &str) -> String {
    text::trim(&env::get(name).unwrap_or_default()).into()
}
fn raw(name: &str) -> V {
    env::get(name).map_or(V::Undefined, V::from)
}
fn on(name: &str) -> bool {
    env::get(name).as_deref() == Some("true")
}
fn number(name: &str, fallback: f64) -> f64 {
    env::get(name).filter(|text| !text.is_empty()).map_or(fallback, |text| text::number(&text))
}
fn names(name: &str) -> V {
    setting(name).split(',').map(text::trim).filter(|name| !name.is_empty()).map(V::from).collect::<Vec<V>>().into()
}
// The short form of a chat target: one address for each provider, as "<kind>-alerts".
// MONITORBOT_ALERT_EVENTS chooses what they post, for example "checks,incidents" or "-asks".
// MONITORBOT_ALERT_SEVERITY is the lowest severity of a security finding that they post.
fn with_chat_alerts(targets: V) -> V {
    if !targets.is_arr() {
        return targets;
    }
    let (events, severity) = (names("MONITORBOT_ALERT_EVENTS"), setting("MONITORBOT_ALERT_SEVERITY").to_lowercase());
    let mut short = Vec::new();
    for (kind, name) in [
        ("slack", "MONITORBOT_SLACK_WEBHOOK_URL"),
        ("discord", "MONITORBOT_DISCORD_WEBHOOK_URL"),
        ("teams", "MONITORBOT_TEAMS_WEBHOOK_URL"),
        ("google-chat", "MONITORBOT_GOOGLE_CHAT_WEBHOOK_URL"),
        ("mattermost", "MONITORBOT_MATTERMOST_WEBHOOK_URL"),
        ("ntfy", "MONITORBOT_NTFY_URL"),
    ] {
        let url = setting(name);
        if !url.is_empty() {
            let target = obj! { "kind": kind, "url": url };
            if kind == "ntfy" && !setting("MONITORBOT_NTFY_TOKEN").is_empty() {
                target.set("tokenEnv", "MONITORBOT_NTFY_TOKEN");
            }
            short.push(target);
        }
    }
    let (chat, thread) = (setting("MONITORBOT_TELEGRAM_CHAT_ID"), setting("MONITORBOT_TELEGRAM_THREAD_ID"));
    if !setting("MONITORBOT_TELEGRAM_BOT_TOKEN").is_empty() || !chat.is_empty() {
        let target = obj! { "kind": "telegram", "tokenEnv": "MONITORBOT_TELEGRAM_BOT_TOKEN", "chat": chat };
        if !thread.is_empty() {
            target.set("thread", thread);
        }
        short.push(target);
    }
    let all = targets.slice(0, None);
    for target in short {
        let id = format!("{}-alerts", target.get("kind"));
        if targets.some(|other| other.get("id") == id.as_str()) {
            continue;
        }
        let target = obj! { "id": id, ..target };
        if !events.is_empty() {
            target.set("events", &events);
        }
        if !severity.is_empty() {
            target.set("severity", severity.as_str());
        }
        all.push(target);
    }
    all
}

pub struct Skills {
    pub enabled: bool,
    pub directory: PathBuf,
    /// A text, or null.
    pub environment: V,
}
pub struct ApiConfig {
    pub enabled: bool,
    pub dashboard: bool,
    pub host: String,
    pub port: f64,
    pub state_directory: PathBuf,
    pub tokens: V,
    /// Environment variables that checks and push topics from the API may name. See monitoring/env_names.rs.
    pub check_env: V,
    /// Reverse proxies whose X-Forwarded-For is believed, besides this computer. See api/clients.rs.
    pub trusted_proxies: V,
    pub workers: V,
    pub team: V,
    pub hooks: V,
    pub slack: V,
    pub mail_sources: V,
    pub integrations: V,
    pub outbound: V,
    /// The address of the console, for the link in alerts about pages, asks, security and devices.
    pub dashboard_url: V,
    pub cloud_webhook_url: String,
    pub cloud_webhook_secret: String,
    pub skills: Skills,
    pub security: bool,
    /// The Mac app sets these. See setup/site.rs and response/this_computer.rs.
    pub site_adopt: bool,
    pub site_pull: bool,
    pub engine_file: Option<PathBuf>,
    pub upstream_sources: V,
    pub upstream_poll_seconds: f64,
    pub upstream_auto_publish: bool,
    pub metric_sources: V,
    pub metric_poll_seconds: f64,
    pub metric_auto_publish: bool,
    pub subscriptions: V,
    pub max_body_bytes: usize,
    pub max_import_bytes: usize,
    pub rate_limit: f64,
}
pub fn load() -> Result<ApiConfig> {
    let state = env::get("MONITORBOT_STATE_DIR").filter(|path| !path.is_empty()).map_or_else(|| files::resolve([Path::new(".monitorbot")]), PathBuf::from);
    let token = env::get("MONITORBOT_API_TOKEN").filter(|token| !token.is_empty());
    let filled = |name: &str| env::get(name).is_some_and(|text| !text.is_empty());
    Ok(ApiConfig {
        enabled: on("MONITORBOT_API_ENABLED"),
        dashboard: on("MONITORBOT_DASHBOARD"),
        host: env::get("MONITORBOT_API_HOST").filter(|host| !host.is_empty()).unwrap_or_else(|| "127.0.0.1".into()),
        port: number("MONITORBOT_API_PORT", 8081.0),
        tokens: json("MONITORBOT_API_TOKENS", token.map_or_else(V::arr, |token| arr![obj! { "token": token, "scopes": arr!["read", "write", "control"] }]))?,
        check_env: names("MONITORBOT_CHECK_ENV"),
        trusted_proxies: names("MONITORBOT_TRUSTED_PROXIES"),
        workers: json("MONITORBOT_WORKERS", V::arr())?,
        team: obj! {
            "enabled": on("MONITORBOT_LOCAL_SIGNIN"), "secureCookie": env::get("MONITORBOT_SESSION_SECURE").as_deref() != Some("false"),
            "proxy": obj! {
                "enabled": on("MONITORBOT_IDENTITY_PROXY_ENABLED"), "secret": raw("MONITORBOT_IDENTITY_PROXY_SECRET"),
                "users": json("MONITORBOT_IDENTITY_PROXY_USERS", V::obj())?, "trustedAddresses": json("MONITORBOT_IDENTITY_PROXY_ADDRESSES", arr!["127.0.0.1", "::1"])?
            }
        },
        hooks: json("MONITORBOT_INBOUND_HOOKS", V::arr())?,
        slack: obj! {
            "enabled": on("MONITORBOT_SLACK_ENABLED"), "signingSecret": raw("MONITORBOT_SLACK_SIGNING_SECRET"), "teamId": raw("MONITORBOT_SLACK_TEAM_ID"),
            "appId": raw("MONITORBOT_SLACK_APP_ID"), "users": json("MONITORBOT_SLACK_USERS", V::obj())?
        },
        mail_sources: json("MONITORBOT_MAIL_SOURCES", V::arr())?,
        integrations: json("MONITORBOT_ALERT_SOURCES", V::arr())?,
        outbound: with_chat_alerts(json("MONITORBOT_OUTBOUND_HOOKS", V::arr())?),
        dashboard_url: Some(setting("MONITORBOT_DASHBOARD_URL")).filter(|url| !url.is_empty()).map_or(V::Undefined, V::from),
        cloud_webhook_url: setting("MONITORBOT_CLOUD_WEBHOOK_URL"),
        cloud_webhook_secret: env::get("MONITORBOT_CLOUD_WEBHOOK_SECRET").unwrap_or_default(),
        // Agent skills are on by default. MONITORBOT_SKILLS=off (or false, 0) is the opt-out.
        skills: Skills {
            enabled: !matches!(setting("MONITORBOT_SKILLS").to_lowercase().as_str(), "off" | "false" | "0"),
            directory: env::get("MONITORBOT_SKILLS_DIR").filter(|path| !path.is_empty()).map_or_else(|| state.join("skills"), PathBuf::from),
            environment: Some(setting("MONITORBOT_ENVIRONMENT")).filter(|name| !name.is_empty()).map_or(V::Null, V::from),
        },
        security: on("MONITORBOT_SECURITY_ENABLED"),
        site_adopt: on("MONITORBOT_SITE_ADOPT") && filled("LOCAL_CSTATE_PATH"),
        site_pull: on("MONITORBOT_SITE_PULL"),
        engine_file: Some(setting("MONITORBOT_ENGINE_FILE")).filter(|file| !file.is_empty()).map(PathBuf::from),
        upstream_sources: json("MONITORBOT_UPSTREAM_SOURCES", V::arr())?,
        upstream_poll_seconds: number("MONITORBOT_UPSTREAM_POLL_SECONDS", 0.0),
        upstream_auto_publish: on("MONITORBOT_UPSTREAM_AUTO_PUBLISH"),
        metric_sources: json("MONITORBOT_METRIC_SOURCES", V::arr())?,
        metric_poll_seconds: number("MONITORBOT_METRIC_POLL_SECONDS", 0.0),
        metric_auto_publish: on("MONITORBOT_METRIC_AUTO_PUBLISH"),
        subscriptions: obj! {
            "enabled": on("MONITORBOT_SUBSCRIPTIONS_ENABLED"), "email": filled("MONITORBOT_SMTP_URL") && filled("MONITORBOT_EMAIL_FROM"),
            "siteURL": raw("MONITORBOT_PUBLIC_SITE_URL"), "publicOrigins": json("MONITORBOT_PUBLIC_ORIGINS", V::arr())?, "vapidPublicKey": raw("MONITORBOT_VAPID_PUBLIC_KEY"),
            "pushHosts": json("MONITORBOT_PUSH_HOSTS", arr!["fcm.googleapis.com", "updates.push.services.mozilla.com", "push.apple.com", "notify.windows.com"])?,
            "targets": json("MONITORBOT_OUTBOUND_HOOKS", V::arr())?,
            // Messages to subscribers each second.
            "batch": number("MONITORBOT_SUBSCRIBER_BATCH", 10.0)
        },
        max_body_bytes: 131_072,
        max_import_bytes: 10 * 1024 * 1024,
        rate_limit: number("MONITORBOT_API_RATE_LIMIT", 120.0),
        state_directory: state,
    })
}
