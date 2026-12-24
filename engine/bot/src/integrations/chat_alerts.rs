//! Chat alerts: one renderer and one sender for each provider. What an alert says is in chat_events.rs.
//! Delivery runs from the durable outbox (api/events.rs), never inside a check.
//! Webhook URLs and tokens are secrets: they never enter logs or error messages.
use url::Url;

use super::chat_events::{default_groups, describe_event, expand_events, groups_of};
use crate::prelude::*;

pub const CHAT_MAX_ATTEMPTS: f64 = 8.0;
/// Names of the kinds.
pub const CHAT_KINDS: [&str; 7] = ["slack", "discord", "telegram", "teams", "google-chat", "mattermost", "ntfy"];
const LOOPBACK: [&str; 3] = ["localhost", "127.0.0.1", "[::1]"];

fn color(level: &V) -> &'static str {
    match level.s() {
        "bad" => "#E5484D",
        "warn" => "#F36B32",
        "good" => "#30A46C",
        _ => "#6E7781",
    }
}
fn clip(value: &str, max: usize) -> String {
    if text::len(value) > max { format!("{}…", text::cut(value, max - 1)) } else { value.into() }
}
fn html(value: &str) -> String {
    value.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}
/// Backslash escapes for Discord and Mattermost. Addresses stay as they are, so they still open.
fn markdown(value: &str) -> String {
    let escape = |part: &str| re!(r"([\\*_~`|<>[\]#])", "g").swap(part, "\\$1");
    let (mut out, mut from) = (String::with_capacity(value.len()), 0);
    for address in re!(r"https?:\/\/[^\s<>()[\]]+").all(value) {
        out += &escape(&value[from..address.start]);
        out += address.s(0);
        from = address.end;
    }
    out + &escape(&value[from..])
}
/// Clip after the escape, and never leave half an escape at the end.
fn clip_markdown(value: &str, max: usize) -> String {
    re!(r"(^|[^\\])((?:\\\\)*)\\…$").swap(clip(&markdown(value), max), "$1$2…")
}
/// Teams and Mattermost: no hidden links, and no channel-wide mentions.
fn no_links(value: &str) -> String {
    value.replace("](", "] (")
}
fn no_mentions(value: &str) -> String {
    value.replace('@', "@\u{200b}")
}
fn joined(parts: impl IntoIterator<Item = Option<String>>, between: &str) -> String {
    parts.into_iter().flatten().filter(|part| !part.is_empty()).collect::<Vec<_>>().join(between)
}

/// `new ChatDeliveryError(detail, { permanent, retryAfter })`: an `Error` with that name and the fields `permanent` and `retryAfter`.
pub fn chat_delivery_error(detail: &str, permanent: bool, retry_after: Option<f64>) -> Error {
    Error::named("ChatDeliveryError", detail).with("permanent", permanent).with("retryAfter", retry_after.map_or(V::Undefined, V::from))
}

fn address(value: &V) -> Option<Url> {
    Url::parse(&value.text()).ok()
}
fn has_credentials(url: &Url) -> bool {
    !url.username().is_empty() || url.password().is_some_and(|password| !password.is_empty())
}
/// Plain HTTP is accepted only for a local mock server on this machine.
fn secure(url: &Url) -> bool {
    url.scheme() == "https" || url.scheme() == "http" && LOOPBACK.contains(&url.host_str().unwrap_or(""))
}
fn webhook_problem(target: &V, _: &Env) -> Option<String> {
    let Some(url) = address(&target.get("url")) else { return Some("the webhook URL is not a valid URL".into()) };
    if has_credentials(&url) || url.fragment().is_some_and(|part| !part.is_empty()) {
        return Some("the webhook URL must not contain credentials or a #fragment".into());
    }
    (!secure(&url)).then(|| "the webhook URL must use HTTPS".into())
}
fn token(target: &V, env: &Env) -> String {
    text::trim(&env(&target.get("tokenEnv").text()).unwrap_or_default()).into()
}
fn is_env_name(value: &V) -> bool {
    value.as_str().is_some_and(|name| re!("^[A-Z_][A-Z0-9_]*$").test(name))
}

// ---------- providers ----------
struct Time {
    iso: String,
    unix: f64,
    text: String,
}
struct Request {
    url: String,
    body: V,
    headers: Vec<(&'static str, String)>,
}
struct Provider {
    kind: &'static str,
    name: &'static str,
    fix: &'static str,
    /// Why the target cannot work.
    problem: fn(&V, &Env) -> Option<String>,
    request: fn(&V, &V, &Env) -> Result<Request>,
    /// The body for an alert. The last value is the link `{ url, label }`, or null.
    message: fn(&V, &Time, &V) -> V,
    /// The body for one plain line.
    text: fn(&str) -> V,
}
static PROVIDERS: [Provider; 7] = [
    Provider { kind: CHAT_KINDS[0], name: "Slack", fix: "the Slack webhook URL", problem: webhook_problem, request: plain_request, message: slack, text: |text| obj! { "text": text } },
    Provider {
        kind: CHAT_KINDS[1],
        name: "Discord",
        fix: "the Discord webhook URL",
        problem: webhook_problem,
        request: discord_request,
        message: discord,
        text: |text| obj! { "content": clip(text, 2000), "allowed_mentions": obj! { "parse": arr![] } },
    },
    Provider {
        kind: CHAT_KINDS[2],
        name: "Telegram",
        fix: "the Telegram bot token and chat id",
        problem: telegram_problem,
        request: telegram_request,
        message: telegram,
        text: |text| obj! { "text": clip(text, 4000) },
    },
    Provider {
        kind: CHAT_KINDS[3],
        name: "Teams",
        fix: "the Teams workflow URL",
        problem: webhook_problem,
        request: plain_request,
        message: teams,
        text: |text| teams_card(arr![obj! { "type": "TextBlock", "text": text, "wrap": true }], V::Null),
    },
    Provider {
        kind: CHAT_KINDS[4],
        name: "Google Chat",
        fix: "the Google Chat webhook URL",
        problem: webhook_problem,
        request: plain_request,
        message: google_chat,
        text: |text| obj! { "text": text },
    },
    Provider {
        kind: CHAT_KINDS[5],
        name: "Mattermost",
        fix: "the Mattermost webhook URL",
        problem: webhook_problem,
        request: plain_request,
        message: mattermost,
        text: |text| obj! { "text": no_mentions(text) },
    },
    Provider {
        kind: CHAT_KINDS[6],
        name: "ntfy",
        fix: "the ntfy topic address and token",
        problem: ntfy_problem,
        request: ntfy_request,
        message: ntfy,
        text: |text| obj! { "message": clip(text, 1200) },
    },
];
fn provider(target: &V) -> Option<&'static Provider> {
    let kind = target.get("kind").text_or_nullish();
    PROVIDERS.iter().find(|provider| provider.kind == kind)
}

fn plain_request(target: &V, body: &V, _: &Env) -> Result<Request> {
    Ok(Request { url: target.get("url").text(), body: body.clone(), headers: Vec::new() })
}
/// The names and values of the fields of an alert.
fn pairs(alert: &V) -> Vec<(String, String)> {
    alert.get("fields").list().iter().map(|field| (field.idx(0).text(), field.idx(1).text())).collect()
}
fn lines(alert: &V) -> Vec<String> {
    pairs(alert).iter().take(2).map(|(name, value)| format!("{name}: {value}")).collect()
}
fn headline(alert: &V) -> String {
    alert.get("headline").text()
}
fn summary(alert: &V) -> Option<String> {
    alert.get("summary").as_str().filter(|text| !text.is_empty()).map(String::from)
}
fn markdown_link(link: &V) -> Option<String> {
    link.truthy().then(|| format!("[{}]({})", link.get("label"), link.get("url").text().replace('(', "%28").replace(')', "%29")))
}

fn slack(alert: &V, time: &Time, link: &V) -> V {
    let (icon, title) = (alert.get("icon"), clip(&headline(alert), 300));
    let mark = |text: String| obj! { "type": "mrkdwn", "text": text };
    let mut fields: Vec<V> = pairs(alert).iter().map(|(name, value)| mark(format!("*{name}*\n{}", clip(&html(value), 1900)))).collect();
    fields.insert(fields.len().min(2), mark(format!("*Time*\n<!date^{}^{{date_short_pretty}} at {{time}}|{}>", js::json::number(time.unix), time.text)));
    let section = |text: String| obj! { "type": "section", "text": mark(text) };
    let blocks = arr![section(format!("{icon} *{}*", html(&title))), obj! { "type": "section", "fields": fields }];
    if let Some(summary) = summary(alert) {
        blocks.push(section(clip(&html(&summary), 3000)));
    }
    let url = link.truthy().then(|| link.get("url").text().replace('|', "%7C").replace('>', "%3E").replace('<', "%3C"));
    let foot = url.as_ref().map_or("cState Monitor".into(), |url| format!("<{url}|{}> · cState Monitor", link.get("label")));
    blocks.push(obj! { "type": "context", "elements": arr![mark(foot)] });
    let mut text = vec![format!("{icon} {}", html(&title))];
    text.extend(lines(alert).iter().map(|line| clip(&html(line), 300)));
    text.push(time.text.clone());
    text.extend(url);
    obj! { "text": text.join(" · "), "blocks": blocks }
}

/// Without wait=true, Discord answers 204 even when it does not save the message.
fn discord_request(target: &V, body: &V, _: &Env) -> Result<Request> {
    let mut url = address(&target.get("url")).ok_or_else(invalid_url)?;
    // `searchParams.set`: the first `wait` gets the value, and the others go.
    let mut query: Vec<(String, String)> = url.query_pairs().into_owned().collect();
    let first = query.iter().position(|(name, _)| name == "wait").unwrap_or_else(|| {
        query.push(("wait".into(), String::new()));
        query.len() - 1
    });
    query[first].1 = "true".into();
    let mut at = 0;
    query.retain(|(name, _)| {
        at += 1;
        name != "wait" || at - 1 == first
    });
    url.query_pairs_mut().clear().extend_pairs(&query);
    Ok(Request { url: url.into(), body: body.clone(), headers: Vec::new() })
}
/// `new URL(text)` for a text that is no address.
pub(crate) fn invalid_url() -> Error {
    Error::named("TypeError", "Invalid URL").code("ERR_INVALID_URL")
}
fn discord(alert: &V, time: &Time, link: &V) -> V {
    // The link sits in the text: Discord refuses the whole message when it dislikes the address of an embed.
    let description = joined([summary(alert).map(|text| clip_markdown(&text, 2000)), markdown_link(link)], "\n\n");
    let color = i64::from_str_radix(&color(&alert.get("level"))[1..], 16).unwrap_or(0);
    let embed = obj! {
        "title": clip_markdown(&format!("{} {}", alert.get("icon"), headline(alert)), 256), "color": color, ..(!description.is_empty()).then(|| obj! { "description": description }),
        "fields": pairs(alert).iter().map(|(name, value)| obj! { "name": name, "value": clip_markdown(value, 500), "inline": true }).collect::<V>(),
        "timestamp": time.iso.as_str(), "footer": obj! { "text": "cState Monitor" }
    };
    obj! { "allowed_mentions": obj! { "parse": arr![] }, "embeds": arr![embed] }
}

fn telegram_problem(target: &V, env: &Env) -> Option<String> {
    let (thread, api) = (target.get("thread"), target.get("api"));
    if !is_env_name(&target.get("tokenEnv")) {
        return Some("tokenEnv must name the environment variable that holds the bot token".into());
    }
    let token = token(target, env);
    if token.is_empty() {
        return Some(format!("{} is not set", target.get("tokenEnv")));
    }
    if !re!(r"^\d{3,20}:[\w-]{20,100}$").test(&token) {
        return Some("the bot token does not look like a token from @BotFather".into());
    }
    if !re!(r"^(-?\d{1,20}|@[A-Za-z]\w{3,31})$").test(target.get("chat").text_or_nullish()) {
        return Some("the chat must be a number or a public @name".into());
    }
    if !thread.is_undefined() && !re!(r"^\d{1,15}$").test(thread.text()) {
        return Some("the thread must be a number".into());
    }
    if api.is_undefined() {
        return None;
    }
    match address(&api) {
        None => Some("the API address is not a valid URL".into()),
        Some(url) if !secure(&url) || has_credentials(&url) => Some("the API address must use HTTPS and no credentials".into()),
        Some(_) => None,
    }
}
fn telegram_request(target: &V, body: &V, env: &Env) -> Result<Request> {
    let (api, thread) = (target.get("api").or("https://api.telegram.org").text(), target.get("thread"));
    Ok(Request {
        url: format!("{}/bot{}/sendMessage", api.trim_end_matches('/'), token(target, env)),
        body: obj! {
            "chat_id": target.get("chat").text(), ..(!thread.is_undefined()).then(|| obj! { "message_thread_id": thread.num() }), "link_preview_options": obj! { "is_disabled": true }, ..body
        },
        headers: Vec::new(),
    })
}
fn telegram(alert: &V, time: &Time, link: &V) -> V {
    let mut top = vec![format!("{} <b>{}</b>", alert.get("icon"), html(&clip(&headline(alert), 300)))];
    top.extend(pairs(alert).iter().map(|(name, value)| format!("{}: {}", html(name), html(&clip(value, 400)))));
    top.push(format!("Time: {}", time.text));
    let anchor = link.truthy().then(|| format!("<a href=\"{}\">{}</a>", html(&link.get("url").text()).replace('"', "&quot;"), link.get("label")));
    obj! { "parse_mode": "HTML", "text": joined([Some(top.join("\n")), summary(alert).map(|text| html(&clip(&text, 1500))), anchor], "\n\n") }
}

fn teams_card(body: V, actions: V) -> V {
    let content = obj! {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4", "body": body, ..actions.truthy().then(|| obj! { "actions": &actions })
    };
    obj! { "type": "message", "attachments": arr![obj! { "contentType": "application/vnd.microsoft.card.adaptive", "content": content }] }
}
fn teams(alert: &V, time: &Time, link: &V) -> V {
    let stamp = re!(r"\.\d+Z$").swap(&time.iso, "Z");
    let color = match alert.get("level").s() {
        "bad" => "Attention",
        "warn" => "Warning",
        "good" => "Good",
        _ => "Default",
    };
    let body = arr![obj! {
        "type": "TextBlock", "text": no_links(&format!("{} {}", alert.get("icon"), clip(&headline(alert), 300))), "weight": "Bolder", "size": "Medium", "color": color, "wrap": true
    }];
    let facts: Vec<V> = pairs(alert).iter().map(|(title, value)| obj! { "title": title, "value": no_links(&clip(value, 400)) }).collect();
    if !facts.is_empty() {
        body.push(obj! { "type": "FactSet", "facts": facts });
    }
    if let Some(summary) = summary(alert) {
        body.push(obj! { "type": "TextBlock", "text": no_links(&clip(&summary, 2000)), "wrap": true });
    }
    body.push(obj! { "type": "TextBlock", "text": format!("{{{{DATE({stamp}, SHORT)}}}} {{{{TIME({stamp})}}}} · cState Monitor"), "isSubtle": true, "size": "Small", "wrap": true });
    teams_card(body, if link.truthy() { arr![obj! { "type": "Action.OpenUrl", "title": link.get("label"), "url": link.get("url") }] } else { V::Null })
}

fn google_chat(alert: &V, time: &Time, link: &V) -> V {
    let mut rows = pairs(alert);
    rows.push(("Time".into(), time.text.clone()));
    let mut widgets: Vec<V> = rows.iter().map(|(label, value)| obj! { "decoratedText": obj! { "topLabel": label, "text": html(&clip(value, 400)), "wrapText": true } }).collect();
    if let Some(summary) = summary(alert) {
        widgets.push(obj! { "textParagraph": obj! { "text": html(&clip(&summary, 2000)) } });
    }
    if link.truthy() {
        widgets.push(obj! { "buttonList": obj! { "buttons": arr![obj! { "text": link.get("label"), "onClick": obj! { "openLink": obj! { "url": link.get("url") } } }] } });
    }
    let title = format!("{} {}", alert.get("icon"), clip(&headline(alert), 300));
    let mut fallback = vec![title.clone()];
    fallback.extend(lines(alert));
    let card = obj! { "header": obj! { "title": title, "subtitle": "cState Monitor" }, "sections": arr![obj! { "widgets": widgets }] };
    obj! { "fallbackText": fallback.join(" · "), "cardsV2": arr![obj! { "cardId": "cstate-alert", "card": card }] }
}

fn mattermost(alert: &V, time: &Time, link: &V) -> V {
    let safe = |value: &str, max: usize| no_mentions(&clip_markdown(value, max));
    let title = format!("{} {}", alert.get("icon"), headline(alert));
    let text = joined([summary(alert).map(|text| safe(&text, 2000)), markdown_link(link)], "\n\n");
    let mut fallback = vec![title.clone()];
    fallback.extend(lines(alert));
    let mut rows = pairs(alert);
    rows.push(("Time".into(), time.text.clone()));
    obj! { "attachments": arr![obj! {
        "fallback": no_mentions(&clip(&fallback.join(" · "), 600)), "color": color(&alert.get("level")), "title": safe(&title, 300), ..(!text.is_empty()).then(|| obj! { "text": text }),
        "fields": rows.iter().map(|(title, value)| obj! { "short": true, "title": title, "value": safe(value, 400) }).collect::<V>(), "footer": "cState Monitor"
    }] }
}

/// The server and the topic of an ntfy address. The topic is "" when the path has not exactly one part.
fn ntfy_topic(target: &V) -> Option<(String, String)> {
    let url = address(&target.get("url"))?;
    let parts: Vec<&str> = url.path().split('/').filter(|part| !part.is_empty()).collect();
    Some((url.origin().ascii_serialization() + "/", if let [topic] = parts[..] { topic.into() } else { String::new() }))
}
fn ntfy_problem(target: &V, env: &Env) -> Option<String> {
    if let Some(problem) = webhook_problem(target, env) {
        return Some(problem.replacen("webhook URL", "topic address", 1));
    }
    if !ntfy_topic(target).is_some_and(|(_, topic)| re!(r"^[\w-]{1,64}$").test(topic)) {
        return Some("the topic address must look like https://ntfy.sh/my-topic".into());
    }
    let name = target.get("tokenEnv");
    if !name.is_undefined() && !is_env_name(&name) {
        return Some("tokenEnv must name the environment variable that holds the access token".into());
    }
    (name.truthy() && token(target, env).is_empty()).then(|| format!("{name} is not set"))
}
fn ntfy_request(target: &V, body: &V, env: &Env) -> Result<Request> {
    let (root, topic) = ntfy_topic(target).ok_or_else(invalid_url)?;
    let headers = if target.get("tokenEnv").truthy() { vec![("Authorization", format!("Bearer {}", token(target, env)))] } else { Vec::new() };
    Ok(Request { url: root, body: obj! { "topic": topic, ..body }, headers })
}
/// ntfy turns a message over 4,096 bytes into a file, so the parts stay short.
fn ntfy(alert: &V, time: &Time, link: &V) -> V {
    let mut top: Vec<String> = pairs(alert).iter().map(|(name, value)| format!("{name}: {}", clip(value, 150))).collect();
    top.push(format!("Time: {}", time.text));
    obj! {
        "title": format!("{} {}", alert.get("icon"), clip(&headline(alert), 200)), "priority": if alert.get("urgent").truthy() { 5 } else if alert.get("level") == "bad" { 4 } else { 3 },
        ..link.truthy().then(|| obj! { "click": link.get("url") }), "message": joined([Some(top.join("\n")), summary(alert).map(|text| clip(&text, 600))], "\n\n")
    }
}

pub fn is_chat(target: &V) -> bool {
    provider(target).is_some()
}
/// Call this and the functions below only for a target that `is_chat`.
pub fn provider_name(target: &V) -> String {
    provider(target).map_or("", |provider| provider.name).into()
}
pub fn provider_fix(target: &V) -> String {
    provider(target).map_or("", |provider| provider.fix).into()
}

/// The reason when the target cannot be used. None when its settings are right. The reason holds no secret.
pub fn target_problem(target: &V, env: &Env) -> Option<String> {
    if !re!("^[a-z0-9-]{1,80}$").test(target.get("id").text_or_empty()) {
        return Some("the id must use a-z, 0-9 and -".into());
    }
    let Some(provider) = provider(target) else { return Some("the kind is not known".into()) };
    let events = target.get("events");
    if !events.is_undefined() && (!events.is_arr() || events.is_empty()) {
        return Some("events must be a non-empty list".into());
    }
    (provider.problem)(target, env)
}

// ---------- links and time ----------
/// Only an address that other people can open. A loopback address helps nobody, and Discord and Telegram refuse it.
fn public_url(value: &V) -> Option<Url> {
    address(value).filter(|url| matches!(url.scheme(), "http" | "https") && !has_credentials(url) && !LOOPBACK.contains(&url.host_str().unwrap_or("")))
}
fn site_link(site_url: &V, file_path: &V) -> Option<String> {
    let mut base = public_url(site_url)?;
    base.set_fragment(None);
    base.set_query(None);
    if !base.path().ends_with('/') {
        base.set_path(&format!("{}/", base.path()));
    }
    // Hugo publishes content/<section>/<name>.md at <section>/<name>/.
    Some(match re!(r"^content\/([a-z0-9-]+)\/([a-z0-9][a-z0-9-]*)\.md$").exec(file_path.text_or_empty()) {
        Some(found) => base.join(&format!("{}/{}/", found.s(1), found.s(2))).ok()?.into(),
        None => base.into(),
    })
}
/// `{ url, label }`, or null when there is no address that other people can open.
fn link_for(link: &V, data: &V, context: &V) -> V {
    let open = |url: Option<Url>, label: V| url.map_or(V::Null, |url| obj! { "url": url.as_str(), "label": label });
    if link.is_object() {
        return open(public_url(&link.get("url")), link.get("label"));
    }
    if *link == "dashboard" {
        return open(public_url(&context.get("dashboardURL")), "Open cState Monitor".into());
    }
    // Record events from maintenance reminders carry no filePath; incident
    // records always publish at content/issues/monitorbot-<id>.md.
    let file_path = if *link == "record" {
        data.get("filePath").or_else(|| {
            let id = data.get("id").text_or_empty();
            if re!("^[a-z0-9][a-z0-9-]{0,79}$").test(&id) { format!("content/issues/monitorbot-{id}.md").into() } else { V::Null }
        })
    } else {
        V::Null
    };
    let label = if file_path.falsy() { "Open status page" } else if data.get("kind") == "maintenance" { "View maintenance" } else { "View incident" };
    site_link(&context.get("siteURL"), &file_path).map_or(V::Null, |url| obj! { "url": url, "label": label })
}
fn time_of(at: &V) -> Time {
    let at = at.num_or(js::now()).trunc();
    let iso = iso(at);
    Time { unix: (at / 1000.0).floor(), text: format!("{} UTC", text::cut(&iso, 16).replacen('T', " ", 1)), iso }
}

// ---------- messages ----------
fn render(target: &V, alert: &V, data: &V, context: &V) -> V {
    let Some(provider) = provider(target) else { return V::Null };
    let alert = obj! { ..alert, "summary": text::trim(alert.get("summary").s()) };
    (provider.message)(&alert, &time_of(&context.get("at")), &link_for(&alert.get("link"), data, context))
}
/// The message for one outbox event, or null when chat has nothing to say about it. `context` has `at`, `siteURL` and `dashboardURL`.
pub fn chat_message(target: &V, kind: &str, data: &V, context: &V) -> V {
    let alert = describe_event(kind, data);
    if alert.truthy() { render(target, &alert, data, context) } else { V::Null }
}
/// The message of `monitorbot alerts-test`. It also says what this target will get.
pub fn chat_test_message(target: &V, context: &V) -> Result<V> {
    let groups = groups_of(&expand_events(&target.get("events").or_else(default_groups))?.0).join(", ");
    let alert = obj! {
        "icon": "👋", "level": "info", "headline": "Test message from cState Monitor", "fields": arr![arr!["Channel", format!("{} alerts", provider_name(target))], arr!["State", "Connected"]],
        "summary": format!("You get these alerts here: {}.", if groups.is_empty() { "none" } else { &groups }), "link": "status"
    };
    Ok(render(target, &alert, &V::obj(), context))
}
/// One plain line, for managed subscribers.
pub fn chat_text(target: &V, text: &str) -> V {
    provider(target).map_or(V::Null, |provider| (provider.text)(text))
}

// ---------- sending ----------
fn network_reason(error: &Error) -> String {
    let code = error.code.as_deref().filter(|code| !code.is_empty()).unwrap_or(error.name);
    let clean = re!(r"[^\w-]", "g").swap(code, "");
    if clean.is_empty() { "error".into() } else { text::cut(&clean, 40).into() }
}
/// The provider's own words, cleaned for a log line, with the answer as JSON. An answer that repeats a secret is not used.
async fn answer_of(response: Response, secrets: &[String]) -> (V, String) {
    // The status code alone is enough when the answer cannot be read.
    let Ok(all) = response.text().await else { return (V::Undefined, String::new()) };
    let text = text::trim(text::cut(&all, 4000));
    // Slack answers in plain text.
    let body = V::parse(text).unwrap_or(V::Null);
    let said = if body.is_object() {
        [body.get("description"), body.get("message"), body.dig("error.message"), body.get("error")].into_iter().find(V::is_str).unwrap_or_default().s().to_string()
    } else if text.starts_with('<') {
        String::new()
    } else {
        text.to_string()
    };
    if secrets.iter().any(|secret| said.contains(secret)) {
        return (body, String::new());
    }
    let clean = re!(r"\s+", "g").swap(re!(r"[^\w .,:()'-]", "g").swap(said, " "), " ");
    (body, text::cut(text::trim(&clean), 120).into())
}

/// Posts one message with a time limit of 10 seconds. The error is a `ChatDeliveryError` with a detail that a log may hold.
pub async fn send_chat_message(target: &V, message: &V, fetch: &Fetch, env: &Env) -> Result<()> {
    send_chat_message_within(target, message, fetch, env, 10_000.0).await
}
/// The same with another time limit in milliseconds.
pub async fn send_chat_message_within(target: &V, message: &V, fetch: &Fetch, env: &Env, timeout: f64) -> Result<()> {
    let Some(provider) = provider(target) else { return Err(Error::named("TypeError", "Cannot read properties of undefined (reading 'request')")) };
    let Request { url, body, headers } = (provider.request)(target, message, env)?;
    let mut init = Init::json(&body).redirect(Redirect::Error).timeout(timeout);
    for (name, value) in headers {
        init = init.header(name, value);
    }
    let response = fetch(url, init).await.map_err(|error| chat_delivery_error(&format!("network error ({})", network_reason(&error)), false, None))?;
    if response.ok() {
        return Ok(());
    }
    let address = target.get("url").text_or_empty();
    let secrets: Vec<String> = std::iter::once(token(target, env)).chain(address.split(['/', '?', '=', '&']).map(String::from)).filter(|part| text::len(part) >= 12).collect();
    let (status, wait) = (response.status, response.headers.get("retry-after").map_or(V::Null, V::from));
    let (body, words) = answer_of(response, &secrets).await;
    let status_text = if status == 0 { "error".into() } else { status.to_string() };
    let detail = if words.is_empty() { format!("HTTP {status_text}") } else { format!("HTTP {status_text} {words}") };
    if status == 429 {
        let seconds = [wait, body.dig("parameters.retry_after"), body.get("retry_after")].iter().map(V::num).find(|seconds| seconds.is_finite() && *seconds > 0.0);
        return Err(chat_delivery_error(&detail, false, seconds.map(|seconds| seconds.min(3600.0) * 1000.0)));
    }
    // Other 4xx answers (a deleted webhook, a bot outside the chat, a refused message)
    // do not succeed on retry; only a configuration change fixes them.
    Err(chat_delivery_error(&detail, (400..500).contains(&status) && status != 408, None))
}
