//! Services that act for the owner through their API: a shield in front of a site, an agent in the cloud, a webhook.
//! Tokens are encrypted at rest and never leave in an answer.
use std::{net::IpAddr, rc::Weak};

use crate::{
    fetch,
    prelude::*,
    security::{
        crypto::hint,
        runners::one_of,
        service::SecurityService,
        store::SecurityStore,
        util::{new_id, security_error},
    },
};

const CF: &str = "https://api.cloudflare.com/client/v4";
const GH: &str = "https://api.github.com";
const CURSOR: &str = "https://api.cursor.com";
/// Where the custom firewall rules of a zone are.
const FIREWALL: &str = "/rulesets/phases/http_request_firewall_custom/entrypoint";

fn field(name: &str, label: &str, options: V) -> V {
    obj! { "name": name, "label": label, "secret": false, "required": true, ..options }
}
fn token(label: &str) -> V {
    field("secret", label, obj! { "secret": true })
}
/// `kinds`: what a person can connect, and the fields of the form for it.
pub fn kinds() -> V {
    obj! {
        "cloudflare": obj! {
            "name": "Cloudflare", "does": "Puts a shield in front of a site: Under Attack mode, a gate for your addresses only, or a blocked path.",
            "fields": arr![token("API token (Zone WAF edit, Zone Settings edit)"), field("zone_id", "Zone id", V::obj()), field("allow_ips", "Your addresses, for the gate", obj! { "required": false, "list": true })]
        },
        "copilot": obj! { "name": "GitHub Copilot", "does": "Starts a Copilot cloud agent that opens a pull request. Needs Copilot Business or Enterprise.", "fields": arr![token("Fine-grained token (Agent tasks write)")] },
        "cursor": obj! { "name": "Cursor", "does": "Starts a Cursor cloud agent that opens a pull request.", "fields": arr![token("API key")] },
        "github_workflow": obj! {
            "name": "GitHub workflow", "does": "Starts a workflow you wrote, for example one that runs Claude Code. It gets the inputs task and response_id.",
            "fields": arr![token("Fine-grained token (Actions write)"), field("workflow", "Workflow file, for example security.yml", V::obj()), field("ref", "Branch", obj! { "required": false })]
        },
        "webhook": obj! { "name": "Webhook", "does": "Sends a signed POST to your own address.", "fields": arr![field("url", "HTTPS address", V::obj()), token("Signing secret (32 or more characters)")] }
    }
}
/// `shields`: the name and the title of each shield.
pub const SHIELDS: [(&str, &str); 3] = [("under_attack", "Under Attack mode"), ("ip_gate", "Let only your addresses in"), ("block_path", "Block a path")];

/// An address, or a range that is not too wide.
fn is_range(value: &V) -> bool {
    let text = value.text();
    let parts: Vec<&str> = text.split('/').collect();
    let (widest, narrowest) = match re!(r"%[0-9a-zA-Z.:-]+$").swap(parts[0], "").parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) if !parts[0].contains('%') => (8.0, 32.0),
        Ok(IpAddr::V6(_)) => (24.0, 128.0),
        _ => return false,
    };
    parts.len() < 3 && parts.get(1).is_none_or(|bits| re!(r"^\d{1,3}$").test(bits) && (widest..=narrowest).contains(&text::number(bits)))
}
/// `value.key` of an answer from outside. A service that sends nothing is an error with the text of JavaScript, because a person sees it.
pub(super) fn read(value: &V, key: &str) -> Result<V> {
    if value.is_nullish() {
        return Err(Error::named("TypeError", format!("Cannot read properties of {} (reading '{key}')", value.text())));
    }
    Ok(value.get(key))
}
/// `(value || []).work(…)` for a list from outside: an error when it is something else. `name`: how the code of Node writes the value.
pub(super) fn rows(value: &V, name: &str, work: &str) -> Result<Vec<V>> {
    if value.truthy() && !value.is_arr() {
        return Err(Error::named("TypeError", format!("{name}.{work} is not a function")));
    }
    Ok(value.list())
}
/// `value.rules?.find(item => item.ref === ref)`, or undefined.
fn rule_of(value: &V, name: &str, wanted: &V) -> Result<V> {
    for item in rows(&value.get("rules"), &format!("{name}.rules?"), "find")? {
        if read(&item, "ref")? == *wanted {
            return Ok(item);
        }
    }
    Ok(V::Undefined)
}

pub struct Connections {
    service: Weak<SecurityService>,
    store: Rc<SecurityStore>,
    /// The way to the network. A check puts another one here.
    pub fetch: Fetch,
}
impl Connections {
    pub fn new(service: &Weak<SecurityService>, store: Rc<SecurityStore>) -> Result<Connections> {
        Ok(Connections { service: service.clone(), store, fetch: fetch::net() })
    }
    fn s(&self) -> Rc<SecurityService> {
        self.service.upgrade().expect("the service lives as long as its parts")
    }
    pub fn data(&self) -> V {
        self.store.main.get("connections")
    }
    pub fn count(&self) -> usize {
        self.data().len()
    }
    fn summary(entry: &V) -> V {
        entry.without(&["secret"])
    }
    pub fn list(&self) -> V {
        obj! {
            "connections": self.data().values().iter().map(Connections::summary).collect::<V>(),
            "kinds": kinds().entries().into_iter().map(|(kind, entry)| obj! { "kind": kind, ..entry }).collect::<V>()
        }
    }
    pub fn find(&self, id: &V) -> Result<V> {
        let entry = self.data().by(id);
        need!(entry.truthy(), "Connection not found.", 404);
        Ok(entry)
    }

    /// The settings of a connection. `current`: the settings before a change, or undefined.
    fn parse(kind: &str, input: &V, current: &V) -> Result<V> {
        let config = current.spread();
        for item in kinds().get(kind).get("fields").list() {
            if item.get("secret").truthy() {
                continue;
            }
            let (name, label) = (item.get("name").text(), item.get("label"));
            if input.has(&name) {
                let value = input.get(&name);
                if item.get("list").truthy() {
                    let values = if value.is_arr() { value } else { re!(r"[\s,]+").split(value.text_or_empty()).into_iter().filter(|part| !part.is_empty()).collect() };
                    need!(values.len() <= 50 && values.every(is_range), "allow_ips takes addresses or ranges, for example 203.0.113.4 or 203.0.113.0/24.");
                    config.set(&name, values);
                } else {
                    need!(value.is_str() && value.len() <= 500, format!("{label} is not valid."));
                    config.set(&name, text::trim(value.s()));
                }
            }
            need!(item.get("required").falsy() || !config.get(&name).is_empty(), format!("{label} is needed."));
        }
        let value = |name: &str| config.get(name).text();
        if kind == "cloudflare" {
            need!(re!("^[0-9a-f]{32}$").test(value("zone_id")), "The zone id has 32 characters. Find it on the overview page of the site in Cloudflare.");
        }
        if kind == "github_workflow" {
            need!(re!(r"^[\w.-]+\.ya?ml$").test(value("workflow")), "workflow is a file name such as security.yml.");
            config.or_set("ref", || "main".into());
            need!(re!(r"^[\w][\w./-]{0,100}$").test(value("ref")), "ref is a branch name.");
        }
        if kind == "webhook" {
            need!(url::Url::parse(&value("url")).is_ok_and(|url| url.scheme() == "https" && url.username().is_empty()), "The webhook address must start with https://.");
        }
        Ok(config)
    }
    fn secret_of(kind: &str, value: &V) -> Result<String> {
        let (least, wrong) = if kind == "webhook" { (32, "The signing secret has 32 or more characters.") } else { (16, "Paste the token.") };
        need!(value.is_str() && text::len(text::trim(value.s())) >= least && value.len() <= 1000, wrong);
        Ok(text::trim(value.s()).to_string())
    }
    pub fn create(&self, input: &V, principal: &V) -> Result<V> {
        let (s, all, chosen) = (self.s(), kinds(), input.get("kind"));
        s.assert_writable()?;
        need!(chosen.is_str() && all.has(chosen.s()), format!("kind must be {}.", all.keys().join(", ")));
        need!(self.count() < 50, "There are 50 connections already.");
        let kind = chosen.s();
        let secret = Connections::secret_of(kind, &input.get("secret"))?;
        let entry = obj! {
            "id": new_id("con"), "kind": &chosen, "name": text::cut(&input.get("name").or(all.get(kind).get("name")).text(), 60), "config": Connections::parse(kind, input, &V::obj())?,
            "secret": s.seal(&secret)?, "secret_hint": hint(&secret), "created_at": now_iso(), "last_used_at": V::Null
        };
        self.data().set(entry.get("id").s(), &entry);
        s.begin_learning();
        s.log("connection added", &entry.get("name"), principal, &V::Undefined);
        self.store.save()?;
        s.responses.unblock()?;
        Ok(Connections::summary(&entry))
    }
    pub fn update(&self, id: &V, input: &V, principal: &V) -> Result<V> {
        let (s, entry) = (self.s(), self.find(id)?);
        if input.has("name") {
            let name = input.get("name");
            need!(name.is_str() && !text::trim(name.s()).is_empty() && name.len() <= 60, "Name the connection.");
            entry.set("name", text::trim(name.s()));
        }
        let kind = entry.get("kind").text();
        entry.set("config", Connections::parse(&kind, input, &entry.get("config"))?);
        if input.get("secret").truthy() {
            let secret = Connections::secret_of(&kind, &input.get("secret"))?;
            entry.set("secret", s.seal(&secret)?);
            entry.set("secret_hint", hint(&secret));
        }
        s.log("connection changed", &entry.get("name"), principal, &V::Undefined);
        self.store.save()?;
        Ok(Connections::summary(&entry))
    }
    pub fn remove(&self, id: &V, principal: &V) -> Result<V> {
        let entry = self.find(id)?;
        let up = |step: &V| step.get("connection") == *id && step.get("undo").truthy() && step.get("lowered").falsy();
        need!(!self.store.responses.all().iter().any(|response| response.get("steps").some(up)), "A shield from this connection is still up. End it first.", 409);
        self.data().delete(&id.text());
        self.s().log("connection removed", &entry.get("name"), principal, &V::Undefined);
        self.store.save()?;
        Ok(obj! { "deleted": true })
    }

    /// One request to a service. `body`: undefined when there is none.
    async fn http(&self, name: &str, method: &str, url: String, body: &V, headers: V) -> Result<V> {
        let all = obj! { "Accept": "application/json", "User-Agent": "cState-MonitorBot", ..(!body.is_undefined()).then(|| obj! { "Content-Type": "application/json" }), ..headers };
        let init = Init { body: (!body.is_undefined()).then(|| body.json().into_bytes()), ..Init::get() }.method(method).redirect(Redirect::Error).timeout(20_000.0).headers(&all);
        let Ok(response) = (self.fetch)(url, init).await else { return Err(security_error(502, format!("{name} could not be reached."))) };
        let (ok, status) = (response.ok(), response.status);
        // Some answers have no body.
        let json = response.json().await.unwrap_or(V::Null);
        if !ok {
            let text = json.get("errors").idx(0).get("message").or_else(|| json.dig("error.message")).or_else(|| json.get("message")).text_or_empty();
            let more = if text.is_empty() { text } else { format!(": {}", text::cut(&text, 160)) };
            return Err(security_error(if status == 404 { 404 } else { 502 }, format!("{name} answered {status}{more}")));
        }
        Ok(json)
    }
    fn open(&self, entry: &V) -> Result<String> {
        entry.set("last_used_at", now_iso());
        self.s().open(&entry.get("secret"))
    }
    pub async fn cloudflare(&self, entry: &V, method: &str, path: &str, body: &V) -> Result<V> {
        let headers = obj! { "Authorization": format!("Bearer {}", self.open(entry)?) };
        Ok(self.http("Cloudflare", method, format!("{CF}/zones/{}{path}", entry.dig("config.zone_id")), body, headers).await?.get("result"))
    }
    async fn github(&self, entry: &V, method: &str, path: &str, body: &V) -> Result<V> {
        let headers = obj! { "Authorization": format!("Bearer {}", self.open(entry)?), "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2026-03-10" };
        self.http("GitHub", method, format!("{GH}{path}"), body, headers).await
    }
    async fn cursor(&self, entry: &V, method: &str, path: &str, body: &V) -> Result<V> {
        let headers = obj! { "Authorization": format!("Basic {}", crypto::base64(self.open(entry)? + ":")) };
        self.http("Cursor", method, format!("{CURSOR}{path}"), body, headers).await
    }

    pub async fn test(&self, id: &V) -> Result<V> {
        let entry = self.find(id)?;
        let none = V::Undefined;
        let tried: Result<String> = async {
            Ok(match entry.get("kind").s() {
                "cloudflare" => format!("Security level is \"{}\".", read(&self.cloudflare(&entry, "GET", "/settings/security_level", &none).await?, "value")?),
                "cursor" => {
                    self.cursor(&entry, "GET", "/v1/agents?limit=1", &none).await?;
                    "The key works.".into()
                }
                "webhook" => {
                    self.call(&entry, &obj! { "test": true }).await?;
                    "Your address accepted the test.".into()
                }
                _ => format!("Signed in as {}. The permission shows at the first run.", read(&self.github(&entry, "GET", "/user", &none).await?, "login")?),
            })
        }
        .await;
        self.store.save()?;
        Ok(match tried {
            Ok(note) => obj! { "ok": true, "note": note },
            Err(error) => obj! { "ok": false, "note": error.message },
        })
    }

    // ---------- shields ----------
    /// `keep({ undo, undo_at })` saves how to take the shield down. It runs before the shield goes up, so a lost answer or a restart
    /// never leaves one behind. When it fails, the shield does not go up.
    pub async fn raise(&self, entry: &V, step: &V, signal: &V, keep: &dyn Fn(&V) -> Result<()>) -> Result<V> {
        let (none, host, shield) = (V::Undefined, signal.get("host"), step.get("shield"));
        // Only a gate for one host can stay without an end. A person ends it.
        let endless = step.get("minutes").is_null();
        need!(!endless || shield == "ip_gate" && host.truthy(), "A shield without an end needs one site.", 409);
        let until: V = if endless { V::Null } else { iso(js::now() + step.get("minutes").num() * 60_000.0).into() };
        let note = if endless { "Up until you end it".into() } else { format!("Up until {} UTC", until.slice(11, Some(16))) };
        if shield == "under_attack" {
            let before = read(&self.cloudflare(entry, "GET", "/settings/security_level", &none).await?, "value")?;
            if before == "under_attack" {
                return Ok(obj! { "state": "done", "note": "Under Attack mode was on already" });
            }
            let undo = || obj! { "level": &before };
            keep(&obj! { "undo": undo(), "undo_at": &until })?;
            self.cloudflare(entry, "PATCH", "/settings/security_level", &obj! { "value": "under_attack" }).await?;
            return Ok(obj! { "state": "done", "note": note, "undo": undo(), "undo_at": until });
        }
        let mut parts = Vec::new();
        if host.truthy() {
            need!(re!("^[a-z0-9.-]+$").test(host.text()), "The host name is not valid.");
            parts.push(format!("(http.host eq \"{host}\")"));
        }
        if shield == "ip_gate" {
            let (allowed, zone) = (entry.dig("config.allow_ips"), entry.get("zone"));
            need!(!allowed.is_empty(), "Add your addresses to the Cloudflare connection first. Without them the gate would lock you out.", 409);
            need!(host.falsy() || !self.s().guide.is_console(host.s()), "You open cState at this address. If the gate locked you out, nobody could end it.", 409);
            need!(host.falsy() || zone.falsy() || host == zone || host.text().ends_with(&format!(".{zone}")), format!("{host} does not belong to {zone}, the zone of this connection."), 409);
            parts.push(format!("(not ip.src in {{{}}})", allowed.join(" ")));
        } else {
            parts.push(format!("(starts_with(http.request.uri.path, \"{}\"))", step.get("path")));
        }
        let name = new_id("cstate");
        let rule = obj! {
            "action": "block", "expression": parts.join(" and "), "description": if endless { "cState Security: ends when you end it in cState".into() } else { format!("cState Security: ends {until}") },
            "ref": &name, "enabled": true
        };
        let set = match self.cloudflare(entry, "GET", FIREWALL, &none).await {
            Err(error) if error.status != 404 => return Err(error),
            found => found.unwrap_or_default(),
        };
        keep(&obj! { "undo": obj! { "ref": &name }, "undo_at": &until })?;
        let after = if set.truthy() {
            self.cloudflare(entry, "POST", &format!("/rulesets/{}/rules", set.get("id")), &rule).await?
        } else {
            self.cloudflare(entry, "PUT", FIREWALL, &obj! { "rules": arr![rule] }).await?
        };
        let made = rule_of(&after, "after?", &v(&name))?;
        need!(made.truthy(), "Cloudflare did not confirm the new rule. Look at the custom rules of the site.", 502);
        Ok(obj! { "state": "done", "note": note, "undo": obj! { "ruleset": after.get("id"), "rule": made.get("id"), "ref": name }, "undo_at": until })
    }
    pub async fn lower(&self, entry: &V, undo: &V) -> Result<V> {
        let none = V::Undefined;
        if undo.get("level").truthy() {
            // Somebody may have changed the level by hand in the meantime. Leave that as it is.
            if read(&self.cloudflare(entry, "GET", "/settings/security_level", &none).await?, "value")? != "under_attack" {
                return Ok(V::Undefined);
            }
            return self.cloudflare(entry, "PATCH", "/settings/security_level", &obj! { "value": undo.get("level") }).await;
        }
        let down = async {
            let (mut set, mut rule) = (undo.get("ruleset"), undo.get("rule"));
            if rule.falsy() {
                // The answer to the new rule got lost. Its name says if it is there.
                let found = self.cloudflare(entry, "GET", FIREWALL, &none).await?;
                set = read(&found, "id")?;
                rule = rule_of(&found, "set", &undo.get("ref"))?.get("id");
                if rule.falsy() {
                    return Ok(V::Undefined);
                }
            }
            self.cloudflare(entry, "DELETE", &format!("/rulesets/{set}/rules/{rule}"), &none).await
        };
        match down.await {
            Err(error) if error.status == 404 => Ok(V::Undefined),
            done => done,
        }
    }

    // ---------- webhook ----------
    pub async fn call(&self, entry: &V, payload: &V) -> Result<V> {
        let (body, secret, at) = (payload.json(), self.open(entry)?, ((js::now() / 1000.0).floor() as i64).to_string());
        let signature = crypto::hmac_sha256_hex(secret, &[at.as_bytes(), b".", body.as_bytes()]);
        let init = Init::post(body).redirect(Redirect::Error).timeout(15_000.0).header("Content-Type", "application/json").header("X-CState-Timestamp", at).header("X-CState-Signature", format!("sha256={signature}"));
        let Ok(response) = (self.fetch)(entry.dig("config.url").text(), init).await else { return Err(security_error(502, "Your webhook address could not be reached.")) };
        need!(response.ok(), format!("Your webhook answered {}.", response.status), 502);
        Ok(obj! { "state": "done", "note": "Delivered" })
    }

    // ---------- cloud agents ----------
    /// The connection that can work on this repository, or null.
    pub fn cloud_agent_for(&self, repo: &V) -> V {
        if !repo.get("address").s().starts_with("github.com/") {
            return V::Null;
        }
        self.data().values().into_iter().find(|entry| one_of(&entry.get("kind"), &["copilot", "cursor", "github_workflow"])).unwrap_or(V::Null)
    }
    pub async fn start_agent(&self, entry: &V, job: &V) -> Result<V> {
        let found = re!(r"^github\.com\/([\w.-]+\/[\w.-]+)$").exec(job.dig("repo.address").text_or_empty());
        need!(found.is_some(), "A cloud agent needs a repository on GitHub.", 409);
        let full = found.map(|found| found.s(1).to_string()).unwrap_or_default();
        let (prompt, branch) = (format!("{}\n\nOpen a pull request with the change. In this environment you may commit to a new branch.", job.get("task")), job.dig("repo.branch"));
        if entry.get("kind") == "copilot" {
            let task = self.github(entry, "POST", &format!("/agents/repos/{full}/tasks"), &obj! { "prompt": prompt, "base_ref": branch, "create_pull_request": true }).await?;
            let id = read(&task, "id")?.text();
            return Ok(obj! { "state": "running", "note": "Copilot is working", "handle": obj! { "kind": "copilot", "full": full, "id": id }, "link": task.get("html_url").text_or_empty() });
        }
        if entry.get("kind") == "cursor" {
            let body = obj! { "prompt": obj! { "text": prompt }, "name": job.get("title").slice(0, Some(100)), "repos": arr![obj! { "url": format!("https://github.com/{full}"), "startingRef": branch }], "autoCreatePR": true };
            let made = self.cursor(entry, "POST", "/v1/agents", &body).await?;
            if made.is_nullish() {
                return Err(Error::named("TypeError", format!("Cannot destructure property 'agent' of '(intermediate value)' as it is {made}.")));
            }
            let agent = made.get("agent");
            let handle = obj! { "kind": "cursor", "id": read(&agent, "id")?, "run": read(&made.get("run"), "id")? };
            return Ok(obj! { "state": "running", "note": "Cursor is working", "handle": handle, "link": agent.get("url").text_or_empty() });
        }
        let path = format!("/repos/{full}/actions/workflows/{}/dispatches", text::encode_component(&entry.dig("config.workflow").text()));
        self.github(entry, "POST", &path, &obj! { "ref": entry.dig("config.ref"), "inputs": obj! { "task": text::cut(&prompt, 60_000), "response_id": job.get("response_id") } }).await?;
        Ok(obj! {
            "state": "done", "note": "Workflow started. Its pull request shows up on GitHub.", "result": obj! { "agent": "GitHub workflow", "summary": V::Null, "files": arr![], "checks": arr![] },
            "link": format!("https://github.com/{full}/actions")
        })
    }
    /// Null while the agent still works.
    pub async fn poll_agent(&self, entry: &V, handle: &V) -> Result<V> {
        let done = |pr: V, summary: &V, agent: &str| {
            let summary: V = if summary.truthy() { text::cut(&summary.text(), 2000).into() } else { V::Null };
            obj! {
                "state": "done", "note": if pr.truthy() { "Pull request is open" } else { "Finished without a pull request" }, "handle": V::Null,
                "result": obj! { "agent": agent, "summary": summary, "pr_url": pr.or(V::Null), "files": arr![], "checks": arr![] }
            }
        };
        let stopped = |note: String| obj! { "state": "failed", "note": note, "handle": V::Null };
        let part = |name: &str| text::encode_component(&handle.get(name).text());
        if handle.get("kind") == "copilot" {
            let task = self.github(entry, "GET", &format!("/agents/repos/{}/tasks/{}", handle.get("full"), part("id")), &V::Undefined).await?;
            let state = read(&task, "state")?.text_or_empty();
            if matches!(state.as_str(), "queued" | "in_progress" | "waiting_for_user") {
                return Ok(V::Null);
            }
            if matches!(state.as_str(), "failed" | "timed_out" | "cancelled") {
                return Ok(stopped(format!("Copilot stopped: {}", state.replacen('_', " ", 1))));
            }
            let links = V::arr();
            for item in rows(&task.get("artifacts"), "(task.artifacts || [])", "map")? {
                let data = read(&item, "data")?;
                links.push(data.get("html_url").or(data.get("url")).or_else(|| if data.get("number").truthy() { format!("https://github.com/{}/pull/{}", handle.get("full"), data.get("number")).into() } else { V::Null }));
            }
            return Ok(done(links.find(|url| re!(r"\/pull\/\d+$").test(url.text_or_empty())), &V::Null, "GitHub Copilot"));
        }
        let run = self.cursor(entry, "GET", &format!("/v1/agents/{}/runs/{}", part("id"), part("run")), &V::Undefined).await?;
        let status = read(&run, "status")?;
        if one_of(&status, &["CREATING", "RUNNING", "WAITING_FOR_BACKGROUND_WORK"]) {
            return Ok(V::Null);
        }
        if status != "FINISHED" {
            return Ok(stopped(format!("Cursor stopped: {}", status.text().to_lowercase())));
        }
        let links = rows(&run.dig("git.branches"), "((intermediate value) || [])", "map")?.iter().map(|branch| read(branch, "prUrl")).collect::<Result<Vec<V>>>()?;
        Ok(done(V::from(links).find(|url| re!(r"^https:\/\/").test(url.text_or_empty())), &run.get("result"), "Cursor"))
    }
}
