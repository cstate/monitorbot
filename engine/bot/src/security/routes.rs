//! Maps /v1/security/… to the service. Reading needs "security"; changing anything needs "admin" as well.
//! Every answer is JSON, also the collector script (`{ script }`) and the exports.
use super::{pentest::checklist, service::SecurityService, util::security_error};
use crate::{
    api::{
        access::{authorize, capabilities},
        query::Query,
    },
    prelude::*,
};

pub struct Call<'a> {
    pub method: &'a str,
    pub segments: Vec<String>,
    pub query: &'a Query,
    pub body: V,
    pub principal: &'a V,
    /// The host name of the console, or "".
    pub console: &'a str,
}
pub struct MachineCall<'a> {
    pub method: &'a str,
    pub segments: Vec<String>,
    pub query: &'a Query,
    /// `read('json', max)` gives an object, `read('text', max)` a text.
    pub read: &'a dyn Fn(&'static str, usize) -> LocalBoxFuture<'a, Result<V>>,
    pub authorization: &'a str,
    pub signal: Signal,
}

type Answer = Result<(u16, V)>;
fn ok(body: V) -> Answer {
    Ok((200, body))
}
fn made(body: V) -> Answer {
    Ok((201, body))
}
fn accepted(body: V) -> Answer {
    Ok((202, body))
}
fn unknown() -> Answer {
    Err(security_error(404, "Endpoint not found."))
}

/// Answers the status and the body.
pub async fn route_security(service: &Rc<SecurityService>, call: Call<'_>) -> Answer {
    let Call { method, segments, query, body, principal, console } = call;
    let body = &body;
    authorize(principal, "security")?;
    service.guide.seen_at(&v(console));
    let write = || authorize(principal, "admin");
    let scopes = capabilities(principal);
    let (admin, ci) = (scopes.includes("admin"), scopes.includes("ci"));
    // A CI token (security + ci, no admin) reads, imports SARIF and starts cheap scans. It changes nothing else.
    let ci_only = ci && !admin;
    let part = |at: usize| segments.get(at).map_or("", String::as_str);
    let (head, a, b) = (part(0), part(1), part(2));
    let id = &v(a);
    let get = method == "GET";
    // A read-only workspace refuses writes and scan starts, but still lets a person remove a repository or stop a scan.
    // A stopped workspace refuses everything except reads.
    if !get && service.plan_state() != "active" {
        // Undo, deny and stop take something away, so they work without a plan as well.
        let removal = method == "DELETE" || head == "responses" && matches!(b, "undo" | "deny" | "stop") || head == "breaks" && b == "open";
        if service.plan_state() == "stopped" || !removal {
            service.assert_writable()?;
        }
    }
    let only = |methods: &[&str]| if methods.contains(&method) { Ok(()) } else { Err(security_error(405, "Method not allowed.")) };
    let asked = |name: &str| query.get(name).or(V::Undefined);

    match head {
        "" => {
            only(&["GET"])?;
            ok(service.overview().await?)
        }
        "repos" => {
            if a.is_empty() {
                only(&["GET", "POST"])?;
                if get {
                    return ok(obj! { "repos": service.list_repos()? });
                }
                write()?;
                return made(obj! { "repo": service.create_repo(body, principal).await? });
            }
            need!(re!("^[a-z0-9][a-z0-9-]{0,60}$").test(a), "Repository not found.", 404);
            match b {
                "" => {
                    only(&["GET", "PATCH", "DELETE"])?;
                    if get {
                        return ok(obj! { "repo": service.get_repo(id)? });
                    }
                    write()?;
                    if method == "PATCH" {
                        return ok(obj! { "repo": service.update_repo(id, body, principal).await? });
                    }
                    ok(service.delete_repo(id, query.get("checkout") == "only", principal).await?)
                }
                "scans" => {
                    only(&["POST"])?;
                    let (kind, batch, ai) = (body.get("kind"), body.get("batch"), body.get("ai"));
                    // A CI token (security + ci) starts only the cheap scans: advisory or incremental, without the AI steps. Everything else needs admin.
                    let cheap = matches!(kind.s(), "advisory" | "incremental") && ai == false && batch.falsy();
                    need!(admin || ci && cheap, "A CI token starts scans of kind advisory or incremental with \"ai\": false. Other scans need an admin token.", 403);
                    // A kind that is not a text is no kind at all, and `start` says so.
                    let kind = kind.or("full");
                    accepted(obj! { "scan": service.start(id, kind.s(), principal, &obj! { "batch": batch.nullish(false), "ai": ai }).await? })
                }
                "estimate" => {
                    only(&["GET"])?;
                    service.get_repo(id)?;
                    ok(service.estimate(id).await?)
                }
                "components" => {
                    only(&["GET"])?;
                    ok(obj! { "components": service.components(id)? })
                }
                "updates" => {
                    only(&["GET", "POST"])?;
                    if get {
                        return ok(obj! { "updates": service.dependencies(id)?.get("updates") });
                    }
                    write()?;
                    made(obj! { "response": service.autopilot.run(id, body, principal)? })
                }
                "sarif" => {
                    only(&["POST"])?;
                    need!(admin || ci, "Principal cannot perform this action.", 403);
                    ok(service.import_sarif(id, body, principal)?)
                }
                "export" => {
                    only(&["GET"])?;
                    ok(service.export_repo(id, &query.get("format").or("sarif"))?)
                }
                _ => unknown(),
            }
        }
        "scans" => {
            if a.is_empty() {
                only(&["GET"])?;
                return ok(obj! { "scans": service.list_scans(&obj! { "repo": asked("repo"), "state": asked("state"), "kind": asked("kind"), "limit": query.get("limit").or(20) })? });
            }
            only(&["GET", "DELETE"])?;
            if get {
                return ok(obj! { "scan": service.scan_summary(&service.scan(id)?) });
            }
            write()?;
            ok(obj! { "scan": service.stop_scan(id).await? })
        }
        "findings" => {
            if a.is_empty() {
                only(&["GET"])?;
                let input = obj! { "state": if query.has("state") { query.get("state") } else { v("open") }, "limit": query.get("limit").or(50), "cursor": query.get("cursor").or(0) };
                for name in ["repo", "severity", "kind", "asset", "verdict", "reachability", "threat", "q"] {
                    input.set(name, asked(name));
                }
                return ok(service.list(&input)?);
            }
            match b {
                "" => {
                    only(&["GET", "PATCH"])?;
                    if get {
                        return ok(obj! { "finding": service.get_finding(id)? });
                    }
                    need!(!ci_only, "A CI token cannot change findings.", 403);
                    ok(obj! { "finding": service.patch_finding(id, body, principal).await? })
                }
                "fix" => {
                    only(&["POST"])?;
                    write()?;
                    ok(service.fix(id, principal).await?)
                }
                "agent" => {
                    only(&["POST"])?;
                    need!(!ci_only, "A CI token cannot change findings.", 403);
                    ok(service.agent_prompt(id, principal).await?)
                }
                "fix-pr" => {
                    only(&["POST"])?;
                    write()?;
                    ok(service.fix_pr(id, principal).await?)
                }
                _ => unknown(),
            }
        }
        // Repositories the GitHub App can see. Events from GitHub arrive at POST /github/events, which api/server.rs handles because it needs the raw body.
        "github" => {
            if a != "repositories" || !b.is_empty() {
                return unknown();
            }
            only(&["GET"])?;
            write()?;
            ok(service.github_repositories(&obj! { "refresh": query.get("refresh") != "false" }).await?)
        }
        "dependencies" => {
            only(&["GET"])?;
            ok(service.dependencies(&asked("repo"))?)
        }
        "providers" => {
            if a.is_empty() {
                only(&["GET", "POST"])?;
                write()?;
                return if get { ok(service.list_providers()?) } else { made(obj! { "provider": service.create_provider(body).await? }) };
            }
            write()?;
            match b {
                "" => {
                    only(&["PATCH", "DELETE"])?;
                    if method == "PATCH" { ok(obj! { "provider": service.update_provider(id, body).await? }) } else { ok(service.delete_provider(id).await?) }
                }
                "test" => {
                    only(&["POST"])?;
                    ok(service.test_provider(id).await?)
                }
                "models" => {
                    only(&["GET"])?;
                    ok(service.provider_models(id).await?)
                }
                _ => unknown(),
            }
        }
        "settings" => {
            only(&["GET", "PATCH"])?;
            if get {
                return ok(service.settings());
            }
            write()?;
            ok(service.update_settings(body, principal)?)
        }

        // ---------- responses, runners, servers and the rest of docs/security-v7.md "Responses" ----------
        "responses" => {
            let responses = &service.responses;
            if a.is_empty() {
                only(&["GET", "POST"])?;
                if get {
                    return ok(responses.list(&obj! { "state": query.get("state"), "needs_you": query.get("needs_you"), "repo": query.get("repo"), "limit": query.get("limit").or(50) }));
                }
                write()?;
                // A failed check: an agent finds the cause, a person approves the change (alert_fix.rs).
                if body.get("monitor_id").truthy() {
                    return made(obj! { "response": responses.start_check(body, principal).await? });
                }
                return made(obj! { "response": responses.start(body, principal)? });
            }
            if b.is_empty() {
                only(&["GET"])?;
                return ok(obj! { "response": responses.get(id)? });
            }
            only(&["POST"])?;
            write()?;
            let response = match b {
                "approve" | "deny" => responses.answer(id, &v(b == "approve"), body, principal).await?,
                "stop" => responses.stop(id, principal)?,
                "retry" => responses.retry(id, principal)?,
                "undo" => responses.undo(id, principal)?,
                "seen" => responses.seen(id)?,
                _ => return unknown(),
            };
            ok(obj! { "response": response })
        }
        "rules" => {
            let responses = &service.responses;
            if a.is_empty() {
                only(&["GET", "POST"])?;
                if get {
                    return ok(responses.list_rules());
                }
                write()?;
                return made(obj! { "rule": responses.create_rule(body, principal)? });
            }
            write()?;
            if a == "order" {
                only(&["POST"])?;
                return ok(responses.order_rules(&body.get("ids"), principal)?);
            }
            only(&["PATCH", "DELETE"])?;
            if method == "PATCH" { ok(obj! { "rule": responses.update_rule(id, body, principal)? }) } else { ok(responses.delete_rule(id, principal)?) }
        }
        "runners" => {
            let runners = &service.runners;
            if a.is_empty() {
                only(&["GET", "POST"])?;
                if get {
                    return ok(runners.list());
                }
                write()?;
                return made(runners.create(body, principal)?);
            }
            only(&["GET", "PATCH", "DELETE"])?;
            if get {
                return ok(obj! { "runner": runners.summary(&runners.find(id)?) });
            }
            write()?;
            if method == "PATCH" { ok(obj! { "runner": runners.update(id, body, principal)? }) } else { ok(runners.remove(id, principal)?) }
        }
        "connections" => {
            let connections = &service.connections;
            if a.is_empty() {
                only(&["GET", "POST"])?;
                write()?;
                return if get { ok(connections.list()) } else { made(obj! { "connection": connections.create(body, principal)? }) };
            }
            write()?;
            if b == "test" {
                only(&["POST"])?;
                return ok(connections.test(id).await?);
            }
            only(&["PATCH", "DELETE"])?;
            if method == "PATCH" { ok(obj! { "connection": connections.update(id, body, principal)? }) } else { ok(connections.remove(id, principal)?) }
        }
        "updates" => {
            only(&["GET"])?;
            ok(service.autopilot.list(&asked("repo"))?)
        }
        "servers" => {
            let servers = &service.servers;
            if a == "collector" {
                only(&["GET"])?;
                return ok(obj! { "script": servers.collector()? });
            }
            if a.is_empty() {
                only(&["GET", "POST"])?;
                if get {
                    return ok(servers.list());
                }
                write()?;
                return made(servers.create(body, principal)?);
            }
            if b == "packages" {
                only(&["GET"])?;
                return ok(servers.packages(id)?);
            }
            if b == "check" {
                only(&["POST"])?;
                write()?;
                return ok(service.guide.try_server(id).await?);
            }
            only(&["GET", "PATCH", "DELETE"])?;
            if get {
                return ok(obj! { "server": servers.get(id)? });
            }
            write()?;
            if method == "PATCH" { ok(obj! { "server": servers.update(id, body, principal)? }) } else { ok(servers.remove(id, principal)?) }
        }
        "domains" => {
            let surface = &service.surface;
            if a.is_empty() {
                only(&["GET", "POST"])?;
                if get {
                    return ok(surface.list());
                }
                write()?;
                return made(obj! { "domain": surface.create(body, principal).await? });
            }
            write()?;
            if b == "scan" {
                only(&["POST"])?;
                return accepted(obj! { "domain": surface.scan(id)? });
            }
            if b == "verify" {
                only(&["POST"])?;
                return ok(obj! { "domain": surface.verify(id, principal).await? });
            }
            only(&["PATCH", "DELETE"])?;
            if method == "PATCH" { ok(obj! { "domain": surface.update(id, body, principal)? }) } else { ok(surface.remove(id, principal)?) }
        }
        "hosts" => {
            let surface = &service.surface;
            if b == "gate" {
                only(&["GET"])?;
                write()?;
                return ok(service.guide.gate(id).await?);
            }
            if a.is_empty() {
                only(&["GET"])?;
                return ok(surface.list_hosts(&obj! { "domain": query.get("domain"), "state": query.get("state"), "q": query.get("q") }));
            }
            if b == "monitor" {
                only(&["POST"])?;
                write()?;
                return made(surface.monitor(id, principal).await?);
            }
            if b == "check" {
                only(&["POST"])?;
                write()?;
                return ok(obj! { "host": surface.check_now(id).await? });
            }
            only(&["GET", "PATCH"])?;
            if get {
                return ok(obj! { "host": surface.host_summary(&surface.host(id)?) });
            }
            write()?;
            ok(obj! { "host": surface.update_host(id, body, principal)? })
        }
        // ---------- the Threats tab (security/guide.rs). The answers describe weak places, so a CI token cannot read them. ----------
        "threats" | "devices" | "decoys" | "breaks" | "backup-job" => {
            need!(!ci_only, "A CI token cannot read the threat list.", 403);
            let guide = &service.guide;
            if head == "threats" {
                if a.is_empty() {
                    only(&["GET", "PATCH"])?;
                    if get {
                        return ok(guide.list()?);
                    }
                    write()?;
                    return ok(guide.update(body, principal)?);
                }
                if b == "check" {
                    only(&["POST"])?;
                    write()?;
                    return accepted(guide.recheck(id, principal).await?);
                }
                if !b.is_empty() {
                    return unknown();
                }
                only(&["GET", "PATCH"])?;
                if get {
                    return ok(obj! { "threat": guide.get(id)? });
                }
                write()?;
                return ok(obj! { "threat": guide.change(id, body, principal)? });
            }
            write()?;
            // Without an id this is undefined, as in `/devices`.
            let (new, id) = (a.is_empty(), if a.is_empty() { &V::Undefined } else { id });
            match head {
                "devices" => {
                    only(if new { &["POST"] } else { &["PATCH", "DELETE"] })?;
                    if !new && method == "DELETE" {
                        return ok(guide.remove_device(id, principal)?);
                    }
                    Ok((if new { 201 } else { 200 }, obj! { "device": guide.save_device(id, body, principal)? }))
                }
                "decoys" => {
                    only(if new { &["POST"] } else { &["DELETE"] })?;
                    if new { made(guide.create_decoy(body, principal)?) } else { ok(guide.remove_decoy(id, principal)?) }
                }
                "backup-job" => {
                    only(&["POST"])?;
                    made(guide.watch_backup(body, principal).await?)
                }
                _ => {
                    only(&["POST"])?;
                    if !new && b != "open" {
                        return unknown();
                    }
                    if new { made(obj! { "break": guide.start_break(body, principal)? }) } else { ok(obj! { "break": guide.end_break(id, principal)? }) }
                }
            }
        }
        "suppliers" => {
            if a.is_empty() {
                only(&["GET", "POST"])?;
                if get {
                    return ok(service.news.list());
                }
                write()?;
                return made(obj! { "supplier": service.news.create(body, principal)? });
            }
            only(&["DELETE"])?;
            write()?;
            ok(service.news.remove(id, principal)?)
        }
        "news" => {
            only(&["GET"])?;
            ok(service.news.news(&obj! { "limit": query.get("limit") }))
        }
        "tests" => {
            let tests = &service.tests;
            if a.is_empty() {
                only(&["GET", "POST"])?;
                if get {
                    return ok(tests.list());
                }
                write()?;
                return made(obj! { "test": tests.create(body, principal)? });
            }
            only(&["GET", "DELETE"])?;
            if get {
                return ok(obj! { "test": tests.get(id)? });
            }
            write()?;
            ok(obj! { "test": tests.stop(id, principal)? })
        }
        "checks" => {
            only(&["GET"])?;
            ok(obj! { "checks": checklist() })
        }
        "log" => {
            only(&["GET"])?;
            write()?;
            ok(service.list_log(&obj! { "limit": query.get("limit"), "cursor": query.get("cursor") }))
        }
        "usage" => {
            only(&["GET"])?;
            write()?;
            ok(service.usage(&asked("month"))?)
        }
        _ => unknown(),
    }
}

/// The routes that a runner (csr_…) or a server (css_…) uses with its own token. They are apart from the routes of people:
/// such a token reads its jobs and sends its results, and nothing else. The body is read only after the token is known.
pub async fn route_machine(service: &Rc<SecurityService>, call: MachineCall<'_>) -> Answer {
    let MachineCall { method, segments, query, read, authorization, signal } = call;
    let (servers, runners) = (&service.servers, &service.runners);
    let part = |at: usize| segments.get(at).map_or("", String::as_str);
    let (a, b) = (part(1), part(2));
    let is = |wanted: &str| if method == wanted { Ok(()) } else { Err(security_error(405, "Method not allowed.")) };
    let known = |machine: V| if machine.truthy() { Ok(machine) } else { Err(security_error(401, "This route needs the token of a runner or a server.")) };
    if part(0) == "servers" && a == "report" {
        let server = known(servers.authenticate(authorization))?;
        is("POST")?;
        return ok(servers.receive(&server, read("text", 2 * 1024 * 1024).await?.s()).await?);
    }
    let runner = &known(runners.authenticate(authorization))?;
    match a {
        "hello" => {
            is("POST")?;
            ok(runners.hello(runner, &read("json", 512 * 1024).await?)?)
        }
        "undone" => {
            is("POST")?;
            ok(runners.undone(runner, &read("json", 8192).await?)?)
        }
        "jobs" if b.is_empty() => {
            is("GET")?;
            let wait = query.get("wait").or(0).num();
            need!((0.0..=55.0).contains(&wait), "wait is 0 to 55 seconds.");
            ok(runners.next(runner, if service.plan_state() == "active" { wait } else { 0.0 }, Some(&signal)).await?)
        }
        "jobs" => {
            is("POST")?;
            ok(runners.report(runner, &v(b), &read("json", 4 * 1024 * 1024).await?)?)
        }
        "servers" if !b.is_empty() => {
            is("POST")?;
            if part(3) == "error" {
                return ok(servers.failed(runner, &v(b), &read("json", 8192).await?.get("message"))?);
            }
            ok(servers.from_runner(runner, &v(b), read("text", 2 * 1024 * 1024).await?.s()).await?)
        }
        _ => unknown(),
    }
}
