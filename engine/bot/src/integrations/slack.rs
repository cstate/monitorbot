//! Commands from Slack. A request is only checked and queued here, and the result goes to Slack afterwards.
use url::Url;

use super::providers::field;
use crate::{
    api::{query::Query, records::{RecordService, Write}, store::StateStore},
    prelude::*,
    response::{coordination::Coordination, maintenance::Maintenance, oncall::OnCall},
};

const ACTIONS: [&str; 13] = ["help", "list", "create", "maintenance", "update", "resolve", "ack", "lead", "responders", "task", "done", "note", "cover"];
const HELP: &str = "list · create JSON · update ID JSON · resolve ID · ack PAGE_ID · lead ID MEMBER · responders ID MEMBER,MEMBER · task ID JSON · done ID TASK_ID · note ID TEXT · maintenance JSON · cover JSON";

fn refuse(message: &str) -> Error {
    Error::new(message).status(400)
}
/// `{ action, id, data }` of a command text.
fn parse(text: &V) -> Result<V> {
    need!(text.is_str() && text.len() <= 100_000, "Slack command is too long.");
    let found = re!(r"^(\S+)?\s*([\s\S]*)$").exec(text::trim(text.s()));
    let part = |group: usize| found.as_ref().map_or("", |found| found.s(group));
    let (action, rest) = (if part(1).is_empty() { "help" } else { part(1) }, part(2));
    need!(ACTIONS.contains(&action), "Use help for supported cState commands.");
    if matches!(action, "help" | "list") {
        return Ok(obj! { "action": action });
    }
    if matches!(action, "create" | "maintenance" | "cover") {
        let data = V::parse(rest).map_err(|_| refuse("Use a JSON object after this command."))?;
        return Ok(obj! { "action": action, "data": data });
    }
    let parts = re!(r"\s+").split(rest);
    let id = parts.first().map_or("", String::as_str);
    need!(re!(r"^[a-z0-9][a-z0-9-]{0,79}$").test(id), "Choose an existing record/page id.");
    let value = parts[1..].join(" ");
    let data = if matches!(action, "update" | "task") { V::parse(&value).map_err(|_| refuse("Use a JSON object after the id."))? } else { value.into() };
    Ok(obj! { "action": action, "id": id, "data": data })
}
fn plain(text: &str) -> V {
    obj! { "type": "plain_text", "text": text }
}

pub struct SlackApp {
    pub running: Flag,
    pub stopping: Flag,
    store: Rc<StateStore>,
    records: Rc<RecordService>,
    oncall: Rc<OnCall>,
    coordination: Rc<Coordination>,
    maintenance: Rc<Maintenance>,
    config: V,
}
impl SlackApp {
    pub fn new(store: Rc<StateStore>, records: Rc<RecordService>, oncall: Rc<OnCall>, coordination: Rc<Coordination>, maintenance: Rc<Maintenance>, config: V) -> Result<Rc<SlackApp>> {
        store.data().or_set("slackJobs", V::obj);
        if config.get("enabled").truthy() {
            need!(
                config.dig("signingSecret.length").num() >= 16.0 && config.get("teamId").truthy() && !config.get("users").keys().is_empty(),
                "Slack needs a signing secret, fixed team and allowed users."
            );
        }
        Ok(Rc::new(SlackApp { running: Flag::default(), stopping: Flag::default(), store, records, oncall, coordination, maintenance, config }))
    }
    pub async fn receive(&self, raw: &[u8], headers: &Headers) -> Result<V> {
        need!(self.config.get("enabled").truthy(), "Slack is not enabled.", 404);
        let timestamp = headers.get("x-slack-request-timestamp").unwrap_or("");
        need!(re!(r"^\d+$").test(timestamp) && (js::now() / 1000.0 - text::number(timestamp)).abs() <= 300.0, "Slack request is stale.", 401);
        let expected = format!("v0={}", crypto::hmac_sha256_hex(self.config.get("signingSecret").text(), &[format!("v0:{timestamp}:").as_bytes(), raw]));
        need!(headers.get("x-slack-signature").is_some_and(|signature| crypto::same(signature, &expected)), "Invalid Slack signature.", 401);
        let body = String::from_utf8_lossy(raw);
        let form = Query::parse(body.strip_prefix('?').unwrap_or(&body));
        let input = if form.has("payload") { V::parse(form.get("payload").s()).map_err(|_| refuse("Invalid Slack payload."))? } else { form.object() };
        let team = field(&input, "team_id")?.or(input.dig("team.id"));
        let user = input.get("user_id").or(input.dig("user.id"));
        let principal = self.config.get("users").by(&user);
        need!(team == self.config.get("teamId") && principal.truthy(), "Slack workspace/user is not allowed.", 403);
        need!(self.config.get("appId").falsy() || input.get("api_app_id") == self.config.get("appId"), "Unexpected Slack app.", 403);
        let actions = input.get("actions");
        let text = if actions.truthy() {
            need!(input.get("type") == "block_actions" && actions.get("length") == 1, "Unsupported Slack interaction.");
            let action = actions.by(&0.into());
            let name = if actions.is_str() { V::Undefined } else { field(&action, "action_id")? };
            need!(matches!(name.s(), "cstate.ack" | "cstate.resolve"), "Unsupported Slack action.");
            format!("{} {}", &name.s()[7..], action.get("value")).into()
        } else {
            need!(input.get("command") == self.config.get("command").or("/cstate"), "Unexpected slash command.");
            input.get("text").or("")
        };
        let command = parse(&text)?;
        let scope = match command.get("action").s() {
            "help" | "list" => "read",
            "ack" | "cover" => "control",
            _ => "write",
        };
        need!(principal.get("scopes").is_arr() && principal.get("scopes").includes(scope), "Slack user cannot perform this action.", 403);
        let member = principal.get("memberId");
        if command.get("action") == "ack" {
            need!(member.truthy() && self.oncall.data().get("members").by(&member).truthy(), "Map this Slack user to an on-call member.");
        }
        let url = Url::parse(&input.get("response_url").text()).map_err(|_| refuse("Slack response URL is missing or invalid."))?;
        need!(
            url.scheme() == "https" && matches!(url.host_str(), Some("hooks.slack.com" | "hooks.slack-gov.com")) && url.username().is_empty() && url.password().is_none_or(str::is_empty),
            "Unexpected Slack response URL."
        );
        let id = crypto::sha256_hex(format!("{timestamp}:{body}"));
        self.store
            .exclusive(async {
                let before = self.store.get("slackJobs");
                let day_ago = js::now() - 86_400_000.0;
                let next = V::from_entries(before.entries().into_iter().filter(|(_, job)| !matches!(job.get("status").s(), "sent" | "failed") || job.get("createdAt").num() > day_ago));
                if next.get(&id).truthy() {
                    return Ok(obj! { "response_type": "ephemeral", "text": "Request already queued.", "duplicate": true });
                }
                need!(next.len() < 1000, "Slack request queue is full.", 503);
                next.set(&id, obj! {
                    "id": &id, "userId": &user, "principal": format!("slack:{team}:{user}"), "memberId": member, "command": command, "responseURL": url.as_str(),
                    "createdAt": js::now(), "status": "queued", "attempts": 0, "nextAt": 0
                });
                self.store.set("slackJobs", next);
                self.store.save().inspect_err(|_| self.store.set("slackJobs", before))?;
                Ok(obj! { "response_type": "ephemeral", "text": "Queued. You will receive the result here." })
            })
            .await
    }
    /// The member behind `<@U123>`, a Slack id or a member id.
    fn member(&self, value: &V) -> Result<V> {
        let user = re!("^<@|>$", "g").swap(value.text(), "");
        let member = self.config.get("users").get(&user).get("memberId").or(value);
        need!(self.oncall.data().get("members").by(&member).truthy(), "Choose a configured Slack/on-call member.");
        Ok(member)
    }
    async fn execute(&self, job: &V) -> Result<V> {
        let command = job.get("command");
        let (id, data, action) = (command.get("id"), command.get("data"), command.get("action"));
        let action = action.s();
        let input = match action {
            "help" => return Ok(obj! { "text": HELP }),
            "list" => {
                let active: Vec<String> = self.records.list().list().iter().filter(|record| record.get("state") == "active").take(20).map(|record| format!("{}: {}", record.get("id"), record.get("title"))).collect();
                let pages: V = self.oncall.data().get("pages").values().into_iter().filter(|page| page.get("status") == "triggered").take(5).collect();
                return Ok(obj! { "text": v(active.join("\n")).or("No active records."), "pages": pages });
            }
            "create" | "maintenance" | "update" | "resolve" => {
                let previous = if id.truthy() { self.records.get(&id)? } else { V::Undefined };
                let maintenance = action == "maintenance";
                let input = match action {
                    "resolve" => obj! { "state": "completed" },
                    "maintenance" => {
                        field(&data, "automatic")?;
                        obj! { ..obj! { ..&data }.without(&["automatic", "reminders"]), "recordType": "incident", "kind": "maintenance" }
                    }
                    _ => data.clone(),
                };
                let key: V = format!("slack-{}", job.get("id")).into();
                let options = Write { id: previous.get("id"), expected_revision: previous.get("revision"), request_key: key.clone(), fingerprint: key, ..Write::default() };
                let result = self.records.write(&input, options).await?;
                let record = result.get("record");
                if maintenance && result.get("dryRun").falsy() && !data.get("automatic").is_undefined() {
                    self.maintenance.configure(&obj! { "recordId": record.get("id"), "automatic": data.get("automatic"), "reminders": data.get("reminders") }).await?;
                }
                let done = if result.get("dryRun").truthy() { "Dry run" } else { "Published" };
                return Ok(obj! { "text": format!("{done}: {} ({})", record.get("title"), record.get("id")), "record": record });
            }
            "ack" => {
                self.oncall.transition(&id, &"acknowledge".into(), &job.get("memberId"), &V::Undefined).await?;
                return Ok(obj! { "text": "Page acknowledged." });
            }
            "cover" => return Ok(obj! { "text": format!("Cover requested: {}", field(&self.oncall.cover(&data, &V::Undefined).await?, "id")?) }),
            "lead" => obj! { "lead": self.member(&data)? },
            "responders" => obj! { "responders": data.s().split(',').map(|name| self.member(&text::trim(name).into())).collect::<Result<V>>()? },
            "task" => {
                let assignee = field(&data, "assignee")?;
                let task = obj! { ..&data };
                if assignee.truthy() {
                    task.set("assignee", self.member(&assignee)?);
                }
                obj! { "task": task }
            }
            "done" => {
                let task = self.coordination.get(&id)?.get("tasks").find(|task| task.get("id") == data);
                need!(task.truthy(), "Action item not found.", 404);
                obj! { "task": obj! { ..task, "status": "done" } }
            }
            "note" => obj! { "note": data },
            _ => V::Undefined,
        };
        self.coordination.update(&id, &input, &job.get("principal")).await?;
        Ok(obj! { "text": "Private incident response updated." })
    }
    async fn mark(&self, job: &V, status: &str) -> Result<()> {
        self.store
            .exclusive(async {
                job.set("status", status);
                self.store.save()
            })
            .await
    }
    async fn reply(&self, job: &V, payload: &V) -> Result<()> {
        let response = fetch(&job.get("responseURL").text(), Init::json(payload).redirect(Redirect::Error).timeout(5000.0)).await?;
        if !response.ok() {
            throw!("Reply rejected");
        }
        self.store
            .exclusive(async {
                job.set("status", "sent");
                job.delete("responseURL");
                job.delete("result");
                self.store.save()
            })
            .await
    }
    pub async fn flush(&self) -> Result<()> {
        if self.running.get() || self.stopping.get() || self.config.get("enabled").falsy() {
            return Ok(());
        }
        let _running = self.running.hold();
        let now = js::now();
        let due = self.store.get("slackJobs").values().into_iter().filter(|job| matches!(job.get("status").s(), "queued" | "running" | "reply") && job.get("nextAt").num() <= now);
        for job in due.take(5).collect::<Vec<_>>() {
            if self.stopping.get() {
                break;
            }
            if job.get("status") != "reply" {
                // Record writes are idempotent. A crash during another command is surfaced for
                // review rather than silently repeating a private task/page mutation.
                let repeats = matches!(job.dig("command.action").s(), "create" | "maintenance" | "update" | "resolve" | "list" | "help");
                if job.get("status") == "running" && !repeats {
                    job.set("result", obj! { "text": "This command was interrupted. Review the dashboard before retrying." });
                } else {
                    self.mark(&job, "running").await?;
                    let result = self.execute(&job).await.unwrap_or_else(|error| {
                        let waiting = self.store.get("pending").get("key") == format!("slack-{}", job.get("id"));
                        let text = if waiting {
                            "The status site could not be reached. MonitorBot publishes this by itself as soon as it can. Do not send it again."
                        } else if (1..500).contains(&error.status) {
                            &error.message
                        } else {
                            "The operation failed. Inspect MonitorBot privately before retrying."
                        };
                        obj! { "text": text }
                    });
                    job.set("result", result);
                }
                self.mark(&job, "reply").await?;
            }
            let result = job.get("result");
            let text = field(&result, "text")?;
            let blocks = arr![obj! { "type": "section", "text": plain(text::cut(text.s(), 3000)) }];
            for page in result.get("pages").list() {
                let Some(title) = page.get("title").as_str().map(String::from) else { return Err(Error::named("TypeError", "page.title.slice is not a function")) };
                let button = obj! { "type": "button", "text": plain("Acknowledge"), "action_id": "cstate.ack", "value": page.get("id") };
                blocks.push(obj! { "type": "section", "text": plain(text::cut(&title, 300)), "accessory": button });
            }
            let record = result.get("record");
            if record.get("recordType") == "incident" && record.get("state") == "active" {
                let button = obj! { "type": "button", "text": plain("Resolve"), "action_id": "cstate.resolve", "value": record.get("id") };
                blocks.push(obj! { "type": "actions", "elements": arr![button] });
            }
            if self.reply(&job, &obj! { "response_type": "ephemeral", "text": text, "blocks": blocks }).await.is_err() {
                self.store
                    .exclusive(async {
                        let attempts = job.bump("attempts", 1.0);
                        job.set("nextAt", js::now() + (1000.0 * attempts.exp2()).min(300_000.0));
                        if attempts >= 5.0 {
                            job.set("status", "failed");
                            job.delete("responseURL");
                        }
                        self.store.save()
                    })
                    .await?;
            }
        }
        Ok(())
    }
}
