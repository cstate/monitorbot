//! Events that cState Cloud relays from the GitHub App, and the list of repositories the App can see.
//! Cloud checks GitHub's own signature. MonitorBot checks Cloud's signature and an admin token (api/server.rs) before it gets here.
use std::{collections::HashSet, rc::Weak};

use super::{github::is_full_name, service::SecurityService, store::SecurityStore};
use crate::prelude::*;

const EVENTS: [&str; 4] = ["push", "pull_request", "installation", "installation_repositories"];
const PR_ACTIONS: [&str; 4] = ["opened", "reopened", "synchronize", "ready_for_review"];
const MAX_DELIVERIES: usize = 1000;
const DELIVERY_TTL: f64 = 7.0 * 86_400_000.0;

fn is_sha(value: &V) -> bool {
    re!("^[0-9a-f]{40}$").test(value.text_or_empty())
}
fn clean(value: &V, max: usize) -> String {
    let line = re!(r"[\u0000-\u001f\u007f]", "g").swap(value.text_or_nullish(), " ");
    text::cut(text::trim(&re!(r"\s+", "g").swap(line, " ")), max).to_string()
}
fn same(a: &V, b: &V) -> bool {
    a.text().to_lowercase() == b.text().to_lowercase()
}
/// The repositories of an event, with the fields that MonitorBot keeps.
fn listed(items: &V) -> V {
    let named = items.list().into_iter().filter(|item| is_full_name(&item.get("full_name").text_or_empty())).take(5000);
    named
        .map(|item| {
            let (branch, private) = (item.get("default_branch"), item.get("private"));
            obj! {
                "full_name": item.get("full_name"), "default_branch": if branch.truthy() { v(clean(&branch, 100)) } else { V::Null },
                "private": if private.is_nullish() { V::Null } else { v(private.truthy()) }
            }
        })
        .collect()
}
fn ignored(reason: &str) -> Result<V> {
    Ok(obj! { "status": "ignored", "reason": reason })
}
fn queued() -> Result<V> {
    Ok(obj! { "status": "queued" })
}

pub struct GitHubEvents {
    service: Weak<SecurityService>,
    store: Rc<SecurityStore>,
}
impl GitHubEvents {
    pub fn new(service: &Weak<SecurityService>, store: Rc<SecurityStore>) -> Result<GitHubEvents> {
        Ok(GitHubEvents { service: service.clone(), store })
    }
    fn s(&self) -> Rc<SecurityService> {
        self.service.upgrade().expect("the service lives as long as its parts")
    }
    pub fn state(&self) -> V {
        self.store.main.get("github")
    }

    fn linked_repo(&self, installation_id: &V, full_name: &V) -> V {
        self.store.main.get("repos").values().into_iter().find(|repo| {
            let github = repo.get("github");
            github.truthy() && github.get("installation_id") == installation_id.num() && same(&github.get("full_name"), full_name)
        }).unwrap_or(V::Null)
    }
    /// The default branch of a repository that the App can see, or null.
    pub fn known_branch(&self, installation_id: &V, full_name: &V) -> V {
        let installation = self.state().get("installations").by(installation_id);
        installation.get("repositories").find(|repo| same(&repo.get("full_name"), full_name)).get("default_branch").or(V::Null)
    }

    /// One relayed event. Answers `{ status: "queued" | "ignored" | "duplicate" }`. A delivery id is handled once.
    /// `header_delivery`: undefined when the request has no such header.
    pub async fn receive(&self, payload: &V, header_delivery: &V) -> Result<V> {
        need!(payload.is_obj(), "Expected a JSON object.");
        let delivery = payload.get("delivery").nullish(header_delivery);
        need!(delivery.as_str().is_some_and(|text| re!(r"^[\w.:-]{1,100}$").test(text)), "delivery must be 1 to 100 letters, digits, dots, colons, dashes or underscores.");
        need!(header_delivery.is_undefined() || *header_delivery == delivery, "The delivery id does not match X-GitHub-Delivery.");
        let event = payload.get("event");
        need!(event.as_str().is_some_and(|event| EVENTS.contains(&event)), format!("event must be {}.", EVENTS.join(", ")));
        need!(payload.get("installation_id").is_integer() && payload.get("installation_id").num() > 0.0, "installation_id must be a whole number.");
        let work = async {
            let state = self.state();
            if state.get("deliveries").by(&delivery).truthy() {
                return Ok(obj! { "status": "duplicate" });
            }
            let result = self.dispatch(payload).await?;
            let row = obj! { "at": now_iso(), "event": event, "action": payload.get("action").or_null(), "status": result.get("status"), "reason": result.get("reason").or_null() };
            state.get("deliveries").set(delivery.s(), row);
            self.prune();
            self.store.save()?;
            Ok(obj! { "status": result.get("status") })
        };
        self.store.exclusive(work).await
    }
    fn prune(&self) {
        let (deliveries, cutoff) = (self.state().get("deliveries"), js::now() - DELIVERY_TTL);
        for (id, entry) in deliveries.entries() {
            if date::parse(&entry.get("at").text()) < cutoff {
                deliveries.delete(&id);
            }
        }
        let over = deliveries.len().saturating_sub(MAX_DELIVERIES);
        if over > 0 {
            let mut entries = deliveries.entries();
            entries.sort_by(|(_, a), (_, b)| a.get("at").s().cmp(b.get("at").s()));
            entries.iter().take(over).for_each(|(id, _)| {
                deliveries.delete(id);
            });
        }
    }

    async fn dispatch(&self, payload: &V) -> Result<V> {
        let s = self.s();
        let (event, action, installation) = (payload.get("event"), payload.get("action"), payload.get("installation_id"));

        if event == "installation" || event == "installation_repositories" {
            let (installations, at, id) = (self.state().get("installations"), now_iso(), installation.text());
            if event == "installation" {
                if action == "deleted" {
                    installations.delete(&id);
                    return queued();
                }
                if action != "created" {
                    return ignored("installation action");
                }
                let account = installations.get(&id).get("account").or_null();
                installations.set(&id, obj! { "id": installation, "account": account, "repositories": listed(&payload.get("repositories_added")), "updated_at": at });
                return queued();
            }
            if action != "added" && action != "removed" {
                return ignored("installation_repositories action");
            }
            let entry = installations.or_set(&id, || obj! { "id": &installation, "account": V::Null, "repositories": arr![], "updated_at": &at });
            let name = |repo: &V| repo.get("full_name").text().to_lowercase();
            let gone: HashSet<String> = listed(&payload.get("repositories_removed")).list().iter().map(name).collect();
            let repositories = entry.get("repositories").filter(|repo| !gone.contains(&name(repo)));
            let mut known: HashSet<String> = repositories.list().iter().map(name).collect();
            for repo in listed(&payload.get("repositories_added")).list() {
                if known.insert(name(&repo)) {
                    repositories.push(repo);
                }
            }
            entry.set("repositories", repositories);
            entry.set("updated_at", at);
            return queued();
        }

        // push and pull_request belong to one linked repository
        let full_name = payload.get("repository").get("full_name");
        if !is_full_name(&full_name.text_or_empty()) {
            return ignored("no repository");
        }
        if s.plan_state() != "active" {
            return ignored("plan");
        }
        let repo = self.linked_repo(&installation, &full_name);
        if repo.falsy() {
            return ignored("repository not linked");
        }

        if event == "push" {
            let after = payload.get("after");
            if payload.get("ref") != format!("refs/heads/{}", repo.get("default_branch")) {
                return ignored("not the tracked branch");
            }
            if !is_sha(&after) || after.text().bytes().all(|b| b == b'0') {
                return ignored("no commit");
            }
            if after == repo.get("last_commit") {
                return ignored("already scanned");
            }
            s.start(&repo.get("id"), if repo.get("last_commit").truthy() { "incremental" } else { "full" }, &V::Undefined, &V::Undefined).await?;
            return queued();
        }

        // pull_request
        if !action.as_str().is_some_and(|action| PR_ACTIONS.contains(&action)) {
            return ignored("pull request action");
        }
        let pr = payload.get("pull_request");
        if !pr.is_object() {
            return ignored("no pull request");
        }
        if pr.get("draft").truthy() {
            return ignored("draft");
        }
        if repo.dig("pr_check.enabled").falsy() {
            return ignored("pull request checks are off");
        }
        // A fork can carry code written to leak secrets, so only branches of the repository itself are checked.
        let (head, base) = (pr.get("head"), pr.get("base"));
        if head.get("repo_full_name").falsy() || !same(&head.get("repo_full_name"), &full_name) {
            return ignored("fork");
        }
        if !pr.get("number").is_integer() || pr.get("number").num() < 1.0 || !is_sha(&head.get("sha")) || !base.get("ref").is_str() || !base.get("sha").is_nullish() && !is_sha(&base.get("sha")) {
            return ignored("incomplete pull request");
        }
        s.start_pr(&repo, &obj! {
            "number": pr.get("number"), "title": clean(&pr.get("title"), 200), "head_sha": head.get("sha"), "head_ref": clean(&head.get("ref"), 200),
            "base_ref": clean(&base.get("ref"), 200), "base_sha": base.get("sha").or(V::Null)
        })?;
        queued()
    }

    /// The list for the console and the apps. cState Cloud knows best, so a reply from Cloud replaces the stored list.
    pub async fn repositories(&self, refresh: bool) -> Result<V> {
        let (s, state) = (self.s(), self.state());
        let (mut source, mut warning) = ("stored", None);
        if s.github.configured() && refresh {
            let synced = async {
                let (list, at) = (s.github.repositories().await?, now_iso());
                state.set("installations", V::from_entries(list.list().iter().map(|item| (item.get("id").text(), obj! { ..item, "updated_at": &at }))));
                state.set("synced_at", at);
                self.store.save()
            };
            match synced.await {
                Ok(()) => source = "cloud",
                Err(error) => warning = Some(error.message),
            }
        }
        let place = |id: &V, name: &V| format!("{id}|{}", name.text().to_lowercase());
        let linked = V::from_entries(self.store.main.get("repos").values().into_iter().filter(|repo| repo.get("github").truthy()).map(|repo| (place(&repo.dig("github.installation_id"), &repo.dig("github.full_name")), repo.get("id"))));
        let installations = state.get("installations").values().into_iter().map(|item| {
            let repositories = item.get("repositories").map(|repo| obj! { ..repo, "linked": linked.get(&place(&item.get("id"), &repo.get("full_name"))).or_null() });
            obj! { "id": item.get("id"), "account": item.get("account").or_null(), "repositories": repositories }
        });
        Ok(obj! {
            "configured": s.github.configured(), "source": source, "synced_at": state.get("synced_at"), ..warning.filter(|text| !text.is_empty()).map(|text| obj! { "warning": text }),
            "installations": installations.collect::<V>()
        })
    }
}
