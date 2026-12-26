//! What the checks see becomes public only as the owner wants it: at once with the words "not confirmed", or after a yes.
//! A person answers with the same approval requests that agents use, so the question also reaches the phone.
use crate::{
    api::{asks::Asks, records::{RecordService, Write}, runtime::MonitorRuntime, store::StateStore},
    monitors::probe::with_incidents,
    prelude::*,
};

const ME: &str = "cstate-posts";

pub struct Confirm {
    running: Flag,
    last: Cell<f64>,
    store: Rc<StateStore>,
    asks: Rc<Asks>,
    records: Rc<RecordService>,
    runtime: Rc<MonitorRuntime>,
}
impl Confirm {
    pub fn new(store: Rc<StateStore>, asks: Rc<Asks>, records: Rc<RecordService>, runtime: Rc<MonitorRuntime>) -> Rc<Confirm> {
        store.data().or_set("postAsks", V::obj);
        store.data().or_set("postAnswers", V::obj);
        Rc::new(Confirm { running: Flag::default(), last: Cell::new(0.0), store, asks, records, runtime })
    }
    /// Everything that waits for a person now, by its key.
    async fn questions(&self) -> Result<V> {
        let made = V::obj();
        let add = |key: String, title: String, detail: String| made.set(key, obj! { "title": text::cut(&title, 200), "detail": detail });
        let public = |name: &str, detail: &str| (format!("Is {name} really broken?"), format!("The status page says that our checks see a problem, and that nobody has confirmed it.\n\n{detail}\n\nApprove: the page says that you confirmed it. Deny: it becomes a false alarm, and does not count."));
        let hidden = |name: &str, detail: &str| (format!("Tell people that {name} is broken?"), format!("Our checks see a problem. The status page does not show it yet.\n\n{detail}\n\nApprove: the page shows an incident. Deny: it stays private until the checks pass again."));
        let local = with_incidents(async |manager| Ok(manager.questions())).await?;
        for (key, one) in local.entries() {
            let (name, detail) = (one.get("name").text(), one.get("detail").text());
            let (title, detail) = if one.get("waiting").truthy() { hidden(&name, &detail) } else { public(&name, &detail) };
            add(format!("local:{key}"), title, detail);
        }
        for record in self.records.list().list() {
            if record.get("recordType") != "incident" || record.get("state") != "active" {
                continue;
            }
            let (id, title) = (record.get("id").text(), record.get("title").text());
            if record.get("unconfirmed").truthy() {
                let (title, detail) = public(&record.get("affected").or_else(V::arr).join(", "), &title);
                add(format!("record:{id}"), title, detail);
            }
            let next = record.get("nextUpdate");
            if next.truthy() && date::parse(&next.text()) <= js::now() {
                add(format!("late:{id}:{next}"), format!("An update is late: {title}"), "The status page promised news by now. Write the news in the note and approve. The page then shows it. Deny: do nothing.".into());
            }
        }
        for (id, state) in self.store.get("workerState").get("monitors").or_else(V::obj).entries() {
            if state.get("waiting").truthy() && self.store.get("postAnswers").get(&id).falsy() {
                let monitor = self.runtime.monitors().find(|m| m.get("id") == id.as_ref());
                let (title, detail) = hidden(&monitor.dig("site.name").or(id.as_ref()).text(), &state.get("placesText").or("").text());
                add(format!("worker:{id}"), title, detail);
            }
        }
        Ok(made)
    }
    async fn remember(&self, key: &str, value: V) -> Result<()> {
        self.store
            .exclusive(async {
                let map = self.store.get("postAsks");
                if value.is_undefined() { drop(map.delete(key)) } else { map.set(key, value) }
                self.store.save()
            })
            .await
    }
    pub async fn tick(&self) -> Result<()> {
        if self.running.get() || js::now() - self.last.get() < 2000.0 {
            return Ok(());
        }
        let _running = self.running.hold();
        self.last.set(js::now());
        let questions = self.questions().await?;
        for (key, question) in questions.entries() {
            let known = self.store.get("postAsks").get(&key);
            if known.falsy() {
                let input = obj! { "title": question.get("title"), "detail": question.get("detail"), "agent": "Status page", "kind": "approval", "expiresIn": 86400 };
                let ask = self.asks.create(&input, &obj! { "id": ME, "scopes": arr!["agent"] }).await?;
                self.remember(&key, ask.get("id")).await?;
                continue;
            }
            let ask = self.asks.data().find(|ask| ask.get("id") == known);
            if ask.get("state") == "approved" || ask.get("state") == "denied" {
                // A failure here leaves the answer as it is, so the next look tries again.
                self.act(&key, ask.get("state") == "approved", &ask).await?;
                self.remember(&key, v("done")).await?;
            } else if known != "done" && (ask.falsy() || matches!(ask.get("state").s(), "expired" | "withdrawn")) {
                // Nobody answered in time, and the question is still open. The next look asks again.
                self.remember(&key, V::Undefined).await?;
            }
        }
        for (key, id) in self.store.get("postAsks").entries() {
            if !questions.has(&key) {
                self.asks.withdraw(&arr![id]).await?;
                self.remember(&key, V::Undefined).await?;
            }
        }
        Ok(())
    }
    async fn act(&self, key: &str, yes: bool, ask: &V) -> Result<()> {
        let (kind, id) = key.split_once(':').unwrap_or((key, ""));
        let now = now_iso();
        match kind {
            "local" => with_incidents(async |manager| manager.decide(id, yes).await).await,
            "worker" => {
                self.store
                    .exclusive(async {
                        self.store.get("postAnswers").set(id, if yes { "yes" } else { "no" });
                        // A new check at once. The page gets the post when that check fails too.
                        let state = self.store.get("workerState").get("monitors").get(id);
                        if yes && state.is_obj() {
                            state.set("soon", true);
                        }
                        self.store.save()
                    })
                    .await
            }
            "record" => {
                let change = if yes { obj! { "unconfirmed": false, "confirmedAt": now } } else { obj! { "unconfirmed": false, "falseAlarm": true, "state": "completed" } };
                self.write(id, change, ask).await
            }
            _ => {
                let id = id.split(':').next().unwrap_or("");
                let note = ask.get("note").or("").text();
                if !yes || text::trim(&note).is_empty() {
                    return Ok(());
                }
                let body = self.records.get(&v(id))?.get("body").text();
                self.write(id, obj! { "nextUpdate": V::Null, "body": format!("{}\n\n{{{{< track \"{now}\" >}}}}\n\n{body}", text::trim(&note)) }, ask).await
            }
        }
    }
    async fn write(&self, id: &str, change: V, ask: &V) -> Result<()> {
        let record = self.records.get(&v(id))?;
        let options = Write { id: v(id), expected_revision: record.get("revision"), request_key: v(format!("ask:{}", ask.get("id").text())), fingerprint: ask.get("id"), ..Write::default() };
        self.records.write(&change, options).await.map(drop)
    }
}
