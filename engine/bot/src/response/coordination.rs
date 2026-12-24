use super::{oncall::{OnCall, growing, stamp}, schedule::{read, when}};
use crate::{
    api::{access::service_access, records::RecordService, store::StateStore},
    prelude::*,
};

pub struct Coordination {
    store: Rc<StateStore>,
    oncall: Rc<OnCall>,
}
impl Coordination {
    pub fn new(store: Rc<StateStore>, _records: Rc<RecordService>, oncall: Rc<OnCall>) -> Rc<Coordination> {
        store.data().or_set("responses", V::obj);
        Rc::new(Coordination { store, oncall })
    }
    /// The incident or the page.
    fn context(&self, id: &V) -> Result<V> {
        let value = self.store.get("records").by(id).or_else(|| self.oncall.data().get("pages").by(id));
        need!(value.truthy(), "Incident/page not found.", 404);
        Ok(value)
    }
    pub fn get(&self, id: &V) -> Result<V> {
        self.context(id)?;
        Ok(self.store.get("responses").by(id).or_else(|| obj! { "id": id, "lead": V::Null, "responders": arr![], "tasks": arr![], "timeline": arr![] }))
    }
    pub fn list(&self) -> V {
        self.store.get("responses").values().into()
    }
    pub async fn update(&self, id: &V, input: &V, principal: &V) -> Result<V> {
        let principal = if principal.is_undefined() { v("operator") } else { principal.clone() };
        service_access(&principal, "respond")?;
        self.context(id)?;
        need!(input.is_object(), "Supply response changes.");
        self.store
            .exclusive(async {
                let (before, next) = (self.store.get("responses"), self.get(id)?.deep());
                let member = |value: &V| -> Result<()> {
                    need!(self.oncall.data().get("members").by(value).truthy(), "Choose an existing responder.");
                    Ok(())
                };
                let (lead, responders, task, note) = (input.get("lead"), input.get("responders"), input.get("task"), input.get("note"));
                if !lead.is_undefined() {
                    if lead.truthy() {
                        member(&lead)?;
                    }
                    next.set("lead", lead.or(V::Null));
                }
                if responders.truthy() {
                    need!(responders.is_arr() && responders.len() <= 100, "Invalid responders.");
                    responders.list().iter().try_for_each(member)?;
                    next.set("responders", responders.unique());
                }
                if task.truthy() {
                    let (title, assignee, due, status, tasks) = (task.get("title"), task.get("assignee"), task.get("due"), task.get("status"), next.get("tasks"));
                    need!(title.is_str() && !text::trim(title.s()).is_empty() && title.len() <= 500, "Action item needs a title (up to 500 characters).");
                    if assignee.truthy() {
                        member(&assignee)?;
                    }
                    need!(due.falsy() || when(&due).is_finite(), "Invalid action item due date.");
                    need!(status.falsy() || ["open", "done", "cancelled"].contains(&status.s()), "Invalid action item status.");
                    let old = tasks.find(|t| t.get("id") == task.get("id"));
                    need!(task.get("id").falsy() || old.truthy(), "Action item not found.", 404);
                    need!(old.truthy() || tasks.len() < 200, "Response action item limit reached.");
                    let value = obj! { "id": old.get("id").or_else(|| v(crypto::uuid())), "title": title, "assignee": assignee.or(V::Null), "due": due.or(V::Null), "status": status.or("open") };
                    if old.truthy() { old.assign(&value) } else { growing(tasks, "tasks")?.push(value) }
                }
                need!(note.is_undefined() || note.is_str() && note.len() <= 4000, "Response note is too long.");
                need!(next.get("timeline").len() < 2000, "Response timeline limit reached.");
                growing(next.get("timeline"), "timeline")?.push(obj! {
                    "id": crypto::uuid(), "at": now_iso(), "principal": if principal.is_str() { principal.clone() } else { read(&principal, "id")? },
                    "type": if task.truthy() { "action-item" } else if note.truthy() { "note" } else { "assignment" }, "text": note.or(task.get("title")).or("Responders updated")
                });
                self.store.set("responses", obj! { ..&before, [id.text()]: &next });
                if let Err(error) = self.store.save() {
                    self.store.set("responses", before);
                    return Err(error);
                }
                Ok(next)
            })
            .await
    }
    pub fn postmortem(&self, id: &V) -> Result<V> {
        let incident = self.context(id)?;
        need!(incident.get("state") == "completed" || incident.get("status") == "resolved", "Resolve the incident/page before preparing its postmortem.", 409);
        let time = |value: V| stamp(date::time_of(&value));
        let opened = if incident.get("date").truthy() { incident.get("date").text() } else { time(incident.get("createdAt"))? };
        let mut timeline = format!("- {opened}: Opened");
        if incident.get("resolvedAt").truthy() {
            timeline += &format!("\n- {}: Resolved", time(incident.get("resolvedAt"))?);
        }
        // Matches the cstate-cli postmortem section contract. Private notes/tasks are deliberately omitted from this public draft.
        let summary = incident.get("summary").or("").text();
        let markdown = format!("## Summary\n\n{summary}\n\n## Timeline\n\n{timeline}\n\n## Root Cause\n\n## Resolution\n\n## Corrective and Preventative Measures\n");
        Ok(obj! { "incidentId": id, "title": format!("Postmortem: {}", incident.get("title").text()), "markdown": markdown })
    }
}
