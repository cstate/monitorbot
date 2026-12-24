use std::{collections::HashSet, rc::Weak};

use futures_util::future::{Shared, join_all, try_join_all};

use super::{
    calendar::calendar,
    delivery::Deliver,
    schedule::{read, route_matches, shifts, validate_schedule, when, who},
};
use crate::{
    api::{access::{allowed, service_access}, store::StateStore},
    monitoring::env_names::assert_env_names,
    prelude::*,
};

const MINUTE: f64 = 60000.0;
const DAY: f64 = 24.0 * 60.0 * MINUTE;
// How long the history of notifications that need no more work stays.
const KEEP_NOTIFICATIONS: usize = 500;
const KEEP_SENT: f64 = 30.0 * DAY;
const KEEP_PAGES: f64 = 90.0 * DAY;

/// A notification that needs no more work.
fn closed(notification: &V) -> bool {
    ["delivered", "dry-run", "cancelled"].contains(&notification.get("status").s())
}
fn is_slug(id: &V) -> bool {
    re!(r"^[a-z0-9][a-z0-9-]{0,79}$").test(id.or("").text())
}
fn timestamp(value: &V, name: &str) -> Result<f64> {
    let parsed = when(value);
    need!(parsed.is_finite(), format!("Invalid {name}."));
    Ok(parsed)
}
/// The items of something that the code walks through. Anything but a list or a text is a TypeError, as on Node.
fn each(value: &V, name: &str) -> Result<Vec<V>> {
    match value {
        V::Str(text) => Ok(text.chars().map(|c| v(c.to_string())).collect()),
        V::Arr(_) => Ok(value.list()),
        _ => Err(Error::named("TypeError", format!("{name} is not iterable"))),
    }
}
/// `values.every(fits)` where the values must be a list.
fn every(value: &V, name: &str, fits: impl FnMut(&V) -> bool) -> Result<bool> {
    if value.is_arr() { Ok(value.every(fits)) } else { Err(Error::named("TypeError", format!("{name}.every is not a function"))) }
}
/// A list of the state file that takes a new item. A damaged file is an error, as on Node.
pub(super) fn growing(value: V, name: &str) -> Result<V> {
    if value.is_arr() { Ok(value) } else { Err(Error::named("TypeError", format!("{name} is not a list"))) }
}
/// `new Date(at).toISOString()`
pub(super) fn stamp(at: f64) -> Result<String> {
    if at.is_finite() && at.abs() <= 8.64e15 { Ok(iso(at)) } else { Err(Error::named("RangeError", "Invalid time value")) }
}
fn minutes(value: &V, factor: f64) -> f64 {
    value.num() * factor * MINUTE
}

type Sending = Shared<LocalBoxFuture<'static, Result<()>>>;

pub struct OnCall {
    pub stopping: Flag,
    store: Rc<StateStore>,
    deliver: Deliver,
    dry_run: bool,
    notify: Option<Notify>,
    check_env: V,
    ticking: Flag,
    /// The running sends, one for each channel.
    sending: RefCell<Vec<(Rc<str>, Sending)>>,
    saved_tick: Cell<f64>,
    pruned_at: Cell<f64>,
    me: Weak<OnCall>,
}
impl OnCall {
    pub fn new(store: Rc<StateStore>, dry_run: bool, deliver: Deliver, notify: Option<Notify>, check_env: V) -> Rc<OnCall> {
        store.data().or_set("oncall", || obj! { "members": obj! {}, "schedules": obj! {}, "routes": arr![], "pages": obj! {}, "covers": obj! {}, "notifications": arr![], "sent": obj! {}, "lastTick": V::Null });
        let made = Rc::new_cyclic(|me| OnCall {
            stopping: Flag::default(),
            store,
            deliver,
            dry_run,
            notify,
            check_env: if check_env.is_undefined() { V::arr() } else { check_env },
            ticking: Flag::default(),
            sending: RefCell::default(),
            saved_tick: Cell::new(0.0),
            pruned_at: Cell::new(0.0),
            me: me.clone(),
        });
        if !dry_run {
            made.close_dry_run_pages();
        }
        made
    }
    /// A page opened in dry run told nobody. Left open after go-live, it would block the real page.
    fn close_dry_run_pages(&self) {
        let mut count = 0;
        for page in self.all("pages") {
            if page.get("status") == "resolved" {
                continue;
            }
            let sent = self.data().get("notifications").filter(|n| n.get("pageId") == page.get("id"));
            let any = |status: &str| sent.some(|n| n.get("status") == status);
            // Pages stored before the dryRun field are known by their dry-run notifications.
            if page.get("dryRun").falsy() && !(any("dry-run") && !any("delivered")) {
                continue;
            }
            page.assign(&obj! { "status": "resolved", "resolvedAt": js::now(), "dryRun": true });
            for n in sent.list() {
                if n.get("status") == "queued" || n.get("status") == "failed" {
                    n.set("status", "cancelled");
                }
            }
            count += 1;
        }
        if count > 0 {
            log_info!("Closed on-call pages opened in dry run: {count}. A check that still fails pages again.");
        }
    }
    pub fn data(&self) -> V {
        self.store.get("oncall")
    }
    /// `Object.values(data[key])`
    fn all(&self, key: &str) -> Vec<V> {
        self.data().get(key).values()
    }
    /// `data[key][id]`
    fn one(&self, key: &str, id: &V) -> V {
        self.data().get(key).by(id)
    }
    /// `data[key]` that takes a new entry. A state file without it is an error, as on Node.
    fn table(&self, key: &str) -> Result<V> {
        let table = self.data().get(key);
        if table.is_obj() { Ok(table) } else { Err(Error::named("TypeError", format!("Cannot set properties of {}", table.type_of()))) }
    }
    /// What a member set about notifications.
    fn wishes(&self, id: &V) -> Result<V> {
        read(&self.one("members", id), "preferences")
    }
    pub fn running(&self) -> bool {
        self.ticking.get() || !self.sending.borrow().is_empty()
    }
    /// idle: a tick that changed nothing but its own time is written once a minute only.
    async fn save_after<T>(&self, idle: bool, action: impl FnOnce() -> Result<T>) -> Result<T> {
        self.store
            .exclusive(async {
                let previous = self.data().deep();
                let work = || {
                    growing(self.data().get("notifications"), "notifications")?;
                    self.table("sent")?;
                    let result = action()?;
                    let same = |data: &V| data.with(&obj! { "lastTick": 0 });
                    if idle && js::now() - self.saved_tick.get() < MINUTE && same(&previous).deep_eq(&same(&self.data())) {
                        return Ok(result);
                    }
                    self.store.save()?;
                    if idle {
                        self.saved_tick.set(js::now());
                    }
                    Ok(result)
                };
                let done = work();
                if done.is_err() {
                    self.store.set("oncall", previous);
                }
                done
            })
            .await
    }
    async fn change<T>(&self, action: impl FnOnce() -> Result<T>) -> Result<T> {
        self.save_after(false, action).await
    }
    pub fn list(&self) -> Result<V> {
        let (data, now) = (self.data(), js::now());
        let notifications = data.get("notifications").map(|n| obj! { ..n, "lastError": if n.get("lastError").truthy() { v("Delivery failed; verify the configured channel.") } else { V::Undefined } });
        let current: Result<Vec<V>> = self.all("schedules").iter().map(|s| Ok(obj! { "scheduleId": s.get("id"), "member": who(s, now)?, "shifts": shifts(s, now, now + 7.0 * DAY)? })).collect();
        Ok(obj! { ..data, "notifications": notifications, "current": current? })
    }
    pub async fn member(&self, input: &V, principal: &V) -> Result<V> {
        service_access(principal, "control")?;
        self.change(|| {
            let (push, wishes) = (input.get("push"), input.get("preferences"));
            need!(is_slug(&input.get("id")) && input.get("name").truthy(), "Member needs an id and name.");
            need!(input.get("email").is_str() && re!(r"^[^\s@]+@[^\s@]+\.[^\s@]+$").test(input.get("email").s()), "Member needs an email address.");
            need!(push.get("channel") == "ntfy" && push.get("url").truthy(), "Configure an ntfy push topic for on-call members.");
            let in_use = V::from(self.all("members")).map(|m| arr![m.get("push"), m.dig("push.url")]);
            assert_env_names(&push, &push.get("url"), principal, &in_use, &self.check_env)?;
            let values = wishes.get("reminders").or_else(V::arr);
            need!(values.is_arr() && values.every(|n| n.is_finite() && (0.0..=10080.0).contains(&n.num())), "Reminders are minutes before the shift.");
            let long = wishes.get("longRunning");
            need!(long.falsy() || every(&long, "input.preferences.longRunning", |n| n.is_finite() && n.num() > 0.0)?, "Long-running thresholds are positive minutes.");
            let member = obj! { ..input, "preferences": obj! { "shifts": true, "changes": true, "reminders": arr![], "longRunning": arr![30, 60], ..wishes, "reminders": values, "longRunning": long.or_else(|| arr![30, 60]) } };
            self.table("members")?.set(input.get("id").text(), member.clone());
            Ok(member)
        })
        .await
    }
    fn rotation_changed(&self, schedule: &V, members: &V) {
        for member in members.list() {
            self.enqueue(&member, "rotation.changed", &format!("Rotation changed: {}", schedule.get("name").text()), &format!("rotation:{}:{}", schedule.get("id").text(), crypto::uuid()), V::Undefined);
        }
    }
    pub async fn schedule(&self, input: &V, principal: &V) -> Result<V> {
        service_access(principal, "control")?;
        self.change(|| {
            let known = |id: &V| self.one("members", id).truthy();
            need!(is_slug(&input.get("id")) && input.get("name").truthy(), "Schedule needs an id and name.");
            need!(input.get("members").is_arr() && !input.get("members").is_empty() && input.get("members").every(known), "Choose existing members.");
            let input = validate_schedule(input)?;
            let start = timestamp(&input.get("start"), "start")?;
            need!(input.get("end").falsy() || timestamp(&input.get("end"), "end")? > start, "Schedule end must follow its start.");

            let schedule = obj! { ..&input, "overrides": input.get("overrides").or_else(V::arr) };
            for change in each(&schedule.get("overrides"), "schedule.overrides")? {
                need!(read(&change, "memberId")?.falsy() || known(&change.get("memberId")), "Unknown cover member.");
                need!(timestamp(&change.get("end"), "override end")? > timestamp(&change.get("start"), "override start")?, "Invalid override window.");
            }
            for step in each(&input.get("escalations").or_else(V::arr), "(input.escalations || [])")? {
                need!(read(&step, "afterMinutes")?.is_finite() && step.get("afterMinutes").num() > 0.0, "Escalation delay must be positive minutes.");
                need!(step.dig("members.length").truthy() && every(&step.get("members"), "step.members", known)?, "Escalations need existing members.");
            }
            let previous = self.one("schedules", &input.get("id"));
            self.table("schedules")?.set(input.get("id").text(), schedule.clone());
            if previous.truthy() {
                self.rotation_changed(&schedule, &previous.get("members").concat(&schedule.get("members")).unique());
            }
            Ok(schedule)
        })
        .await
    }
    /// A person leaves on-call. Every schedule and escalation forgets them; a schedule with nobody left blocks the removal.
    pub async fn remove_member(&self, id: &V, principal: &V) -> Result<V> {
        service_access(principal, "control")?;
        self.change(|| {
            need!(self.data().get("members").has(&id.text()), "Member not found.", 404);
            let empty: Vec<V> = self.all("schedules").into_iter().filter(|s| s.get("members").includes(id) && s.get("members").len() == 1).collect();
            let names = V::from(empty).map(|s| s.get("name"));
            need!(names.is_empty(), format!("{} would have nobody on call. Add another person to it, or delete the schedule first.", names.join(", ")), 409, "schedule_empty");
            let mut changed = Vec::new();
            let others = |list: V| list.filter(|m| m != id);
            for schedule in self.all("schedules") {
                let (steps, covers) = (schedule.get("escalations"), schedule.get("overrides"));
                if !(schedule.get("members").includes(id) || steps.some(|s| s.get("members").includes(id)) || covers.some(|o| o.get("memberId") == *id)) {
                    continue;
                }
                schedule.set("members", others(schedule.get("members")));
                if steps.truthy() {
                    schedule.set("escalations", steps.map(|s| obj! { ..s, "members": others(s.get("members")) }).filter(|s| !s.get("members").is_empty()));
                }
                schedule.set("overrides", covers.or_else(V::arr).filter(|o| o.get("memberId") != *id));
                changed.push(schedule);
            }
            for cover in self.all("covers") {
                if cover.get("state") == "requested" && (cover.get("memberId") == *id || cover.get("requestedBy") == *id) {
                    cover.set("state", "withdrawn");
                }
            }
            // Open pages keep their history but stop sending to the person who left.
            for page in self.all("pages") {
                if page.get("status") != "resolved" {
                    page.set("recipients", others(page.get("recipients")));
                }
            }
            for n in self.data().get("notifications").list() {
                if n.get("memberId") == *id && !closed(&n) {
                    n.set("status", "cancelled");
                }
            }
            self.data().get("members").delete(&id.text());
            for schedule in &changed {
                self.rotation_changed(schedule, &schedule.get("members"));
            }
            Ok(obj! { "removed": true, "id": id, "schedules": V::from(changed).map(|s| s.get("id")) })
        })
        .await
    }
    /// A schedule goes away with its routes and open cover requests. An open page still needs it.
    pub async fn remove_schedule(&self, id: &V, principal: &V) -> Result<V> {
        service_access(principal, "control")?;
        self.change(|| {
            let (data, schedule) = (self.data(), self.one("schedules", id));
            need!(schedule.truthy(), "Schedule not found.", 404);
            need!(!self.all("pages").iter().any(|p| p.get("scheduleId") == *id && p.get("status") != "resolved"), "An open page uses this schedule. Resolve the page first.", 409, "schedule_in_use");
            data.get("schedules").delete(&id.text());
            data.set("routes", data.get("routes").filter(|r| r.get("scheduleId") != *id));
            for (cover_id, cover) in data.get("covers").entries() {
                if cover.get("scheduleId") == *id {
                    data.get("covers").delete(&cover_id);
                }
            }
            for member in schedule.get("members").list() {
                self.enqueue(&member, "rotation.changed", &format!("Schedule deleted: {}", schedule.get("name").text()), &format!("rotation:{}:{}", id.text(), crypto::uuid()), V::Undefined);
            }
            Ok(obj! { "removed": true, "id": id })
        })
        .await
    }
    pub async fn routes(&self, routes: &V, principal: &V) -> Result<V> {
        service_access(principal, "control")?;
        self.change(|| {
            need!(routes.is_arr(), "Routes need an existing schedule.");
            for r in routes.list() {
                need!(self.one("schedules", &read(&r, "scheduleId")?).truthy(), "Routes need an existing schedule.");
            }
            for r in routes.list() {
                let good = |key: &str, fits: &dyn Fn(&V) -> bool| r.get(key).falsy() || r.get(key).is_arr() && r.get(key).every(fits);
                need!(good("severities", &|s| ["none", "notice", "disrupted", "down"].contains(&s.s())), "Invalid route severities.");
                for key in ["monitors", "affected", "kinds"] {
                    need!(good(key, &|v| v.is_str() && v.len() <= 200), "Invalid route filters.");
                }
                validate_schedule(&obj! { "start": now_iso(), "rotationHours": 24, "timezone": r.get("timezone"), "restrictions": r.get("restrictions") })?;
            }
            self.data().set("routes", routes);
            Ok(routes.clone())
        })
        .await
    }
    /// Keys: `{memberId,scheduleId,from=this.now(),to=from+14*86400000}`
    pub fn calendar(&self, input: &V) -> Result<V> {
        let or = |key: &str, other: f64| if input.get(key).is_undefined() { other } else { input.get(key).as_num().unwrap_or(f64::NAN) };
        let from = or("from", js::now());
        let (to, member_id, schedule_id) = (or("to", from + 14.0 * DAY), input.get("memberId"), input.get("scheduleId"));
        need!(member_id.falsy() || self.one("members", &member_id).truthy(), "Member not found.", 404);
        need!(schedule_id.falsy() || self.one("schedules", &schedule_id).truthy(), "Schedule not found.", 404);
        let events = V::arr();
        for s in self.all("schedules").iter().filter(|s| schedule_id.falsy() || s.get("id") == schedule_id) {
            for shift in shifts(s, from, to)?.list() {
                let id = shift.get("memberId");
                if id.falsy() || member_id.truthy() && id != member_id {
                    continue;
                }
                let name = read(&self.one("members", &id), "name")?;
                events.push(obj! {
                    ..&shift, "id": format!("{}-{}-{}", s.get("id").text(), id.text(), shift.get("start").text()), "title": format!("{}: {}", s.get("name").text(), name.text()),
                    "description": s.get("timezone").or("UTC")
                });
            }
        }
        let ics = calendar(&events, &obj! { "name": "cState on-call", "now": js::now() });
        Ok(obj! { "events": events, "ics": ics })
    }
    fn enqueue(&self, member_id: &V, kind: &str, title: &str, key: &str, page_id: V) {
        let (data, member) = (self.data(), self.one("members", member_id));
        if member.falsy() {
            return;
        }
        let off = |wish: &str| member.get("preferences").get(wish) == false;
        if kind.starts_with("shift.") && off("shifts") && kind != "shift.reminder" {
            return;
        }
        if ["rotation.changed", "cover.requested", "cover.accepted", "cover.declined", "cover.withdrawn"].contains(&kind) && off("changes") {
            return;
        }
        let call = kind == "page.triggered" && member.dig("preferences.phoneCalls").truthy() && member.get("phone").truthy();
        for channel in ["email", "push", "phone"].into_iter().take(if call { 3 } else { 2 }) {
            let id = format!("{key}:{}:{channel}", member_id.text());
            if data.get("sent").get(&id).truthy() || data.get("notifications").some(|n| n.get("id") == id) {
                continue;
            }
            data.get("notifications").push(obj! {
                "id": id, "memberId": member_id, "channel": channel, "type": kind, "title": title, "pageId": &page_id, "createdAt": js::now(), "attempts": 0, "nextAt": js::now(), "status": "queued"
            });
        }
    }
    pub async fn cover(&self, input: &V, principal: &V) -> Result<V> {
        service_access(principal, "respond")?;
        self.change(|| {
            let schedule = self.one("schedules", &input.get("scheduleId"));
            need!(schedule.truthy(), "Schedule not found.", 404);
            if is_member(principal) {
                need!(principal.get("memberId") == input.get("requestedBy"), "Request cover as yourself.", 403);
            }
            need!(self.one("members", &input.get("requestedBy")).truthy() && self.one("members", &input.get("memberId")).truthy(), "Choose existing members.");
            need!(timestamp(&input.get("end"), "end")? > timestamp(&input.get("start"), "start")?, "Cover end must follow start.");
            let id = crypto::uuid();
            let cover = obj! { ..input, "id": &id, "state": "requested" };
            self.table("covers")?.set(&id, cover.clone());
            self.enqueue(&cover.get("memberId"), "cover.requested", &format!("Cover requested: {}", schedule.get("name").text()), &format!("cover:{id}:requested"), V::Undefined);
            Ok(cover)
        })
        .await
    }
    pub async fn accept_cover(&self, id: &V, principal: &V) -> Result<V> {
        service_access(principal, "respond")?;
        self.change(|| {
            let cover = self.one("covers", id);
            need!(cover.truthy(), "Cover request not found.", 404);
            if is_member(principal) {
                need!(principal.get("memberId") == cover.get("memberId"), "Only the requested member can accept this cover.", 403);
            }
            if cover.get("state") == "accepted" {
                return Ok(cover);
            }
            need!(cover.get("state") == "requested", format!("This cover is already {}.", cover.get("state").text()), 409, "cover_closed");
            cover.set("state", "accepted");
            let schedule = self.one("schedules", &cover.get("scheduleId"));
            growing(read(&schedule, "overrides")?, "schedule.overrides")?.push(obj! { "memberId": cover.get("memberId"), "start": cover.get("start"), "end": cover.get("end") });
            for member in [cover.get("requestedBy"), cover.get("memberId")] {
                self.enqueue(&member, "cover.accepted", &format!("Cover confirmed: {}", schedule.get("name").text()), &format!("cover:{}:accepted", id.text()), V::Undefined);
            }
            Ok(cover)
        })
        .await
    }
    /// The asked member says no, or the requester takes the request back. Only a requested cover changes; control may act for either.
    async fn close_cover(&self, id: &V, declined: bool, principal: &V) -> Result<V> {
        service_access(principal, "respond")?;
        self.change(|| {
            let (cover, state) = (self.one("covers", id), if declined { "declined" } else { "withdrawn" });
            need!(cover.truthy(), "Cover request not found.", 404);
            let [own, other] = if declined { ["memberId", "requestedBy"] } else { ["requestedBy", "memberId"] }.map(|key| cover.get(key));
            if principal.is_object() && !allowed(principal, "control") {
                need!(principal.get("memberId") == own, if declined { "Only the asked member can decline this cover." } else { "Only the person who asked can withdraw this cover." }, 403);
            }
            if cover.get("state") == state {
                return Ok(cover);
            }
            need!(cover.get("state") == "requested", format!("This cover is already {}.", cover.get("state").text()), 409, "cover_closed");
            cover.set("state", state);
            cover.set(format!("{state}At"), now_iso());
            // The asked member no longer needs the request that may still wait in the queue.
            let request = format!("cover:{}:requested:", id.text());
            for n in self.data().get("notifications").list() {
                if !declined && n.get("id").s().starts_with(&request) && !closed(&n) {
                    n.set("status", "cancelled");
                }
            }
            let name = self.one("schedules", &cover.get("scheduleId")).get("name").or(cover.get("scheduleId")).text();
            self.enqueue(&other, &format!("cover.{state}"), &format!("Cover {state}: {name}"), &format!("cover:{}:{state}", id.text()), V::Undefined);
            Ok(cover)
        })
        .await
    }
    pub async fn decline_cover(&self, id: &V, principal: &V) -> Result<V> {
        self.close_cover(id, true, principal).await
    }
    pub async fn withdraw_cover(&self, id: &V, principal: &V) -> Result<V> {
        self.close_cover(id, false, principal).await
    }
    /// Cloud events are best-effort and never fail the page change that caused them.
    fn emit(&self, event: &str, page: &V, member_ids: &V) {
        if let Some(notify) = &self.notify {
            notify(event, page, member_ids);
        }
    }
    pub async fn page(&self, input: &V, principal: &V) -> Result<V> {
        service_access(principal, "respond")?;
        let (page, created) = self
            .change(|| {
                let id = input.get("id").or_else(|| v(crypto::uuid()));
                need!(is_slug(&id), "Invalid page id.");
                let known = self.one("pages", &id);
                if known.truthy() {
                    return Ok((known, false));
                }
                let schedule = self.one("schedules", &input.get("scheduleId"));
                need!(schedule.truthy(), "Schedule not found.", 404);
                need!(input.get("title").is_str() && !text::trim(input.get("title").s()).is_empty(), "Page needs a title.");
                let given = |key: &str| input.get(key).truthy().then(|| obj! { [key]: input.get(key) });
                let page = obj! {
                    "id": &id, "title": input.get("title"), "scheduleId": schedule.get("id"), "monitorId": input.get("monitorId").or(V::Null), "status": "triggered", "createdAt": js::now(),
                    "escalated": arr![], "recipients": arr![],
                    ..self.dry_run.then(|| obj! { "dryRun": true }), ..given("detail"), ..given("agent")
                };
                self.table("pages")?.set(id.text(), page.clone());
                let member = who(&schedule, js::now())?;
                if member.truthy() {
                    page.get("recipients").push(&member);
                    self.enqueue(&member, "page.triggered", page.get("title").s(), &format!("page:{}:initial", id.text()), id);
                }
                Ok((page, true))
            })
            .await?;
        if created {
            self.emit("page.triggered", &page, &V::Undefined);
        }
        Ok(page)
    }
    /// A page without a monitor (an agent or a person asks for help) uses the same routes as a failed check.
    pub async fn page_on_call(&self, input: &V, principal: &V) -> Result<V> {
        service_access(principal, "agent")?;
        let (title, detail, agent) = (input.get("title"), input.get("detail"), input.get("agent"));
        let short = |value: &V, max: usize| value.is_undefined() || value.is_str() && value.len() <= max;
        need!(title.is_str() && !text::trim(title.s()).is_empty() && title.len() <= 200, "Page needs a title (up to 200 characters).");
        need!(short(&detail, 4000), "Page detail is too long.");
        need!(short(&agent, 100), "Agent name is too long.");
        let page = obj! { "monitorId": V::Null, "affected": arr![], "severity": "down", "kind": "agent" };
        let route = self.data().get("routes").find(|r| route_matches(r, &page, js::now()));
        need!(route.truthy(), "No paging route accepts this page. Add an on-call route without monitor filters.", 409);
        self.page(&obj! { "title": text::trim(title.s()), "detail": detail, "agent": agent, "scheduleId": route.get("scheduleId") }, &V::Undefined).await
    }
    pub async fn transition(&self, id: &V, action: &V, member_id: &V, principal: &V) -> Result<V> {
        service_access(principal, "respond")?;
        let (page, event) = self
            .change(|| {
                let (page, mut event) = (self.one("pages", id), None);
                need!(page.truthy(), "Page not found.", 404);
                need!(*action == "acknowledge" || *action == "resolve", "Unknown page action.");
                if *action == "acknowledge" {
                    if is_member(principal) {
                        need!(*member_id == principal.get("memberId"), "Acknowledge as your own member identity.", 403);
                    }
                    need!(self.one("members", member_id).truthy(), "Choose the acknowledging member.");
                    if page.get("status") != "resolved" {
                        event = (page.get("status") == "triggered").then_some("page.acknowledged");
                        page.assign(&obj! { "status": "acknowledged", "acknowledgedBy": member_id, "acknowledgedAt": js::now() });
                    }
                } else if page.get("status") != "resolved" {
                    page.assign(&obj! { "status": "resolved", "resolvedAt": js::now() });
                    event = Some("page.resolved");
                    for member in page.get("recipients").list() {
                        self.enqueue(&member, "page.resolved", &format!("Resolved: {}", page.get("title").text()), &format!("page:{}:resolved", page.get("id").text()), page.get("id"));
                    }
                }
                Ok((page, event))
            })
            .await?;
        if let Some(event) = event {
            self.emit(event, &page, &V::Undefined);
        }
        Ok(page)
    }
    pub async fn result(&self, monitor: &V, result: &V) -> Result<()> {
        let Some(ok) = result.get("ok").as_bool() else { return Ok(()) };
        let open: Vec<V> = self.all("pages").into_iter().filter(|p| p.get("monitorId") == monitor.get("id") && p.get("status") != "resolved").collect();
        if ok {
            for page in open {
                self.transition(&page.get("id"), &v("resolve"), &V::Undefined, &V::Undefined).await?;
            }
            return Ok(());
        }
        if !open.is_empty() {
            return Ok(());
        }
        for route in self.data().get("routes").list() {
            let (site, last) = (monitor.get("site"), result.get("publications").at(-1));
            let name = read(&site, "name")?;
            let page = obj! {
                "monitorId": monitor.get("id"), "affected": arr![&name], "severity": last.get("severity").or(site.get("severity")).or("disrupted"), "kind": last.get("kind").or(site.get("outputMode")).or("incident")
            };
            if route_matches(&route, &page, js::now()) {
                self.page(&obj! { "title": format!("{} check failed", name.text()), "scheduleId": route.get("scheduleId"), "monitorId": monitor.get("id") }, &V::Undefined).await?;
            }
        }
        Ok(())
    }
    pub async fn tick(&self) -> Result<()> {
        if self.ticking.get() {
            return Ok(());
        }
        {
            let _ticking = self.ticking.hold();
            let escalations = self.save_after(true, || self.look()).await?;
            for (page, members) in escalations {
                self.emit("page.triggered", &page, &members);
            }
        }
        // Outside the lock above, so a slow mail server never holds up the next look at pages and shifts.
        self.flush().await
    }
    /// Looks at every shift and every open page once. Answers the pages that escalated now, with the members of that step.
    fn look(&self) -> Result<Vec<(V, V)>> {
        let (data, now) = (self.data(), js::now());
        let previous = data.get("lastTick").nullish(now - 1000.0).num().max(now - 7.0 * DAY);
        let window = format!("{}:{}", v(previous).text(), v(now).text());
        for schedule in self.all("schedules") {
            if schedule.get("end").truthy() && when(&schedule.get("end")) <= now {
                continue;
            }
            let (id, name, members) = (schedule.get("id").text(), schedule.get("name").text(), each(&schedule.get("members"), "schedule.members")?);
            let (current, old) = (who(&schedule, now)?, who(&schedule, previous)?);
            if current != old {
                if old.truthy() {
                    self.enqueue(&old, "shift.ended", &format!("Shift ended: {name}"), &format!("shift:{id}:{window}:end"), V::Undefined);
                }
                if current.truthy() {
                    self.enqueue(&current, "shift.started", &format!("On call: {name}"), &format!("shift:{id}:{window}:start"), V::Undefined);
                }
            }
            let routed = data.get("routes").some(|r| r.get("scheduleId") == schedule.get("id"));
            let gap = shifts(&schedule, now, now + DAY)?.find(|s| s.get("memberId").falsy());
            if !routed || current.falsy() || gap.truthy() {
                let what = if !routed { "unrouted".into() } else if current.falsy() { "current".into() } else { gap.get("start").or("now").text() };
                let (title, day) = (if routed { format!("On-call gap: {name}") } else { format!("No paging route: {name}") }, stamp(now)?);
                for member in &members {
                    self.enqueue(member, "schedule.gap", &title, &format!("gap:{id}:{what}:{}", &day[..10]), V::Undefined);
                }
            }
            let mut longest: f64 = 0.0;
            for member in &members {
                let reminders = read(&self.wishes(member)?, "reminders")?.or_else(V::arr);
                for before in if reminders.is_arr() { reminders.list() } else { vec![reminders] } {
                    longest = if longest.is_nan() || before.num().is_nan() { f64::NAN } else { longest.max(before.num()) };
                }
            }
            for shift in shifts(&schedule, previous - 7.0 * DAY, now + (longest + 1.0) * MINUTE)?.list() {
                let member = shift.get("memberId");
                if member.falsy() {
                    continue;
                }
                for before in each(&read(&self.wishes(&member)?, "reminders")?.or_else(V::arr), "this.data.members[shift.memberId].preferences.reminders")? {
                    let at = when(&shift.get("start")) - minutes(&before, 1.0);
                    if at > previous && at <= now {
                        self.enqueue(&member, "shift.reminder", &format!("Shift in {} min: {name}", before.text()), &format!("reminder:{id}:{}:{}", shift.get("start").text(), before.text()), V::Undefined);
                    }
                }
            }
        }
        let mut escalations = Vec::new();
        for page in self.all("pages") {
            if page.get("status") == "resolved" {
                continue;
            }
            let (schedule, triggered) = (self.one("schedules", &page.get("scheduleId")), page.get("status") == "triggered");
            let (id, title, age) = (page.get("id"), page.get("title").text(), now - page.get("createdAt").num());
            let page_everyone = |members: &[V], title: String, key: String| members.iter().for_each(|member| self.enqueue(member, "page.triggered", &title, &format!("page:{}:{key}", id.text()), id.clone()));
            growing(page.get("recipients"), "page.recipients")?;
            if triggered {
                growing(page.get("escalated"), "page.escalated")?;
                let steps = read(&schedule, "escalations")?.or_else(V::arr);
                for (i, step) in each(&steps, "schedule.escalations")?.iter().enumerate() {
                    if age >= minutes(&step.get("afterMinutes"), 1.0) && !page.get("escalated").includes(i) {
                        let members = each(&step.get("members"), "step.members")?;
                        for member in &members {
                            if !page.get("recipients").includes(member) {
                                page.get("recipients").push(member);
                            }
                        }
                        page_everyone(&members, format!("Escalated: {title}"), format!("escalate:{i}"));
                        page.get("escalated").push(i);
                        escalations.push((page.clone(), step.get("members")));
                    }
                }
                let repeat = schedule.get("repeat");
                if repeat.truthy() {
                    let repeated = page.or_set("repeated", V::arr);
                    let last = steps.list().iter().map(|step| step.get("afterMinutes").num()).fold(0.0, f64::max);
                    let mut i = 1.0;
                    while i <= repeat.get("count").num() {
                        if age >= (last + i * repeat.get("everyMinutes").num()) * MINUTE && !repeated.includes(i) {
                            page_everyone(&page.get("recipients").list(), format!("Repeat {i}: {title}"), format!("repeat:{i}"));
                            repeated.push(i);
                        }
                        i += 1.0;
                    }
                }
            }
            for member in page.get("recipients").list() {
                for after in each(&read(&self.wishes(&member)?, "longRunning")?.or_else(V::arr), "this.data.members[id].preferences.longRunning")? {
                    if age >= minutes(&after, 1.0) {
                        self.enqueue(&member, "page.long-running", &format!("Active {} min: {title}", after.text()), &format!("page:{}:long:{}", id.text(), after.text()), id.clone());
                    }
                }
            }
        }
        data.set("lastTick", now);
        if now - self.pruned_at.get() >= 60.0 * MINUTE {
            self.pruned_at.set(now);
            self.prune(now);
        }
        Ok(escalations)
    }
    /// History that nobody needs any more leaves, so the state stays small. A sent mark outlives its notification.
    fn prune(&self, now: f64) {
        let data = self.data();
        let (notifications, sent, pages) = (data.get("notifications"), data.get("sent"), data.get("pages"));
        let done = notifications.filter(closed).list();
        let old: HashSet<String> = done[..done.len().saturating_sub(KEEP_NOTIFICATIONS)].iter().map(|n| n.get("id").text()).collect();
        for n in done.iter().filter(|n| old.contains(n.get("id").s())) {
            sent.or_set(n.get("id").s(), || v(now));
        }
        if !old.is_empty() {
            data.set("notifications", notifications.filter(|n| !old.contains(n.get("id").s())));
        }
        for (id, page) in pages.entries() {
            if page.get("status") == "resolved" && now - page.get("resolvedAt").num() > KEEP_PAGES {
                pages.delete(&id);
            }
        }
        let open: Vec<String> = pages.values().iter().filter(|page| page.get("status") != "resolved").map(|page| format!("page:{}:", page.get("id").text())).collect();
        for (id, at) in sent.entries() {
            if now - at.num() > KEEP_SENT && !open.iter().any(|prefix| id.starts_with(prefix)) {
                sent.delete(&id);
            }
        }
    }
    /// Each channel sends on its own, so a dead mail server never holds back a push or a call.
    async fn flush(&self) -> Result<()> {
        for channel in self.data().get("notifications").filter(|n| !closed(n)).map(|n| n.get("channel")).unique().list() {
            let channel: Rc<str> = Rc::from(channel.s());
            let Some(me) = self.me.upgrade().filter(|me| me.sending.borrow().iter().all(|(busy, _)| *busy != channel)) else { continue };
            let name = channel.clone();
            let send = async move {
                let _done = OnDrop(|| me.sending.borrow_mut().retain(|(busy, _)| *busy != name));
                me.send(&name).await
            };
            let send = send.boxed_local().shared();
            self.sending.borrow_mut().push((channel, send.clone()));
            // The send goes on when nobody waits for this tick any more.
            spawn(async move { drop(send.await) });
        }
        let all: Vec<Sending> = self.sending.borrow().iter().map(|(_, send)| send.clone()).collect();
        try_join_all(all).await.map(drop)
    }
    /// A bounded batch for each channel: pages first, then what was never tried, then the newest.
    async fn send(&self, channel: &str) -> Result<()> {
        let now = js::now();
        let rank = |n: &V| -> i32 { if n.get("type") == "page.triggered" { 0 } else if n.get("type").s().starts_with("page.") { 1 } else { 2 } };
        let mut due = self.data().get("notifications").filter(|n| n.get("channel") == channel && !closed(n) && n.get("nextAt").num() <= now).list();
        due.sort_by(|a, b| rank(a).cmp(&rank(b)).then(a.get("attempts").num().total_cmp(&b.get("attempts").num())).then(b.get("createdAt").num().total_cmp(&a.get("createdAt").num())));
        due.truncate(5);
        join_all(due.iter().map(|item| self.send_one(item, now))).await.into_iter().collect()
    }
    async fn send_one(&self, item: &V, now: f64) -> Result<()> {
        if self.stopping.get() {
            return Ok(());
        }
        let (kind, status) = (item.get("type"), self.one("pages", &item.get("pageId")).get("status"));
        // Acknowledged/resolved pages must not send stale queued page/escalation calls. News older than a day helps nobody.
        let stale = if kind == "page.triggered" { status != "triggered" } else { kind == "page.long-running" && status == "resolved" || now - item.get("createdAt").num() > DAY };
        if stale {
            return self.mark(item, obj! { "status": "cancelled" }, true).await;
        }
        if self.dry_run {
            return self.mark(item, obj! { "status": "dry-run" }, false).await;
        }
        if (self.deliver)(item.clone(), self.one("members", &item.get("memberId"))).await.is_err() {
            let attempts = item.get("attempts").num() + 1.0;
            let next = js::now() + (30000.0 * attempts.min(7.0).exp2()).min(60.0 * MINUTE);
            return self.mark(item, obj! { "attempts": attempts, "status": "failed", "lastError": "Delivery failed", "nextAt": next }, false).await;
        }
        self.mark(item, obj! { "status": "delivered", "lastError": V::Undefined }, true).await
    }
    /// Finds the notification again for every change, because a failed save puts a copy of the state back.
    async fn mark(&self, item: &V, values: V, sent: bool) -> Result<()> {
        self.change(|| {
            let (data, id) = (self.data(), item.get("id"));
            let live = data.get("notifications").find(|n| n.get("id") == id);
            if live.truthy() {
                live.assign(&values);
            }
            if sent {
                data.get("sent").set(id.text(), js::now());
            }
            Ok(())
        })
        .await
    }
}
/// A person who can act only as themselves.
fn is_member(principal: &V) -> bool {
    principal.get("memberId").truthy() && principal.get("role") != "owner"
}
