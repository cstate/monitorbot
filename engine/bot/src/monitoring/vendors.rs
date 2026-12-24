//! The large services that software depends on. Our own check stands next to the page of the vendor: we saw it at 14:02, they posted at 14:41.
use super::upstreams::{Upstreams, parse_upstream, read_source};
use crate::{api::{runtime::MonitorRuntime, store::StateStore}, imports::providers::parse_json, prelude::*};

/// Id, name, status page, the address of our check, and the answer that means "it works". 401 is right for an API that wants a key.
const VENDORS: [(&str, &str, &str, &str, u16); 27] = [
    ("atlassian", "Atlassian", "https://status.atlassian.com", "https://www.atlassian.com/robots.txt", 200),
    ("bitbucket", "Bitbucket", "https://bitbucket.status.atlassian.com", "https://bitbucket.org/robots.txt", 200),
    ("bunny", "bunny.net", "https://status.bunny.net", "https://bunny.net/robots.txt", 200),
    ("circleci", "CircleCI", "https://status.circleci.com", "https://circleci.com/robots.txt", 200),
    ("claude", "Claude", "https://status.claude.com", "https://api.anthropic.com/v1/models", 401),
    ("cloudflare", "Cloudflare", "https://www.cloudflarestatus.com", "https://www.cloudflare.com/cdn-cgi/trace", 200),
    ("digitalocean", "DigitalOcean", "https://status.digitalocean.com", "https://api.digitalocean.com/v2/account", 401),
    ("discord", "Discord", "https://discordstatus.com", "https://discord.com/api/v10/gateway", 200),
    ("dropbox", "Dropbox", "https://status.dropbox.com", "https://www.dropbox.com/robots.txt", 200),
    ("figma", "Figma", "https://status.figma.com", "https://www.figma.com/robots.txt", 200),
    ("fly", "Fly.io", "https://status.flyio.net", "https://fly.io/robots.txt", 200),
    ("github", "GitHub", "https://www.githubstatus.com", "https://github.com/robots.txt", 200),
    ("linear", "Linear", "https://linearstatus.com", "https://linear.app/robots.txt", 200),
    ("mailgun", "Mailgun", "https://status.mailgun.com", "https://api.mailgun.net/v3/domains", 401),
    ("mongodb", "MongoDB", "https://status.mongodb.com", "https://www.mongodb.com/robots.txt", 200),
    ("netlify", "Netlify", "https://www.netlifystatus.com", "https://www.netlify.com/robots.txt", 200),
    ("notion", "Notion", "https://www.notion-status.com", "https://www.notion.so/robots.txt", 200),
    ("npm", "npm", "https://status.npmjs.org", "https://registry.npmjs.org/-/ping", 200),
    ("openai", "OpenAI", "https://status.openai.com", "https://api.openai.com/v1/models", 401),
    ("render", "Render", "https://status.render.com", "https://render.com/robots.txt", 200),
    ("resend", "Resend", "https://resend-status.com", "https://api.resend.com/domains", 401),
    ("sentry", "Sentry", "https://status.sentry.io", "https://sentry.io/robots.txt", 200),
    ("shopify", "Shopify", "https://www.shopifystatus.com", "https://www.shopify.com/robots.txt", 200),
    ("supabase", "Supabase", "https://status.supabase.com", "https://supabase.com/robots.txt", 200),
    ("twilio", "Twilio", "https://status.twilio.com", "https://api.twilio.com/", 200),
    ("vercel", "Vercel", "https://www.vercel-status.com", "https://vercel.com/robots.txt", 200),
    ("zoom", "Zoom", "https://www.zoomstatus.com", "https://zoom.us/robots.txt", 200),
];
const POLL: f64 = 120_000.0;
const KEEP: isize = 2000;

pub struct Vendors {
    running: Flag,
    next_poll: Cell<f64>,
    next_look: Cell<f64>,
    store: Rc<StateStore>,
    upstreams: Rc<Upstreams>,
    runtime: Rc<MonitorRuntime>,
}
fn check_id(id: &V) -> String {
    format!("vendor-{}", id.text())
}
fn clock(at: &V) -> String {
    at.text().get(11..16).unwrap_or("").to_string() + " UTC"
}
impl Vendors {
    pub fn new(store: Rc<StateStore>, upstreams: Rc<Upstreams>, runtime: Rc<MonitorRuntime>) -> Rc<Vendors> {
        for (key, make) in [("vendors", V::obj as fn() -> V), ("vendorOutages", V::arr)] {
            store.data().or_set(key, make);
        }
        Rc::new(Vendors { running: Flag::default(), next_poll: Cell::new(0.0), next_look: Cell::new(0.0), store, upstreams, runtime })
    }
    fn mine(&self) -> V {
        self.store.get("vendors")
    }
    async fn save<T>(&self, change: impl FnOnce() -> Result<T>) -> Result<T> {
        self.store
            .exclusive(async {
                let before = ["vendors", "vendorOutages", "upstreams"].map(|key| (key, self.store.get(key).deep()));
                change().and_then(|made| self.store.save().map(|()| made)).inspect_err(|_| {
                    for (key, value) in &before {
                        self.store.set(key, value);
                    }
                })
            })
            .await
    }
    pub fn list(&self) -> V {
        let ready: V = VENDORS.iter().map(|(id, name, page, check, _)| obj! { "id": *id, "name": *name, "page": *page, "check": *check }).collect();
        let watched: V = self.mine().values().iter().map(|one| {
            let id = one.get("id");
            obj! { ..one, "status": self.store.get("upstreams").by(&id).get("status").or("unknown"), "ok": self.last(&id).map_or(V::Null, |(ok, _)| ok.into()), "outage": self.open(&id).or_null() }
        }).collect();
        obj! { "ready": ready, "watched": watched }
    }
    /// The newest word of our own check, and since when it says so.
    fn last(&self, id: &V) -> Option<(bool, f64)> {
        let samples = self.store.samples_of(&check_id(id));
        let ok = samples.last()?.ok;
        let run: Vec<f64> = samples.iter().rev().take_while(|sample| sample.ok == ok).map(|sample| sample.at).collect();
        // One bad answer is not an outage.
        if !ok && run.len() < 2 { return Some((true, run[0])); }
        Some((ok, *run.last()?))
    }
    fn open(&self, id: &V) -> V {
        self.store.get("vendorOutages").find(|one| one.get("vendor") == *id && one.get("endedAt").falsy())
    }
    pub async fn add(&self, input: &V, principal: &V) -> Result<V> {
        let id = input.get("id").text();
        // Another vendor works too when its page speaks the same language as Statuspage.
        let (name, page, check, expect) = match VENDORS.iter().find(|vendor| vendor.0 == id) {
            Some((_, name, page, check, expect)) => (name.to_string(), page.to_string(), v(*check), *expect),
            None => {
                let (name, page) = (input.get("name"), input.get("page").text());
                need!(name.is_str() && !page.is_empty(), format!("There is no ready source \"{id}\". Give its name and its status page."), 404);
                need!(re!(r"^[a-z0-9][a-z0-9-]{0,60}$").test(&*id), "The id is a slug.");
                (text::cut(text::trim(name.s()), 100).to_string(), page.trim_end_matches('/').to_string(), V::Null, 200)
            }
        };
        need!(!self.upstreams.sources.some(|source| source.get("id") == *id), format!("The server reads \"{id}\" as an upstream source already."), 409);
        let short = |key: &str, max: usize| -> Result<V> {
            let one = input.get(key);
            need!(one.falsy() || one.as_str().is_some_and(|text| text::len(text) <= max), format!("{key} is a text of up to {max} characters."));
            Ok(one.or(V::Null))
        };
        let affected = input.get("affected").nullish_else(V::arr);
        need!(affected.is_arr() && affected.len() <= 100 && affected.every(|name| name.is_str()), "affected is a list of your components.");
        let own = input.get("check").nullish(&check);
        let one = obj! {
            "id": &*id, "name": &*name, "page": &*page, "component": short("component", 200)?, "affected": affected, "works": short("works", 1000)?, "broken": short("broken", 1000)?,
            "public": input.get("public") == true, "check": own.or(V::Null), "addedAt": now_iso()
        };
        // Reads the page first, so a wrong name of a component shows now.
        let (seen, _) = self.read(&one).await?;
        if own.truthy() {
            let monitor = obj! { "id": check_id(&v(&*id)), "type": "http", "name": format!("{name} (our check)"), "url": &own, "method": "GET", "interval": 120_000, "timeout": 10_000, "publish": "never", "expectStatus": if own == check { v(f64::from(expect)) } else { input.get("expectStatus").or(200) } };
            if self.store.get("monitorArchives").get(monitor.get("id").s()).truthy() {
                self.runtime.restore(&monitor.get("id")).await?;
                self.runtime.set_enabled(&monitor.get("id"), true).await?;
            } else {
                self.runtime.add_monitors(&arr![monitor], principal).await?;
            }
        }
        self.save(|| {
            need!(self.mine().keys().len() < 100, "A server watches up to 100 vendors.");
            self.mine().set(&*id, &one);
            Ok(())
        })
        .await?;
        self.upstreams.ingest(&seen).await?;
        Ok(one)
    }
    pub async fn remove(&self, id: &str) -> Result<V> {
        need!(self.mine().has(id), "You do not watch this vendor.", 404);
        let check = v(check_id(&v(id)));
        if self.runtime.monitors().some(|monitor| monitor.get("id") == check) {
            self.runtime.archive(&check).await?;
        }
        let public = self.mine().get(id).get("public").truthy();
        self.save(|| {
            self.mine().delete(id);
            self.store.get("upstreams").delete(id);
            let open = self.open(&v(id));
            if open.truthy() {
                open.set("endedAt", now_iso());
            }
            Ok(())
        })
        .await?;
        if public {
            self.upstreams.publish().await?;
        }
        Ok(obj! { "id": id, "removed": true })
    }
    /// The state on the page of the vendor, and its open incidents: `{at, title}`.
    async fn read(&self, one: &V) -> Result<(V, V)> {
        let component = one.get("component");
        let source = obj! {
            "id": one.get("id"), "name": one.get("name"), "url": format!("{}/api/v2/summary.json", one.get("page").text()), "publicURL": one.get("page"), "kind": "statuspage", "label": "vendor",
            "component": &component, "whole": component.falsy(), "public": one.get("public"), "maxAgeSeconds": 172_800
        };
        let body = read_source(&source).await?;
        let data = parse_json(&body)?;
        if component.truthy() && !data.get("components").some(|part| part.get("name") == component) {
            let names = data.get("components").map(|part| part.get("name")).slice(0, Some(20)).join(", ");
            return Err(Error::api(400, format!("{} has no component \"{component}\". Some of them: {names}", one.get("name"))));
        }
        let posts = data.get("incidents").or_else(V::arr).filter(|post| {
            !matches!(post.get("status").s(), "resolved" | "postmortem") && (component.falsy() || post.get("components").or_else(V::arr).some(|part| part.get("name") == component))
        });
        Ok((parse_upstream(&source, &body)?, posts.map(|post| obj! { "at": post.get("started_at").or(post.get("created_at")), "posted": post.get("created_at"), "title": text::cut(&post.get("name").text(), 300) })))
    }
    /// Puts the two views next to each other. Answers if the public page changes.
    fn compare(&self, one: &V, theirs: &V, posts: Option<&V>) -> bool {
        let (id, now) = (one.get("id"), now_iso());
        let ours = self.last(&id);
        let down = ours.is_some_and(|(ok, _)| !ok);
        // The page of a large vendor almost always reports something. Without a component, only a big problem counts.
        let bad = if one.get("component").truthy() { matches!(theirs.s(), "disrupted" | "down") } else { theirs == "down" };
        let mut open = self.open(&id);
        if open.falsy() {
            if !down && !bad {
                return false;
            }
            open = obj! { "id": crypto::uuid(), "vendor": &id, "name": one.get("name"), "seenAt": V::Null, "postedAt": V::Null, "title": V::Null, "endedAt": V::Null };
            let all = self.store.get("vendorOutages");
            all.push(&open);
            self.store.set("vendorOutages", all.slice(-KEEP, None));
        }
        let before = open.json();
        if let Some((false, since)) = ours && open.get("seenAt").falsy() {
            open.set("seenAt", iso(since));
        }
        if open.get("postedAt").falsy() {
            // A post that is hours older than the problem is about something else.
            let from = if open.get("seenAt").truthy() { date::parse(&open.get("seenAt").text()) - 7_200_000.0 } else { js::now() - 86_400_000.0 };
            // Their newest post is first. When we saw it before them, the first post since then is the one.
            let at = if open.get("seenAt").truthy() { -1 } else { 0 };
            let post = posts.map(|posts| posts.filter(|post| date::parse(&post.get("posted").text()) >= from).at(at)).unwrap_or_default();
            if post.truthy() && (bad || down) {
                open.assign(&obj! { "postedAt": post.get("posted"), "title": post.get("title") });
            } else if bad {
                open.set("postedAt", &now);
            }
        }
        if !down && !bad {
            open.set("endedAt", now);
        }
        before != open.json()
    }
    pub async fn tick(&self) -> Result<()> {
        if self.running.get() || js::now() < self.next_look.get() || self.mine().is_empty() {
            return Ok(());
        }
        let _running = self.running.hold();
        self.next_look.set(js::now() + 5000.0);
        let poll = js::now() >= self.next_poll.get();
        if poll {
            self.next_poll.set(js::now() + POLL);
        }
        let mut publish = false;
        for one in self.mine().values() {
            let id = one.get("id");
            let old = self.store.get("upstreams").by(&id);
            let mut read = None;
            if poll {
                match self.read(&one).await {
                    // A person can remove the vendor while its page loads.
                    Ok(_) if !self.mine().has(&id.text()) => continue,
                    Ok(answer) => read = Some(answer),
                    // The page of the vendor can be down with the vendor. The last word stays, with its time.
                    Err(error) => log_error!("The status page of {} did not answer: {error}", one.get("name").text()),
                }
            }
            let theirs = read.as_ref().map_or_else(|| old.get("status"), |(seen, _)| seen.get("status"));
            if let Some((seen, _)) = &read {
                self.upstreams.ingest(seen).await?;
            }
            let changed = {
                let before = self.store.get("vendorOutages").json();
                let changed = self.compare(&one, &theirs, read.as_ref().map(|(_, posts)| posts));
                if before != self.store.get("vendorOutages").json() {
                    self.save(|| Ok(())).await?;
                }
                changed
            };
            let stale = js::now() - self.store.get("vendorsPublishedAt").or(0).num() > 86_400_000.0;
            publish |= one.get("public").truthy() && (changed || theirs != old.get("status") || stale && poll);
        }
        if publish {
            self.upstreams.publish().await?;
            self.save(|| {
                self.store.set("vendorsPublishedAt", js::now());
                Ok(())
            })
            .await?;
        }
        Ok(())
    }
    /// The text of an incident, ready to look at. It publishes nothing.
    pub fn draft(&self, id: &str) -> Result<V> {
        let one = self.mine().get(id);
        need!(one.truthy(), "You do not watch this vendor.", 404);
        let (name, open) = (one.get("name").text(), self.open(&v(id)));
        let mut lines = vec![format!("Our provider {name} has a problem.")];
        match (open.get("seenAt").truthy(), open.get("postedAt").truthy()) {
            (true, true) => lines.push(format!("We saw it at {}. They posted at {}.", clock(&open.get("seenAt")), clock(&open.get("postedAt")))),
            (true, false) => lines.push(format!("We saw it at {}. They have not posted about it yet.", clock(&open.get("seenAt")))),
            (false, true) => lines.push(format!("They posted about it at {}.", clock(&open.get("postedAt")))),
            _ => {}
        }
        lines.push(format!("Their status page: {}", one.get("page").text()));
        let affected = one.get("affected");
        let title = if affected.is_empty() { format!("Our provider {name} has a problem") } else { format!("{}: our provider {name} has a problem", affected.join(", ")) };
        let made = obj! { "title": title, "body": lines.join("\n\n"), "severity": "disrupted", "affected": affected, "works": one.get("works"), "broken": one.get("broken") };
        if open.get("seenAt").truthy() {
            made.set("impactStart", open.get("seenAt"));
        }
        Ok(made)
    }
    /// The outages that began in one month, `2026-12`, also as a table for a spreadsheet.
    pub fn outages(&self, month: &str) -> Result<V> {
        need!(month.is_empty() || re!(r"^\d{4}-(0[1-9]|1[0-2])$").test(month), "month is a year and a month, such as 2026-12.");
        let first = |one: &V| {
            let (seen, posted) = (one.get("seenAt").text(), one.get("postedAt").text());
            if one.get("seenAt").falsy() || one.get("postedAt").truthy() && date::parse(&posted) < date::parse(&seen) { posted } else { seen }
        };
        let all = self.store.get("vendorOutages").filter(|one| first(one).starts_with(month)).map(|one| {
            let end = if one.get("endedAt").truthy() { date::parse(&one.get("endedAt").text()) } else { js::now() };
            obj! { ..one, "minutes": text::round((end - date::parse(&first(one))) / 60000.0) }
        });
        // A name that starts like a formula must not run in a spreadsheet.
        let cell = |value: V| {
            let text = value.nullish("").text();
            let safe = if text.starts_with(['=', '+', '-', '@']) { format!("'{text}") } else { text };
            format!("\"{}\"", safe.replace('"', "\"\""))
        };
        let mut csv = "Vendor,We saw it (UTC),They posted (UTC),Ended (UTC),Minutes,What they wrote\n".to_string();
        for one in all.list() {
            csv += &(["name", "seenAt", "postedAt", "endedAt", "minutes", "title"].map(|key| cell(one.get(key))).join(",") + "\n");
        }
        Ok(obj! { "month": month, "outages": all, "csv": csv })
    }
}
