//! Monitors that show on a status page. The page can live in a repository on this Mac, on another computer of the owner, or on a Monitor server.
//! This computer decides that a problem is real. The program of the page asks a person or posts, so the page gets one incident.

use super::{definition::{is_slug, need}, *};
use crate::net::Request;
use std::path::{Path, PathBuf};

const PAGE: &str = "page:";
const FEED: &str = "feed:";
/// How long the program of a page may take. A post can include a push to the host.
const WAIT: Duration = Duration::from_secs(40);

/// The server of one page in a repository, as the Mac app wrote it down.
#[derive(serde::Deserialize)]
pub struct Desk { pub id: String, #[serde(default)] kind: String, pub port: u16, pub token: String, #[serde(default)] pub remote: Option<String>, #[serde(default)] pub title: Option<String>, #[serde(default)] pub site: Option<String> }

/// The pages in repositories on this Mac.
pub fn desks(data: &Path) -> Vec<Desk> {
    let Some(folder) = data.parent().map(|p| p.join("Desk")) else { return vec![] };
    let files = std::fs::read_dir(folder).into_iter().flatten().flatten().map(|d: std::fs::DirEntry| -> PathBuf { d.path().join("desk.json") });
    files.filter_map(|f| serde_json::from_slice::<Desk>(&std::fs::read(f).ok()?).ok()).filter(|d| d.kind == "page").collect()
}
/// Two apps can write the same id in other letters.
pub fn desk(data: &Path, id: &str) -> Option<Desk> { desks(data).into_iter().find(|d| d.id.eq_ignore_ascii_case(id)) }

/// The rules for the field `pages` of a monitor.
pub(super) fn validate(site: &Value) -> Result<(), Refusal> {
    let Some(v) = site.get("pages").filter(|v| !v.is_null()) else { return Ok(()) };
    let list = v.as_array().cloned().unwrap_or_default();
    let ids: std::collections::BTreeSet<&str> = list.iter().filter_map(|p| p["page"].as_str()).collect();
    need!(v.is_array() && list.len() <= 10 && ids.len() == list.len() && ids.iter().all(|id| is_slug(id)), "pages is a list of up to 10 different status pages.");
    need!(list.iter().all(|p| p["service"].as_str().is_some_and(|s| !s.trim().is_empty() && s.chars().count() <= 200)), "Choose the service on the status page.");
    need!(list.iter().all(|p| p["publish"].is_null() || ["ask", "auto"].contains(&p["publish"].as_str().unwrap_or(""))), "publish is ask or auto.");
    Ok(())
}

/// What a page has to hear about one monitor. A newer state replaces the one that waits.
#[derive(serde::Serialize, serde::Deserialize, Clone)]
struct Feed { page: String, body: Value, at: i64, next: i64, tries: u32, sent: bool, #[serde(default)] problem: Option<String>,
    /// The main computer, when this one stands by for it. The page is then in the copy.
    #[serde(default)] via: Option<String> }

impl Engine {
    // MARK: the pages

    fn page(&self, id: &str) -> Result<Option<Value>, Refusal> { Ok(self.store.meta(&format!("{PAGE}{id}"))?.and_then(|t| serde_json::from_str(&t).ok())) }
    /// The pages that monitors of this computer can use. The token stays here.
    pub fn status_pages(&self) -> Result<Vec<Value>, Refusal> {
        let waiting = self.feeds()?;
        let mut list = vec![];
        for id in self.store.keys(PAGE)? {
            let Some(mut page) = self.page(&id)? else { continue };
            page.as_object_mut().map(|o| o.remove("token"));
            let mine: Vec<&Feed> = waiting.iter().map(|(_, f)| f).filter(|f| f.page == id && f.via.is_none() && !f.sent).collect();
            page["waiting"] = json!(mine.len());
            page["problem"] = json!(mine.iter().find_map(|f| f.problem.clone()));
            list.push(page);
        }
        Ok(list)
    }
    pub fn save_page(&self, id: &str, v: &Value) -> Result<Value, Refusal> {
        need!(is_slug(id), "The id of the page is not valid.");
        let old = self.page(id)?.unwrap_or(Value::Null);
        let kind = v["kind"].as_str().unwrap_or("");
        need!(["here", "computer", "server"].contains(&kind), "kind is here, computer or server.");
        need!(v["name"].as_str().is_some_and(|n| !n.trim().is_empty() && n.chars().count() <= 200), "Add the name of the page.");
        need!(v["space"].is_null() || v["space"].as_str().is_some_and(definition::is_space), "The id of the workspace is not valid.");
        let mut page = json!({ "id": id, "kind": kind, "name": v["name"], "space": v["space"] });
        match kind {
            "here" => need!(desk(&self.store.folder, id).is_some(), "This page is not on this computer."),
            "computer" => page["node"] = json!(net::parse_id(v["node"].as_str().unwrap_or("")).map_err(|_| Refusal(400, "The id of the computer is not valid.".into()))?.to_z32()),
            _ => {
                let url = v["url"].as_str().and_then(|u| url::Url::parse(u).ok()).filter(|u| ["http", "https"].contains(&u.scheme()) && u.has_host() && u.username().is_empty() && u.password().is_none());
                let Some(url) = url else { return Err(Refusal(400, "Use an address that starts with https:// or http://, without a password in it.".into())) };
                let url = url.as_str().trim_end_matches('/').to_owned();
                // Without a new token the stored one stays, but only for the same server.
                let token = v["token"].as_str().filter(|t| !t.is_empty()).or(old["token"].as_str().filter(|_| old["url"] == url.as_str()));
                let Some(token) = token.filter(|t| t.len() <= 4096 && t.bytes().all(|b| b.is_ascii_graphic())) else { return Err(Refusal(400, "Add the token of the server.".into())) };
                page["url"] = json!(url); page["token"] = json!(token);
            }
        }
        self.store.set_meta(&format!("{PAGE}{id}"), &page.to_string())?;
        // What waited because of a wrong token goes now.
        for (key, mut f) in self.feeds()?.into_iter().filter(|(_, f)| f.page == id && !f.sent) { f.next = 0; f.tries = 0; self.keep_feed(&key, &f)?; }
        self.status_pages()?.into_iter().find(|p| p["id"] == id).ok_or_else(|| Refusal(404, "This page does not exist.".into()))
    }
    /// The monitors stay. They only stop to show on this page.
    pub fn forget_page(&self, id: &str) -> Result<(), Refusal> {
        for (site, _) in self.store.monitors()? {
            let Some(list) = site["pages"].as_array().filter(|l| l.iter().any(|p| p["page"] == id)) else { continue };
            let rest: Vec<&Value> = list.iter().filter(|p| p["page"] != id).collect();
            let mut site = site.clone();
            site["pages"] = json!(rest);
            self.store.save_monitor(&site)?;
            if let Some(s) = self.states().get_mut(site["id"].as_str().unwrap_or("")) { s.site = site.clone(); }
        }
        for (key, _) in self.feeds()?.into_iter().filter(|(_, f)| f.page == id && f.via.is_none()) { self.store.delete_meta(&key)?; }
        Ok(self.store.delete_meta(&format!("{PAGE}{id}"))?)
    }
    /// A monitor shows only on pages that this computer knows, and only on those of its own workspace.
    pub(super) fn check_pages(&self, site: &Value) -> Result<(), Refusal> {
        for p in site["pages"].as_array().into_iter().flatten() {
            let page = self.page(p["page"].as_str().unwrap_or(""))?;
            need!(page.is_some_and(|page| page["space"] == site["space"]), "This status page is not in the workspace of the monitor.");
        }
        Ok(())
    }
    /// The pages that a backup can reach too: the ones on servers. The main computer tells the others when it is back.
    pub(super) fn pages_for_backup<'a>(&self, sites: impl Iterator<Item = &'a Value>) -> Result<Vec<Value>, Refusal> {
        let ids: std::collections::BTreeSet<&str> = sites.flat_map(|s| s["pages"].as_array().into_iter().flatten()).filter_map(|p| p["page"].as_str()).collect();
        let mut list = vec![];
        for id in ids { if let Some(page) = self.page(id)?.filter(|p| p["kind"] == "server") { list.push(page); } }
        Ok(list)
    }

    // MARK: what the pages hear

    fn feeds(&self) -> Result<Vec<(String, Feed)>, Refusal> {
        let mut list = vec![];
        for rest in self.store.keys(FEED)? { let key = format!("{FEED}{rest}"); if let Some(f) = self.store.meta(&key)?.and_then(|t| serde_json::from_str(&t).ok()) { list.push((key, f)); } }
        Ok(list)
    }
    fn keep_feed(&self, key: &str, f: &Feed) -> Result<(), Refusal> { Ok(self.store.set_meta(key, &serde_json::to_string(f).unwrap_or_default())?) }
    /// The main computer and its backups give the same id, so a page gets one incident from all of them.
    fn source(&self, site: &Value, service: &str) -> String {
        let (main, monitor) = match site["standbyOf"]["id"].as_str() {
            Some(main) => (main.to_owned(), site["standbyOf"]["monitor"].as_str().unwrap_or("")),
            None => (self.node().map(|n| n.id()).unwrap_or_else(|_| store::hash(&self.token)), site["id"].as_str().unwrap_or("")),
        };
        store::hash(&format!("{main}/{monitor}/{service}")).chars().take(40).collect()
    }
    fn feed(&self, site: &Value, shown: &Value, ok: bool, at: i64, reason: Option<&str>) -> Result<(), Refusal> {
        let (Some(page), Some(service)) = (shown["page"].as_str(), shown["service"].as_str()) else { return Ok(()) };
        let source = self.source(site, service);
        let key = format!("{FEED}{page}:{source}");
        let old: Option<Feed> = self.store.meta(&key)?.and_then(|t| serde_json::from_str(&t).ok());
        let mut body = json!({ "source": source, "service": service, "title": format!("{} is down", service.chars().take(180).collect::<String>()), "ok": ok, "publish": shown["publish"].as_str().unwrap_or("ask") });
        // The page is public, so the name of the monitor goes only to the people who answer.
        if let Some(reason) = reason { body["detail"] = json!(format!("{}: {reason}", self.title_of(site)).chars().take(1000).collect::<String>()); }
        if ok {
            body["until"] = json!(iso(at));
            // The page did not hear of the start yet. It gets both at once.
            if let Some(old) = old.filter(|o| !o.sent && o.body["ok"] == false) { body["since"] = old.body["since"].clone(); body["detail"] = old.body["detail"].clone(); }
        } else { body["since"] = json!(iso(at)); }
        self.keep_feed(&key, &Feed { page: page.into(), body, at: now_ms(), next: 0, tries: 0, sent: false, problem: None, via: site["standbyOf"]["id"].as_str().map(str::to_owned) })
    }
    /// People know about this outage now, so the pages of the monitor hear of it too.
    pub(super) fn feed_down(&self, site: &Value, sample: &Sample) -> Result<(), Refusal> {
        let since = site["id"].as_str().and_then(|id| self.states().get(id).and_then(|s| s.since)).unwrap_or(sample.at);
        for p in site["pages"].as_array().into_iter().flatten() { self.feed(site, p, false, since, sample.reason.as_deref())?; }
        Ok(())
    }
    pub(super) fn feed_up(&self, site: &Value, at: i64) -> Result<(), Refusal> {
        for p in site["pages"].as_array().into_iter().flatten() { self.feed(site, p, true, at, None)?; }
        Ok(())
    }
    /// The monitor changed while it is down. A page that it left must not show the problem for ever.
    pub(super) fn feed_change(&self, old: &Value, new: &Value, down: Option<&Sample>) -> Result<(), Refusal> {
        let Some(sample) = down else { return Ok(()) };
        let has = |site: &Value, p: &Value| site["pages"].as_array().into_iter().flatten().any(|q| q["page"] == p["page"] && q["service"] == p["service"]);
        for p in old["pages"].as_array().into_iter().flatten().filter(|p| !has(new, p)) { self.feed(old, p, true, now_ms(), None)?; }
        for p in new["pages"].as_array().into_iter().flatten().filter(|p| !has(old, p)) { self.feed(new, p, false, sample.at, sample.reason.as_deref())?; }
        Ok(())
    }
    /// The main computer goes on with the outages of this backup, and tells the pages itself.
    pub(super) fn drop_feeds(&self, main: &str) -> Result<(), Refusal> {
        for (key, _) in self.feeds()?.into_iter().filter(|(_, f)| f.via.as_deref() == Some(main) && f.body["ok"] == false) { self.store.delete_meta(&key)?; }
        Ok(())
    }

    // MARK: sending

    pub(super) async fn keep_feeding(self: Arc<Self>) {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let now = now_ms();
            let due = match self.feeds() { Ok(list) => list.into_iter().filter(|(_, f)| !f.sent && (f.next <= now || f.next > now + 7_200_000)), Err(Refusal(_, e)) => { eprintln!("Status pages: {e}"); continue } };
            // One page that does not answer must not hold up the others.
            let work: Vec<_> = due.map(|(key, f)| { let engine = self.clone(); tokio::spawn(async move { if let Err(Refusal(_, e)) = engine.deliver_feed(&key, f).await { eprintln!("Status pages: {e}"); } }) }).collect();
            for w in work { let _ = w.await; }
        }
    }
    async fn deliver_feed(&self, key: &str, mut f: Feed) -> Result<(), Refusal> {
        let page = match &f.via { Some(main) => self.pages_of(main).into_iter().find(|p| p["id"] == f.page.as_str()), None => self.page(&f.page)? };
        let Some(page) = page else { return Ok(self.store.delete_meta(key)?) };
        let answer = self.tell_page(&page, &f.body).await;
        // A newer state came while this one was on its way.
        let now: Option<Feed> = self.store.meta(key)?.and_then(|t| serde_json::from_str(&t).ok());
        if now.is_none_or(|n| n.at != f.at || n.body != f.body) { return Ok(()); }
        match answer {
            Ok(()) if f.body["ok"] == true => Ok(self.store.delete_meta(key)?),
            Ok(()) => { f.sent = true; f.problem = None; self.keep_feed(key, &f) }
            Err((text, again)) => {
                eprintln!("Status page {}: {text}", page["name"].as_str().unwrap_or(""));
                f.tries += 1;
                f.next = now_ms() + if !again { 3_600_000 } else { match f.tries { 1 => 5_000, 2 => 15_000, 3..=6 => 60_000, _ => 300_000 } };
                f.problem = Some(text);
                self.keep_feed(key, &f)
            }
        }
    }
    /// An error says whether another try soon can help.
    async fn tell_page(&self, page: &Value, body: &Value) -> Result<(), (String, bool)> {
        let name = page["name"].as_str().unwrap_or("The status page");
        let id = page["id"].as_str().unwrap_or("");
        let status = match page["kind"].as_str() {
            Some("here") => self.tell_desk(id, body).await?,
            Some("computer") => {
                let ask = Request { method: "POST".into(), path: format!("/v1/status-pages/{id}/checks"), body: body.to_string(), ..Default::default() };
                let node = self.node().map_err(|e| (e.1, true))?;
                node.request(page["node"].as_str().unwrap_or(""), &ask, WAIT).await.map_err(|_| ("The computer of this page does not answer.".to_owned(), true))?.status
            }
            _ => send(&self.http, page["url"].as_str().unwrap_or(""), page["token"].as_str().unwrap_or(""), body).await.ok_or_else(|| (format!("{name} does not answer."), true))?,
        };
        match status {
            200..=299 => Ok(()),
            401 | 403 => Err((format!("{name} does not accept the access of this computer."), false)),
            404 => Err((format!("{name} does not take results yet. Update cState there."), false)),
            400..=499 if status != 408 && status != 429 => Err((format!("{name} refused the result ({status})."), false)),
            _ => Err((format!("{name} could not post ({status})."), true)),
        }
    }
    async fn tell_desk(&self, id: &str, body: &Value) -> Result<u16, (String, bool)> {
        let Some(desk) = desk(&self.store.folder, id) else { return Err(("The repository of this page is not on this computer any more.".into(), false)) };
        send(&self.http, &format!("http://127.0.0.1:{}", desk.port), &desk.token, body).await.ok_or_else(|| ("The program of this page does not run now.".into(), true))
    }
    /// Another computer of the owner runs the check, and the page is here.
    pub async fn take_check(&self, who: &api::Caller, id: &str, body: &Value) -> Result<u16, Refusal> {
        if who.space.is_some() || who.person != api::OWNER || ![backup::ROLE, "admin"].contains(&who.role.as_str()) { return Err(Refusal(403, "Your access does not allow this.".into())); }
        self.tell_desk(id, body).await.map_err(|(text, again)| Refusal(if again { 503 } else { 410 }, text))
    }
}
async fn send(http: &reqwest::Client, url: &str, token: &str, body: &Value) -> Option<u16> {
    http.post(format!("{url}/v1/checks")).bearer_auth(token).header("Content-Type", "application/json").timeout(WAIT).body(body.to_string()).send().await.ok().map(|r| r.status().as_u16())
}
