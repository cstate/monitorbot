use futures_util::future::Shared;

use super::util::security_error;
use crate::prelude::*;

// The GitHub side of cState Security. MonitorBot never holds the GitHub App key.
// cState Cloud holds it and gives MonitorBot short-lived installation tokens, signed with the workspace secret.
// A token lives in memory only. It is never stored, never logged and masked in every error text.

const REFRESH_MARGIN: f64 = 2.0 * 60000.0;
const TIMEOUT: f64 = 20000.0;

/// `fullNamePattern.test(name)`
pub fn is_full_name(name: &str) -> bool {
    re!(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\/[A-Za-z0-9_.-]{1,100}$").test(name)
}

fn sign_body(secret: &str, raw: &[u8]) -> String {
    format!("sha256={}", crypto::hmac_sha256_hex(secret, &[raw]))
}
/// Whether `header` is `sha256=<hmac of the bytes>`. The time does not tell where they differ.
pub fn signature_matches(secret: &str, raw: &[u8], header: Option<&str>) -> bool {
    !secret.is_empty() && header.is_some_and(|header| crypto::same(header, sign_body(secret, raw)))
}

/// An address without a name, a password, a query or a fragment: HTTPS, or HTTP to this computer. "" for every other text.
fn clean_url(value: &str) -> String {
    let Ok(url) = url::Url::parse(text::trim(value)) else { return String::new() };
    if !url.username().is_empty() || url.password().is_some_and(|text| !text.is_empty()) || url.query().is_some_and(|text| !text.is_empty()) || url.fragment().is_some_and(|text| !text.is_empty()) {
        return String::new();
    }
    if url.scheme() != "https" && !(url.scheme() == "http" && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))) {
        return String::new();
    }
    url.as_str().trim_end_matches('/').to_string()
}

/// An error from the GitHub API. `upstream` is the GitHub status; the status is what MonitorBot answers.
fn github_error(upstream: u16, message: impl Into<String>) -> Error {
    Error::named("GitHubError", message).status(502).with("upstream", upstream)
}

struct Held {
    key: String,
    token: String,
    expires: f64,
}
type Job = Shared<LocalBoxFuture<'static, Result<String>>>;
/// One answer of cState Cloud. `json` is null when the body is not JSON.
struct Answer {
    status: u16,
    json: V,
}
impl Answer {
    fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// What a request for a token needs. It is apart from `GitHub`, so the request goes on when the caller that started it goes away.
struct Cloud {
    base: String,
    secret: String,
    tokens: RefCell<Vec<Held>>,
    pending: RefCell<Vec<(String, Job)>>,
}
impl Cloud {
    /// One signed request to the Cloud workspace API. The signature covers the raw body.
    async fn send(&self, method: &str, route: &str, raw: &str) -> Result<Answer> {
        let mut init = Init::get().method(method).redirect(Redirect::Error).timeout(TIMEOUT).header("X-CState-Signature", sign_body(&self.secret, raw.as_bytes()));
        if method != "GET" {
            init = init.header("Content-Type", "application/json");
            init.body = Some(raw.into());
        }
        let response = fetch(&format!("{}{route}", self.base), init).await.map_err(|_| security_error(502, "cState Cloud could not be reached.").code("github_cloud_unreachable"))?;
        let status = response.status;
        Ok(Answer { status, json: response.json().await.unwrap_or(V::Null) })
    }
    async fn mint(&self, key: &str, request: &V) -> Result<String> {
        let answer = self.send("POST", "/github/token", &request.json()).await?;
        if answer.status == 403 {
            return Err(security_error(409, "This GitHub installation is not linked to your cState team. Link it in cState Cloud first.").code("github_not_linked"));
        }
        if answer.status == 404 {
            return Err(security_error(409, "cState Cloud does not know this GitHub installation.").code("github_unknown_installation"));
        }
        let (token, expires) = (answer.json.get("token"), date::parse(&answer.json.get("expires_at").text()));
        if !answer.ok() || !token.as_str().is_some_and(|token| re!(r"^[\w-]{20,500}$").test(token)) || !expires.is_finite() {
            return Err(security_error(502, "cState Cloud could not give a GitHub token.").code("github_token_failed"));
        }
        let (token, now) = (token.text(), js::now());
        let mut tokens = self.tokens.borrow_mut();
        match tokens.iter_mut().find(|held| held.key == key) {
            Some(held) => (held.token, held.expires) = (token.clone(), expires),
            None => tokens.push(Held { key: key.into(), token: token.clone(), expires }),
        }
        tokens.retain(|held| held.expires > now);
        Ok(token)
    }
}

pub struct GitHub {
    cloud: Rc<Cloud>,
    api_url: String,
}
impl GitHub {
    pub fn new(cloud_url: String, secret: String, api_url: String) -> GitHub {
        // The Cloud workspace API sits next to the webhook: `.../api/v1/hooks/monitorbot/{id}` maps to `.../api/workspaces/{id}`.
        // A URL that ends in `/webhook` loses that ending. Any other address is used as given.
        let base = re!(r"\/webhook$").swap(re!(r"\/api(?:\/v1)?\/hooks\/monitorbot\/([^/]+)$").swap(clean_url(&cloud_url), "/api/workspaces/$1"), "");
        let api_url = Some(clean_url(&api_url)).filter(|url| !url.is_empty()).unwrap_or_else(|| "https://api.github.com".into());
        let secret = if text::len(&secret) >= 32 { secret } else { String::new() };
        GitHub { cloud: Rc::new(Cloud { base, secret, tokens: RefCell::default(), pending: RefCell::default() }), api_url }
    }
    pub fn configured(&self) -> bool {
        !self.cloud.base.is_empty() && !self.cloud.secret.is_empty()
    }
    fn need_cloud(&self) -> Result<()> {
        if self.configured() { Ok(()) } else { Err(security_error(409, "cState Cloud is not linked. Set MONITORBOT_CLOUD_WEBHOOK_URL and MONITORBOT_CLOUD_WEBHOOK_SECRET.").code("github_not_configured")) }
    }

    /// Mask every token this process holds, and anything shaped like a GitHub token.
    pub fn scrub(&self, text: &str) -> String {
        let mut out = text.to_string();
        for held in self.cloud.tokens.borrow().iter() {
            out = out.replace(&held.token, "***");
        }
        let out = re!(r"\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,})\b", "g").swap(out, "***");
        re!(r"Authorization: (?:Basic|Bearer) \S+", "gi").swap(out, "Authorization: ***")
    }

    // ---------- tokens from cState Cloud ----------
    /// Keys: `{ installation_id, repository, permissions }`. Two calls for the same token share one request.
    pub async fn token(&self, input: &V) -> Result<String> {
        self.need_cloud()?;
        let mut permissions = input.get("permissions").entries();
        permissions.sort_by(|(a, _), (b, _)| text::locale_compare(a, b));
        let (installation, repository, permissions) = (input.get("installation_id"), input.get("repository"), V::from_entries(permissions));
        let key = arr![&installation, repository.text().to_lowercase(), permissions.json()].join("|");
        if let Some(held) = self.cloud.tokens.borrow().iter().find(|held| held.key == key && held.expires - REFRESH_MARGIN > js::now()) {
            return Ok(held.token.clone());
        }
        let known = self.cloud.pending.borrow().iter().find(|(name, _)| *name == key).map(|(_, job)| job.clone());
        let job = known.unwrap_or_else(|| {
            let (cloud, name) = (self.cloud.clone(), key.clone());
            let request = obj! { "installation_id": installation, "repository": repository, "permissions": permissions };
            let job = async move {
                let done = cloud.mint(&name, &request).await;
                cloud.pending.borrow_mut().retain(|(known, _)| *known != name);
                done
            };
            let job = job.boxed_local().shared();
            // The request goes on when the caller goes away, and the next caller gets its answer.
            let work = job.clone();
            spawn(async move { drop(work.await) });
            self.cloud.pending.borrow_mut().push((key, job.clone()));
            job
        });
        job.await
    }
    pub fn forget(&self, token: &str) {
        self.cloud.tokens.borrow_mut().retain(|held| held.token != token);
    }

    /// Repositories the App can see, as cState Cloud lists them.
    pub async fn repositories(&self) -> Result<V> {
        self.need_cloud()?;
        let answer = self.cloud.send("GET", "/github/repositories", "").await?;
        let installations = answer.json.get("installations");
        if !answer.ok() || !installations.is_arr() {
            return Err(security_error(502, "cState Cloud could not list the GitHub repositories.").code("github_list_failed"));
        }
        let short = |value: V| if value.truthy() { v(text::cut(&value.text(), 100)) } else { V::Null };
        let repository = |repo: &V| {
            let private = repo.get("private");
            obj! { "full_name": repo.get("full_name"), "default_branch": short(repo.get("default_branch")), "private": if private.is_nullish() { V::Null } else { v(private.truthy()) } }
        };
        let list = installations.slice(0, Some(200)).map(|item| {
            let repositories = item.get("repositories").list().into_iter().take(5000).filter(|repo| is_full_name(&repo.get("full_name").text_or_empty())).map(|repo| repository(&repo));
            obj! { "id": item.get("id").num(), "account": short(item.get("account")), "repositories": repositories.collect::<V>() }
        });
        Ok(list.filter(|item| item.get("id").is_integer() && item.get("id").num() > 0.0))
    }

    // ---------- GitHub REST API ----------
    /// `body`: undefined when there is none. An answer without JSON is null.
    pub async fn api(&self, token: &str, method: &str, route: &str, body: &V) -> Result<V> {
        let mut init = Init::get().method(method).redirect(Redirect::Error).timeout(TIMEOUT).header("Authorization", format!("Bearer {token}")).header("Accept", "application/vnd.github+json");
        init = init.header("X-GitHub-Api-Version", "2022-11-28").header("User-Agent", "cState-MonitorBot");
        if !body.is_undefined() {
            init = init.header("Content-Type", "application/json");
            init.body = Some(body.json().into());
        }
        let response = match fetch(&format!("{}{route}", self.api_url), init).await {
            Ok(response) => response,
            Err(error) => return Err(github_error(0, format!("GitHub could not be reached: {}", text::cut(&self.scrub(&error.message), 120)))),
        };
        let (ok, status) = (response.ok(), response.status);
        let json = response.json().await.unwrap_or(V::Null);
        if !ok {
            let message = json.get("message");
            let detail = if message.truthy() { format!(": {message}") } else { String::new() };
            let text = self.scrub(&format!("GitHub answered {status}{detail}"));
            if status == 401 {
                self.forget(token);
            }
            return Err(github_error(status, text::cut(&text, 300)));
        }
        Ok(json)
    }
    pub fn repo_path(&self, full_name: &V) -> Result<String> {
        let name = full_name.text();
        if !is_full_name(&name) {
            return Err(security_error(400, "That is not a GitHub repository name."));
        }
        Ok(format!("/repos/{}", encode_path(&name)))
    }
    async fn call(&self, token: &V, method: &str, full_name: &V, rest: &str, body: &V) -> Result<V> {
        self.api(&token.text(), method, &format!("{}{rest}", self.repo_path(full_name)?), body).await
    }
    /// The files a change touches, as GitHub compares the two commits from their merge base. Needs Contents: read. `page`: undefined is 1.
    pub async fn compare(&self, token: &V, full_name: &V, base: &V, head: &V, page: &V) -> Result<V> {
        let page = if page.is_undefined() { 1.0 } else { page.num() };
        let route = format!("/compare/{}...{}?per_page=100&page={}", text::encode_component(&base.text()), text::encode_component(&head.text()), js::json::number(page));
        self.call(token, "GET", full_name, &route, &V::Undefined).await
    }
    pub async fn create_check_run(&self, token: &V, full_name: &V, body: &V) -> Result<V> {
        self.call(token, "POST", full_name, "/check-runs", body).await
    }
    pub async fn update_check_run(&self, token: &V, full_name: &V, id: &V, body: &V) -> Result<V> {
        self.call(token, "PATCH", full_name, &format!("/check-runs/{}", js::json::number(id.num())), body).await
    }
    pub async fn branch_head(&self, token: &V, full_name: &V, branch: &V) -> Result<V> {
        self.call(token, "GET", full_name, &format!("/git/ref/heads/{}", encode_path(&branch.text())), &V::Undefined).await
    }
    pub async fn commit(&self, token: &V, full_name: &V, sha: &V) -> Result<V> {
        self.call(token, "GET", full_name, &format!("/git/commits/{}", text::encode_component(&sha.text())), &V::Undefined).await
    }
    pub async fn file_at(&self, token: &V, full_name: &V, file: &V, sha: &V) -> Result<V> {
        self.call(token, "GET", full_name, &format!("/contents/{}?ref={}", encode_path(&file.text()), text::encode_component(&sha.text())), &V::Undefined).await
    }
    /// The content is bytes: a file of a repository does not have to be UTF-8.
    pub async fn create_blob(&self, token: &V, full_name: &V, content: &[u8]) -> Result<V> {
        self.call(token, "POST", full_name, "/git/blobs", &obj! { "content": crypto::base64(content), "encoding": "base64" }).await
    }
    pub async fn create_tree(&self, token: &V, full_name: &V, body: &V) -> Result<V> {
        self.call(token, "POST", full_name, "/git/trees", body).await
    }
    pub async fn create_commit(&self, token: &V, full_name: &V, body: &V) -> Result<V> {
        self.call(token, "POST", full_name, "/git/commits", body).await
    }
    pub async fn create_ref(&self, token: &V, full_name: &V, ref_: &V, sha: &V) -> Result<V> {
        self.call(token, "POST", full_name, "/git/refs", &obj! { "ref": ref_, "sha": sha }).await
    }
    pub async fn create_pull(&self, token: &V, full_name: &V, body: &V) -> Result<V> {
        self.call(token, "POST", full_name, "/pulls", body).await
    }
    /// `state`: undefined is "open".
    pub async fn find_pulls(&self, token: &V, full_name: &V, head: &V, state: &V) -> Result<V> {
        let state = if state.is_undefined() { v("open") } else { state.clone() };
        self.call(token, "GET", full_name, &format!("/pulls?state={state}&head={}", text::encode_component(&head.text())), &V::Undefined).await
    }
}
/// `path.split('/').map(encodeURIComponent).join('/')`
pub fn encode_path(path: &str) -> String {
    path.split('/').map(text::encode_component).collect::<Vec<_>>().join("/")
}
