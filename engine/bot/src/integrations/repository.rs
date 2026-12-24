//! Publishes a file through the API of GitHub or GitLab, for a status site without a checkout on this computer.
use url::Url;

use crate::{imports::providers::parse_json, prelude::*};

const PLAIN: [&str; 4] = ["data/monitorbot/components.json", "data/monitorbot/metrics.json", "data/monitorbot/upstreams.json", "config/_default/hugo.json"];
pub fn validate_content_path(file: &str) -> Result<&str> {
    if !PLAIN.contains(&file)
        && (!re!(r"^content\/(issues|experiments|release-notes|changelog|roadmap|evals|agent-runs|decisions|research)\/[a-zA-Z0-9_./-]+\.md$").test(file) || file.split('/').any(|part| matches!(part, "." | ".." | "")))
    {
        throw!("Only Markdown files inside a supported content section may be published.");
    }
    Ok(file)
}

pub struct RepositoryPublisher {
    github: bool,
    base: Url,
    repository: String,
    branch: String,
    token: String,
}
impl RepositoryPublisher {
    pub fn new(provider: &str, base_url: Option<String>, repository: Option<String>, branch: Option<String>, token: Option<String>) -> Result<RepositoryPublisher> {
        let github = provider == "github";
        let filled = |text: Option<String>| text.filter(|text| !text.is_empty());
        let base_url = filled(base_url).unwrap_or_else(|| if github { "https://api.github.com/" } else { "https://gitlab.com/api/v4/" }.into());
        let mut base = Url::parse(&base_url).map_err(|_| Error::named("TypeError", "Invalid URL").code("ERR_INVALID_URL"))?;
        let empty = |part: Option<&str>| part.unwrap_or_default().is_empty();
        let safe = base.scheme() == "https" && base.username().is_empty() && empty(base.password()) && empty(base.query()) && empty(base.fragment());
        let (Some(repository), Some(branch), Some(token)) = (filled(repository), filled(branch), filled(token)) else { return Err(incomplete()) };
        if !matches!(provider, "github" | "gitlab") || !safe || github && !re!(r"^[\w.-]+\/[\w.-]+$").test(&repository) {
            return Err(incomplete());
        }
        if !base.path().ends_with('/') {
            base.set_path(&format!("{}/", base.path()));
        }
        Ok(RepositoryPublisher { github, base, repository, branch, token })
    }
    /// The answer, or null when a GET finds nothing.
    async fn request(&self, url: &Url, method: &str, payload: Option<V>) -> Result<V> {
        let mut init = Init::get().method(method).redirect(Redirect::Error).timeout(15_000.0).header("Content-Type", "application/json").header("User-Agent", "cstate-monitorbot");
        init = if self.github {
            init.header("Accept", "application/vnd.github+json").header("Authorization", format!("Bearer {}", self.token)).header("X-GitHub-Api-Version", "2022-11-28")
        } else {
            init.header("PRIVATE-TOKEN", self.token.as_str())
        };
        init.body = payload.map(|payload| payload.json().into_bytes());
        let response = fetch(url.as_str(), init).await?;
        if response.status == 404 && method == "GET" {
            return Ok(V::Null);
        }
        need!(response.ok(), format!("Repository publisher returned HTTP {}.", response.status), 502);
        parse_json(&response.text().await?)
    }
    pub async fn publish(&self, content: &str, file_path: &str, create: bool) -> Result<()> {
        validate_content_path(file_path)?;
        let encoded = |text: &str| text::encode_component(text);
        let endpoint = if self.github {
            format!("repos/{}/contents/{}", self.repository, file_path.split('/').map(encoded).collect::<Vec<_>>().join("/"))
        } else {
            format!("projects/{}/repository/files/{}", encoded(&self.repository), encoded(file_path))
        };
        let endpoint = self.base.join(&endpoint).map_err(|_| Error::named("TypeError", "Invalid URL").code("ERR_INVALID_URL"))?;
        let mut lookup = endpoint.clone();
        lookup.query_pairs_mut().append_pair("ref", &self.branch);
        let existing = self.request(&lookup, "GET", None).await?;
        if existing.get("encoding") == "base64" && String::from_utf8_lossy(&crypto::from_base64(&existing.get("content").text_or_empty())) == content {
            return Ok(());
        }
        need!(!create || existing.falsy(), "An unmanaged content file already exists.", 409);
        need!(existing.get("type").falsy() || existing.get("type") == "file", "Publisher target is not a regular file.", 409);
        let payload = obj! { "branch": self.branch.as_str(), "content": crypto::base64(content) };
        let method = if self.github {
            payload.assign(&obj! { "message": "Publish cState operational update", ..existing.truthy().then(|| obj! { "sha": existing.get("sha") }) });
            "PUT"
        } else {
            payload.assign(&obj! { "encoding": "base64", "commit_message": "Publish cState operational update", ..existing.truthy().then(|| obj! { "last_commit_id": existing.get("last_commit_id") }) });
            if existing.truthy() { "PUT" } else { "POST" }
        };
        self.request(&endpoint, method, Some(payload)).await?;
        Ok(())
    }
}
fn incomplete() -> Error {
    Error::new("Repository publishing needs an HTTPS API URL, repository, explicit branch, and token.")
}
