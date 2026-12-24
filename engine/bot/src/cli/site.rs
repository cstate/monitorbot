//! `site`: looks at a folder and says as JSON if it is the repository of a cState page. The app asks this before it adds the page.
use std::{fs, path::Path, process::Stdio};

use crate::{prelude::*, setup::site::read_site};

/// What git answers, or "" when it cannot.
async fn git(folder: &Path, args: &[&str]) -> String {
    let done = tokio::process::Command::new("git").arg("-C").arg(folder).args(args).stdin(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true).output().await;
    done.ok().filter(|done| done.status.success()).map(|done| text::trim(&String::from_utf8_lossy(&done.stdout)).to_string()).unwrap_or_default()
}
async fn look(folder: &Path) -> Result<V> {
    let problem = |text: &str| Ok(obj! { "problem": text });
    let (site, root) = (read_site(folder)?, git(folder, &["rev-parse", "--show-toplevel"]).await);
    let issues = folder.join("content").join("issues");
    if !folder.exists() {
        return problem("This folder does not exist.");
    }
    if root.is_empty() {
        return problem("This folder is not a git repository.");
    }
    if site.falsy() || site.get("systems").is_empty() && !issues.exists() {
        return problem("This is not the repository of a cState page. It needs a Hugo config with your systems, or a content/issues folder.");
    }
    if fs::canonicalize(&root)? != fs::canonicalize(folder)? {
        return problem(&format!("Choose the top folder of the repository: {root}"));
    }
    let (branch, remote) = (git(folder, &["symbolic-ref", "--short", "HEAD"]).await, git(folder, &["remote", "get-url", "origin"]).await);
    if branch.is_empty() {
        return problem("The repository is not on a branch. Check out the branch that your page is built from.");
    }
    if remote.is_empty() {
        return problem("The repository has no remote named origin, so a post cannot reach your page.");
    }
    let posts = fs::read_dir(&issues).map_or(0, |entries| entries.flatten().filter(|entry| { let name = entry.file_name().to_string_lossy().into_owned(); name.ends_with(".md") && !name.starts_with('_') }).count());
    let url = site.get("url");
    let sample = re!(r"\b(?:example\.(?:com|org|net)|localhost)\b").test(url.s());
    Ok(obj! {
        "title": site.get("title"), "url": if sample { V::Null } else { url }, "branch": branch, "remote": re!(r"(\w:\/\/)[^/@\s]+@").swap(remote, "$1"),
        "systems": site.get("systems").len(), "posts": posts
    })
}
pub async fn run(args: &[String]) -> Result<()> {
    let folder = files::resolve([args.first().map_or(".", String::as_str)]);
    let said = look(&folder).await.unwrap_or_else(|error| obj! { "problem": error.message });
    log_info!("{}", said.json());
    Ok(())
}
