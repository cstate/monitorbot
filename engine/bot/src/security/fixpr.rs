//! Fix pull requests (off by default). The review model writes a patch, as for POST /findings/{id}/fix.
//! MonitorBot checks that the patch applies to the current head of the tracked branch, then makes a branch and a pull request
//! through the Git Data API. It never pushes with git, never merges and always says that a person must review the change.
use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    rc::Weak,
};

use super::{
    git::GitOptions,
    github::encode_path,
    service::SecurityService,
    store::SecurityStore,
    util::security_error,
};
use crate::prelude::*;

const MAX_FILES: usize = 5;
const MAX_FILE_BYTES: f64 = 400.0 * 1024.0;

fn refuse(message: impl Into<String>) -> Error {
    security_error(422, message).code("fix_pr_refused")
}
fn not_applicable(message: impl Into<String>) -> Error {
    security_error(422, message).code("fix_pr_not_applicable")
}
fn too_large(count: usize) -> Error {
    security_error(422, format!("The patch changes {count} files. cState opens a fix pull request for {MAX_FILES} files or fewer.")).code("fix_pr_too_large")
}
/// `value.key` where the work cannot go on without the value, as the TypeError on Node.
fn part(value: &V, key: &str) -> Result<V> {
    if value.is_nullish() { Err(Error::named("TypeError", format!("Cannot read properties of {value} (reading '{key}')"))) } else { Ok(value.get(key)) }
}
fn upstream(error: &Error) -> Option<f64> {
    if error.is("GitHubError") { error.get("upstream").as_num() } else { None }
}
fn one_line(title: &V) -> String {
    re!(r"\s+", "g").swap(title.text(), " ")
}

/// `a/src/x.js` or `b/src/x.js` or `/dev/null` from a ---/+++ line. Answers the path, or None for `/dev/null`.
fn patch_path(token: &str) -> Result<Option<String>> {
    let name = text::trim(token.split('\t').next().unwrap_or(""));
    if name == "/dev/null" {
        return Ok(None);
    }
    if name.starts_with('"') {
        return Err(refuse("The patch uses a file name that needs quoting. cState does not open a pull request for it."));
    }
    let file = name.strip_prefix("a/").or_else(|| name.strip_prefix("b/")).unwrap_or(name);
    if file.is_empty() || text::len(file) > 300 || file.contains('\0') || file.starts_with('/') || file.split('/').any(|part| matches!(part, "" | "." | "..") || part.eq_ignore_ascii_case(".git")) {
        return Err(refuse("The patch names a file path that cState does not write to."));
    }
    if re!(r"^\.github\/workflows\/", "i").test(file) {
        return Err(refuse("cState does not change workflow files. Make this change by hand."));
    }
    Ok(Some(file.into()))
}
/// The files a unified diff touches, and whether the patch creates them. Creates and modifies are allowed.
/// Deletes, renames, mode changes and binary patches are not.
pub fn parse_patch(diff: &V) -> Result<Vec<(String, bool)>> {
    if text::trim(diff.s()).is_empty() {
        return Err(refuse("The model did not return a patch."));
    }
    let unsupported = re!(r"^(?:GIT binary patch|Binary files |old mode |new mode |rename |copy |similarity index|deleted file mode|new file mode |index .* 12|diff --cc)");
    let (diff, mut files) = (diff.s().replace("\r\n", "\n"), Vec::<(String, bool)>::new());
    let mut lines = diff.split('\n').peekable();
    while let Some(line) = lines.next() {
        if unsupported.test(line) {
            return Err(refuse("The patch creates, renames, deletes or changes the mode of a file, or holds binary data. cState does not open a pull request for it."));
        }
        let Some(from) = line.strip_prefix("--- ") else { continue };
        let Some(to) = lines.next_if(|next| next.starts_with("+++ ")) else { continue };
        let create = patch_path(from)?.is_none();
        let Some(to) = patch_path(&to[4..])? else { return Err(refuse("The patch deletes a file. cState does not open a pull request for it.")) };
        match files.iter_mut().find(|(known, _)| *known == to) {
            Some(known) => known.1 = create,
            None => files.push((to, create)),
        }
    }
    match files.len() {
        0 => Err(refuse("The patch changes no file.")),
        1..=MAX_FILES => Ok(files),
        count => Err(too_large(count)),
    }
}

/// Every file below `root` with its content, in the order of the names.
fn walk(root: &Path, prefix: &str, out: &mut Vec<(String, Vec<u8>)>) -> Result<()> {
    let mut entries = fs::read_dir(root.join(prefix))?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(fs::DirEntry::file_name);
    for entry in entries {
        let (name, kind) = (entry.file_name().to_string_lossy().into_owned(), entry.file_type()?);
        let relative = if prefix.is_empty() { name } else { format!("{prefix}/{name}") };
        if kind.is_symlink() {
            return Err(refuse("The patch makes a symbolic link. cState does not open a pull request for it."));
        }
        if kind.is_dir() {
            walk(root, &relative, out)?;
        } else if kind.is_file() {
            out.push((relative, fs::read(entry.path())?));
        }
    }
    Ok(())
}
/// A new folder for this account only. It goes away with the value.
struct TempFolder(PathBuf);
impl TempFolder {
    fn new(prefix: &str) -> Result<TempFolder> {
        let at = std::env::temp_dir().join(format!("{prefix}{}", crypto::random_hex(6)));
        fs::DirBuilder::new().mode(0o700).create(&at)?;
        Ok(TempFolder(at))
    }
}
impl Drop for TempFolder {
    fn drop(&mut self) {
        let _ = remove_all(&self.0);
    }
}
struct Changed {
    path: String,
    content: Vec<u8>,
    mode: &'static str,
}

pub struct FixPrs {
    service: Weak<SecurityService>,
    store: Rc<SecurityStore>,
}
impl FixPrs {
    pub fn new(service: &Weak<SecurityService>, store: Rc<SecurityStore>) -> Result<FixPrs> {
        Ok(FixPrs { service: service.clone(), store })
    }
    fn s(&self) -> Rc<SecurityService> {
        self.service.upgrade().expect("the service lives as long as its parts")
    }

    pub async fn open(&self, id: &V, principal: &V) -> Result<V> {
        let s = self.s();
        let found = s.find_finding(id)?;
        let (finding, repo) = (found.get("finding"), found.get("repo"));
        s.assert_writable()?;
        need!(repo.get("host") == "github" && repo.get("auth_kind") == "app" && repo.get("github").truthy(), "Fix pull requests need a repository added through the GitHub App.", 409, "fix_pr_not_linked");
        need!(repo.get("fix_prs") == true, "Fix pull requests are off for this repository. An admin turns them on in the repository settings.", 409, "fix_pr_off");
        need!(finding.get("kind") != "secret", "A leaked secret needs to be revoked first. cState does not open a pull request for it.", 409, "fix_pr_kind");
        need!(finding.get("kind") != "advisory", "Update the package with your package manager. cState does not edit lockfiles.", 409, "fix_pr_kind");
        need!(finding.get("file").truthy() && finding.get("state") != "fixed", "This finding has no file to change, or it is fixed already.", 409, "fix_pr_kind");
        let (full, branch) = (repo.dig("github.full_name"), format!("cstate/fix-{}", finding.get("id")));
        let permissions = obj! { "contents": "write", "pull_requests": "write" };
        let token = v(s.github.token(&obj! { "installation_id": repo.dig("github.installation_id"), "repository": &full, "permissions": permissions }).await?);
        self.publish(&s, id, principal, &finding, &repo, &token, &full, &branch).await.map_err(|error| match upstream(&error) {
            Some(401.0 | 403.0 | 404.0) => security_error(409, "The cState GitHub App cannot write to this repository. Give it Contents and Pull requests write access in the GitHub App settings.").code("fix_pr_permission"),
            Some(_) => security_error(502, error.message).code("fix_pr_github"),
            None => error,
        })
    }
    async fn publish(&self, s: &Rc<SecurityService>, id: &V, principal: &V, finding: &V, repo: &V, token: &V, full: &V, branch: &str) -> Result<V> {
        // A pull request for this finding that is still open is returned as it is.
        if finding.get("fix_pr").truthy() {
            let head = format!("{}:{branch}", full.s().split('/').next().unwrap_or(""));
            let open = s.github.find_pulls(token, full, &v(head), &V::Undefined).await.unwrap_or_default();
            let same = open.find(|pull| pull.get("number") == finding.dig("fix_pr.number"));
            if same.truthy() {
                return Ok(obj! { "url": same.get("html_url"), "number": same.get("number"), "branch": branch });
            }
        }
        let answer = s.fix(id, principal).await?;
        let (diff, note) = (answer.get("diff"), answer.get("note"));
        let touched = parse_patch(&diff)?;
        let head_sha = s.github.branch_head(token, full, &repo.get("default_branch")).await?.dig("object.sha");
        if !re!("^[0-9a-f]{40}$").test(head_sha.text_or_empty()) {
            return Err(security_error(502, "GitHub did not return the head of the branch.").code("fix_pr_github"));
        }
        let head_commit = s.github.commit(token, full, &head_sha).await?;
        let result = self.apply_patch(s, token, full, &head_sha, diff.s(), &touched, repo).await?;
        let blobs = arr![];
        for file in &result {
            let blob = s.github.create_blob(token, full, &file.content).await?;
            blobs.push(obj! { "path": &file.path, "mode": file.mode, "type": "blob", "sha": part(&blob, "sha")? });
        }
        let base_tree = part(&part(&head_commit, "tree")?, "sha")?;
        let tree = s.github.create_tree(token, full, &obj! { "base_tree": base_tree, "tree": blobs }).await?;
        let title = format!("Fix: {}", text::cut(&one_line(&finding.get("title")), 100));
        let message = format!("{title}\n\nWritten by cState Security for finding {}. A person must review this change.", finding.get("id"));
        let commit = s.github.create_commit(token, full, &obj! { "message": message, "tree": part(&tree, "sha")?, "parents": arr![&head_sha] }).await?;
        s.github.create_ref(token, full, &v(format!("refs/heads/{branch}")), &part(&commit, "sha")?).await.map_err(|error| match upstream(&error) {
            Some(409.0 | 422.0) => security_error(409, format!("The branch {branch} exists already. Delete it on GitHub, then try again.")).code("fix_pr_branch_exists"),
            _ => error,
        })?;
        let body = obj! { "title": title, "head": branch, "base": repo.get("default_branch"), "body": pull_text(finding, repo, &note, &result), "draft": false };
        let pull = match s.github.create_pull(token, full, &body).await {
            Ok(pull) => pull,
            Err(error) => {
                // Do not leave a branch behind without a pull request.
                let _ = s.github.api(token.s(), "DELETE", &format!("{}/git/refs/heads/{}", s.github.repo_path(full)?, encode_path(branch)), &V::Undefined).await;
                return Err(error);
            }
        };
        let (url, number) = (part(&pull, "html_url")?, pull.get("number"));
        finding.set("fix_pr", obj! { "url": &url, "number": &number });
        finding.get("events").push(obj! { "at": now_iso(), "kind": "fix_pr_opened", "by": s.who(principal), "note": &url });
        s.persist(&repo.get("id"))?;
        let event = obj! {
            "repo": repo.get("name"), "finding": finding.get("id"), "severity": finding.get("severity"), "title": format!("Fix pull request opened for {}", repo.get("name")),
            "url": &url, "number": &number, "branch": branch
        };
        s.events.enqueue("security.fix_pr.opened", &event).await?;
        Ok(obj! { "url": url, "number": number, "branch": branch })
    }

    /// Apply the patch to the files as they are on the head of the tracked branch.
    async fn apply_patch(&self, s: &Rc<SecurityService>, token: &V, full: &V, head_sha: &V, diff: &str, touched: &[(String, bool)], repo: &V) -> Result<Vec<Changed>> {
        let (work, patch) = (TempFolder::new("cstate-fix-")?, TempFolder::new("cstate-fixp-")?);
        let patch_file = patch.0.join("change.patch");
        let mut before: Vec<(&str, Vec<u8>)> = Vec::new();
        for (file, create) in touched {
            let current = match s.github.file_at(token, full, &v(file), head_sha).await {
                Err(error) if upstream(&error) != Some(404.0) => return Err(error),
                other => other.unwrap_or(V::Null),
            };
            if *create {
                return Err(not_applicable(if current.truthy() { format!("The patch creates {file}, which exists already.") } else { format!("The patch creates {file}. cState writes only changes to existing files.") }));
            }
            if current.falsy() {
                return Err(not_applicable(format!("The patch changes {file}, which is not on {}.", repo.get("default_branch"))));
            }
            if current.is_arr() || current.get("type") != "file" || current.get("encoding") != "base64" || current.get("size").num() > MAX_FILE_BYTES {
                return Err(not_applicable(format!("{file} is too large or is not a regular file.")));
            }
            let content = current.get("content").as_str().map(crypto::from_base64).ok_or_else(|| Error::named("TypeError", "GitHub sent a file without its content."))?;
            if content.contains(&0) {
                return Err(not_applicable(format!("{file} is a binary file.")));
            }
            let target = work.0.join(file);
            fs::create_dir_all(target.parent().unwrap_or(&work.0))?;
            fs::write(&target, &content)?;
            before.push((file, content));
        }
        fs::write(&patch_file, format!("{}\n", diff.replace("\r\n", "\n").trim_end_matches('\n')))?;
        let options = GitOptions { cwd: Some(&work.0), ..GitOptions::default() };
        if s.git.git(&["apply", "--recount", "--whitespace=nowarn", &patch_file.to_string_lossy()], options).await.is_err() {
            return Err(not_applicable(format!("The patch does not apply to the current head of {}. Run a new scan and try again.", repo.get("default_branch"))));
        }
        let mut after = Vec::new();
        walk(&work.0, "", &mut after)?;
        // git reads more forms of a patch than parse_patch does. Only files that were checked above may come out of it.
        if let Some((file, _)) = after.iter().find(|(file, _)| !before.iter().any(|(known, _)| known == file)) {
            return Err(refuse(format!("The patch writes {}, which it does not name as a changed file.", text::cut(file, 200))));
        }
        if before.iter().any(|(file, _)| !after.iter().any(|(left, _)| left == file)) {
            return Err(refuse("The patch deletes a file. cState does not open a pull request for it."));
        }
        let mut changed = Vec::new();
        for (path, content) in after {
            if !before.iter().any(|(known, old)| *known == path && *old == content) {
                let mode = self.mode_of(s, repo, &path).await;
                changed.push(Changed { path, content, mode });
            }
        }
        match changed.len() {
            0 => Err(refuse("The patch changes nothing.")),
            1..=MAX_FILES => Ok(changed),
            count => Err(too_large(count)),
        }
    }
    /// Keep the executable bit of a file. The local checkout is at the last scanned commit, which is near enough.
    async fn mode_of(&self, s: &Rc<SecurityService>, repo: &V, file: &str) -> &'static str {
        let checkout = self.store.checkout(&repo.get("id").text());
        let options = GitOptions { cwd: Some(&checkout), ..GitOptions::default() };
        match s.git.git(&["ls-tree", "HEAD", "--", file], options).await {
            Ok(listing) if listing.split(' ').next() == Some("100755") => "100755",
            _ => "100644",
        }
    }
}

/// The text of the pull request.
fn pull_text(finding: &V, repo: &V, note: &V, changed: &[Changed]) -> String {
    let hit = finding.get("excerpt").map(|row| v(format!("{:>4}{} {}", row.get("line").text(), if row.get("hit").truthy() { " >" } else { "  " }, row.get("text")))).join("\n");
    let after = |before: &str, value: V, end: &str| if value.truthy() { format!("{before}{value}{end}") } else { String::new() };
    let mut lines = vec![
        format!("cState Security found a problem in `{}` and wrote this change to fix it.", repo.get("name")),
        String::new(),
        "**A person must review this pull request before it is merged.** An AI model wrote the change. It can be wrong or incomplete. cState did not run the code or its tests.".into(),
        String::new(),
        format!("**Finding:** {}", one_line(&finding.get("title"))),
        format!("**Severity:** {}{}", finding.get("severity"), after(" (", finding.get("cwe"), ")")),
        format!("**Where:** `{}{}`", finding.get("file"), after(":", finding.get("start_line"), "")),
    ];
    if !hit.is_empty() {
        lines.extend(["", "**Evidence**", "", "```", &hit, "```"].map(String::from));
    }
    for (label, value) in [("How it is exploited", finding.get("exploit")), ("Verifier note", finding.get("verifier_note")), ("What this change does", note.clone())] {
        if value.truthy() {
            lines.extend([String::new(), format!("**{label}:** {value}")]);
        }
    }
    let files: Vec<String> = changed.iter().map(|file| format!("`{}`", file.path)).collect();
    lines.extend([String::new(), format!("**Files changed:** {}", files.join(", ")), String::new()]);
    lines.push(format!("How to check: read the diff, run your tests and try the case above. Finding id: `{}`.", finding.get("id")));
    text::cut(&lines.join("\n"), 60000).to_string()
}
