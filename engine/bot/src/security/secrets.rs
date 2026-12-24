use std::{borrow::Cow, collections::HashSet, fs, path::Path, sync::LazyLock};

use super::{
    git::{Exec, exec},
    inventory::{Hint, Inventory, ascii, named},
    lockfiles::read,
    patterns::TempFile,
    util::{Breather, mask},
};
use crate::prelude::*;

/// MonitorBot always passes a file of its own to Gitleaks, so the scanned repository cannot bring its own rules.
/// For other rules, set MONITORBOT_GITLEAKS_CONFIG to the path of a file.
const GITLEAKS_CONFIG: &str = "title = \"cState MonitorBot\"\n\n[extend]\nuseDefault = true\n";

/// Built-in token formats: id, title, pattern. They run when Gitleaks is not installed, and their matches are also masked in every AI
/// prompt. All of them are high-confidence shapes. They name ASCII letters only and stay on one line: `ascii` and `HINT` count on that.
const FORMATS: [(&str, &str, &str); 10] = [
    ("aws-access-key", "AWS access key id", r"\b(AKIA|ASIA)[A-Z0-9]{16}\b"),
    ("github-token", "GitHub token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b"),
    ("gitlab-token", "GitLab token", r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
    ("slack-token", "Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    ("stripe-live-key", "Stripe live secret key", r"\b[sr]k_live_[A-Za-z0-9]{20,}\b"),
    ("google-api-key", "Google API key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("anthropic-key", "Anthropic API key", r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"),
    ("openai-key", "OpenAI API key", r"\bsk-(?:proj-)?[A-Za-z0-9_-]{40,}\b"),
    ("private-key", "Private key block", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----"),
    ("jwt", "JSON Web Token", r"\beyJ[A-Za-z0-9_-]{10,8000}\.eyJ[A-Za-z0-9_-]{10,8000}\.[A-Za-z0-9_-]{10,8000}\b"),
];
/// The start of every format.
static HINT: LazyLock<Hint> = LazyLock::new(|| Hint::new("AKIA|ASIA|gh[pousr]_|github_pat_|glpat-|xox[abprs]-|k_live_|AIza|sk-[A-Za-z0-9_-]{20}|-----BEGIN |eyJ[A-Za-z0-9_-]{10}"));

/// `[name, pattern]`: the formats of known tokens.
pub fn token_formats() -> &'static [(&'static str, Re)] {
    static MADE: LazyLock<Vec<(&str, Re)>> = LazyLock::new(|| FORMATS.iter().map(|(id, _, pattern)| (*id, Re::new(pattern, "g"))).collect());
    &MADE
}
/// The name of a token format for a person.
pub fn token_title(id: &str) -> &'static str {
    FORMATS.iter().find(|(known, ..)| *known == id).map_or("", |(_, title, _)| title)
}
fn is_placeholder(text: &str) -> bool {
    re!("(?:example|your[_-]?|xxxx|changeme|placeholder|dummy|sample|fake|test_?key)", "i").test(text)
}
fn is_secret_file(file: &str) -> bool {
    re!(r"(?:^|\/)(?:\.env(?:\.[\w.-]+)?|id_rsa|id_ed25519|.*\.pem)$").test(file)
}

fn scan_text(file: &str, text: &str) -> Vec<V> {
    let (simple, mut hits) = (ascii(text), Vec::new());
    for line in HINT.lines(&simple) {
        let (row, simple) = (&text[line.start..line.end], &simple[line.start..line.end]);
        if row.len() > 2000 && text::len(row) > 2000 || is_placeholder(simple) {
            continue;
        }
        for (id, pattern) in token_formats() {
            hits.extend(pattern.all(simple).iter().map(|found| obj! { "rule": *id, "title": token_title(id), "file": file, "line": line.number, "secret": found.v(0) }));
        }
    }
    hits
}

/// NAME=value rows of an environment file where the name says that the value is a secret: the line and the value.
fn env_secrets(text: &str) -> Vec<(usize, String)> {
    let secret = |row: &str| {
        let (name, value) = row.split_once('=')?;
        let name = re!(r"^export\s+").swap(text::trim(name), "");
        if name.len() > 200 || !re!("^[A-Z0-9_]+$").test(&name) || !re!("SECRET|TOKEN|PASS|PWD|KEY|CREDENTIAL").test(&name) {
            return None;
        }
        let value = text::trim(value);
        let start = re!(r"^\S+").exec(value).map_or(0, |found| text::len(found.s(0)));
        if start < 12 || is_placeholder(value) || re!(r#"^["']?\$\{?"#).test(value) {
            return None;
        }
        let value = value.strip_prefix(['"', '\'']).unwrap_or(value);
        Some(value.strip_suffix(['"', '\'']).unwrap_or(value).to_string())
    };
    text.split('\n').enumerate().filter_map(|(at, row)| Some((at + 1, secret(row)?))).collect()
}
/// The secret values of one file, for masking only.
pub fn secrets_in(file: &str, text: &str) -> V {
    let mut out: Vec<V> = scan_text(file, text).iter().map(|hit| hit.get("secret")).collect();
    if is_secret_file(file) {
        out.extend(env_secrets(text).into_iter().map(|(_, secret)| V::from(secret)));
    }
    V::from_list(out)
}

/// Hide the body of every private key. The number of lines stays the same, also when the end of the key is missing.
fn mask_keys(text: &str) -> Cow<'_, str> {
    if !text.contains("PRIVATE KEY") {
        return Cow::Borrowed(text);
    }
    let (hide, mut left) = (|line: &str| re!("[A-Za-z0-9+/=]{16,}", "g").swap(line, "…"), 0);
    let rows = text.split('\n').map(|line| {
        if let Some(start) = re!("-----BEGIN (?:[A-Z0-9]{1,20} ){0,3}PRIVATE KEY(?: BLOCK)?-----").exec(line) {
            let (before, key) = line.split_at(start.start);
            left = if key.contains("-----END") { 0 } else { 400 };
            return format!("{before}{}", hide(key));
        }
        if left == 0 {
            return line.to_string();
        }
        let inside = !line.contains("-----END") && re!(r#"^(?:\d+: )?[\s"'`]*(?:[A-Za-z0-9+/=]+|[A-Za-z-]{4,20}: .*)?[\s"'`,;\\]*$"#).test(line);
        left = if inside { left - 1 } else { 0 };
        if left > 0 { re!(r"^((?:\d+: )?\s*)[^\r]*?(\r?)$").swap(line, "$1…$2") } else { hide(line) }
    });
    Cow::Owned(rows.collect::<Vec<_>>().join("\n"))
}
fn mask_tokens(text: &str) -> String {
    let simple = ascii(text);
    let (mut out, mut from) = (String::with_capacity(text.len()), 0);
    for line in HINT.lines(&simple) {
        out.push_str(&text[from..line.start]);
        from = line.end;
        let mut row = text[line.start..line.end].to_string();
        for (_, pattern) in token_formats() {
            for found in pattern.all(ascii(&row)).iter().rev() {
                row.replace_range(found.start..found.end, &mask(found.s(0)));
            }
        }
        out.push_str(&row);
    }
    out.push_str(&text[from..]);
    out
}
/// Replace every known secret value in a text with a mask, for prompts and excerpts. Line numbers do not change.
pub fn mask_secrets(text: &str, extra: &[String]) -> String {
    let mut out = mask_tokens(&mask_keys(text));
    let (mut seen, mut values) = (HashSet::new(), Vec::new());
    for value in extra {
        let rows = value.split('\n').map(text::trim).filter(|row| value.contains('\n') && text::len(row) >= 16 && !row.starts_with("-----"));
        values.extend(std::iter::once(&**value).chain(rows).filter(|value| text::len(value) >= 6 && seen.insert(*value)));
    }
    values.sort_by_cached_key(|value| std::cmp::Reverse(text::len(value)));
    for value in values {
        if out.contains(value) {
            out = out.replace(value, &format!("{}{}", mask(&value.replace('\n', " ")), "\n".repeat(value.matches('\n').count())));
        }
    }
    out
}

/// `path.relative(from, to)` for two absolute paths.
fn relative(from: &Path, to: &Path) -> String {
    let same = from.components().zip(to.components()).take_while(|(a, b)| a == b).count();
    let up = from.components().skip(same).map(|_| "..".into());
    up.chain(to.components().skip(same).map(|part| part.as_os_str().to_string_lossy())).collect::<Vec<_>>().join("/")
}

pub struct Secrets {
    binary: String,
    /// The path of the rules for Gitleaks. "" is `GITLEAKS_CONFIG`.
    config: String,
    timeout: f64,
}
impl Secrets {
    pub fn new(binary: String) -> Secrets {
        Secrets { binary, config: env::text("MONITORBOT_GITLEAKS_CONFIG"), timeout: 120_000.0 }
    }
    pub fn installed(&self) -> bool {
        !self.binary.is_empty() && Path::new(&self.binary).exists()
    }
    /// Values of the environment files. They are masked also when Gitleaks does not report them.
    fn known(inv: &Inventory) -> V {
        inv.files.list().iter().map(|file| file.get("path")).filter(|path| is_secret_file(path.s())).flat_map(|path| env_secrets(&inv.text(path.s()))).map(|(_, secret)| secret).collect()
    }
    /// Answers `{ hits: [{ rule, title, file, line, secret }], values, whole, note }`. A hit's secret is masked by the caller.
    /// `values`: more secrets to mask. `whole`: the tool read the checkout by itself, also the files that the inventory skipped.
    pub async fn scan(&self, directory: &Path, inv: &Inventory) -> Result<V> {
        if self.installed() {
            return Ok(match self.gitleaks(directory).await {
                Ok(hits) => obj! { "hits": hits, "values": Secrets::known(inv), "whole": true, "note": "Gitleaks" },
                Err(error) => obj! { "hits": arr![], "values": Secrets::known(inv), "note": format!("Gitleaks failed: {}", text::cut(&error.message, 120)), "failed": true },
            });
        }
        let (mut hits, mut breather) = (Vec::new(), Breather::new());
        for file in inv.files.list() {
            breather.breathe().await;
            let path = file.get("path");
            let secret_file = is_secret_file(path.s());
            if file.get("language").falsy() && !secret_file {
                continue;
            }
            let text = inv.text(path.s());
            if secret_file {
                hits.extend(env_secrets(&text).into_iter().map(|(line, secret)| obj! { "rule": "env-secret", "title": "Secret value in an environment file", "file": &path, "line": line, "secret": secret }));
            }
            hits.extend(scan_text(path.s(), &text));
        }
        Ok(obj! { "hits": hits, "note": format!("gitleaks not installed; checked {} built-in token formats", FORMATS.len()) })
    }
    async fn gitleaks(&self, directory: &Path) -> Result<V> {
        let (id, now) = (std::process::id(), js::now());
        // The scanned repository must not choose what Gitleaks reports. --config wins over its .gitleaks.toml, and its comments do not count.
        // Gitleaks always reads .gitleaksignore in the source folder, so that file has another name during the scan.
        let (ignore, aside) = (directory.join(".gitleaksignore"), directory.join(format!(".gitleaksignore-{id}-{now}")));
        let moved = match fs::rename(&ignore, &aside) {
            Ok(()) => true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => {
                let mut error = named(error, "rename", &ignore);
                error.message += &format!(" -> '{}'", aside.display());
                return Err(error);
            }
        };
        // When this fails, the next fetch restores the checkout.
        let _back = moved.then(|| OnDrop(|| drop(fs::rename(&aside, &ignore))));
        let report = TempFile::new(format!("gitleaks-{id}-{now}.json"));
        let own = if self.config.is_empty() { Some(TempFile::new(format!("gitleaks-{id}-{now}-{}.toml", crypto::random_hex(6)))) } else { None };
        if let Some(own) = &own {
            own.write(GITLEAKS_CONFIG)?;
        }
        let config = own.as_ref().map_or(Cow::Borrowed(&*self.config), |own| own.0.to_string_lossy());
        let (source, target) = (directory.to_string_lossy(), report.0.to_string_lossy());
        let args = ["detect", "--no-git", "--source", &source, "--config", &config, "--ignore-gitleaks-allow", "--report-format", "json", "--report-path", &target, "--exit-code", "0", "--no-banner"];
        let run = Exec { program: &self.binary, args: &args, cwd: None, env: None, input: None, timeout: self.timeout, max_output: 8 * 1024 * 1024, signal: None };
        exec(run).await.map_err(|error| Error::new(error.message))?;
        let text = if report.0.exists() { report.read()? } else { String::new() };
        let rows = if text.is_empty() { V::arr() } else { V::parse(&text)? };
        read(&rows, "map")?;
        if !rows.is_arr() {
            return Err(Error::named("TypeError", "rows.map is not a function"));
        }
        let (root, hits) = (files::resolve([directory]), V::arr());
        for row in rows.list() {
            let (rule, file) = (read(&row, "RuleID")?, row.get("File"));
            let Some(file) = file.as_str() else { return Err(Error::named("TypeError", format!("The \"paths[1]\" argument must be of type string. Received {}", file.text()))) };
            hits.push(obj! {
                "rule": &rule, "title": row.get("Description").or(&rule), "file": relative(&root, &files::resolve([directory, Path::new(file)])), "line": row.get("StartLine"), "secret": row.get("Secret")
            });
        }
        Ok(hits)
    }
}
