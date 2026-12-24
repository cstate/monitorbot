use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
};

use super::{lockfiles::is_lockfile, util::Breather};
use crate::prelude::*;

const SKIP_DIRECTORIES: [&str; 20] = [
    ".git", "node_modules", "vendor", "dist", "build", "out", "target", ".next", ".nuxt", ".venv", "venv", "__pycache__", "coverage", ".gradle", "Pods", "DerivedData", ".idea", "bower_components", "storage", ".cache",
];
const MANIFESTS: [&str; 7] = ["package.json", "composer.json", "pyproject.toml", "go.mod", "Cargo.toml", "Gemfile", "Package.swift"];
/// The source text that stays in memory. Later steps read the rest from disk.
const TEXT_IN_MEMORY: f64 = 96.0 * 1024.0 * 1024.0;

/// The files of a checkout, as `inventory()` answers on Node.
pub struct Inventory {
    pub directory: PathBuf,
    /// `[{ path, size, hash, language }]`
    pub files: V,
    /// The texts in memory. `text()` also reads the other files from the disk.
    pub texts: RefCell<HashMap<String, Rc<str>>>,
    /// Language → number of files.
    pub languages: V,
    pub frameworks: V,
    pub lockfiles: V,
    pub manifests: V,
    /// `[{ file, line, text }]`
    pub entry_points: V,
    pub bytes: f64,
    /// Null, or the limit that stopped the walk.
    pub limit: V,
    pub skipped: f64,
    /// Files that a step did not read to the end.
    pub cut: RefCell<HashSet<String>>,
    pub structure: String,
    /// The paths in `files`. Only these can be read.
    pub known: HashSet<String>,
}
impl Inventory {
    /// The text of a file that the walk found, or an empty text. So a name from an AI answer never leaves the checkout.
    pub fn text(&self, file: &str) -> Rc<str> {
        if let Some(text) = self.texts.borrow().get(file) {
            return text.clone();
        }
        let raw = if self.known.contains(file) { fs::read(self.directory.join(file)).unwrap_or_default() } else { Vec::new() };
        Rc::from(String::from_utf8_lossy(&raw))
    }
    /// True for a file that is in the checkout but was not read (too large, binary, a link, past a limit) or not read to its end.
    /// Nobody knows what such a file holds now, so nothing in it may be called fixed.
    pub fn unread(&self, file: &str) -> bool {
        use std::io::ErrorKind::{NotADirectory, NotFound};
        self.cut.borrow().contains(file) || !self.known.contains(file) && {
            let at = files::normal(Path::new(&format!("{}/{file}", self.directory.display())));
            fs::symlink_metadata(at).map_or_else(|error| !matches!(error.kind(), NotFound | NotADirectory), |_| true)
        }
    }
}

pub fn default_limits() -> V {
    obj! { "max_bytes": 1024 * 1024 * 1024, "max_file_bytes": 400 * 1024, "max_files": 40000, "max_ms": 20 * 60 * 1000 }
}

/// An error of the file system with the text of Node: `ENOENT: no such file or directory, open '/a/b'`.
pub(super) fn named(error: std::io::Error, call: &str, at: &Path) -> Error {
    let mut error = Error::from(error);
    error.message = format!("{}, {call} '{}'", error.message, at.display());
    error
}
/// `path.extname(file)`
fn extension(file: &str) -> &str {
    let name = file.rsplit('/').next().unwrap_or(file);
    match name.rfind('.') {
        Some(at) if at > 0 && name != ".." => &name[at..],
        _ => "",
    }
}
fn language_of(file: &str) -> Option<&'static str> {
    Some(match extension(file) {
        ".js" | ".mjs" | ".cjs" | ".jsx" => "javascript",
        ".ts" | ".tsx" => "typescript",
        ".php" => "php",
        ".py" => "python",
        ".rb" => "ruby",
        ".go" => "go",
        ".rs" => "rust",
        ".java" => "java",
        ".kt" => "kotlin",
        ".swift" => "swift",
        ".cs" => "csharp",
        ".c" | ".h" => "c",
        ".cpp" => "cpp",
        ".vue" => "vue",
        ".svelte" => "svelte",
        ".astro" => "astro",
        ".sh" => "shell",
        ".sql" => "sql",
        ".yml" | ".yaml" => "yaml",
        ".json" => "json",
        ".toml" => "toml",
        ".env" => "env",
        ".html" => "html",
        ".twig" => "twig",
        _ => return None,
    })
}
/// Pictures, archives and minified files. No step reads them.
pub fn is_binary(name: &str) -> bool {
    matches!(
        extension(name),
        ".png" | ".jpg" | ".jpeg" | ".gif" | ".webp" | ".ico" | ".pdf" | ".zip" | ".gz" | ".tar" | ".woff" | ".woff2" | ".ttf" | ".otf" | ".eot" | ".mp3" | ".mp4" | ".mov" | ".exe" | ".dll" | ".so" | ".dylib" | ".class" | ".jar" | ".bin" | ".psd" | ".sketch" | ".wasm" | ".map"
    ) || name.ends_with(".min.js")
        || name.ends_with(".min.css")
}
pub fn is_source(file: &str) -> bool {
    language_of(file).is_some_and(|language| !matches!(language, "sql" | "yaml" | "json" | "toml" | "env" | "html" | "twig"))
}
fn framework_hints() -> [(&'static str, &'static Re); 13] {
    [
        ("express", re!(r#"["']express["']"#)),
        ("next", re!(r#"["']next["']"#)),
        ("laravel", re!(r"laravel\/framework")),
        ("symfony", re!(r"symfony\/framework-bundle")),
        ("django", re!(r"\bdjango\b", "i")),
        ("flask", re!(r"\bflask\b", "i")),
        ("fastapi", re!(r"\bfastapi\b", "i")),
        ("rails", re!(r"\brails\b")),
        ("react", re!(r#"["']react["']"#)),
        ("vue", re!(r#"["']vue["']"#)),
        ("gin", re!(r"gin-gonic\/gin")),
        ("fastify", re!(r#"["']fastify["']"#)),
        ("hono", re!(r#"["']hono["']"#)),
    ]
}
fn is_route(line: &str) -> bool {
    [
        re!(r#"\b(?:app|router|server|api)\.(?:get|post|put|patch|delete|all|use)\s*\(\s*['"`]"#),
        re!(r"\bRoute::(?:get|post|put|patch|delete|any|resource|apiResource)\b"),
        re!(r"@(?:app|bp|router)\.(?:route|get|post|put|delete)\b"),
        re!(r#"\bpath\(\s*['"]"#),
        re!(r#"\b(?:get|post|put|delete)\s+['"]\/[\w/:-]*['"]\s+do\b"#),
        re!(r"\bhttp\.HandleFunc\("),
        re!(r"export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE)\b"),
    ]
    .iter()
    .any(|pattern| pattern.test(line))
}
/// The lines that can be a route: every pattern of `is_route` needs one of these words. One pass over the text finds them.
fn route_hint() -> &'static Hint {
    static HINT: std::sync::LazyLock<Hint> = std::sync::LazyLock::new(|| {
        Hint::new(r#"(?:app|router|server|api)\.(?:get|post|put|patch|delete|all|use)|Route::|@bp\.|path\(|(?:get|post|put|delete)\s+['"]/|http\.HandleFunc\(|function\s+(?:GET|POST|PUT|PATCH|DELETE)|router\.route"#)
    });
    &HINT
}

/// The text with the same length in bytes and ASCII letters only. JavaScript sees every other letter as no part of a word, so a
/// pattern that names ASCII letters only finds the same places. Spaces and line ends outside of ASCII stay what they are.
pub(super) fn ascii(text: &str) -> Cow<'_, str> {
    if text.is_ascii() {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let other = match c {
            c if c.is_ascii() => {
                out.push(c);
                continue;
            }
            '\u{2028}' | '\u{2029}' => '\r',
            '\u{feff}' => '\u{b}',
            c if c.is_whitespace() && c != '\u{85}' => '\u{b}',
            _ => '\u{1}',
        };
        out.extend(std::iter::repeat_n(other, c.len_utf8()));
    }
    Cow::Owned(out)
}
/// A quick look at a whole text for the few lines that a slower pattern must read.
pub(super) struct Hint(fancy_regex::Regex);
/// A line of a text: its number from 1, and where it starts and ends in bytes.
pub(super) struct Line {
    pub number: usize,
    pub start: usize,
    pub end: usize,
}
impl Hint {
    /// `pattern` in the notation of the Rust library.
    pub fn new(pattern: &str) -> Hint {
        Hint(fancy_regex::Regex::new(pattern).unwrap_or_else(|error| panic!("the pattern is not valid: {pattern}: {error}")))
    }
    /// The lines that hold a match, in their order. Give it the answer of `ascii`.
    pub fn lines<'a>(&'a self, text: &'a str) -> impl Iterator<Item = Line> + 'a {
        let (mut from, mut number) = (0, 1);
        std::iter::from_fn(move || {
            if from >= text.len() {
                return None;
            }
            let at = self.0.find_from_pos(text, from).ok()??.start();
            let start = text[from..at].rfind('\n').map_or(from, |before| from + before + 1);
            number += text.as_bytes()[from..start].iter().filter(|byte| **byte == b'\n').count();
            let end = text[at..].find('\n').map_or(text.len(), |after| at + after);
            let line = Line { number, start, end };
            from = end + 1;
            number += 1;
            Some(line)
        })
    }
}

struct Listed {
    file: String,
    size: f64,
    lock: bool,
    manifest: bool,
    turn: u8,
}
fn units(a: &str, b: &str) -> std::cmp::Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}
/// `[...new Set(names)].sort().join('|')`
fn joined(names: impl IntoIterator<Item = V>) -> String {
    let mut names: Vec<String> = names.into_iter().map(|name| name.text()).collect();
    names.sort_by(|a, b| units(a, b));
    names.join("|")
}

/// Walk the checkout. Skips vendored, generated and binary files. Stops at a limit and says which one.
pub async fn inventory(directory: &Path, limits: &V) -> Result<Inventory> {
    let max = default_limits().with(limits);
    let [max_bytes, max_file_bytes, max_files, max_ms] = ["max_bytes", "max_file_bytes", "max_files", "max_ms"].map(|name| max.get(name).num());
    let (started, mut breather) = (js::now(), Breather::new());
    let (mut limit, mut skipped, mut listed) = (None, 0.0, Vec::new());

    let read = |relative: &str| -> std::vec::IntoIter<(String, fs::FileType)> {
        let Ok(entries) = fs::read_dir(directory.join(relative)) else { return Vec::new().into_iter() };
        let mut entries: Vec<(String, fs::FileType)> = entries.filter_map(|entry| entry.ok().and_then(|entry| Some((entry.file_name().to_string_lossy().into_owned(), entry.file_type().ok()?)))).collect();
        entries.sort_by(|a, b| text::locale_compare(&a.0, &b.0));
        entries.into_iter()
    };
    // The folders that are open now, each with the entries that are left. A deep folder needs no deep stack.
    let mut open = vec![(String::new(), read(""))];
    'walk: while let Some((folder, entries)) = open.last_mut() {
        let Some((name, kind)) = entries.next() else {
            open.pop();
            continue;
        };
        if js::now() - started > max_ms {
            limit = Some("limit_time");
            break 'walk;
        }
        let file = if folder.is_empty() { name.clone() } else { format!("{folder}/{name}") };
        if kind.is_symlink() {
            skipped += 1.0;
        } else if kind.is_dir() {
            if !SKIP_DIRECTORIES.contains(&&*name) {
                breather.breathe().await;
                let entries = read(&file);
                open.push((file, entries));
            }
        } else if kind.is_file() {
            let (lock, manifest, full) = (is_lockfile(&name), MANIFESTS.contains(&&*name), directory.join(&file));
            let size = fs::metadata(&full).map_err(|error| named(error, "stat", &full))?.len() as f64;
            if is_binary(&name) || size > max_file_bytes && !lock && !manifest || size > 8.0 * 1024.0 * 1024.0 {
                skipped += 1.0;
                continue;
            }
            listed.push(Listed { file, size, lock, manifest, turn: if lock || manifest { 0 } else if is_source(&name) { 1 } else { 2 } });
        }
    }

    // Lockfiles and code come first, so a repository over a limit loses its data files and not its packages.
    let mut order: Vec<usize> = (0..listed.len()).collect();
    order.sort_by_key(|at| listed[*at].turn);
    let (mut found, mut texts, mut hints): (Vec<(usize, V)>, HashMap<String, Rc<str>>, HashSet<&str>) = Default::default();
    let (languages, lockfiles, manifests, entry_points) = (V::obj(), V::arr(), V::arr(), V::arr());
    let (mut bytes, mut text_bytes) = (0.0, 0.0);
    for at in order {
        let Listed { file, size, lock, manifest, .. } = &listed[at];
        breather.breathe().await;
        if js::now() - started > max_ms {
            limit = Some("limit_time");
            break;
        }
        if found.len() as f64 >= max_files {
            limit = Some("limit_files");
            break;
        }
        // Only what is read counts. A folder of videos must not stop the scan of the code next to it.
        if bytes + size > max_bytes {
            limit = Some("limit_size");
            break;
        }
        bytes += size;
        let full = directory.join(file);
        let raw = fs::read(&full).map_err(|error| named(error, "open", &full))?;
        if raw[..raw.len().min(8000)].contains(&0) {
            skipped += 1.0;
            continue;
        }
        let (name, language) = (file.rsplit('/').next().unwrap_or(file), language_of(file));
        found.push((at, obj! { "path": file, "size": *size, "hash": crypto::sha1_hex(&raw), "language": language }));
        if let Some(language) = language {
            languages.set(language, languages.get(language).num_or(0.0) + 1.0);
        }
        let (listing, source) = (*lock || *manifest, is_source(name));
        if !listing && !source {
            continue;
        }
        let text: Rc<str> = Rc::from(String::from_utf8_lossy(&raw));
        if listing {
            (if *lock { &lockfiles } else { &manifests }).push(file);
            if *manifest {
                let text = ascii(&text);
                hints.extend(framework_hints().iter().filter(|(_, pattern)| pattern.test(&text)).map(|(hint, _)| hint));
            }
        }
        if source {
            text_bytes += size;
            if entry_points.len() < 400 {
                let simple = ascii(&text);
                let routes = route_hint().lines(&simple).filter(|line| is_route(&simple[line.start..line.end])).take(400 - entry_points.len());
                routes.for_each(|line| entry_points.push(obj! { "file": file, "line": line.number, "text": text::cut(text::trim(&text[line.start..line.end]), 160) }));
            }
        }
        if listing || text_bytes < TEXT_IN_MEMORY {
            texts.insert(file.clone(), text);
        }
    }
    found.sort_by_key(|(at, _)| *at);
    let mut frameworks: Vec<&str> = hints.into_iter().collect();
    frameworks.sort_unstable();
    let structure = crypto::sha1_hex(format!("{}#{}", joined(manifests.concat(&lockfiles).list()), joined(entry_points.map(|point| point.get("file")).unique().list())));
    Ok(Inventory {
        directory: directory.into(),
        known: found.iter().map(|(_, file)| file.get("path").text()).collect(),
        files: V::from_list(found.into_iter().map(|(_, file)| file).collect()),
        texts: RefCell::new(texts),
        languages,
        frameworks: frameworks.into(),
        lockfiles,
        manifests,
        entry_points,
        bytes,
        limit: limit.into(),
        skipped,
        cut: RefCell::default(),
        structure,
    })
}
