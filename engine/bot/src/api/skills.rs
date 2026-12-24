use std::{
    collections::HashMap,
    fs,
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use yaml_rust2::{
    parser::{Event, Parser, Tag},
    scanner::TScalarStyle,
};

use crate::prelude::*;

// Agent skills: one folder per skill with a SKILL.md at its root, kept beside the private state.
const MAX_FILES: usize = 40;
const FILE_BYTES: usize = 256 * 1024;
const TOTAL_BYTES: usize = 1024 * 1024;
const DEPTH: usize = 4;
const MAX_SKILLS: usize = 200;
const CATEGORIES: [&str; 5] = ["incident", "security", "deploy", "monitoring", "general"];

/// The slug when it is a valid one.
fn valid_slug(slug: &V) -> Option<&str> {
    slug.as_str().filter(|slug| re!("^[a-z0-9][a-z0-9-]{0,63}$").test(slug))
}
/// The reason that a relative file path is refused.
pub fn path_problem(file: &V) -> Option<String> {
    let Some(file) = file.as_str().filter(|file| !file.is_empty()) else { return Some("File path is empty.".into()) };
    if !re!(r"^[A-Za-z0-9._\/-]+$").test(file) {
        return Some(format!("File path \"{}\" uses characters outside A-Z a-z 0-9 . _ / -.", text::cut(file, 80)));
    }
    let parts: Vec<&str> = file.split('/').collect();
    if parts.iter().any(|part| part.is_empty() || *part == "..") {
        return Some(format!("File path \"{file}\" must be relative, without \"..\", \"//\" or a leading or trailing \"/\"."));
    }
    if parts.iter().any(|part| part.starts_with('.')) {
        return Some(format!("File path \"{file}\" is hidden. Hidden files are not accepted."));
    }
    (parts.len() > DEPTH).then(|| format!("File path \"{file}\" is deeper than {DEPTH} levels."))
}
/// sha256 over path NUL content NUL for each file, files sorted by path in byte order.
fn skill_checksum(files: &[(String, String)]) -> String {
    let all: Vec<u8> = files.iter().flat_map(|(path, content)| [path.as_bytes(), b"\0", content.as_bytes(), b"\0"].concat()).collect();
    crypto::sha256_hex(all)
}
/// Checks a file list against the file rules. Answers the reason it is refused.
pub fn files_problem(files: &V) -> Option<String> {
    if !files.is_arr() || files.is_empty() || files.len() > MAX_FILES {
        return Some(format!("A skill has 1 to {MAX_FILES} files."));
    }
    let (mut seen, mut total): (Vec<String>, usize) = Default::default();
    for file in files.list() {
        let (path, content) = (file.get("path"), file.get("content"));
        let Some(content) = content.as_str().filter(|_| file.is_object()) else { return Some("Each file needs a path and text content.".into()) };
        if let Some(problem) = path_problem(&path) {
            return Some(problem);
        }
        let key = path.s().to_ascii_lowercase();
        if seen.contains(&key) {
            return Some(format!("File path \"{path}\" is used twice."));
        }
        seen.push(key);
        if content.contains('\0') {
            return Some(format!("File \"{path}\" is not UTF-8 text."));
        }
        if content.len() > FILE_BYTES {
            return Some(format!("File \"{path}\" is larger than 256 KB."));
        }
        total += content.len();
    }
    if total > TOTAL_BYTES {
        return Some("The skill is larger than 1 MB.".into());
    }
    let both = seen.iter().flat_map(|key| key.match_indices('/').map(|(cut, _)| &key[..cut])).find(|folder| seen.iter().any(|key| key == folder));
    if let Some(folder) = both {
        return Some(format!("\"{folder}\" is both a file and a folder."));
    }
    (!files.some(|file| file.get("path") == "SKILL.md")).then(|| "A skill needs a SKILL.md file at its root.".into())
}

// ---------- the YAML of a frontmatter, with the values that the core schema gives ----------
/// Deeper than any real frontmatter, and far from the end of the stack.
const YAML_DEPTH: usize = 500;
/// An anchor may be used up to about 100 times, counted with the aliases inside it, so a small text cannot grow without end.
const YAML_ALIASES: usize = 100;
#[derive(Default)]
struct Anchor {
    value: V,
    holds: Holds,
    count: usize,
    weight: usize,
}
/// What a node has inside: a plain value, and the anchors that it uses.
#[derive(Clone, Default)]
struct Holds {
    scalar: bool,
    aliases: Vec<usize>,
}
impl Holds {
    fn add(&mut self, other: Holds) {
        self.scalar |= other.scalar;
        self.aliases.extend(other.aliases);
        self.aliases.sort_unstable();
        self.aliases.dedup();
    }
}
struct Yaml<'a> {
    parser: Parser<std::str::Chars<'a>>,
    anchors: HashMap<usize, Anchor>,
}
impl Yaml<'_> {
    /// None when the text is not valid YAML or holds more than one document.
    fn parse(text: &str) -> Option<V> {
        // The Node reader takes no tab before the first key, and a carriage return alone ends no line there.
        if re!(r"^ *\t[ \t]*[^\s#]").test(text) || re!(r"\r(?!\n)").test(text) {
            return None;
        }
        let mut yaml = Yaml { parser: Parser::new_from_str(text), anchors: HashMap::new() };
        let mut value = V::Null;
        let mut documents = 0;
        loop {
            match yaml.next()? {
                Event::StreamEnd => return Some(value),
                Event::DocumentStart if documents > 0 => return None,
                Event::DocumentStart => {
                    documents += 1;
                    let first = yaml.next()?;
                    value = yaml.node(first, 0)?.0;
                }
                _ => {}
            }
        }
    }
    fn next(&mut self) -> Option<Event> {
        self.parser.next_token().ok().map(|(event, _)| event)
    }
    fn anchor(&mut self, id: usize, value: &V, holds: &Holds) {
        if id > 0 {
            self.anchors.insert(id, Anchor { value: value.clone(), holds: holds.clone(), count: 1, weight: 0 });
        }
    }
    fn node(&mut self, event: Event, depth: usize) -> Option<(V, Holds)> {
        if depth > YAML_DEPTH {
            return None;
        }
        match event {
            Event::Alias(id) => {
                let holds = self.anchors.get(&id)?.holds.clone();
                let inside = holds.aliases.iter().filter_map(|id| self.anchors.get(id)).map(|anchor| anchor.count.saturating_mul(anchor.weight)).max().unwrap_or(0);
                let anchor = self.anchors.get_mut(&id)?;
                anchor.count += 1;
                if anchor.weight == 0 {
                    anchor.weight = inside.max(usize::from(holds.scalar));
                }
                let used = anchor.count.saturating_mul(anchor.weight);
                (used <= YAML_ALIASES).then(|| (anchor.value.clone(), Holds { scalar: false, aliases: vec![id] }))
            }
            Event::Scalar(text, style, id, tag) => {
                let (value, holds) = (yaml_scalar(text, style, tag)?, Holds { scalar: true, aliases: Vec::new() });
                self.anchor(id, &value, &holds);
                Some((value, holds))
            }
            Event::SequenceStart(id, _) => {
                let (list, mut holds) = (V::arr(), Holds::default());
                self.anchor(id, &V::arr(), &holds);
                loop {
                    let event = self.next()?;
                    if event == Event::SequenceEnd {
                        break;
                    }
                    let (value, inside) = self.node(event, depth + 1)?;
                    list.push(value);
                    holds.add(inside);
                }
                self.anchor(id, &list, &holds);
                Some((list, holds))
            }
            Event::MappingStart(id, _) => {
                let (map, mut holds, mut keys) = (V::obj(), Holds::default(), Vec::<V>::new());
                self.anchor(id, &V::obj(), &holds);
                loop {
                    let event = self.next()?;
                    if event == Event::MappingEnd {
                        break;
                    }
                    let plain = matches!(event, Event::Scalar(..));
                    let (key, inside) = self.node(event, depth + 1)?;
                    holds.add(inside);
                    // The same key twice is an error, but "1" and 1 are two keys.
                    if plain && keys.contains(&key) {
                        return None;
                    }
                    let event = self.next()?;
                    let (value, inside) = self.node(event, depth + 1)?;
                    holds.add(inside);
                    map.set(if key.is_null() { String::new() } else if key.is_object() { key.json() } else { key.text() }, value);
                    if plain {
                        keys.push(key);
                    }
                }
                self.anchor(id, &map, &holds);
                Some((map, holds))
            }
            _ => None,
        }
    }
}
fn yaml_scalar(text: String, style: TScalarStyle, tag: Option<Tag>) -> Option<V> {
    // A plain text can start like this only inside [] or {}, and there it is an error.
    if matches!(style, TScalarStyle::Plain) && text.starts_with(['|', '>']) {
        return None;
    }
    let kind = tag.as_ref().map(|tag| format!("{}{}", tag.handle, tag.suffix));
    let kind = match &kind {
        Some(kind) => kind.strip_prefix("tag:yaml.org,2002:").unwrap_or("str"),
        None if matches!(style, TScalarStyle::Plain) => "any",
        None => "str",
    };
    let is = |name: &str, pattern: &Re| (kind == name || kind == "any") && pattern.test(&text);
    Some(if is("null", re!("^(?:~|[Nn]ull|NULL)?$")) {
        V::Null
    } else if is("bool", re!("^(?:[Tt]rue|TRUE|[Ff]alse|FALSE)$")) {
        text.starts_with(['t', 'T']).into()
    } else if is("int", re!("^0o[0-7]+$")) {
        text[2..].bytes().fold(0.0, |all, digit| all * 8.0 + f64::from(digit - b'0')).into()
    } else if is("int", re!("^[-+]?[0-9]+$")) || is("float", re!(r"^[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)[eE][-+]?[0-9]+$")) || is("float", re!(r"^[-+]?(?:\.[0-9]+|[0-9]+\.[0-9]*)$")) {
        text::parse_float(&text).into()
    } else if is("int", re!("^0x[0-9a-fA-F]+$")) {
        text[2..].chars().filter_map(|digit| digit.to_digit(16)).fold(0.0, |all, digit| all * 16.0 + f64::from(digit)).into()
    } else if is("float", re!(r"^(?:[-+]?\.(?:inf|Inf|INF)|\.nan|\.NaN|\.NAN)$")) {
        if text.to_ascii_lowercase().ends_with("nan") { f64::NAN } else if text.starts_with('-') { f64::NEG_INFINITY } else { f64::INFINITY }.into()
    } else {
        text.into()
    })
}
/// Tolerant frontmatter reader: YAML first, then plain "key: value" lines when the YAML is not valid.
pub fn parse_frontmatter(text: &str) -> V {
    let Some(front) = re!("^\u{feff}?---[ \\t]*\\r?\\n([\\s\\S]*?)\\r?\\n---[ \\t]*(?:\\r?\\n|$)").exec(text) else { return V::obj() };
    if let Some(parsed) = Yaml::parse(front.s(1)).filter(V::is_obj) {
        return parsed;
    }
    let (result, mut nested) = (V::obj(), V::Null);
    for line in re!(r"\r?\n").split(front.s(1)) {
        let Some(entry) = re!(r"^(\s*)([A-Za-z0-9_-]+):\s*(.*)$").exec(&line) else { continue };
        let value: V = re!(r#"^(["'])(.*)\1$"#).swap(text::trim(entry.s(3)), "$2").into();
        if !entry.s(1).is_empty() {
            if nested.is_obj() {
                nested.set(entry.s(2), value);
            }
        } else if value.truthy() {
            nested = V::Null;
            result.set(entry.s(2), value);
        } else {
            nested = V::obj();
            result.set(entry.s(2), &nested);
        }
    }
    result
}

/// The code that Node gives to an error of the file system. The log shows it.
fn failed(error: io::Error) -> Error {
    let code = match error.raw_os_error() {
        Some(libc::EPERM) => "EPERM",
        Some(libc::ELOOP) => "ELOOP",
        Some(libc::EMFILE) => "EMFILE",
        Some(libc::ENFILE) => "ENFILE",
        Some(libc::EROFS) => "EROFS",
        Some(libc::EBUSY) => "EBUSY",
        Some(libc::EXDEV) => "EXDEV",
        Some(libc::EINVAL) => "EINVAL",
        Some(libc::ENAMETOOLONG) => "ENAMETOOLONG",
        _ => return error.into(),
    };
    Error::new(format!("{code}: {error}")).code(code)
}
fn is_missing(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound
}
/// The names in a folder, in byte order.
fn names(directory: &Path) -> Result<Vec<String>> {
    let entries = fs::read_dir(directory).map_err(failed)?;
    let mut names = entries.map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned())).collect::<io::Result<Vec<_>>>().map_err(failed)?;
    names.sort_unstable();
    Ok(names)
}
fn private_folder(at: &Path) -> Result<()> {
    fs::DirBuilder::new().recursive(true).mode(0o700).create(at).map_err(failed)
}

/// The files of one skill folder while they are read.
#[derive(Default)]
struct Found {
    files: Vec<(String, String)>,
    newest: f64,
    total: usize,
}
impl Found {
    fn walk(&mut self, folder: &Path, directory: &Path, prefix: &str, depth: usize) -> Result<()> {
        for name in names(directory)? {
            let (relative, full) = (format!("{prefix}{name}"), directory.join(&name));
            // A hidden file or folder (.DS_Store, .git) is never read, served or counted.
            if name.starts_with('.') {
                continue;
            }
            let kind = fs::symlink_metadata(&full).map_err(failed)?.file_type();
            if kind.is_symlink() {
                throw!("\"{relative}\" is a symlink");
            }
            if kind.is_dir() {
                if depth >= DEPTH {
                    throw!("\"{relative}\" is deeper than {DEPTH} levels");
                }
                self.walk(folder, &full, &format!("{relative}/"), depth + 1)?;
                continue;
            }
            if !kind.is_file() {
                throw!("\"{relative}\" is not a regular file");
            }
            if let Some(problem) = path_problem(&relative.as_str().into()) {
                return Err(Error::new(problem));
            }
            if self.files.len() >= MAX_FILES {
                throw!("it has more than {MAX_FILES} files");
            }
            if !fs::canonicalize(&full).map_err(failed)?.starts_with(folder) {
                throw!("\"{relative}\" is outside the skill folder");
            }
            let mut handle = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(&full).map_err(failed)?;
            let state = handle.metadata().map_err(failed)?;
            if !state.is_file() {
                throw!("\"{relative}\" is not a regular file");
            }
            let mut raw = Vec::new();
            if state.len() <= FILE_BYTES as u64 {
                // One byte more than the limit is enough to see that the file grew.
                Read::take(&mut handle, FILE_BYTES as u64 + 1).read_to_end(&mut raw).map_err(failed)?;
            }
            if state.len() > FILE_BYTES as u64 || raw.len() > FILE_BYTES {
                throw!("\"{relative}\" is larger than 256 KB");
            }
            self.total += raw.len();
            if self.total > TOTAL_BYTES {
                throw!("it is larger than 1 MB");
            }
            let Some(content) = String::from_utf8(raw).ok().filter(|content| !content.contains('\0')) else { throw!("\"{relative}\" is not UTF-8 text") };
            self.files.push((relative, content));
            self.newest = self.newest.max(state.mtime() as f64 * 1000.0 + state.mtime_nsec() as f64 / 1e6);
        }
        Ok(())
    }
}

pub struct Skills {
    pub enabled: bool,
    pub environment: V,
    directory: PathBuf,
    recovered: Flag,
    /// The skills that are left out, with the reason that the log shows.
    skipped: RefCell<HashMap<String, String>>,
}
impl Skills {
    pub fn new(directory: PathBuf, enabled: bool, environment: V) -> Rc<Skills> {
        Rc::new(Skills { enabled, environment: environment.or(V::Null), directory: files::resolve([directory]), recovered: Flag::default(), skipped: RefCell::default() })
    }
    /// The real path of the skills folder, or None while it does not exist. Unfinished writes are cleared first.
    fn root(&self) -> Result<Option<PathBuf>> {
        let root = match fs::canonicalize(&self.directory) {
            Err(error) if is_missing(&error) => return Ok(None),
            root => root.map_err(failed)?,
        };
        if !self.recovered.get() {
            self.recovered.set(true);
            for name in names(&root)? {
                let Some(pending) = re!(r"^\.(tmp|old)-([a-z0-9][a-z0-9-]{0,63})-[0-9a-f]{16}$").exec(&name) else { continue };
                // A replaced folder with no successor is the last good copy: put it back.
                if pending.s(1) == "old" && !root.join(pending.s(2)).exists() {
                    fs::rename(root.join(&name), root.join(pending.s(2))).map_err(failed)?;
                } else {
                    remove_all(&root.join(&name))?;
                }
            }
        }
        Ok(Some(root))
    }
    /// Reads one skill folder. The error has no code when a file rule is broken; its message is the reason.
    fn read(&self, root: &Path, slug: &str) -> Result<V> {
        let folder = root.join(slug);
        if !fs::symlink_metadata(&folder).map_err(failed)?.is_dir() {
            throw!("it is not a plain folder inside the skills folder");
        }
        let mut found = Found::default();
        found.walk(&fs::canonicalize(&folder).map_err(failed)?, &folder, "", 1)?;
        found.files.sort_unstable();
        let Some((_, main)) = found.files.iter().find(|(path, _)| path == "SKILL.md") else { throw!("it has no SKILL.md at its root") };
        Ok(self.describe(slug, &found, main))
    }
    fn describe(&self, slug: &str, found: &Found, main: &str) -> V {
        let front = parse_frontmatter(main);
        let line = |value: V, other: &str| match &value {
            V::Str(text) if !text::trim(text).is_empty() => text::trim(text).to_string(),
            V::Num(_) => value.text(),
            _ => other.to_string(),
        };
        let (category, systems) = (front.dig("metadata.cstate-category").text_or_nullish(), front.dig("metadata.cstate-systems"));
        let category = text::trim(&category).to_lowercase();
        let systems = if systems.is_arr() { systems.list().iter().map(V::text).collect() } else { systems.text_or_nullish().split(',').map(String::from).collect::<Vec<_>>() };
        obj! {
            "id": 0, "slug": slug, "name": line(front.get("name"), slug), "description": line(front.get("description"), ""),
            "category": if CATEGORIES.contains(&category.as_str()) { category.as_str() } else { "general" }, "version": 1,
            "checksum": skill_checksum(&found.files), "size": found.total, "files_count": found.files.len(), "min_role": "viewer", "workspace_id": V::Null, "environment": &self.environment,
            "systems": systems.iter().map(|name| text::trim(name)).filter(|name| !name.is_empty()).collect::<V>(),
            "source": "server", "author": V::Null, "updated_at": iso(found.newest),
            "files": found.files.iter().map(|(path, content)| obj! { "path": path.as_str(), "content": content.as_str() }).collect::<V>()
        }
    }
    /// A skill that breaks a file rule is left out. The reason is logged once, and again when it changes.
    fn load(&self, root: &Path, slug: &str) -> Option<V> {
        let reason = match self.read(root, slug) {
            Ok(skill) => {
                self.skipped.borrow_mut().remove(slug);
                return Some(skill);
            }
            Err(error) if error.has_code("ENOENT") || error.has_code("ENOTDIR") => {
                self.skipped.borrow_mut().remove(slug);
                return None;
            }
            Err(error) => error.code.map_or(error.message, |code| format!("it cannot be read ({code})")),
        };
        if self.skipped.borrow().get(slug) != Some(&reason) {
            log_error!("Skill \"{slug}\" is skipped: {reason}.");
            self.skipped.borrow_mut().insert(slug.into(), reason);
        }
        None
    }
    fn slugs(&self, root: &Path) -> Result<Vec<String>> {
        Ok(names(root)?.into_iter().filter(|name| valid_slug(&name.as_str().into()).is_some()).collect())
    }
    pub fn list(&self) -> Result<V> {
        let Some(root) = (if self.enabled { self.root()? } else { None }) else { return Ok(V::arr()) };
        let slugs = self.slugs(&root)?;
        if slugs.len() > MAX_SKILLS && self.skipped.borrow_mut().insert("*".into(), "limit".into()).is_none() {
            log_error!("The skills folder holds more than {MAX_SKILLS} skills. Only the first {MAX_SKILLS} are served.");
        }
        Ok(slugs.iter().take(MAX_SKILLS).filter_map(|slug| self.load(&root, slug)).map(|skill| skill.without(&["files"])).collect())
    }
    pub fn get(&self, slug: &V) -> Result<V> {
        need!(self.enabled, "Skills are not enabled.", 404);
        let root = self.root()?;
        let skill = root.zip(valid_slug(slug)).and_then(|(root, slug)| self.load(&root, slug));
        skill.ok_or_else(|| Error::api(404, "Skill not found."))
    }
    /// Writes the whole folder to a temporary sibling, then swaps it in with a rename.
    pub fn put(&self, slug: &V, input: &V) -> Result<V> {
        need!(self.enabled, "Skills are not enabled.", 404);
        let Some(name) = valid_slug(slug) else { return Err(Error::api(422, "Skill slug is 1 to 64 characters: a-z, 0-9 and \"-\", starting with a letter or digit.")) };
        let list = input.get("files");
        if let Some(problem) = files_problem(&list) {
            return Err(Error::api(422, problem));
        }
        private_folder(&self.directory)?;
        let Some(root) = self.root()? else { return Err(Error::new("ENOENT: no such file or directory").code("ENOENT")) };
        let (target, mark) = (root.join(name), crypto::random_hex(8));
        let exists = target.exists();
        need!(!exists || fs::symlink_metadata(&target).map_err(failed)?.is_dir(), "A file with this name is in the skills folder.", 409);
        need!(exists || self.slugs(&root)?.len() < MAX_SKILLS, format!("The server holds at most {MAX_SKILLS} skills."), 409);
        let (temp, old) = (root.join(format!(".tmp-{name}-{mark}")), root.join(format!(".old-{name}-{mark}")));
        let write = || -> Result<()> {
            fs::DirBuilder::new().mode(0o700).create(&temp).map_err(failed)?;
            for file in list.list() {
                let full = temp.join(file.get("path").s());
                private_folder(full.parent().unwrap_or(&temp))?;
                let mut handle = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&full).map_err(failed)?;
                handle.write_all(file.get("content").s().as_bytes()).map_err(failed)?;
            }
            if exists {
                fs::rename(&target, &old).map_err(failed)?;
            }
            fs::rename(&temp, &target).or_else(|error| {
                if exists {
                    fs::rename(&old, &target).map_err(failed)?;
                }
                Err(failed(error))
            })
        };
        if let Err(error) = write() {
            remove_all(&temp)?;
            log_error!("Skill \"{name}\" was not written ({}).", error.code.as_deref().unwrap_or(&error.message));
            return Err(error);
        }
        if exists {
            remove_all(&old)?;
        }
        Ok(self.get(slug)?.without(&["files"]))
    }
    pub fn remove(&self, slug: &V) -> Result<()> {
        need!(self.enabled, "Skills are not enabled.", 404);
        let Some((root, name)) = self.root()?.zip(valid_slug(slug)) else { return Err(Error::api(404, "Skill not found.")) };
        let target = root.join(name);
        let folder = match fs::symlink_metadata(&target) {
            Err(error) if is_missing(&error) => false,
            state => state.map_err(failed)?.is_dir(),
        };
        need!(folder, "Skill not found.", 404);
        let old = root.join(format!(".old-{name}-{}", crypto::random_hex(8)));
        fs::rename(&target, &old).map_err(failed)?;
        remove_all(&old)?;
        self.skipped.borrow_mut().remove(name);
        Ok(())
    }
}
