use std::{
    collections::{HashMap, HashSet},
    fs,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

use super::{
    git::{Exec, exec, temp_directory},
    inventory::{Hint, Inventory, ascii, named},
    lockfiles::{iterate, read},
    rules::{OPENGREP_RULES, RULES, Rule},
    util::Breather,
};
use crate::prelude::*;

const MAX_HITS: usize = 500;

/// The rule as an object without its pattern, or undefined.
pub fn rule_by_id(id: &V) -> V {
    thread_local!(static KNOWN: V = V::from_entries(RULES.iter().map(|rule| {
        (rule.id, obj! {
            "id": rule.id, "languages": rule.languages.to_vec(), "severity": rule.severity, "cwe": rule.cwe, "confidence": rule.confidence, "title": rule.title,
            "fix": rule.fix.map_or(V::Undefined, V::from)
        })
    })));
    id.as_str().map_or(V::Undefined, |id| KNOWN.with(|known| known.get(id)))
}

/// The rules for the files of one language, and a search for the words of all of them.
struct Applicable {
    rules: Vec<&'static Rule>,
    hint: Hint,
}
thread_local!(static APPLICABLE: RefCell<HashMap<String, Option<Rc<Applicable>>>> = RefCell::default());
fn applicable(language: &str) -> Option<Rc<Applicable>> {
    if let Some(known) = APPLICABLE.with_borrow(|all| all.get(language).cloned()) {
        return known;
    }
    let rules: Vec<&Rule> = RULES.iter().filter(|rule| rule.languages.contains(&language)).collect();
    let words = rules.iter().flat_map(|rule| rule.words).map(|word| fancy_regex::escape(word)).collect::<Vec<_>>().join("|");
    let made = (!rules.is_empty()).then(|| Rc::new(Applicable { rules, hint: Hint::new(&words) }));
    APPLICABLE.with_borrow_mut(|all| all.insert(language.into(), made.clone()));
    made
}

/// A file for a program, only for this account. It goes away when the answer is dropped.
pub(super) struct TempFile(pub PathBuf);
impl TempFile {
    pub fn new(name: String) -> TempFile {
        TempFile(temp_directory().join(name))
    }
    pub fn write(&self, text: &str) -> Result<()> {
        let open = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&self.0);
        open.and_then(|mut file| file.write_all(text.as_bytes())).map_err(|error| named(error, "open", &self.0))
    }
    pub fn read(&self) -> Result<String> {
        Ok(String::from_utf8_lossy(&fs::read(&self.0).map_err(|error| named(error, "open", &self.0))?).into_owned())
    }
}
impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = remove_file(&self.0);
    }
}

/// Pattern step. The built-in matcher always runs. Opengrep, when installed, adds its hits.
/// A hit is a hot spot for the AI hunt. A hit from a high-confidence rule is also a finding.
pub struct Patterns {
    binary: String,
    timeout: f64,
}
impl Patterns {
    pub fn new(binary: String) -> Patterns {
        Patterns { binary, timeout: 180_000.0 }
    }
    pub fn installed(&self) -> bool {
        !self.binary.is_empty() && Path::new(&self.binary).exists()
    }
    /// `{ hits: [{ rule, source, file, line, text }], note, failed }`
    pub async fn scan(&self, directory: &Path, inv: &Inventory) -> Result<V> {
        let (hits, mut breather) = (V::arr(), Breather::new());
        for file in inv.files.list() {
            breather.breathe().await;
            let (path, language) = (file.get("path"), file.get("language"));
            let language = if language.truthy() { language.s() } else if path.s().ends_with(".env") { "env" } else { continue };
            let Some(applicable) = applicable(language) else { continue };
            let (text, before) = (inv.text(path.s()), hits.len());
            let simple = ascii(&text);
            let small = simple.to_ascii_lowercase();
            for line in applicable.hint.lines(&small) {
                let [row, simple, small] = [&*text, &*simple, &*small].map(|text| &text[line.start..line.end]);
                if row.len() > 1200 && text::len(row) > 1200 {
                    continue;
                }
                for rule in applicable.rules.iter().filter(|rule| rule.words.iter().any(|word| small.contains(word)) && rule.regex.test(simple)) {
                    hits.push(obj! { "rule": rule.id, "source": "builtin", "file": &path, "line": line.number, "text": text::cut(text::trim(row), 200) });
                }
                // A file made of hits only (generated code, or made to slow a scan down) says no more after this many.
                if hits.len() - before >= MAX_HITS && line.end < text.len() {
                    inv.cut.borrow_mut().insert(path.text());
                    break;
                }
            }
        }
        let mut note = format!("{} built-in rules", RULES.len());
        let mut failed = false;
        if self.installed() {
            match self.opengrep(directory, &hits).await {
                Ok(()) => note += " and Opengrep",
                Err(error) => {
                    failed = true;
                    note += &format!("; Opengrep failed: {}", text::cut(&error.message, 100));
                }
            }
        } else {
            note += "; opengrep not installed";
        }
        Ok(obj! { "hits": hits, "note": note, "failed": failed })
    }
    async fn opengrep(&self, directory: &Path, hits: &V) -> Result<()> {
        let place = |file: &str, line: &V, rule: &str| format!("{file}\0{line}\0{rule}");
        let seen: HashSet<String> = hits.list().iter().map(|hit| place(hit.get("file").s(), &hit.get("line"), hit.get("rule").s())).collect();
        let (id, now) = (std::process::id(), js::now());
        let (output, rules) = (TempFile::new(format!("opengrep-{id}-{now}.sarif")), TempFile::new(format!("opengrep-{id}-{now}-{}.yaml", crypto::random_hex(6))));
        rules.write(OPENGREP_RULES)?;
        let (config, target, directory) = (rules.0.to_string_lossy(), output.0.to_string_lossy(), directory.to_string_lossy());
        let args = ["scan", "--config", &config, "--sarif-output", &target, "--quiet", "--no-git-ignore", &directory];
        let run = Exec { program: &self.binary, args: &args, cwd: None, env: None, input: None, timeout: self.timeout, max_output: 16 * 1024 * 1024, signal: None };
        // Exit code 1 says that there are hits.
        if let Err(error) = exec(run).await.or_else(|error| if error.exit == Some(1) { Ok(Vec::new()) } else { Err(error) }) {
            return Err(Error::new(error.message));
        }
        let sarif = V::parse(&output.read()?)?;
        for result in iterate(&read(&sarif, "runs")?.idx(0).get("results").or_else(V::arr))? {
            let location = read(&result, "locations")?.idx(0).get("physicalLocation");
            let rule = result.get("ruleId").text_or_empty();
            if location.falsy() {
                continue;
            }
            let rule = re!(r"^.*cstate\.").swap(rule, "");
            let uri = read(&read(&location, "artifactLocation")?, "uri")?;
            let Some(uri) = uri.as_str() else { return Err(read(&uri, "replace").err().unwrap_or_else(|| Error::named("TypeError", "location.artifactLocation.uri.replace is not a function"))) };
            let file = uri.strip_prefix("file://").unwrap_or(uri).replacen(&format!("{directory}/"), "", 1);
            let line = location.dig("region.startLine").or(1);
            if !seen.contains(&place(&file, &line, &rule)) {
                hits.push(obj! { "rule": rule, "source": "opengrep", "file": file, "line": line, "text": text::cut(text::trim(location.dig("region.snippet.text").s()), 200) });
            }
        }
        Ok(())
    }
}
