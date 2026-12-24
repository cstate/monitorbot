//! cState's own pattern rules. A rule marks a "hot spot" for the AI hunt. A rule with
//! confidence "high" is also a finding on its own. Rules are original to cState (no Semgrep registry rules).
use std::sync::LazyLock;

use crate::prelude::*;

pub(super) struct Rule {
    pub id: &'static str,
    /// The languages of the files that the rule applies to.
    pub languages: &'static [&'static str],
    /// Runs on one line.
    pub regex: Re,
    /// Every match holds one of these words, in small letters. A line without them needs no look at `regex`.
    pub words: &'static [&'static str],
    pub severity: &'static str,
    pub cwe: &'static str,
    pub confidence: &'static str,
    pub title: &'static str,
    pub fix: Option<&'static str>,
}

/// The `rules/cstate.yaml` of the Node version: the rules for Opengrep. The same ids exist below, which always run.
pub(super) const OPENGREP_RULES: &str = r#"# cState rules for Opengrep. The same ids exist in security/rules.js, which always runs.
rules:
  - id: cstate.php-eval
    languages: [php]
    severity: ERROR
    message: eval of a variable
    pattern: eval($X)
    metadata: { cwe: CWE-95, confidence: high }
  - id: cstate.php-unserialize
    languages: [php]
    severity: WARNING
    message: unserialize of a variable
    pattern: unserialize($X)
    metadata: { cwe: CWE-502, confidence: low }
  - id: cstate.js-eval
    languages: [javascript, typescript]
    severity: ERROR
    message: eval of a dynamic value
    patterns:
      - pattern: eval($X)
      - pattern-not: eval("...")
    metadata: { cwe: CWE-95, confidence: high }
  - id: cstate.js-child-process-template
    languages: [javascript, typescript]
    severity: ERROR
    message: Shell command built from a template string
    pattern: $CP.exec(`...${$X}...`)
    metadata: { cwe: CWE-78, confidence: high }
  - id: cstate.py-yaml-load
    languages: [python]
    severity: ERROR
    message: yaml.load without a safe loader
    patterns:
      - pattern: yaml.load($X)
      - pattern-not: yaml.load($X, Loader=yaml.SafeLoader)
    metadata: { cwe: CWE-502, confidence: high }
  - id: cstate.py-shell-true
    languages: [python]
    severity: WARNING
    message: subprocess with shell=True
    pattern: subprocess.$F(..., shell=True, ...)
    metadata: { cwe: CWE-78, confidence: low }
"#;

pub(super) static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    let rule = |id, languages, regex, words, severity, cwe, confidence, title, fix| Rule { id, languages, regex, words, severity, cwe, confidence, title, fix };
    vec![
        rule("js-eval", &["javascript", "typescript", "vue", "svelte"], Re::new(r#"\beval\s*\(\s*(?!['"`])"#, ""), &["eval"], "high", "CWE-95", "high", "eval of a dynamic value", Some("Remove eval. Parse data with JSON.parse or call the function directly.")),
        rule("js-function-ctor", &["javascript", "typescript"], Re::new(r"\bnew\s+Function\s*\(", ""), &["function"], "high", "CWE-95", "low", "Function constructor builds code from a string", None),
        rule("js-child-process-template", &["javascript", "typescript"], Re::new(r"\b(?:exec|execSync)\s*\(\s*`[^`]*\$\{", ""), &["exec"], "high", "CWE-78", "high", "Shell command built from a template string", Some("Use execFile with an argument array.")),
        rule("js-child-process-concat", &["javascript", "typescript"], Re::new(r#"\b(?:exec|execSync)\s*\(\s*['"][^'"]*['"]\s*\+"#, ""), &["exec"], "high", "CWE-78", "high", "Shell command built by string concatenation", Some("Use execFile with an argument array.")),
        rule("js-innerhtml", &["javascript", "typescript", "vue", "svelte"], Re::new(r#"\.(?:innerHTML|outerHTML)\s*=\s*(?!['"`]\s*;?$)(?!\s*['"`][^'"`$]*['"`]\s*;?$)"#, ""), &["innerhtml", "outerhtml"], "medium", "CWE-79", "low", "HTML assigned from a dynamic value", None),
        rule("react-dangerous-html", &["javascript", "typescript"], Re::new(r"dangerouslySetInnerHTML\s*=\s*\{\{", ""), &["dangerouslysetinnerhtml"], "medium", "CWE-79", "low", "dangerouslySetInnerHTML used", None),
        rule("vue-v-html", &["vue"], Re::new(r"\bv-html\s*=", ""), &["v-html"], "medium", "CWE-79", "low", "v-html renders raw HTML", None),
        rule("js-sql-template", &["javascript", "typescript"], Re::new(r"\b(?:query|execute|raw)\s*\(\s*`\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{", "i"), &["query", "execute", "raw"], "high", "CWE-89", "high", "SQL built from a template string", Some("Use placeholders and pass values as parameters.")),
        rule("js-sql-concat", &["javascript", "typescript"], Re::new(r#"\b(?:query|execute)\s*\(\s*['"]\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^'"]*['"]\s*\+"#, "i"), &["query", "execute"], "high", "CWE-89", "high", "SQL built by string concatenation", Some("Use placeholders and pass values as parameters.")),
        rule("js-tls-off", &["javascript", "typescript"], Re::new(r#"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0"#, ""), &["rejectunauthorized", "node_tls_reject_unauthorized"], "high", "CWE-295", "high", "TLS certificate checks are off", Some("Remove the override. Trust the right CA instead.")),
        rule("js-jwt-none-or-weak", &["javascript", "typescript"], Re::new(r#"jwt\.(?:sign|verify)\s*\([^)]*['"](?:secret|changeme|password|123456)['"]"#, "i"), &["jwt."], "high", "CWE-798", "high", "JWT signed with a guessable secret", None),
        rule("js-math-random-token", &["javascript", "typescript"], Re::new(r"(?:token|secret|password|session|nonce|csrf)\w*\s*[=:][^;\n]*Math\.random\(\)", "i"), &["math.random"], "medium", "CWE-338", "high", "Security value made with Math.random", None),
        rule("js-cors-any", &["javascript", "typescript"], Re::new(r#"Access-Control-Allow-Origin['"]?\s*[,:]\s*['"]\*['"]|origin\s*:\s*true\b.*credentials\s*:\s*true"#, ""), &["access-control-allow-origin", "credentials"], "low", "CWE-942", "low", "CORS allows any origin", None),
        rule("js-path-join-request", &["javascript", "typescript"], Re::new(r"(?:readFile|readFileSync|createReadStream|sendFile)\s*\([^)]*\b(?:req|request)\.(?:query|params|body)", ""), &["readfile", "createreadstream", "sendfile"], "high", "CWE-22", "low", "File path taken from the request", None),
        rule("php-eval", &["php"], Re::new(r"\beval\s*\(\s*\$", ""), &["eval"], "critical", "CWE-95", "high", "eval of a variable", Some("Remove eval.")),
        rule("php-shell-request", &["php"], Re::new(r"\b(?:shell_exec|exec|system|passthru|popen|proc_open)\s*\([^)]*\$(?:_GET|_POST|_REQUEST|_COOKIE)\b", ""), &["_get", "_post", "_request", "_cookie"], "critical", "CWE-78", "high", "Shell command built from request input", Some("Pass arguments as an array to Symfony Process, or escape with escapeshellarg.")),
        rule("php-include-request", &["php"], Re::new(r"\b(?:include|require)(?:_once)?\s*\(?\s*[^;]*\$(?:_GET|_POST|_REQUEST|_COOKIE)\b", ""), &["_get", "_post", "_request", "_cookie"], "critical", "CWE-98", "high", "File include path taken from the request", None),
        rule("php-unserialize", &["php"], Re::new(r"\bunserialize\s*\(\s*\$", ""), &["unserialize"], "high", "CWE-502", "low", "unserialize of a variable", Some("Use json_decode, or pass allowed_classes => false.")),
        rule("php-sql-request", &["php"], Re::new(r#"(?:(?:->|::)(?:query|exec|raw|whereRaw|selectRaw|orderByRaw|havingRaw|statement|unprepared)\s*\(|mysqli?_query\s*\([^,]+,)\s*(?:"[^"]*\$(?:_(?:GET|POST|REQUEST|COOKIE)\b|request\s*->)|'[^']*'\s*\.\s*(?:\$_(?:GET|POST|REQUEST|COOKIE)\b|\$request\s*->|request\s*\())"#, "i"), &["_get", "_post", "_cookie", "request"], "high", "CWE-89", "high", "SQL built from a request value", Some("Use bindings: DB::select($sql, [$value]).")),
        // Most of these put a column name or a piece of fixed SQL into the text. The AI hunt reads them; alone they are no finding.
        rule("php-sql-variable", &["php"], Re::new(r#"(?:->|::)(?:query|exec|raw|whereRaw|selectRaw|orderByRaw|havingRaw|statement)\s*\(\s*(?:"[^"]*\$|'[^']*'\s*\.\s*\$)|mysqli?_query\s*\([^,]+,\s*(?:"[^"]*\$|'[^']*'\s*\.\s*\$)"#, "i"), &["query", "exec", "raw", "statement"], "high", "CWE-89", "medium", "SQL built from a variable", Some("Use bindings: DB::select($sql, [$value]).")),
        rule("php-md5-password", &["php"], Re::new(r"\b(?:md5|sha1)\s*\(\s*\$\w*pass", "i"), &["md5", "sha1"], "medium", "CWE-328", "high", "Password hashed with MD5 or SHA-1", Some("Use password_hash or Hash::make.")),
        rule("php-extract-request", &["php"], Re::new(r"\bextract\s*\(\s*\$(?:_GET|_POST|_REQUEST|_COOKIE)\b", ""), &["extract"], "high", "CWE-621", "high", "extract on request input", None),
        rule("blade-unescaped", &["php"], Re::new(r"\{!!\s*(?!.*(?:json_encode|\$slot|__\())[^}]*\$[^}]*!!\}", ""), &["{!!"], "medium", "CWE-79", "low", "Blade prints unescaped HTML", None),
        rule("laravel-mass-assign", &["php"], Re::new(r"\$guarded\s*=\s*\[\s*\]", ""), &["guarded"], "medium", "CWE-915", "low", "Model has no guarded fields", None),
        rule("laravel-debug", &["php", "env"], Re::new(r#"['"]?APP_DEBUG['"]?\s*[=,>]+\s*['"]?true"#, "i"), &["app_debug"], "medium", "CWE-489", "low", "Debug mode set to true", None),
        rule("py-eval", &["python"], Re::new(r#"\b(?:eval|exec)\s*\(\s*(?!['"])"#, ""), &["eval", "exec"], "high", "CWE-95", "low", "eval or exec of a dynamic value", None),
        rule("py-shell-true", &["python"], Re::new(r"subprocess\.\w+\([^)]*shell\s*=\s*True", ""), &["subprocess."], "high", "CWE-78", "low", "subprocess with shell=True", None),
        rule("py-os-system", &["python"], Re::new(r#"\bos\.(?:system|popen)\s*\(\s*(?:f['"]|['"][^'"]*['"]\s*[+%]|[^'")]*\+)"#, ""), &["os.system", "os.popen"], "high", "CWE-78", "high", "Shell command built from a string", None),
        rule("py-pickle", &["python"], Re::new(r"\b(?:pickle|cPickle|marshal|shelve)\.loads?\s*\(", ""), &["pickle.load", "marshal.load", "shelve.load"], "high", "CWE-502", "low", "Unpickling data", None),
        rule("py-yaml-load", &["python"], Re::new(r"\byaml\.load\s*\((?![^)]*Loader\s*=\s*(?:yaml\.)?(?:Safe|CSafe)Loader)", ""), &["yaml.load"], "high", "CWE-502", "high", "yaml.load without a safe loader", Some("Use yaml.safe_load.")),
        rule("py-sql-request", &["python"], Re::new(r#"\.execute\s*\(\s*(?:f['"][^'"]*\{\s*request\.|['"][^'"]*['"]\s*(?:%|\+)\s*\(?\s*request\.)"#, "i"), &[".execute"], "high", "CWE-89", "high", "SQL built from a request value", Some("Pass values as the second argument of execute.")),
        rule("py-sql-format", &["python"], Re::new(r#"\.execute\s*\(\s*(?:f['"][^'"]*\{|['"][^'"]*['"]\s*(?:%|\+|\.format))"#, "i"), &[".execute"], "high", "CWE-89", "medium", "SQL built from a formatted string", Some("Pass values as the second argument of execute.")),
        rule("py-verify-false", &["python"], Re::new(r"\bverify\s*=\s*False\b", ""), &["verify"], "high", "CWE-295", "high", "TLS certificate checks are off", None),
        rule("py-flask-debug", &["python"], Re::new(r"\.run\([^)]*debug\s*=\s*True|^\s*DEBUG\s*=\s*True", ""), &[".run(", "debug"], "medium", "CWE-489", "low", "Debug mode on", None),
        rule("py-md5-password", &["python"], Re::new(r"hashlib\.(?:md5|sha1)\s*\(\s*\w*pass", "i"), &["hashlib"], "medium", "CWE-328", "high", "Password hashed with MD5 or SHA-1", None),
        rule("py-random-token", &["python"], Re::new(r"(?:token|secret|password|session|nonce)\w*\s*=[^\n]*\brandom\.(?:random|randint|choice|choices)\(", "i"), &["random."], "medium", "CWE-338", "high", "Security value made with the random module", None),
        rule("py-django-raw", &["python"], Re::new(r#"\.(?:raw|extra)\s*\(\s*(?:f['"]|['"][^'"]*['"]\s*[%+])"#, ""), &[".raw", ".extra"], "high", "CWE-89", "high", "Raw SQL built from a string", None),
        rule("go-sql-sprintf", &["go"], Re::new(r"\.(?:Query|Exec|QueryRow)\w*\(\s*fmt\.Sprintf\(", ""), &["fmt.sprintf"], "high", "CWE-89", "high", "SQL built with Sprintf", None),
        rule("go-tls-skip", &["go"], Re::new(r"InsecureSkipVerify\s*:\s*true", ""), &["insecureskipverify"], "high", "CWE-295", "high", "TLS certificate checks are off", None),
        rule("shell-curl-pipe", &["shell"], Re::new(r"curl\s[^|\n]*\|\s*(?:sudo\s+)?(?:ba)?sh\b", ""), &["curl"], "low", "CWE-494", "low", "Script piped from the network into a shell", None),
    ]
});
