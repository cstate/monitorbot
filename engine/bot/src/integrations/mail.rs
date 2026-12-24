//! Incidents from mail. Only the plain text of a message is used, never its HTML or its attachments.
use crate::{
    api::records::{RecordService, Write, content_path, normalize_record, record_markdown},
    prelude::*,
    response::oncall::OnCall,
};

pub struct MailIntake {
    records: Rc<RecordService>,
    oncall: Rc<OnCall>,
    sources: V,
}
impl MailIntake {
    pub fn new(records: Rc<RecordService>, oncall: Rc<OnCall>, sources: V) -> Result<MailIntake> {
        if !sources.is_arr() {
            throw!("sources is not iterable");
        }
        for source in sources.list() {
            let id = super::providers::field(&source, "id")?;
            need!(re!(r"^[a-z0-9-]{1,35}$").test(id.text()) && !text::trim(source.get("component").s()).is_empty(), "Mail sources need a fixed id and public component.");
        }
        Ok(MailIntake { records, oncall, sources })
    }
    /// `raw` is a complete message with its headers.
    pub async fn receive(&self, id: &str, raw: &[u8]) -> Result<V> {
        let source = self.sources.find(|source| source.get("id") == id);
        need!(source.truthy(), "Mail source not found.", 404);
        need!(raw.len() <= 2 * 1024 * 1024, "Mail exceeds 2 MiB.", 413);
        let mail = message::parse(raw)?;
        need!(!mail.id.is_empty() && text::len(&mail.id) <= 500, "Mail requires a Message-ID.");
        let binding = format!("mail:{id}");
        let previous = self.records.list().find(|record| record.dig("privateSource.binding") == binding && mail.references.iter().any(|one| record.dig("privateSource.messageIds").includes(one.as_str())));
        let action = if mail.action.is_empty() { "update".into() } else { mail.action.to_lowercase() };
        need!(matches!(action.as_str(), "update" | "resolve"), "Mail action must be update or resolve.");
        let resolve = action == "resolve";
        need!(!resolve || source.get("allowResolve") == true && previous.truthy(), "Resolving by mail requires a permitted source and known incident thread.");
        let text = text::trim(&mail.text);
        need!(!text.is_empty() && text::len(text) <= 90000, "Mail needs a plain-text body (up to 90000 characters). Attachments/HTML are not published.");
        let known = previous.truthy();
        let hash = crypto::sha256_hex(&mail.id);
        let subject = if mail.subject.is_empty() { "Incident from mail" } else { &mail.subject };
        let input = obj! {
            ..(!known).then(|| obj! {
                "id": format!("mail-{id}-{}", &hash[..32]), "recordType": "incident", "date": iso(mail.date), "affected": arr![source.get("component")], "severity": source.get("severity").or("notice")
            }),
            "title": previous.get("title").or(text::cut(subject, 300)), "state": if resolve { "completed".into() } else { previous.get("state").or("active") },
            "body": if known { format!("{}\n\n---\n\n{text}", previous.get("body")) } else { text.to_string() }
        };
        if source.get("publish") != true {
            let record = normalize_record(&input, &previous, &V::Undefined)?;
            return Ok(obj! { "preview": true, "record": &record, "markdown": record_markdown(&record), "filePath": content_path(&record) });
        }
        let ids = previous.dig("privateSource.messageIds").or_else(V::arr).spread();
        ids.push(mail.id.as_str());
        let ids = ids.unique();
        need!(ids.len() <= 1000, "Mail thread message limit reached.");
        let options = Write {
            id: previous.get("id"),
            expected_revision: previous.get("revision"),
            request_key: format!("mail:{id}:{hash}").into(),
            fingerprint: crypto::sha256_hex(raw).into(),
            private_source: obj! { "binding": binding, "messageIds": ids },
            ..Write::default()
        };
        let result = self.records.write(&input, options).await?;
        if result.get("dryRun").falsy() {
            let record = result.get("record");
            let page = obj! { "id": record.get("id"), "site": obj! { "name": source.get("component") } };
            self.oncall.result(&page, &obj! { "ok": record.get("state") != "active", "publications": arr![record] }).await?;
        }
        Ok(result)
    }
}

/// Reads a message as the package mailparser does. Which lines count as text decides what gets published, so the parts are split here
/// with its rules, and only the tables of the charsets come from a crate.
mod message {
    use std::{borrow::Cow, path::Path};

    use mail_parser::{Address, Charset, HeaderForm, Mailbox};

    use crate::prelude::*;

    const MAX_HEAD: usize = 1024 * 1024;
    const MAX_PARTS: usize = 1000;
    /// "--", "--" at the end, 998 blanks and the line end.
    const BOUNDARY_EXTRA: usize = 1004;
    const HTML_FILES: [&str; 7] = ["acgi", "htm", "html", "htmls", "htx", "shtml", "stm"];
    const MAIL_FILES: [&str; 4] = ["eml", "mht", "mhtml", "nws"];
    const TEXT_FILES: [&str; 24] =
        ["bas", "c", "c++", "cc", "conf", "cxx", "def", "f", "f90", "for", "g", "h", "hh", "idc", "jav", "java", "list", "log", "lst", "m", "mar", "pl", "sdml", "txt"];

    pub struct Mail {
        /// Empty when there is none.
        pub id: String,
        /// The messages that this one answers.
        pub references: Vec<String>,
        /// X-Cstate-Action, as it is written.
        pub action: String,
        pub subject: String,
        pub text: String,
        pub date: f64,
    }
    pub fn parse(raw: &[u8]) -> Result<Mail> {
        let parts = split(raw)?;
        let head = &parts[0];
        let ids = |key: &str| head.values(key).iter().filter_map(|value| in_brackets(&decode_words(value))).collect::<Vec<_>>();
        let first = |key: &str| ids(key).into_iter().next();
        let mut references: Vec<String> = head.values("references").iter().flat_map(|value| re!(r"\s+").split(decode_words(value))).filter_map(|id| in_brackets(&id)).collect();
        references.extend(first("in-reply-to"));
        let actions: Vec<String> = head.values("x-cstate-action").into_iter().filter(|value| !value.is_empty()).collect();
        Ok(Mail { id: first("message-id").unwrap_or_default(), references, action: actions.join(","), subject: head.subject(), text: text_of(&parts), date: head.date() })
    }
    fn in_brackets(id: &str) -> Option<String> {
        (!id.is_empty()).then(|| format!("{}{id}{}", if id.starts_with('<') { "" } else { "<" }, if id.ends_with('>') && id.len() > 1 { "" } else { ">" }))
    }

    /// One letter for each byte.
    fn latin(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| char::from(*byte)).collect()
    }
    fn unlatin(text: &str) -> Vec<u8> {
        text.chars().map(|letter| letter as u8).collect()
    }
    fn utf8(bytes: &[u8]) -> String {
        String::from_utf8_lossy(bytes).into_owned()
    }

    #[derive(Default)]
    struct Part {
        parent: Option<usize>,
        /// The part whose boundary ends this one.
        owner: Option<usize>,
        head: Vec<u8>,
        cost: usize,
        parsed: bool,
        /// Name in small letters, and the line with one letter for each byte.
        headers: Vec<(String, String)>,
        kind: String,
        boundary: Vec<u8>,
        encoding: String,
        charset: String,
        flowed: bool,
        joins: bool,
        /// A message inside of the message that is shown with it.
        embedded: bool,
        /// Its body belongs to the text of the message.
        readable: bool,
        ended: bool,
        body: Vec<u8>,
    }
    impl Part {
        fn under(parent: usize) -> Part {
            Part { parent: Some(parent), owner: Some(parent), ..Part::default() }
        }
        /// The values of a header, without its line breaks.
        fn values(&self, key: &str) -> Vec<String> {
            self.headers.iter().filter(|(name, _)| name == key).map(|(_, line)| utf8(&unlatin(&value_of(line)))).collect()
        }
        fn subject(&self) -> String {
            self.values("subject").iter().map(|value| decode_words(value)).find(|value| !value.is_empty()).unwrap_or_default()
        }
        /// The time of the message, or now when it has none that can be read.
        fn date(&self) -> f64 {
            self.values("date").first().map(|value| date::parse(value)).filter(|at| at.is_finite()).unwrap_or_else(js::now)
        }
        fn read_head(&mut self) {
            self.parsed = true;
            let raw = latin(&std::mem::take(&mut self.head));
            let mut lines: Vec<String> = Vec::new();
            for line in raw.trim_end_matches(['\r', '\n']).split('\n').map(|line| line.strip_suffix('\r').unwrap_or(line)) {
                match lines.last_mut() {
                    Some(last) if line.starts_with([' ', '\t']) => {
                        last.push_str("\r\n");
                        last.push_str(line);
                    }
                    _ => lines.push(line.into()),
                }
            }
            if lines.first().is_some_and(|line| re!("^(?:From|POST) ", "i").test(line)) {
                lines.remove(0);
            }
            self.headers = lines.into_iter().map(|line| (text::trim(&line.split_once(':').map_or("", |(key, _)| key).to_lowercase()).to_string(), line)).collect();
            // The first header with this name, with letters outside of ASCII as UTF-8 when that is what they are.
            let first = |key: &str| {
                self.headers.iter().find(|(name, _)| name == key).map(|(_, line)| String::from_utf8(unlatin(line)).ok().filter(|text| !text.contains('\u{fffd}')).unwrap_or_else(|| line.clone())).map(|line| value_of(&line))
            };
            let (disposition, more) = structured(&first("content-disposition").unwrap_or_default());
            let content = first("content-type").unwrap_or_else(|| {
                let file = more.get("filename").text_or_empty();
                let ending = Path::new(&file).extension().map(|ending| re!(r"\s", "g").swap(ending.to_string_lossy().to_lowercase(), "")).unwrap_or_default();
                match ending.as_str() {
                    "" if disposition.eq_ignore_ascii_case("attachment") => "application/octet-stream",
                    "" => "text/plain",
                    ending if TEXT_FILES.contains(&ending) => "text/plain",
                    ending if HTML_FILES.contains(&ending) => "text/html",
                    ending if MAIL_FILES.contains(&ending) => "message/rfc822",
                    _ => "application/octet-stream",
                }
                .into()
            });
            let (kind, params) = structured(&content);
            let param = |key: &str| params.get(key).text_or_empty();
            let small = |text: &str| text::trim(&text.to_lowercase()).to_string();
            let kind = small(&kind);
            let disposition = decode_words(&small(&disposition));
            let encoding = first("content-transfer-encoding").unwrap_or_default();
            let encoding = match (encoding.find('('), encoding.rfind(')')) {
                (Some(from), Some(to)) if to > from => format!("{}{}", &encoding[..from], &encoding[to + 1..]),
                _ => encoding,
            };
            self.encoding = small(&encoding);
            self.charset = param("charset");
            self.flowed = kind == "text/plain" && small(&param("format")) == "flowed";
            self.joins = small(&param("delsp")) == "yes";
            self.boundary = Some(text::trim_end(&param("boundary"))).filter(|boundary| boundary.is_ascii()).unwrap_or_default().into();
            self.embedded = kind == "message/rfc822" && disposition == "inline" && matches!(self.encoding.as_str(), "" | "7bit" | "8bit" | "binary");
            self.kind = if kind.is_empty() && self.parent.is_none() { "text/plain".into() } else { kind };
            self.readable = matches!(self.kind.as_str(), "text/plain" | "text/html" | "message/delivery-status") && matches!(disposition.as_str(), "" | "inline");
        }
        fn content(&self) -> String {
            let mut body = match self.encoding.as_str() {
                "base64" => from_base64(&latin(&self.body).replace(['-', '_'], "")),
                "quoted-printable" => from_quoted(&self.body),
                _ => self.body.clone(),
            };
            if self.flowed {
                body = unwrap(&body, self.joins);
            }
            let plain = matches!(re!("[^a-z0-9]+", "g").swap(self.charset.to_lowercase(), "").as_str(), "" | "ascii" | "usascii" | "utf8");
            if plain { utf8(&body) } else { decode(&body, &self.charset) }.replace("\r\n", "\n")
        }
    }

    /// Whether a line is the boundary. `Some(true)` is the last one.
    fn is_boundary(line: &[u8], boundary: &[u8]) -> Option<bool> {
        if boundary.is_empty() || line.len() > boundary.len() + BOUNDARY_EXTRA {
            return None;
        }
        let rest = line.strip_prefix(b"--")?.strip_prefix(boundary)?;
        let (rest, last) = rest.strip_prefix(b"--").map_or((rest, false), |rest| (rest, true));
        let rest = &rest[rest.iter().take_while(|byte| matches!(byte, b' ' | b'\t')).count()..];
        if rest.is_empty() {
            return last.then_some(true);
        }
        let rest = &rest[rest.iter().take_while(|byte| **byte == b'\r').count()..];
        matches!(rest, b"" | b"\n").then_some(last)
    }
    /// All parts of a message in their order, the message itself first.
    fn split(raw: &[u8]) -> Result<Vec<Part>> {
        let mut parts = vec![Part::default()];
        // `last` is the part whose body is read now. After a closing boundary the lines belong to no part.
        let (mut current, mut last, mut in_head, mut after) = (0, 0, true, false);
        let mut rest = raw;
        loop {
            let length = rest.iter().position(|byte| *byte == b'\n').map(|at| at + 1);
            let (line, more) = rest.split_at(length.unwrap_or(rest.len()));
            rest = more;
            if parts.len() > MAX_PARTS {
                return Err(Error::new("Max allowed child nodes exceeded").code("EMAXLEN"));
            }
            let mut found = if after { None } else { is_boundary(line, &parts[current].boundary).map(|end| (current, end, true)) };
            let mut owner = parts[current].owner;
            while let (None, Some(at)) = (found, owner) {
                found = is_boundary(line, &parts[at].boundary).map(|end| (at, end, false));
                owner = parts[at].owner;
            }
            if let Some((at, end, own)) = found {
                if end && !own && in_head && !parts[current].head.is_empty() {
                    parts[current].read_head();
                    last = current;
                }
                // The line end in front of a boundary belongs to the boundary. A body that is only a line end keeps it when a part follows.
                let part = &mut parts[last];
                let only = !end && matches!(part.body.as_slice(), b"\n" | b"\r\n");
                if !part.ended && part.parent.is_some() && !only && part.body.ends_with(b"\n") {
                    part.body.pop();
                    if part.body.ends_with(b"\r") {
                        part.body.pop();
                    }
                }
                part.ended = true;
                if !end {
                    parts.push(Part::under(at));
                    (current, in_head, after) = (parts.len() - 1, true, false);
                } else if !own {
                    (current, in_head, after) = (at, false, true);
                }
            } else if in_head {
                let blank = matches!(line, b"\n" | b"\r\n");
                let part = &mut parts[current];
                part.head.extend_from_slice(line);
                part.cost += if blank { line.len() } else { line.len().max(64) };
                if part.cost > MAX_HEAD {
                    return Err(Error::new("Max header size for a MIME node exceeded").code("EMAXLEN"));
                }
                if blank || length.is_none() {
                    part.read_head();
                    last = current;
                    in_head = part.embedded;
                    if in_head {
                        let owner = part.parent.unwrap_or(current);
                        parts.push(Part { owner: Some(owner), ..Part::under(current) });
                        (current, after) = (parts.len() - 1, false);
                    }
                }
            } else if parts[last].readable && !parts[last].ended {
                parts[last].body.extend_from_slice(line);
            }
            if length.is_none() {
                return Ok(parts);
            }
        }
    }
    fn text_of(parts: &[Part]) -> String {
        let has_text = parts.iter().any(|part| part.readable && !part.embedded && part.kind != "text/html");
        let mut out: Vec<String> = Vec::new();
        for part in parts {
            let parent = part.parent.and_then(|at| parts.get(at));
            if has_text && part.parsed && !part.embedded && parent.is_some_and(|parent| parent.kind == "message/rfc822") {
                out.push(format!("\n{}\n", summary(part).join("\n")));
            }
            if part.embedded || !part.readable {
                continue;
            }
            let content = part.content();
            if content.is_empty() {
                continue;
            }
            if part.kind != "text/html" {
                out.push(content);
                continue;
            }
            // HTML gives no text, only an empty place between the texts around it.
            let (mut choice, mut above) = (false, part.parent);
            while let Some(parent) = above.and_then(|at| parts.get(at)) {
                choice |= parent.kind == "multipart/alternative";
                above = parent.parent;
            }
            if has_text && !choice || !has_text && part.parent.is_none() {
                out.push(String::new());
            }
        }
        out.join("\n")
    }
    /// The lines over a message inside of the message.
    fn summary(part: &Part) -> Vec<String> {
        let mut out = Vec::new();
        for (name, key) in [("From", "from"), ("Subject", "subject"), ("Date", "date"), ("To", "to"), ("Cc", "cc"), ("Bcc", "bcc")] {
            let values = part.values(key);
            let value = match key {
                "subject" => Some(part.subject()).filter(|subject| !subject.is_empty()),
                "date" => values.first().and_then(|_| chrono::DateTime::from_timestamp_millis(part.date() as i64)).map(|at| at.format("%a, %d %b %Y %H:%M:%S GMT").to_string()),
                "from" => values.first().map(|value| addresses(value)),
                _ => values.last().map(|value| addresses(value)),
            };
            out.extend(value.map(|value| format!("{name}: {value}")));
        }
        out
    }
    fn addresses(value: &str) -> String {
        let quoted = |name: Option<&str>| name.filter(|name| !name.is_empty()).map(|name| format!("\"{}\"", name.replace('\\', "\\\\").replace('"', "\\\"")));
        let mailbox = |one: Mailbox<'_>| {
            let mut address = one.address().unwrap_or_default().to_string();
            if let Some((user, domain)) = address.rsplit_once('@').filter(|(_, domain)| domain.starts_with("xn--")) {
                let readable = url::quirks::domain_to_unicode(domain);
                address = format!("{user}@{}", if readable.is_empty() { domain } else { &readable });
            }
            match quoted(one.name()) {
                Some(name) if address.is_empty() => name,
                Some(name) => format!("{name} <{address}>"),
                None => address,
            }
        };
        let parsed = HeaderForm::Addresses.parse(value.as_bytes());
        let list = parsed.value().as_address().into_iter().flat_map(|list| list.iter().collect::<Vec<_>>());
        list.map(|one| match one {
            Address::Mailbox(one) => mailbox(one),
            Address::Group(group) => {
                let members: Vec<String> = group.mailboxes().map(mailbox).collect();
                format!("{}{};", quoted(group.name()).map_or(String::new(), |name| name + ": "), members.join(", "))
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
    }

    /// The value of a header line, as one line.
    fn value_of(line: &str) -> String {
        let line = re!(r"(?:\r?\n|\r)[ \t]*", "g").swap(line, " ");
        re!(r"^\s*([^:]+):(.*)$").exec(text::trim(&line)).map(|found| text::trim(found.s(2)).to_string()).unwrap_or_default()
    }
    /// `text/plain; charset=utf-8 (comment)`: the value and its parameters.
    fn structured(source: &str) -> (String, V) {
        let letters: Vec<char> = source.chars().collect();
        let (mut main, params) = (String::new(), V::obj());
        // `end` is the length of `value` without the blanks at its end, unless they stand in quotes.
        let (mut key, mut value, mut end) = (None::<String>, String::new(), 0);
        let (mut in_key, mut quote, mut closed, mut escaped, mut token, mut comments) = (false, false, false, false, false, true);
        let mut i = 0;
        loop {
            let letter = letters.get(i).copied();
            if letter.is_none() || letter == Some(';') && (in_key || !quote && !escaped) {
                let found = value[..end].to_string();
                match &key {
                    _ if in_key => {
                        let name = found.to_lowercase();
                        if !name.is_empty() && !params.has(&name) {
                            params.set(&name, "");
                        }
                    }
                    None => main = found,
                    // The first of two parameters with the same name counts.
                    Some(name) if !params.has(name) => params.set(name, found),
                    Some(_) => {}
                }
                value.clear();
                (end, in_key, token, closed) = (0, true, false, false);
                if letter.is_none() {
                    break;
                }
                i += 1;
                continue;
            }
            let letter = letter.unwrap_or_default();
            if comments && letter == '(' && !quote && !escaped && !token {
                let last = comment_end(&letters, i).or_else(|| (!letters[i..].contains(&';')).then_some(letters.len() - 1));
                if let Some(last) = last {
                    i = last + 1;
                    continue;
                }
                comments = false;
            }
            i += 1;
            let blank = matches!(letter, ' ' | '\t' | '\r' | '\n' | '\u{c}' | '\u{b}');
            if in_key && letter == '=' {
                key = Some(value[..end].to_lowercase());
                value.clear();
                (end, in_key, token) = (0, false, true);
            } else if !in_key && closed {
                // After a closed quote nothing counts until the next semicolon.
                escaped = false;
            } else if !in_key && !escaped && letter == '\\' {
                escaped = true;
            } else if !in_key && !escaped && letter == '"' {
                closed = quote;
                quote = !quote;
                token = false;
            } else if blank && (in_key || !quote && !escaped) {
                if !value.is_empty() {
                    value.push(letter);
                }
                token = false;
            } else {
                value.push(letter);
                end = value.len();
                token = !in_key && key.is_some() && !quote;
                escaped = false;
            }
        }
        join_pieces(&params);
        (main, params)
    }
    fn comment_end(letters: &[char], from: usize) -> Option<usize> {
        let (mut depth, mut i) = (0, from);
        while i < letters.len() {
            match letters[i] {
                '\\' => i += 1,
                '(' => depth += 1,
                ')' if depth == 1 => return Some(i),
                ')' => depth -= 1,
                _ => {}
            }
            i += 1;
        }
        None
    }
    /// `name*0*=utf-8''a%20; name*1=b` (RFC 2231) becomes `name`.
    fn join_pieces(params: &V) {
        let mut all: Vec<(String, Option<String>, Vec<(f64, String)>)> = Vec::new();
        for key in params.keys() {
            let Some(found) = re!(r"\*((\d+)\*?)?$").exec(&*key) else { continue };
            let (name, number, mut value) = (key[..found.start].to_lowercase(), found.get(2).map_or(0.0, text::number), params.delete(&key).text());
            let at = all.iter().position(|(other, ..)| *other == name).unwrap_or_else(|| {
                all.push((name, None, Vec::new()));
                all.len() - 1
            });
            if number == 0.0 && found.s(0).ends_with('*') && let Some(parts) = re!("^([^']*)'[^']*'(.*)$").exec(&value) {
                all[at].1 = Some(if parts.s(1).is_empty() { "utf-8" } else { parts.s(1) }.into());
                value = parts.s(2).into();
            }
            all[at].2.push((number, value));
        }
        for (name, charset, mut pieces) in all {
            pieces.sort_by(|a, b| a.0.total_cmp(&b.0));
            let value: String = pieces.into_iter().map(|(_, piece)| piece).collect();
            params.set(name, match charset {
                None => decode_words(&value),
                Some(charset) => {
                    let value = re!(r"[=_\s]", "g").replace(value, |found| if found.s(0) == " " { "_".into() } else { format!("%{:02x}", found.s(0).chars().next().map_or(0, u32::from)) });
                    decode_word(&charset, true, &value.replace('%', "="))
                }
            });
        }
    }

    /// Decodes `=?charset?Q?text?=`. Neighbours with the same charset are joined first, because a letter can be cut between them.
    fn decode_words(text: &str) -> String {
        const JOIN: &str = "__\0JOIN\0__";
        if !text.contains("=?") {
            return text.into();
        }
        let join = |found: &Found| if charset_name(found.s(2)) == charset_name(found.s(3)) { format!("{}{JOIN}", found.s(1)) } else { found.s(0).into() };
        let text = re!(r"(=\?([^?]+)\?[Bb]\?[^?]*\?=)\s*(?==\?([^?]+)\?[Bb]\?[^?]*\?=)", "g").replace(text, join);
        let text = re!(r"(=\?([^?]+)\?[Qq]\?[^?]*\?=)\s*(?==\?([^?]+)\?[Qq]\?[^?]*\?=)", "g").replace(text, join);
        let text = re!(r"(\?=)?__\x00JOIN\x00__(=\?([^?]+)\?[QqBb]\?)?", "g").swap(text, "");
        let text = re!(r"(=\?[^?]+\?[QqBb]\?[^?]*\?=)\s+(?==\?[^?]+\?[QqBb]\?[^?]*\?=)", "g").swap(text, "$1");
        re!(r"=\?([\w_\-*]+)\?([QqBb])\?([^?]*)\?=", "g").replace(text, |found| decode_word(found.s(1), found.s(2).eq_ignore_ascii_case("q"), found.s(3)))
    }
    fn decode_word(charset: &str, quoted: bool, text: &str) -> String {
        // "utf-8*en" names a language too.
        let charset = charset.split('*').next().unwrap_or_default();
        if !quoted {
            return decode(&from_base64(text), charset);
        }
        let text = re!(r"=\s+([0-9a-fA-F])", "g").swap(text, "=$1");
        decode(&unescape(re!(r"[_\s]", "g").swap(text, " ").as_bytes()), charset)
    }
    fn unescape(text: &[u8]) -> Vec<u8> {
        let hex = |at: usize| text.get(at).and_then(|byte| char::from(*byte).to_digit(16)).map(|digit| digit as u8);
        let (mut out, mut i) = (Vec::with_capacity(text.len()), 0);
        while i < text.len() {
            if let (b'=', Some(high), Some(low)) = (text[i], hex(i + 1), hex(i + 2)) {
                out.push(high * 16 + low);
                i += 3;
            } else {
                out.push(text[i]);
                i += 1;
            }
        }
        out
    }
    fn from_base64(text: &str) -> Vec<u8> {
        text.split('=').flat_map(crypto::from_base64).collect()
    }
    fn from_quoted(body: &[u8]) -> Vec<u8> {
        // Blanks at the end of a line do not count, and "=" at the end joins it with the next one.
        let mut out: Vec<u8> = Vec::with_capacity(body.len());
        for (at, byte) in body.iter().enumerate() {
            if matches!(byte, b'\r' | b'\n') && !matches!(body.get(at.wrapping_sub(1)), Some(b'\r' | b'\n')) {
                let blanks = out.iter().rev().take_while(|byte| matches!(byte, b' ' | b'\t')).count();
                out.truncate(out.len() - blanks);
            }
            out.push(*byte);
        }
        let blanks = out.iter().rev().take_while(|byte| matches!(byte, b' ' | b'\t')).count();
        out.truncate(out.len() - blanks);
        let (mut joined, mut i) = (Vec::with_capacity(out.len()), 0);
        while i < out.len() {
            match out[i..] {
                [b'=', b'\r', b'\n', ..] => i += 3,
                [b'=', b'\n', ..] => i += 2,
                [b'='] => i += 1,
                _ => {
                    joined.push(out[i]);
                    i += 1;
                }
            }
        }
        unescape(&joined)
    }
    /// `format=flowed`: a line that ends in a blank goes on in the next one.
    fn unwrap(body: &[u8], joins: bool) -> Vec<u8> {
        let (mut out, mut text, mut quotes, mut depth): (Vec<Vec<u8>>, Vec<u8>, &[u8], usize) = (Vec::new(), Vec::new(), b"", 0);
        for (at, line) in body.split(|byte| *byte == b'\n').enumerate() {
            let line = if body.len() > line.len() { line.strip_suffix(b"\r").unwrap_or(line) } else { line };
            let level = line.iter().take_while(|byte| **byte == b'>').count();
            let (mark, content) = line.split_at(if level > 0 && line.get(level) == Some(&b' ') { level + 1 } else { level });
            if level == depth && text.ends_with(b" ") && text != b"-- " {
                if joins {
                    text.pop();
                    text.extend_from_slice(content);
                } else {
                    text.extend_from_slice(if level > 0 { content } else { content.strip_prefix(b" ").unwrap_or(content) });
                }
            } else {
                if at > 0 {
                    out.push([quotes, &text].concat());
                }
                text = content.to_vec();
                (depth, quotes) = (level, mark);
            }
        }
        if !text.is_empty() || !quotes.is_empty() {
            out.push([quotes, &text].concat());
        }
        let (mut result, mut start) = (Vec::with_capacity(body.len()), true);
        for byte in out.join(&b'\n') {
            if !(start && byte == b' ') {
                result.push(byte);
            }
            start = matches!(byte, b'\n' | b'\r');
        }
        result
    }

    /// The name of a charset without its spelling variants, as iconv knows it.
    fn charset_name(name: &str) -> String {
        let name = text::trim(&name.to_lowercase()).to_string();
        let name = re!(r"^utf[-_]?(\d+)").swap(name, "utf-$1");
        let name = re!(r"^(?:us[-_]?)ascii").swap(name, "windows-1252");
        let name = re!(r"^win(?:dows)?[-_]?(\d+)").swap(name, "windows-$1");
        let name = re!(r"^(?:latin|iso[-_]?8859)?[-_]?(\d+)").swap(name, "iso-8859-$1");
        re!(r"^l[-_]?(\d+)").swap(name, "iso-8859-$1")
    }
    /// The text of `bytes`. An unknown charset counts as UTF-8, and so does UTF-7, which could hide markup.
    fn decode(bytes: &[u8], charset: &str) -> String {
        let written = text::trim(&charset.to_lowercase()).to_string();
        let bare = re!(r"[^0-9a-z]", "g").swap(&written, "");
        // Names that only iconv knows, and three that it does not know.
        let known = match bare.as_str() {
            "binary" => return latin(bytes),
            "iso2022kr" | "hzgb2312" | "uhc" => return utf8(bytes),
            "sjis" | "xsjis" | "mskanji" | "windows31j" | "ms31j" | "windows932" | "ms932" | "cp932" | "932" => "shift_jis",
            "eucjp" => "euc-jp",
            "euccn" | "gb231280" | "xgbk" | "windows936" | "ms936" | "936" => "gbk",
            "euckr" | "korean" | "ksc5601" | "windows949" | "ms949" | "949" => "euc-kr",
            "cnbig5" | "xxbig5" | "windows950" | "ms950" | "cp950" | "950" => "big5",
            other => other,
        };
        let names = [written.as_str(), &charset_name(&written), known];
        let found = names.iter().find_map(|name| Charset::from_label(name.as_bytes())).unwrap_or_default();
        // Half a letter at the end does not count.
        let pairs = &bytes[..bytes.len() / 2 * 2];
        let text: Cow<'_, str> = match found {
            Charset::Utf8 | Charset::Utf7 => return utf8(bytes),
            Charset::Utf16 => (if is_big_endian(bytes) { Charset::Utf16Be } else { Charset::Utf16Le }).decode(pairs),
            Charset::Utf16Be | Charset::Utf16Le => found.decode(pairs),
            // The table of iconv is older than the euro sign.
            Charset::Macintosh => found.decode(bytes).replace('€', "¤").replace('\u{f8ff}', "\u{fffd}").replace('\u{3a9}', "\u{2126}").into(),
            other => other.decode(bytes),
        };
        text.strip_prefix('\u{feff}').unwrap_or(&text).to_string()
    }
    /// UTF-16 without a mark for the order of its bytes: the order that gives more Latin letters.
    fn is_big_endian(bytes: &[u8]) -> bool {
        match bytes {
            [0xfe, 0xff, ..] => true,
            [0xff, 0xfe, ..] => false,
            _ => {
                let count = |zero: usize| bytes.as_chunks::<2>().0.iter().take(100).filter(|pair| pair[zero] == 0 && pair[1 - zero] != 0).count();
                count(0) > count(1)
            }
        }
    }
}
