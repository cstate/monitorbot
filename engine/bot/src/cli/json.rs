//! `JSON.parse(text)` for a text that a person or another server gave. The error says what is wrong and where, as Node does.
use crate::prelude::*;

pub fn parse_json(text: &str) -> Result<V> {
    V::parse(text).map_err(|error| Reader::new(text).value().err().map_or(error, |message| Error::named("SyntaxError", message)))
}

/// Finds the first mistake of a text. It counts in UTF-16 units.
struct Reader {
    text: Vec<u16>,
    at: usize,
}
type Checked = std::result::Result<(), String>;
impl Reader {
    fn new(text: &str) -> Self {
        Reader { text: text.encode_utf16().collect(), at: 0 }
    }
    fn next(&self) -> Option<char> {
        self.text.get(self.at).map(|unit| char::from_u32(u32::from(*unit)).unwrap_or('\u{fffd}'))
    }
    fn space(&mut self) -> Option<char> {
        while matches!(self.next(), Some(' ' | '\t' | '\n' | '\r')) {
            self.at += 1;
        }
        self.next()
    }
    fn part(&self, from: usize, to: usize) -> String {
        String::from_utf16_lossy(&self.text[from..to])
    }
    /// A mistake with a text of its own.
    fn at(&self, what: &str) -> Checked {
        let (mut line, mut column, mut at) = (1, 1, 0);
        while at < self.at {
            let is_pair = self.text[at] == 13 && self.text.get(at + 1) == Some(&10);
            if matches!(self.text[at], 10 | 13) {
                // Both characters of a Windows line end belong to the line before.
                if is_pair && at + 1 < self.at {
                    at += 1;
                }
                (line, column) = (line + 1, 0);
            }
            (column, at) = (column + 1, at + 1);
        }
        Err(format!("{what} in JSON at position {} (line {line} column {column})", self.at))
    }
    /// A character that cannot stand here.
    fn unexpected(&self) -> Checked {
        const AROUND: usize = 10;
        let (at, length) = (self.at, self.text.len());
        match self.next() {
            None => return Err("Unexpected end of JSON input".into()),
            Some('0'..='9' | '-') => return self.at("Unexpected number"),
            Some('"') => return self.at("Unexpected string"),
            _ => {}
        }
        let all = self.part(0, length);
        if matches!(all.as_str(), "[object Object]" | "undefined" | "NaN" | "Infinity") {
            return Err(format!("\"{all}\" is not valid JSON"));
        }
        let shown = if length <= AROUND * 2 {
            format!("\"{all}\"")
        } else if at < AROUND {
            format!("\"{}\"...", self.part(0, at + AROUND))
        } else if at < length - AROUND {
            format!("...\"{}\"...", self.part(at - AROUND, at + AROUND))
        } else {
            format!("...\"{}\"", self.part(at - AROUND, length))
        };
        Err(format!("Unexpected token '{}', {shown} is not valid JSON", self.part(at, at + 1)))
    }
    fn value(&mut self) -> Checked {
        // The closing sign of each list and object that is open.
        let mut open: Vec<char> = Vec::new();
        loop {
            match self.space() {
                Some('"') => self.string()?,
                Some('-' | '0'..='9') => self.number()?,
                Some('t') => self.word("true")?,
                Some('f') => self.word("false")?,
                Some('n') => self.word("null")?,
                Some('[') => {
                    self.at += 1;
                    if self.space() != Some(']') {
                        open.push(']');
                        continue;
                    }
                    self.at += 1;
                }
                Some('{') => {
                    self.at += 1;
                    if self.space() != Some('}') {
                        self.name("Expected property name or '}'")?;
                        open.push('}');
                        continue;
                    }
                    self.at += 1;
                }
                _ => return self.unexpected(),
            }
            // After a value: the next one, or the end of what is open.
            loop {
                let (sign, Some(close)) = (self.space(), open.last().copied()) else {
                    return if self.next().is_none() { Ok(()) } else { self.after() };
                };
                if sign == Some(',') {
                    self.at += 1;
                    if close == '}' {
                        self.space();
                        self.name("Expected double-quoted property name")?;
                    }
                    break;
                }
                if sign != Some(close) {
                    return self.at(if close == ']' { "Expected ',' or ']' after array element" } else { "Expected ',' or '}' after property value" });
                }
                self.at += 1;
                open.pop();
            }
        }
    }
    fn after(&self) -> Checked {
        self.at("Unexpected non-whitespace character after JSON").map_err(|message| message.replace("after JSON in JSON", "after JSON"))
    }
    fn name(&mut self, missing: &str) -> Checked {
        if self.next() != Some('"') {
            return self.at(missing);
        }
        self.string()?;
        if self.space() != Some(':') {
            return self.at("Expected ':' after property name");
        }
        self.at += 1;
        Ok(())
    }
    fn word(&mut self, word: &str) -> Checked {
        for letter in word.chars() {
            if self.next() != Some(letter) {
                return self.unexpected();
            }
            self.at += 1;
        }
        Ok(())
    }
    fn string(&mut self) -> Checked {
        loop {
            self.at += 1;
            match self.next() {
                None => return self.at("Unterminated string"),
                Some('"') => break,
                Some('\0'..='\x1f') => return self.at("Bad control character in string literal"),
                Some('\\') => {
                    self.at += 1;
                    match self.next() {
                        None => return self.unexpected(),
                        Some('"' | '\\' | '/' | 'b' | 'f' | 'n' | 'r' | 't') => {}
                        Some('u') => {
                            for _ in 0..4 {
                                self.at += 1;
                                if !self.next().is_some_and(|c| c.is_ascii_hexdigit()) {
                                    return self.at("Bad Unicode escape");
                                }
                            }
                        }
                        Some('\0'..='\u{ff}') => return self.at("Bad escaped character"),
                        Some(_) => return self.unexpected(),
                    }
                }
                Some(_) => {}
            }
        }
        self.at += 1;
        Ok(())
    }
    fn digits(&mut self, missing: &str) -> Checked {
        if !self.next().is_some_and(|c| c.is_ascii_digit()) {
            return self.at(missing);
        }
        while self.next().is_some_and(|c| c.is_ascii_digit()) {
            self.at += 1;
        }
        Ok(())
    }
    fn number(&mut self) -> Checked {
        if self.next() == Some('-') {
            self.at += 1;
        }
        if self.next() == Some('0') {
            self.at += 1;
            if self.next().is_some_and(|c| c.is_ascii_digit()) {
                return self.unexpected();
            }
        } else {
            self.digits("No number after minus sign")?;
        }
        if self.next() == Some('.') {
            self.at += 1;
            self.digits("Unterminated fractional number")?;
        }
        if matches!(self.next(), Some('e' | 'E')) {
            self.at += 1;
            if matches!(self.next(), Some('+' | '-')) {
                self.at += 1;
            }
            self.digits("Exponent part is missing a number")?;
        }
        Ok(())
    }
}
