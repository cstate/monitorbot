//! `Date.parse(text)` with the rules of V8, also for the dates that are not ISO 8601. A date in a post is often written by hand,
//! and it decides if the post is shown: `2024-01-02 10:00 PM` is a date here only if Node says so.
use chrono::{Duration, Local, LocalResult, NaiveDate, TimeZone};

#[derive(Clone, Copy, PartialEq)]
enum Word {
    Month(i64),
    /// 0 for am, 12 for pm.
    Half(i64),
    Zone(i64),
    T,
    Other,
}
#[derive(Clone, Copy, PartialEq)]
enum Token {
    End,
    Wrong,
    /// A number and how many digits it has.
    Number(i64, usize),
    Sign(char),
    Word(Word),
    /// The zone `Z`, as one letter.
    Z,
    Space,
    Unknown,
}
impl Token {
    fn digits(self, count: usize) -> Option<i64> {
        if let Token::Number(number, length) = self { (length == count).then_some(number) } else { None }
    }
    /// 1 or -1 for `+` and `-`.
    fn sign(self) -> Option<i64> {
        match self {
            Token::Sign('+') => Some(1),
            Token::Sign('-') => Some(-1),
            _ => None,
        }
    }
}
fn is_space(c: char) -> bool {
    c.is_whitespace() && c != '\u{85}' || c == '\u{feff}'
}
fn word(text: &str, length: usize) -> Token {
    const MONTHS: [&str; 12] = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
    const ZONES: [(&str, i64); 11] = [("ut", 0), ("utc", 0), ("gmt", 0), ("cdt", -5), ("cst", -6), ("edt", -4), ("est", -5), ("mdt", -6), ("mst", -7), ("pdt", -7), ("pst", -8)];
    // Only a month may be longer than three letters.
    if let Some(at) = MONTHS.iter().position(|month| *month == text) {
        return Token::Word(Word::Month(at as i64 + 1));
    }
    match text {
        _ if length > 3 => Token::Word(Word::Other),
        "am" => Token::Word(Word::Half(0)),
        "pm" => Token::Word(Word::Half(12)),
        "z" => Token::Z,
        "t" => Token::Word(Word::T),
        _ => Token::Word(ZONES.iter().find(|(zone, _)| *zone == text).map_or(Word::Other, |(_, hours)| Word::Zone(*hours))),
    }
}
struct Scanner {
    text: Vec<char>,
    at: usize,
    next: Token,
}
impl Scanner {
    fn new(text: &str) -> Self {
        let mut scanner = Scanner { text: text.chars().collect(), at: 0, next: Token::End };
        scanner.next = scanner.scan();
        scanner
    }
    fn take(&mut self) -> Token {
        let next = self.scan();
        std::mem::replace(&mut self.next, next)
    }
    fn skip(&mut self, sign: char) -> bool {
        let found = self.next == Token::Sign(sign);
        if found {
            self.take();
        }
        found
    }
    /// A zero character is the end, as V8 has it.
    fn char(&self) -> Option<char> {
        self.text.get(self.at).copied().filter(|c| *c != '\0')
    }
    fn scan(&mut self) -> Token {
        let from = self.at;
        let is_word = |c: char| c >= 'A' && !is_space(c);
        let Some(first) = self.char() else { return Token::End };
        self.at += 1;
        match first {
            '0'..='9' => {
                while self.char().is_some_and(|c| c.is_ascii_digit()) {
                    self.at += 1;
                }
                // Nine digits count.
                let number = self.text[from..self.at].iter().skip_while(|c| **c == '0').take(9).fold(0, |number, c| number * 10 + i64::from(c.to_digit(10).unwrap_or(0)));
                Token::Number(number, self.at - from)
            }
            ':' | '-' | '+' | '.' | ')' => Token::Sign(first),
            _ if is_word(first) => {
                while self.char().is_some_and(is_word) {
                    self.at += 1;
                }
                let start: String = self.text[from..self.at].iter().take(3).map(char::to_ascii_lowercase).collect();
                word(&start, self.at - from)
            }
            _ if is_space(first) => Token::Space,
            '(' => {
                let mut open = 1;
                while let Some(c) = self.char().filter(|_| open > 0) {
                    open += match c {
                        '(' => 1,
                        ')' => -1,
                        _ => 0,
                    };
                    self.at += 1;
                }
                Token::Unknown
            }
            _ => Token::Unknown,
        }
    }
}

fn minute(number: i64) -> bool {
    (0..60).contains(&number)
}
/// The digits after the point of the seconds.
fn millis(number: i64, length: usize) -> i64 {
    match length {
        1 => number * 100,
        2 => number * 10,
        3 => number,
        _ => number / 10_i64.pow(length.min(9) as u32 - 3),
    }
}
#[derive(Default)]
struct Parts {
    day: Vec<i64>,
    month: Option<i64>,
    is_iso: bool,
    time: Vec<i64>,
    half: Option<i64>,
    sign: Option<i64>,
    zone_hour: Option<i64>,
    zone_minute: Option<i64>,
}
impl Parts {
    fn zone(&mut self, hours: i64) {
        (self.sign, self.zone_hour, self.zone_minute) = (Some(if hours < 0 { -1 } else { 1 }), Some(hours.abs()), Some(0));
    }
    fn add_time(&mut self, number: i64) -> bool {
        self.time.push(number);
        self.time.len() <= 4
    }
    fn end_time(&mut self, number: i64) {
        self.time.push(number);
        self.time.resize(4, 0);
    }
    fn expects_time(&self, number: i64) -> bool {
        match self.time.len() {
            1 | 2 => minute(number),
            3 => (0..1000).contains(&number),
            _ => false,
        }
    }
    /// The form `2024-01-02T10:00:00.000+02:00`. Answers the first token that does not belong to it.
    fn iso(&mut self, scanner: &mut Scanner) -> Token {
        if let Some(sign) = scanner.next.sign() {
            let first = scanner.take();
            let Some(year) = scanner.next.digits(6) else { return first };
            scanner.take();
            if sign < 0 && year == 0 {
                return first;
            }
            self.day.push(sign * year);
        } else if let Some(year) = scanner.next.digits(4) {
            scanner.take();
            self.day.push(year);
        } else {
            return scanner.take();
        }
        for last in [12, 31] {
            if !scanner.skip('-') {
                break;
            }
            let Some(number) = scanner.next.digits(2).filter(|number| (1..=last).contains(number)) else { return scanner.take() };
            scanner.take();
            self.day.push(number);
        }
        if scanner.next == Token::Word(Word::T) {
            scanner.take();
            if self.iso_time(scanner).is_none() || scanner.next != Token::End {
                return Token::Wrong;
            }
        } else if scanner.next != Token::End {
            return scanner.take();
        }
        if self.sign.is_none() && self.time.is_empty() {
            self.zone(0);
        }
        self.is_iso = true;
        Token::End
    }
    fn iso_time(&mut self, scanner: &mut Scanner) -> Option<()> {
        let hour = scanner.next.digits(2).filter(|hour| *hour <= 24)?;
        let small = |number: &i64| minute(*number) && (hour < 24 || *number == 0);
        scanner.take();
        self.time.push(hour);
        if !scanner.skip(':') {
            return None;
        }
        self.time.push(scanner.next.digits(2).filter(small)?);
        scanner.take();
        if scanner.skip(':') {
            self.time.push(scanner.next.digits(2).filter(small)?);
            scanner.take();
            if scanner.skip('.') {
                let Token::Number(number, length) = scanner.take() else { return None };
                if hour == 24 && number > 0 {
                    return None;
                }
                self.time.push(millis(number, length));
            }
        }
        if scanner.next == Token::Z {
            scanner.take();
            self.zone(0);
        } else if let Some(sign) = scanner.next.sign() {
            scanner.take();
            let (hours, minutes) = if let Some(both) = scanner.next.digits(4) {
                (both / 100, both % 100)
            } else {
                let hours = scanner.next.digits(2)?;
                scanner.take();
                if !scanner.skip(':') {
                    return None;
                }
                (hours, scanner.next.digits(2)?)
            };
            scanner.take();
            if hours > 23 || !minute(minutes) {
                return None;
            }
            (self.sign, self.zone_hour, self.zone_minute) = (Some(sign), Some(hours), Some(minutes));
        }
        Some(())
    }
    /// Every other form. What stands before the first number does not count.
    fn free(&mut self, scanner: &mut Scanner, first: Token) -> Option<()> {
        let (mut token, mut has_number) = (first, !self.day.is_empty());
        while token != Token::End {
            match token {
                Token::Wrong => return None,
                Token::Number(number, _) => {
                    has_number = true;
                    self.number(scanner, number)?;
                }
                Token::Word(Word::Half(hours)) if !self.time.is_empty() => self.half = Some(hours),
                Token::Word(Word::Month(month)) => {
                    self.month = Some(month);
                    scanner.skip('-');
                }
                Token::Word(Word::Zone(hours)) if has_number => self.zone(hours),
                Token::Z if has_number => self.zone(0),
                Token::Word(_) | Token::Z => {
                    if has_number || matches!(scanner.next, Token::Number(..)) {
                        return None;
                    }
                }
                Token::Sign('+' | '-') if !self.time.is_empty() || (self.zone_hour, self.zone_minute) == (Some(0), Some(0)) => {
                    self.sign = token.sign();
                    let (mut number, mut length) = (0, 0);
                    if let Token::Number(found, digits) = scanner.next {
                        (number, length) = (found, digits);
                        scanner.take();
                    }
                    has_number = true;
                    (self.zone_hour, self.zone_minute) = match length {
                        _ if scanner.next == Token::Sign(':') => (Some(number), None),
                        1 | 2 => (Some(number), Some(0)),
                        3 | 4 => (Some(number / 100), Some(number % 100)),
                        _ => return None,
                    };
                }
                Token::Sign('+' | '-' | ')') if has_number => return None,
                _ => {}
            }
            token = scanner.take();
        }
        Some(())
    }
    fn number(&mut self, scanner: &mut Scanner, number: i64) -> Option<()> {
        if scanner.skip(':') {
            if scanner.skip(':') {
                if !self.time.is_empty() {
                    return None;
                }
                self.time.extend([number, 0]);
            } else {
                if !self.add_time(number) {
                    return None;
                }
                scanner.skip('.');
            }
        } else if scanner.skip('.') && self.expects_time(number) {
            self.time.push(number);
            let Token::Number(rest, length) = scanner.take() else { return None };
            self.end_time(millis(rest, length));
        } else if self.zone_hour.is_some() && self.zone_minute.is_none() && minute(number) {
            self.zone_minute = Some(number);
        } else if self.expects_time(number) {
            self.end_time(number);
            if !matches!(scanner.next, Token::End | Token::Space | Token::Z | Token::Sign('+' | '-')) {
                return None;
            }
        } else {
            if self.day.len() >= 3 {
                return None;
            }
            self.day.push(number);
            scanner.skip('-');
        }
        Some(())
    }
    fn time(mut self) -> Option<f64> {
        if self.day.is_empty() {
            return None;
        }
        self.day.resize(3, 1);
        self.time.resize(4, 0);
        let is_day = |number: i64| (1..=31).contains(&number);
        let [first, second, third] = self.day[..] else { return None };
        let (mut year, month, day) = match self.month {
            Some(month) if !is_day(first) => (first, month, second),
            Some(month) => (second, month, first),
            None if self.is_iso || !is_day(first) => (first, second, third),
            None => (third, first, second),
        };
        if !self.is_iso {
            year += match year {
                0..=49 => 2000,
                50..=99 => 1900,
                _ => 0,
            };
        }
        let [mut hour, minutes, seconds, thousandths] = self.time[..] else { return None };
        if let Some(half) = self.half {
            if hour > 12 {
                return None;
            }
            hour = hour % 12 + half;
        }
        let is_midnight = hour == 24 && (minutes, seconds, thousandths) == (0, 0, 0);
        if !is_midnight && (hour > 23 || !minute(minutes) || !minute(seconds) || thousandths > 999) || !(1..=12).contains(&month) || !is_day(day) {
            return None;
        }
        // The calendar repeats itself every 400 years. A year that is too far away for the library becomes a nearer one.
        let cycles = match year {
            -200_000..10_000 => 0,
            10_000..300_000 => (year - 2400) / 400,
            -300_000..-200_000 => year / 400,
            _ => return None,
        };
        // The 31st of a shorter month is a day of the next one.
        let date = NaiveDate::from_ymd_opt(i32::try_from(year - cycles * 400).ok()?, month as u32, 1)?.checked_add_signed(Duration::days(day - 1))?;
        let plain = date.and_hms_opt(0, 0, 0)?.checked_add_signed(Duration::milliseconds(((hour * 60 + minutes) * 60 + seconds) * 1000 + thousandths))?;
        let utc = plain.and_utc().timestamp_millis();
        let at = match self.sign {
            Some(sign) => utc - sign * (self.zone_hour.unwrap_or(0) * 60 + self.zone_minute.unwrap_or(0)) * 60_000,
            None => match Local.from_local_datetime(&plain) {
                LocalResult::Single(time) => time.timestamp_millis(),
                // The hour that comes twice is the first one. The library does not promise an order.
                LocalResult::Ambiguous(one, other) => one.timestamp_millis().min(other.timestamp_millis()),
                // An hour that the clocks jump over counts with the offset from before.
                LocalResult::None => Local.from_local_datetime(&(plain - Duration::hours(3))).earliest()?.timestamp_millis() + 3 * 3_600_000,
            },
        } + cycles * 146_097 * 86_400_000;
        (at.abs() <= 8_640_000_000_000_000).then_some(at as f64)
    }
}

/// Milliseconds since 1970. NaN when the text is no date.
pub fn parse(text: &str) -> f64 {
    let (mut scanner, mut parts) = (Scanner::new(text), Parts::default());
    let first = parts.iso(&mut scanner);
    parts.free(&mut scanner, first).and_then(|()| parts.time()).unwrap_or(f64::NAN)
}
