use chrono::{Datelike, NaiveDate};
use chrono_tz::Tz;

use crate::{js::zone, prelude::*};

const DAY: f64 = 86_400_000.0;
const MINUTE: f64 = 60_000.0;
/// The last moment that a JavaScript date can have.
const LAST: f64 = 8.64e15;
const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

/// `value.key`, with the TypeError of JavaScript for a value that is not there.
pub(super) fn read(value: &V, key: &str) -> Result<V> {
    if value.is_nullish() { Err(Error::named("TypeError", format!("Cannot read properties of {} (reading '{key}')", value.text()))) } else { Ok(value.get(key)) }
}
/// `Date.parse(value)`
pub(super) fn when(value: &V) -> f64 {
    date::parse(&value.text())
}

// ---------- time zones, with the rules of luxon ----------
#[derive(Clone, Copy, PartialEq)]
enum Zone {
    /// `UTC+3`, in minutes.
    Fixed(f64),
    /// `+03:00`: a zone that has this offset as its name.
    Named(f64),
    Place(Tz),
    /// The zone of this computer.
    System,
}
fn signed(hours: &str, minutes: &str) -> f64 {
    let (hour, minute) = (hours.parse().unwrap_or(0.0), minutes.parse().unwrap_or(0.0));
    hour * 60.0 + if hours.starts_with('-') { -minute } else { minute }
}
impl Zone {
    fn of(zone: &V) -> Option<Zone> {
        let name = match zone {
            V::Num(minutes) => return Some(Zone::Fixed(*minutes)),
            V::Str(name) => name,
            _ => return None,
        };
        match name.to_lowercase().as_str() {
            "default" | "local" | "system" => Some(Zone::System),
            "utc" | "gmt" => Some(Zone::Fixed(0.0)),
            lower => match re!(r"^utc([+-]\d{1,2})(?::(\d{2}))?$").exec(lower) {
                Some(found) => Some(Zone::Fixed(signed(found.s(1), found.s(2)))),
                None => Zone::place(name),
            },
        }
    }
    /// The zone with an IANA name, in small or large letters.
    fn place(name: &str) -> Option<Zone> {
        if let Some(found) = re!(r"^([+-](?:[01]\d|2[0-3]))(?::?([0-5]\d))?$").exec(name) {
            return Some(Zone::Named(signed(found.s(1), found.s(2))));
        }
        zone::named(name).map(Zone::Place)
    }
    /// The zone that the name of this zone gives. `UTC+5:05` has the name `UTC+5:5`, which is no zone.
    fn again(self) -> Option<Zone> {
        let Zone::Fixed(minutes) = self else { return Some(self) };
        let (hour, minute) = ((minutes.abs() / 60.0).trunc(), (minutes.abs() % 60.0).trunc());
        (hour < 100.0 && (minute == 0.0 || minute > 9.0)).then(|| Zone::Fixed((hour * 60.0 + minute).copysign(minutes) + 0.0))
    }
    /// Minutes before UTC at a moment.
    fn offset(self, at: f64) -> f64 {
        match self {
            Zone::Fixed(minutes) => minutes,
            _ if !at.is_finite() => f64::NAN,
            Zone::Named(minutes) => minutes,
            Zone::Place(place) => zone::seconds(place, at) / 60.0,
            Zone::System => zone::seconds_of(&chrono::Local, at) / 60.0,
        }
    }
}
/// The moment that has this local time. `guess` chooses between two moments, and a local time that a clock change skips moves on by the change.
fn moment(local: f64, guess: f64, zone: Zone) -> f64 {
    let first = local - guess * MINUTE;
    let there = zone.offset(first);
    if guess == there {
        return first;
    }
    let second = first - (there - guess) * MINUTE;
    let then = zone.offset(second);
    if there == then { second } else { local - there.min(then) * MINUTE }
}

/// A moment in a zone. `at` is NaN when it is not valid.
#[derive(Clone, Copy)]
struct Time {
    at: f64,
    offset: f64,
    zone: Zone,
}
impl Time {
    fn new(at: f64, zone: Zone) -> Time {
        let offset = zone.offset(at);
        Time { at: if (at + offset * MINUTE).abs() <= LAST && at.abs() <= LAST { at } else { f64::NAN }, offset, zone }
    }
    fn none() -> Time {
        Time { at: f64::NAN, offset: f64::NAN, zone: Zone::Fixed(0.0) }
    }
    fn valid(self) -> bool {
        !self.at.is_nan()
    }
    /// Local milliseconds since 1970.
    fn local(self) -> f64 {
        (self.at + self.offset * MINUTE).trunc()
    }
    fn at_local(self, local: f64) -> Time {
        if self.valid() { Time::new(moment(local, self.offset, self.zone), self.zone) } else { self }
    }
    /// `plus({days})`: the same time of the day.
    fn plus_days(self, days: f64) -> Time {
        self.at_local(self.local() + days * DAY)
    }
    fn midnight(self) -> f64 {
        (self.local() / DAY).floor() * DAY
    }
    fn weekday(self) -> usize {
        ((self.local() / DAY).floor() as i64 + 3).rem_euclid(7) as usize
    }
    /// The two moments when the clock shows this time twice, else this one.
    fn possible(self) -> Vec<Time> {
        if !self.valid() || matches!(self.zone, Zone::Fixed(_)) {
            return vec![self];
        }
        let local = self.local();
        let [one, two] = [local - DAY, local + DAY].map(|near| self.zone.offset(local - self.zone.offset(near) * MINUTE));
        if one == two { vec![self] } else { vec![Time::new(local - one * MINUTE, self.zone), Time::new(local - two * MINUTE, self.zone)] }
    }
    fn iso(self) -> String {
        let offset = if self.zone == Zone::Fixed(0.0) { "Z".into() } else { format!("{}{:02}:{:02}", if self.offset < 0.0 { '-' } else { '+' }, (self.offset.abs() / 60.0).trunc(), (self.offset.abs() % 60.0).trunc()) };
        iso(self.local()).replace('Z', &offset)
    }
    /// `DateTime.fromISO(text, { zone })`
    fn from_iso(text: &str, zone: Option<Zone>) -> Time {
        Time::read_iso(text, zone).unwrap_or_else(Time::none)
    }
    fn read_iso(text: &str, zone: Option<Zone>) -> Option<Time> {
        macro_rules! clock {
            () => {
                r"(\d\d)(?::?(\d\d)(?::?(\d\d)(?:[.,](\d{1,30}))?)?)?(?:(?:([Zz])|([+-]\d\d)(?::?(\d\d))?)?(?:\[([A-Za-z_+-]{1,256}(?::?\/[A-Za-z0-9_+-]{1,256}(?:\/[A-Za-z0-9_+-]{1,256})?)?)\])?)?"
            };
        }
        let forms = [
            (re!(concat!(r"^([+-]\d{6}|\d{4})(?:-?(\d\d)(?:-?(\d\d))?)?(?:[Tt]", clock!(), ")?$")), 4),
            (re!(concat!(r"^(\d{4})-?W(\d\d)(?:-?(\d))?(?:[Tt]", clock!(), ")?$")), 4),
            (re!(concat!(r"^(\d{4})-?(\d{3})(?:[Tt]", clock!(), ")?$")), 3),
            (re!(concat!("^", clock!(), "$")), 1),
        ];
        let (form, found, first) = forms.iter().enumerate().find_map(|(form, (regex, first))| Some((form, regex.exec(text)?, *first)))?;
        let part = |group: usize, other: i32| found.get(group).map_or(Some(other), |digits| digits.parse::<i32>().ok());
        let zone = zone?;
        let inside = match (found.get(first + 7), found.has(first + 4) || found.has(first + 5)) {
            (Some(name), _) => Zone::place(name)?,
            (None, true) => Zone::Fixed(signed(found.s(first + 5), found.s(first + 6))),
            _ => zone,
        };
        let guess = inside.offset(js::now());
        let today = Time { at: js::now(), offset: guess, zone: inside }.midnight();
        let epoch = NaiveDate::default().num_days_from_ce();
        let days = |date: NaiveDate| f64::from(date.num_days_from_ce() - epoch) * DAY;
        let day = match form {
            0 => days(NaiveDate::from_ymd_opt(part(1, 0)?, part(2, 1)? as u32, part(3, 1)? as u32)?),
            1 if (part(1, 0)?, part(2, 0)?, part(3, 0)?) == (0, 0, 0) => today,
            1 => days(NaiveDate::from_isoywd_opt(part(1, 0)?, part(2, 0)? as u32, chrono::Weekday::try_from(u8::try_from(part(3, 1)? - 1).ok()?).ok()?)?),
            2 => days(NaiveDate::from_yo_opt(part(1, 0)?, part(2, 0)? as u32)?),
            _ => today,
        };
        let (hour, minute, second) = (part(first, 0)?, part(first + 1, 0)?, part(first + 2, 0)?);
        let milli = found.get(first + 3).map_or(0.0, |digits| (text::parse_float(&format!("0.{digits}")) * 1000.0).floor());
        if minute > 59 || second > 59 || milli > 999.0 || hour > 23 && (hour, minute, second, milli) != (24, 0, 0, 0.0) {
            return None;
        }
        let local = day + f64::from((hour * 60 + minute) * 60 + second) * 1000.0 + milli;
        let made = Time::new(moment(local, guess, inside), inside);
        Some(if zone == inside || !made.valid() { made } else { Time::new(made.at, zone) })
    }
}
fn zone_of(schedule: &V) -> Option<Zone> {
    Zone::of(&schedule.get("timezone").or("UTC"))
}
fn start_of(schedule: &V) -> Time {
    Time::from_iso(&schedule.get("start").text(), zone_of(schedule))
}

pub fn validate_schedule(schedule: &V) -> Result<V> {
    let schedule = schedule.spread();
    let zone = zone_of(&schedule);
    if schedule.get("start").is_str() && !re!(r"(?:Z|[+-]\d\d:\d\d)$").test(schedule.get("start").s()) {
        let start = start_of(&schedule);
        need!(start.valid(), "Invalid first shift start/timezone.");
        let first = start.possible().into_iter().min_by(|a, b| a.at.total_cmp(&b.at)).unwrap_or(start);
        schedule.set("start", first.iso());
    }
    let start = when(&schedule.get("start"));
    need!(start.is_finite() && (schedule.get("end").falsy() || when(&schedule.get("end")) > start), "Schedule end must follow a valid start.");
    need!(zone.is_some_and(|zone| Time::new(js::now(), zone).valid()), "Choose a valid IANA timezone.");
    let whole = |value: V, from: f64, to: f64| value.is_integer() && value.num() >= from && value.num() <= to;
    let rotation = schedule.get("rotation");
    if rotation.truthy() {
        need!((rotation.get("unit") == "day" || rotation.get("unit") == "week") && whole(rotation.get("every"), 1.0, 365.0), "Calendar rotations use day/week and an integer every (1–365).");
    } else {
        need!(schedule.get("rotationHours").is_finite() && schedule.get("rotationHours").num() >= 1.0 / 60.0, "rotationHours must be at least one minute.");
    }
    let restrictions = schedule.get("restrictions");
    need!(restrictions.falsy() || restrictions.is_arr() && restrictions.len() <= 28, "Supply up to 28 daily/weekly restrictions.");
    let time = re!(r"^(?:[01]\d|2[0-3]):[0-5]\d$");
    for r in restrictions.list() {
        let days = |days: V| days.falsy() || days.is_arr() && !days.is_empty() && days.every(|day| DAYS.iter().any(|known| day == known));
        need!(time.test(read(&r, "start")?.text()) && time.test(r.get("end").text()) && days(r.get("days")), "Restrictions use HH:mm and Mon–Sun. Overnight windows belong to their start day.");
    }
    let exclusions = schedule.get("exclusions");
    need!(exclusions.falsy() || exclusions.is_arr() && exclusions.len() <= 366, "Supply up to 366 exclusions.");
    for e in exclusions.list() {
        let good = if e.is_str() { Time::from_iso(e.s(), zone).valid() && re!(r"^\d{4}-\d\d-\d\d$").test(e.s()) } else { when(&read(&e, "start")?).is_finite() && when(&e.get("end")) > when(&e.get("start")) };
        need!(good, "Invalid exclusion date/window.");
    }
    let repeat = schedule.get("repeat");
    need!(repeat.falsy() || repeat.get("everyMinutes").is_finite() && repeat.get("everyMinutes").num() > 0.0 && whole(repeat.get("count"), 1.0, 10.0), "Repeat needs a positive everyMinutes and count 1–10.");
    Ok(obj! { ..&schedule, "timezone": schedule.get("timezone").or("UTC") })
}

/// The moments at which a restricted window can start or end.
fn windows(schedule: &V, from: f64, to: f64) -> Result<Vec<f64>> {
    let mut out = Vec::new();
    let Some(zone) = zone_of(schedule) else { return Ok(out) };
    let clock = |day: Time, clock: V| -> Result<Vec<Time>> {
        let Some((hour, minute)) = clock.as_str().and_then(|clock| clock.split_once(':')) else { return Err(Error::named("TypeError", "clock.split is not a function")) };
        Ok(day.at_local(day.midnight() + (text::number(hour) * 60.0 + text::number(minute)) * MINUTE).possible())
    };
    let first = Time::new(from, zone);
    let mut day = first.at_local(first.midnight()).plus_days(-1.0);
    while day.at < to {
        let end = day.plus_days(1.0);
        for r in schedule.get("restrictions").list() {
            if r.get("days").falsy() || r.get("days").includes(DAYS[day.weekday()]) {
                let moments = [clock(day, r.get("start"))?, clock(if r.get("end").text() <= r.get("start").text() { end } else { day }, r.get("end"))?].concat();
                out.extend(moments.into_iter().map(|time| time.at));
            }
        }
        // A skipped/repeated clock hour can enter/leave a restricted window even when
        // neither wall-clock endpoint exists at the transition. Include its exact instant.
        if day.offset != end.offset {
            let (mut low, mut high) = (day.at, end.at);
            while high - low > 1.0 {
                let middle = ((low + high) / 2.0).floor();
                if zone.offset(middle) == day.offset { low = middle } else { high = middle }
            }
            out.push(high);
        }
        if !(end.at > day.at) {
            break;
        }
        day = end;
    }
    Ok(out)
}
fn allowed_at(schedule: &V, at: f64) -> bool {
    let time = zone_of(schedule).map_or_else(Time::none, |zone| Time::new(at, zone));
    let (clock, today, yesterday) = if time.valid() { (iso(time.local()).split_once('T').map_or(String::new(), |(_, clock)| clock[..5].to_string()), v(DAYS[time.weekday()]), v(DAYS[(time.weekday() + 6) % 7])) } else { ("Invalid DateTime".into(), V::Undefined, V::Undefined) };
    schedule.get("restrictions").some(|r| {
        let matches = |day: &V| r.get("days").falsy() || r.get("days").includes(day);
        let (start, end) = (r.get("start").text(), r.get("end").text());
        if start < end { matches(&today) && clock >= start && clock < end } else { matches(&today) && clock >= start || matches(&yesterday) && clock < end }
    })
}
fn excluded(schedule: &V, at: f64) -> Result<bool> {
    let time = zone_of(schedule).map_or_else(Time::none, |zone| Time::new(at, zone));
    let today = if time.valid() { iso(time.local()).split('T').next().map(V::from) } else { None };
    for e in schedule.get("exclusions").list() {
        if if e.is_str() { Some(&e) == today.as_ref() } else { at >= when(&read(&e, "start")?) && at < when(&e.get("end")) } {
            return Ok(true);
        }
    }
    Ok(false)
}
fn days_per(rotation: &V) -> f64 {
    rotation.get("every").num() * if rotation.get("unit") == "week" { 7.0 } else { 1.0 }
}
/// The number of the shift at a moment. NaN when the start of the schedule is not an ISO time.
pub(super) fn rotation_index(schedule: &V, at: f64) -> Result<f64> {
    let (start, rotation) = (start_of(schedule), schedule.get("rotation"));
    if rotation.falsy() {
        return Ok(((at - start.at) / (schedule.get("rotationHours").num() * 3_600_000.0)).floor());
    }
    if !start.valid() {
        return Ok(f64::NAN);
    }
    if !start.zone.again().is_some_and(|zone| Time::new(at, zone).valid()) {
        return Err(Error::named("InvalidArgumentError", "Invalid unit value NaN"));
    }
    let days = days_per(&rotation);
    let mut index = ((at - start.at) / DAY / days).floor();
    while start.plus_days(index * days).at > at {
        index -= 1.0;
    }
    while start.plus_days((index + 1.0) * days).at <= at {
        index += 1.0;
    }
    Ok(index)
}
/// The ID of the member who has the shift, null when nobody has it.
pub(super) fn who(schedule: &V, at: f64) -> Result<V> {
    if at < when(&schedule.get("start")) || schedule.get("end").truthy() && at >= when(&schedule.get("end")) {
        return Ok(V::Null);
    }
    for change in schedule.get("overrides").list().iter().rev() {
        if at >= when(&read(change, "start")?) && at < when(&change.get("end")) {
            return Ok(change.get("memberId").or(V::Null));
        }
    }
    if excluded(schedule, at)? || !schedule.get("restrictions").is_empty() && !allowed_at(schedule, at) {
        return Ok(V::Null);
    }
    let (index, members) = (rotation_index(schedule, at)?, schedule.get("members"));
    Ok(members.by(&v(index % read(&members, "length")?.num())))
}

pub fn shifts(schedule: &V, from: f64, to: f64) -> Result<V> {
    need!(from.is_finite() && to.is_finite() && to > from && to - from <= 32.0 * DAY, "Calendar window must be 1–32 days.");
    let mut moments = vec![from, to];
    let mut add = |at: f64| {
        if at > from && at < to {
            moments.push(at);
        }
    };
    let start = start_of(schedule);
    add(start.at);
    if schedule.get("end").truthy() {
        add(when(&schedule.get("end")));
    }
    let (rotation, hours) = (schedule.get("rotation"), schedule.get("rotationHours").num());
    let mut index = rotation_index(schedule, from)?;
    if index < 0.0 {
        index = 0.0;
    }
    for _ in 0..50000 {
        let at = if rotation.truthy() { start.plus_days(index * days_per(&rotation)).at } else { start.at + index * hours * 3_600_000.0 };
        if at >= to {
            break;
        }
        add(at);
        index += 1.0;
    }
    for change in schedule.get("overrides").list() {
        add(when(&read(&change, "start")?));
        add(when(&change.get("end")));
    }
    windows(schedule, from, to)?.into_iter().for_each(&mut add);
    for e in schedule.get("exclusions").list() {
        if e.is_str() {
            let day = Time::from_iso(e.s(), if start.valid() { start.zone.again() } else { Some(Zone::System) });
            add(day.at);
            add(day.plus_days(1.0).at);
        } else {
            add(when(&read(&e, "start")?));
            add(when(&e.get("end")));
        }
    }
    moments.sort_by(f64::total_cmp);
    moments.dedup();
    let result = V::arr();
    for pair in moments.windows(2) {
        let (member, previous, end) = (who(schedule, pair[0])?, result.at(-1), iso(pair[1]));
        if previous.get("memberId") != member {
            result.push(obj! { "start": iso(pair[0]), "end": end, "memberId": member });
        } else if previous.is_undefined() {
            return Err(Error::named("TypeError", "Cannot set properties of undefined (setting 'end')"));
        } else {
            previous.set("end", end);
        }
    }
    Ok(result)
}
/// Keys of `page`: `{monitorId,affected=[],severity,kind='incident'}`
pub(super) fn route_matches(route: &V, page: &V, at: f64) -> bool {
    let fits = |key: &str, fits: &dyn Fn(&V) -> bool| !route.dig(key).get("length").truthy() || fits(&route.get(key));
    let kind = if page.get("kind").is_undefined() { v("incident") } else { page.get("kind") };
    fits("monitors", &|list| list.includes(page.get("monitorId")))
        && fits("affected", &|list| list.some(|c| page.get("affected").includes(c)))
        && fits("severities", &|list| list.includes(page.get("severity")))
        && fits("kinds", &|list| list.includes(&kind))
        && (!route.dig("restrictions.length").truthy() || allowed_at(route, at))
}
