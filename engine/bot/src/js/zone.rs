//! Time zones by their names, with the same clock as Node.
use chrono::{DateTime, NaiveDateTime, Offset, TimeZone};
use chrono_tz::Tz;

/// Short names from the time before the IANA names. A browser and Node still take them.
#[rustfmt::skip]
const OLD: [(&str, &str); 27] = [
    ("ACT", "Australia/Darwin"), ("AET", "Australia/Sydney"), ("AGT", "America/Buenos_Aires"), ("ART", "Africa/Cairo"), ("AST", "America/Anchorage"), ("BET", "America/Sao_Paulo"), ("BST", "Asia/Dhaka"),
    ("CAT", "Africa/Maputo"), ("CNT", "America/St_Johns"), ("CST", "America/Chicago"), ("CTT", "Asia/Shanghai"), ("EAT", "Africa/Nairobi"), ("ECT", "Europe/Paris"), ("IET", "America/Indianapolis"),
    ("IST", "Asia/Calcutta"), ("JST", "Asia/Tokyo"), ("MIT", "Pacific/Apia"), ("NET", "Asia/Yerevan"), ("NST", "Pacific/Auckland"), ("PLT", "Asia/Karachi"), ("PNT", "America/Phoenix"), ("PRT", "America/Puerto_Rico"),
    ("PST", "America/Los_Angeles"), ("SST", "Pacific/Guadalcanal"), ("VST", "Asia/Saigon"), ("Canada/East-Saskatchewan", "America/Regina"), ("US/Pacific-New", "America/Los_Angeles"),
];
/// What changed after the tables of chrono-tz (2025b): from this second on, the zone keeps these minutes. Node knows it.
#[rustfmt::skip]
const NEWS: [(&[Tz], f64, f64); 4] = [
    (&[Tz::Africa__Casablanca, Tz::Africa__El_Aaiun], 1_789_866_000.0, 0.0),
    (&[Tz::America__Edmonton, Tz::America__Inuvik, Tz::America__Yellowknife, Tz::Canada__Mountain], 1_772_960_400.0, -360.0),
    (&[Tz::America__Vancouver, Tz::Canada__Pacific], 1_772_964_000.0, -420.0),
    (&[Tz::America__Winnipeg, Tz::America__Rainy_River, Tz::Canada__Central], 1_772_956_800.0, -300.0),
];
/// The zone with an IANA name, in small or large letters.
pub fn named(name: &str) -> Option<Tz> {
    let name = OLD.iter().find(|(old, _)| old.eq_ignore_ascii_case(name)).map_or(name, |(_, name)| name);
    name.parse().ok().or_else(|| chrono_tz::TZ_VARIANTS.iter().find(|zone| zone.name().eq_ignore_ascii_case(name)).copied())
}
/// The seconds that a zone is before UTC at a moment in milliseconds.
pub fn seconds(zone: Tz, at: f64) -> f64 {
    // Moldova changes the clock together with its neighbour since 2025.
    if matches!(zone, Tz::Europe__Chisinau | Tz::Europe__Tiraspol) && at >= 1_735_689_600_000.0 {
        return seconds_of(&Tz::Europe__Bucharest, at);
    }
    match NEWS.iter().find(|(zones, from, _)| at >= from * 1000.0 && zones.contains(&zone)) {
        Some((_, _, minutes)) => minutes * 60.0,
        None => seconds_of(&zone, at),
    }
}
pub fn seconds_of(zone: &impl TimeZone, at: f64) -> f64 {
    let at = DateTime::from_timestamp((at / 1000.0).floor() as i64, 0).map_or(NaiveDateTime::MAX, |at| at.naive_utc());
    f64::from(zone.offset_from_utc_datetime(&at).fix().local_minus_utc())
}
