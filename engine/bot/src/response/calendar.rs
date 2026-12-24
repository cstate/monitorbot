use crate::prelude::*;

fn escape(value: &V) -> String {
    re!(r"\r\n|\r|\n", "g").swap(&value.text_or_nullish().replace('\\', "\\\\"), "\\n").replace(';', "\\;").replace(',', "\\,")
}
fn day(value: &V) -> String {
    re!(r"\.\d{3}").swap(&iso(date::time_of(value)).replace(['-', ':'], ""), "")
}
/// A line has at most 75 bytes. The next part starts with a space.
fn fold(line: &str) -> String {
    let (mut out, mut size) = (String::with_capacity(line.len() + 8), 0);
    for c in line.chars() {
        if size + c.len_utf8() > 75 {
            out.push_str("\r\n ");
            size = 1;
        }
        out.push(c);
        size += c.len_utf8();
    }
    out
}
/// Keys: `{name='cState',now=Date.now()}`
pub fn calendar(events: &V, options: &V) -> V {
    let or = |key: &str, other: V| if options.get(key).is_undefined() { other } else { options.get(key) };
    let now = day(&or("now", v(js::now())));
    let mut lines: Vec<String> = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//cState//MonitorBot v7//EN", "CALSCALE:GREGORIAN"].map(String::from).into();
    lines.push(format!("X-WR-CALNAME:{}", escape(&or("name", v("cState")))));
    for event in events.list() {
        lines.push("BEGIN:VEVENT".into());
        lines.push(format!("UID:{}@monitorbot", escape(&event.get("id"))));
        lines.push(format!("DTSTAMP:{now}"));
        lines.push(format!("DTSTART:{}", day(&event.get("start"))));
        lines.push(format!("DTEND:{}", day(&event.get("end"))));
        lines.push(format!("SUMMARY:{}", escape(&event.get("title"))));
        for (name, key) in [("DESCRIPTION", "description"), ("URL", "url")] {
            if event.get(key).truthy() {
                lines.push(format!("{name}:{}", escape(&event.get(key))));
            }
        }
        lines.push("END:VEVENT".into());
    }
    lines.push("END:VCALENDAR".into());
    v(lines.iter().map(|line| fold(line)).collect::<Vec<_>>().join("\r\n") + "\r\n")
}
