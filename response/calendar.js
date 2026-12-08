const escape=value=>String(value ?? '').replaceAll('\\','\\\\').replace(/\r\n|\r|\n/g,'\\n').replaceAll(';','\\;').replaceAll(',','\\,');
const date=value=>new Date(value).toISOString().replace(/[-:]/g,'').replace(/\.\d{3}/,'');
function fold(line){let lines=[],part='';for(const char of line){if(Buffer.byteLength(part+char)>75){lines.push(part);part=' ';}part+=char;}return [...lines,part].join('\r\n');}
export function calendar(events,{name='cState',now=Date.now()}={}){
 const lines=['BEGIN:VCALENDAR','VERSION:2.0','PRODID:-//cState//MonitorBot v7//EN','CALSCALE:GREGORIAN',`X-WR-CALNAME:${escape(name)}`];
 for(const event of events){lines.push('BEGIN:VEVENT',`UID:${escape(event.id)}@monitorbot`,`DTSTAMP:${date(now)}`,`DTSTART:${date(event.start)}`,`DTEND:${date(event.end)}`,`SUMMARY:${escape(event.title)}`);if(event.description)lines.push(`DESCRIPTION:${escape(event.description)}`);if(event.url)lines.push(`URL:${escape(event.url)}`);lines.push('END:VEVENT');}
 return [...lines,'END:VCALENDAR'].map(fold).join('\r\n')+'\r\n';
}
