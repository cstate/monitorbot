import {DateTime} from 'luxon';
import {requireValue} from '../api/errors.js';
const DAY=86400000, days=['Mon','Tue','Wed','Thu','Fri','Sat','Sun'];
const time=/^(?:[01]\d|2[0-3]):[0-5]\d$/;
export function validateSchedule(schedule){
 schedule={...schedule};
 if(typeof schedule.start==='string'&&!/(?:Z|[+-]\d\d:\d\d)$/.test(schedule.start)){const start=DateTime.fromISO(schedule.start,{zone:schedule.timezone || 'UTC'});requireValue(start.isValid,'Invalid first shift start/timezone.');schedule.start=start.getPossibleOffsets().sort((a,b)=>a.toMillis()-b.toMillis())[0].toISO();}
 requireValue(Number.isFinite(Date.parse(schedule.start))&&(!schedule.end || Date.parse(schedule.end)>Date.parse(schedule.start)),'Schedule end must follow a valid start.');
 const zone=schedule.timezone || 'UTC';requireValue(DateTime.now().setZone(zone).isValid,'Choose a valid IANA timezone.');
 if(schedule.rotation){const r=schedule.rotation;requireValue(['day','week'].includes(r.unit)&&Number.isInteger(r.every)&&r.every>=1&&r.every<=365,'Calendar rotations use day/week and an integer every (1–365).');}
 else requireValue(Number.isFinite(schedule.rotationHours)&&schedule.rotationHours>=1/60,'rotationHours must be at least one minute.');
 requireValue(!schedule.restrictions || Array.isArray(schedule.restrictions)&&schedule.restrictions.length<=28,'Supply up to 28 daily/weekly restrictions.');
 for(const r of schedule.restrictions || [])requireValue(time.test(r.start)&&time.test(r.end)&&(!r.days || Array.isArray(r.days)&&r.days.length>0&&r.days.every(d=>days.includes(d))),'Restrictions use HH:mm and Mon–Sun. Overnight windows belong to their start day.');
 requireValue(!schedule.exclusions || Array.isArray(schedule.exclusions)&&schedule.exclusions.length<=366,'Supply up to 366 exclusions.');
 for(const e of schedule.exclusions || [])requireValue(typeof e==='string'?DateTime.fromISO(e,{zone}).isValid&&/^\d{4}-\d\d-\d\d$/.test(e):Number.isFinite(Date.parse(e.start))&&Date.parse(e.end)>Date.parse(e.start),'Invalid exclusion date/window.');
 const repeat=schedule.repeat; if(repeat)requireValue(Number.isFinite(repeat.everyMinutes)&&repeat.everyMinutes>0&&Number.isInteger(repeat.count)&&repeat.count>=1&&repeat.count<=10,'Repeat needs a positive everyMinutes and count 1–10.');
 return {...schedule,timezone:zone};
}
function local(day,clock){
 const [hour,minute]=clock.split(':').map(Number),dt=day.set({hour,minute,second:0,millisecond:0});
 return dt.getPossibleOffsets().map(d=>d.toMillis());
}
function windows(schedule,from,to){
 const zone=schedule.timezone || 'UTC',result=[];
 for(let day=DateTime.fromMillis(from,{zone}).startOf('day').minus({days:1});day.toMillis()<to;day=day.plus({days:1})){
  for(const r of schedule.restrictions || [])if(!r.days || r.days.includes(days[day.weekday-1])){
   const starts=local(day,r.start),ends=local(r.end<=r.start?day.plus({days:1}):day,r.end);
   for(const at of [...starts,...ends])result.push([at,at]);
  }
  // A skipped/repeated clock hour can enter/leave a restricted window even when
  // neither wall-clock endpoint exists at the transition. Include its exact instant.
  const end=day.plus({days:1});if(day.offset!==end.offset){
   let lo=day.toMillis(),hi=end.toMillis();while(hi-lo>1){const mid=Math.floor((lo+hi)/2);if(DateTime.fromMillis(mid,{zone}).offset===day.offset)lo=mid;else hi=mid;}result.push([hi,hi]);
  }
 }
 return result;
}
function allowedAt(schedule,at){
 const dt=DateTime.fromMillis(at,{zone:schedule.timezone || 'UTC'}),clock=dt.toFormat('HH:mm'),today=days[dt.weekday-1],yesterday=days[(dt.weekday+5)%7];
 return (schedule.restrictions || []).some(r=>{
  const matches=day=>!r.days || r.days.includes(day);
  return r.start<r.end?matches(today)&&clock>=r.start&&clock<r.end:(matches(today)&&clock>=r.start || matches(yesterday)&&clock<r.end);
 });
}
function excluded(schedule,at){
 const localDate=DateTime.fromMillis(at,{zone:schedule.timezone || 'UTC'}).toISODate();
 return (schedule.exclusions || []).some(e=>typeof e==='string'?e===localDate:at>=Date.parse(e.start)&&at<Date.parse(e.end));
}
export function rotationIndex(schedule,at){
 const start=DateTime.fromISO(schedule.start,{zone:schedule.timezone || 'UTC'}).setZone(schedule.timezone || 'UTC');
 if(!schedule.rotation)return Math.floor((at-start.toMillis())/(schedule.rotationHours*3600000));
 const daysPer=schedule.rotation.every*(schedule.rotation.unit==='week'?7:1),current=DateTime.fromMillis(at,{zone:start.zoneName});
 let index=Math.floor(current.diff(start,'days').days/daysPer);
 while(start.plus({days:index*daysPer}).toMillis()>at)index--;
 while(start.plus({days:(index+1)*daysPer}).toMillis()<=at)index++;
 return index;
}
export function who(schedule,at,allowed){
 if(at<Date.parse(schedule.start)||at>=(schedule.end?Date.parse(schedule.end):Infinity))return null;
 const override=[...(schedule.overrides || [])].reverse().find(o=>at>=Date.parse(o.start)&&at<Date.parse(o.end));
 if(override)return override.memberId || null;
 if(excluded(schedule,at))return null;
 if(schedule.restrictions?.length&&!allowedAt(schedule,at))return null;
 return schedule.members[rotationIndex(schedule,at)%schedule.members.length];
}
export function shifts(schedule,from,to){
 requireValue(Number.isFinite(from)&&Number.isFinite(to)&&to>from&&to-from<=32*DAY,'Calendar window must be 1–32 days.');
 const boundaries=new Set([from,to]),add=at=>{if(at>from&&at<to)boundaries.add(at);};
 const start=DateTime.fromISO(schedule.start,{zone:schedule.timezone || 'UTC'}).setZone(schedule.timezone || 'UTC');
 add(start.toMillis());if(schedule.end)add(Date.parse(schedule.end));
 let index=Math.max(0,rotationIndex(schedule,from));
 for(let n=0;n<50000;n++,index++){
  const at=schedule.rotation?start.plus({days:index*schedule.rotation.every*(schedule.rotation.unit==='week'?7:1)}).toMillis():start.toMillis()+index*schedule.rotationHours*3600000;
  if(at>=to)break;add(at);
 }
 for(const o of schedule.overrides || []){add(Date.parse(o.start));add(Date.parse(o.end));}
 const allowed=windows(schedule,from,to);for(const [a,b] of allowed){add(a);add(b);}
 for(const e of schedule.exclusions || [])if(typeof e==='string'){const day=DateTime.fromISO(e,{zone:start.zoneName});add(day.toMillis());add(day.plus({days:1}).toMillis());}else{add(Date.parse(e.start));add(Date.parse(e.end));}
 const sorted=[...boundaries].sort((a,b)=>a-b),result=[];
 for(let i=0;i<sorted.length-1;i++){
  const at=sorted[i],memberId=who(schedule,at,allowed),previous=result.at(-1),end=new Date(sorted[i+1]).toISOString();
  if(previous?.memberId===memberId)previous.end=end;
  else result.push({start:new Date(at).toISOString(),end,memberId});
 }
 return result;
}
export function routeMatches(route,{monitorId,affected=[],severity,kind='incident'},at){
 if(route.monitors?.length&&!route.monitors.includes(monitorId))return false;
 if(route.affected?.length&&!route.affected.some(c=>affected.includes(c)))return false;
 if(route.severities?.length&&!route.severities.includes(severity))return false;
 if(route.kinds?.length&&!route.kinds.includes(kind))return false;
 if(route.restrictions?.length&&!allowedAt(route,at))return false;
 return true;
}
