import { randomUUID } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import {allowed,serviceAccess} from '../api/access.js';
import { requireValue } from '../api/errors.js';
import {validateSchedule,who,shifts,routeMatches} from './schedule.js';
import {calendar} from './calendar.js';
import {assertEnvNames} from '../monitoring/env-names.js';

const minute = 60000, day = 24*60*minute;
// Notifications that need no more work, and how long their history stays.
const closed = new Set(['delivered','dry-run','cancelled']), keepNotifications = 500, keepSent = 30*day, keepPages = 90*day;
const slug = /^[a-z0-9][a-z0-9-]{0,79}$/;
function timestamp(value, name) { const parsed=Date.parse(value);requireValue(Number.isFinite(parsed),`Invalid ${name}.`);return parsed; }
export class OnCall {
  constructor({store,now=Date.now,deliver,dryRun=true,notify,checkEnv=[]}) {
    Object.assign(this,{store,now,deliver,dryRun,notify,checkEnv});
    store.data.oncall ||= {members:{},schedules:{},routes:[],pages:{},covers:{},notifications:[],sent:{},lastTick:null};
    this.ticking=false;this.sending=new Map();this.savedTick=0;this.prunedAt=0;
    if(!dryRun)this.closeDryRunPages();
  }
  // A page opened in dry run told nobody. Left open after go-live, it would block the real page.
  closeDryRunPages(){
    let closed=0;
    for(const page of Object.values(this.data.pages)){
      if(page.status==='resolved')continue;
      const sent=this.data.notifications.filter(n=>n.pageId===page.id);
      // Pages stored before the dryRun field are known by their dry-run notifications.
      if(!page.dryRun&&!(sent.some(n=>n.status==='dry-run')&&!sent.some(n=>n.status==='delivered')))continue;
      Object.assign(page,{status:'resolved',resolvedAt:this.now(),dryRun:true});
      for(const n of sent)if(['queued','failed'].includes(n.status))n.status='cancelled';
      closed++;
    }
    if(closed)console.log(`Closed on-call pages opened in dry run: ${closed}. A check that still fails pages again.`);
  }
  get data(){return this.store.data.oncall;}
  get running(){return this.ticking||this.sending.size>0;}
  // idle: a tick that changed nothing but its own time is written once a minute only.
  async change(action,{idle=false}={}){
    return this.store.exclusive(()=>{
      const previous=structuredClone(this.data);
      try{
        const result=action();
        if(idle&&this.now()-this.savedTick<minute&&isDeepStrictEqual({...previous,lastTick:0},{...this.data,lastTick:0}))return result;
        this.store.save();if(idle)this.savedTick=this.now();return result;
      }
      catch(error){this.store.data.oncall=previous;throw error;}
    });
  }
  list(){return {...this.data,notifications:this.data.notifications.map(n=>({...n,lastError:n.lastError?'Delivery failed; verify the configured channel.':undefined})),
    current:Object.values(this.data.schedules).map(s=>({scheduleId:s.id,member:this.who(s,this.now()),shifts:this.shifts(s,this.now(),this.now()+7*86400000)}))};}
  async member(input,principal){serviceAccess(principal,'control');return this.change(()=>{
    requireValue(slug.test(input.id || '') && input.name,'Member needs an id and name.');
    requireValue(typeof input.email==='string' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(input.email),'Member needs an email address.');
    requireValue(input.push?.channel==='ntfy' && input.push.url,'Configure an ntfy push topic for on-call members.');
    assertEnvNames(input.push,input.push.url,{principal,list:this.checkEnv,inUse:Object.values(this.data.members).map(m=>[m.push,m.push?.url])});
    const values=input.preferences?.reminders || [];
    requireValue(Array.isArray(values) && values.every(n=>Number.isFinite(n) && n>=0&&n<=10080),'Reminders are minutes before the shift.');
    requireValue(!input.preferences?.longRunning || input.preferences.longRunning.every(n=>Number.isFinite(n)&&n>0),'Long-running thresholds are positive minutes.');
    const member={...input,preferences:{shifts:true,changes:true,reminders:[],longRunning:[30,60],...input.preferences,reminders:values,longRunning:input.preferences?.longRunning || [30,60]}};
    this.data.members[input.id]=member;return member;
  });}
  async schedule(input,principal){serviceAccess(principal,'control');return this.change(()=>{
    requireValue(slug.test(input.id || '') && input.name,'Schedule needs an id and name.');
    requireValue(Array.isArray(input.members) && input.members.length && input.members.every(id=>this.data.members[id]),'Choose existing members.');
    input=validateSchedule(input);
    timestamp(input.start,'start');if(input.end) requireValue(timestamp(input.end,'end')>timestamp(input.start,'start'),'Schedule end must follow its start.');

    const schedule={...input,overrides:input.overrides || []};
    for(const override of schedule.overrides){
      requireValue(!override.memberId || this.data.members[override.memberId],'Unknown cover member.');
      requireValue(timestamp(override.end,'override end')>timestamp(override.start,'override start'),'Invalid override window.');
    }
    for(const step of input.escalations || []){
      requireValue(Number.isFinite(step.afterMinutes)&&step.afterMinutes>0,'Escalation delay must be positive minutes.');
      requireValue(step.members?.length && step.members.every(id=>this.data.members[id]),'Escalations need existing members.');
    }
    const previous=this.data.schedules[input.id];this.data.schedules[input.id]=schedule;
    if(previous)for(const memberId of new Set([...previous.members,...schedule.members]))this.enqueue(memberId,'rotation.changed',`Rotation changed: ${schedule.name}`,`rotation:${schedule.id}:${randomUUID()}`);
    return schedule;
  });}
  // A person leaves on-call. Every schedule and escalation forgets them; a schedule with nobody left blocks the removal.
  async removeMember(id,principal){serviceAccess(principal,'control');return this.change(()=>{
    requireValue(Object.hasOwn(this.data.members,id),'Member not found.',404);
    const empty=Object.values(this.data.schedules).filter(s=>s.members.includes(id)&&s.members.length===1);
    requireValue(!empty.length,`${empty.map(s=>s.name).join(', ')} would have nobody on call. Add another person to it, or delete the schedule first.`,409,'schedule_empty');
    const changed=[];
    for(const schedule of Object.values(this.data.schedules)){
      const uses=schedule.members.includes(id)||(schedule.escalations || []).some(s=>s.members.includes(id))||(schedule.overrides || []).some(o=>o.memberId===id);
      if(!uses)continue;
      schedule.members=schedule.members.filter(m=>m!==id);
      if(schedule.escalations)schedule.escalations=schedule.escalations.map(s=>({...s,members:s.members.filter(m=>m!==id)})).filter(s=>s.members.length);
      schedule.overrides=(schedule.overrides || []).filter(o=>o.memberId!==id);
      changed.push(schedule);
    }
    for(const cover of Object.values(this.data.covers))if(cover.state==='requested'&&[cover.memberId,cover.requestedBy].includes(id))cover.state='withdrawn';
    // Open pages keep their history but stop sending to the person who left.
    for(const page of Object.values(this.data.pages))if(page.status!=='resolved')page.recipients=page.recipients.filter(m=>m!==id);
    for(const n of this.data.notifications)if(n.memberId===id&&!closed.has(n.status))n.status='cancelled';
    delete this.data.members[id];
    for(const schedule of changed)for(const memberId of schedule.members)this.enqueue(memberId,'rotation.changed',`Rotation changed: ${schedule.name}`,`rotation:${schedule.id}:${randomUUID()}`);
    return {removed:true,id,schedules:changed.map(s=>s.id)};
  });}
  // A schedule goes away with its routes and open cover requests. An open page still needs it.
  async removeSchedule(id,principal){serviceAccess(principal,'control');return this.change(()=>{
    const schedule=this.data.schedules[id];requireValue(Object.hasOwn(this.data.schedules,id)&&schedule,'Schedule not found.',404);
    requireValue(!Object.values(this.data.pages).some(p=>p.scheduleId===id&&p.status!=='resolved'),'An open page uses this schedule. Resolve the page first.',409,'schedule_in_use');
    delete this.data.schedules[id];
    this.data.routes=this.data.routes.filter(r=>r.scheduleId!==id);
    for(const [coverId,cover] of Object.entries(this.data.covers))if(cover.scheduleId===id)delete this.data.covers[coverId];
    for(const memberId of schedule.members)this.enqueue(memberId,'rotation.changed',`Schedule deleted: ${schedule.name}`,`rotation:${id}:${randomUUID()}`);
    return {removed:true,id};
  });}
  async routes(input,principal){serviceAccess(principal,'control');return this.change(()=>{
    requireValue(Array.isArray(input) && input.every(r=>this.data.schedules[r.scheduleId]),'Routes need an existing schedule.');
    for(const r of input){
      requireValue(!r.severities || Array.isArray(r.severities)&&r.severities.every(s=>['none','notice','disrupted','down'].includes(s)),'Invalid route severities.');
      for(const key of ['monitors','affected','kinds'])requireValue(!r[key] || Array.isArray(r[key])&&r[key].every(v=>typeof v==='string'&&v.length<=200),'Invalid route filters.');
      validateSchedule({start:new Date(this.now()).toISOString(),rotationHours:24,timezone:r.timezone,restrictions:r.restrictions});
    }
    this.data.routes=input;return input;
  });}
  who(schedule,at){return who(schedule,at);}
  shifts(schedule,from,to){return shifts(schedule,from,to);}
  calendar({memberId,scheduleId,from=this.now(),to=from+14*86400000}={}){
    requireValue(!memberId || this.data.members[memberId],'Member not found.',404);
    requireValue(!scheduleId || this.data.schedules[scheduleId],'Schedule not found.',404);
    const events=Object.values(this.data.schedules).filter(s=>!scheduleId||s.id===scheduleId).flatMap(s=>this.shifts(s,from,to).filter(w=>w.memberId&&(!memberId||w.memberId===memberId)).map(w=>({...w,id:`${s.id}-${w.memberId}-${w.start}`,title:`${s.name}: ${this.data.members[w.memberId].name}`,description:s.timezone || 'UTC'})));
    return {events,ics:calendar(events,{name:'cState on-call',now:this.now()})};
  }
  enqueue(memberId,type,title,key,pageId){
    const member=this.data.members[memberId];if(!member)return;
    if(type.startsWith('shift.')&&member.preferences.shifts===false&&type!=='shift.reminder')return;
    if(['rotation.changed','cover.requested','cover.accepted','cover.declined','cover.withdrawn'].includes(type)&&member.preferences.changes===false)return;
    const channels=['email','push'];
    if(type==='page.triggered'&&member.preferences.phoneCalls&&member.phone)channels.push('phone');
    for(const channel of channels){
      const id=`${key}:${memberId}:${channel}`;
      if(this.data.sent[id] || this.data.notifications.some(n=>n.id===id))continue;
      this.data.notifications.push({id,memberId,channel,type,title,pageId,createdAt:this.now(),attempts:0,nextAt:this.now(),status:'queued'});
    }
  }
  async cover(input,principal){serviceAccess(principal,'respond');return this.change(()=>{
    const schedule=this.data.schedules[input.scheduleId];requireValue(schedule,'Schedule not found.',404);
    if(principal?.memberId&&principal.role!=='owner')requireValue(principal.memberId===input.requestedBy,'Request cover as yourself.',403);
    requireValue(this.data.members[input.requestedBy]&&this.data.members[input.memberId],'Choose existing members.');
    requireValue(timestamp(input.end,'end')>timestamp(input.start,'start'),'Cover end must follow start.');
    const cover={...input,id:randomUUID(),state:'requested'};this.data.covers[cover.id]=cover;
    this.enqueue(cover.memberId,'cover.requested',`Cover requested: ${schedule.name}`,`cover:${cover.id}:requested`);return cover;
  });}
  async acceptCover(id,principal){serviceAccess(principal,'respond');return this.change(()=>{
    const cover=this.data.covers[id];requireValue(cover,'Cover request not found.',404);
    if(principal?.memberId&&principal.role!=='owner')requireValue(principal.memberId===cover.memberId,'Only the requested member can accept this cover.',403);
    if(cover.state==='accepted')return cover;
    requireValue(cover.state==='requested',`This cover is already ${cover.state}.`,409,'cover_closed');
    cover.state='accepted';const schedule=this.data.schedules[cover.scheduleId];
    schedule.overrides.push({memberId:cover.memberId,start:cover.start,end:cover.end});
    for(const memberId of [cover.requestedBy,cover.memberId])this.enqueue(memberId,'cover.accepted',`Cover confirmed: ${schedule.name}`,`cover:${id}:accepted`);
    return cover;
  });}
  // The asked member says no, or the requester takes the request back. Only a requested cover changes; control may act for either.
  async closeCover(id,state,principal){serviceAccess(principal,'respond');return this.change(()=>{
    const cover=Object.hasOwn(this.data.covers,id)&&this.data.covers[id];requireValue(cover,'Cover request not found.',404);
    const declined=state==='declined',own=declined?cover.memberId:cover.requestedBy;
    if(principal&&typeof principal==='object'&&!allowed(principal,'control'))requireValue(principal.memberId===own,declined?'Only the asked member can decline this cover.':'Only the person who asked can withdraw this cover.',403);
    if(cover.state===state)return cover;
    requireValue(cover.state==='requested',`This cover is already ${cover.state}.`,409,'cover_closed');
    Object.assign(cover,{state,[declined?'declinedAt':'withdrawnAt']:new Date(this.now()).toISOString()});
    // The asked member no longer needs the request that may still wait in the queue.
    if(!declined)for(const n of this.data.notifications)if(n.id.startsWith(`cover:${id}:requested:`)&&!closed.has(n.status))n.status='cancelled';
    const schedule=this.data.schedules[cover.scheduleId],name=schedule?.name || cover.scheduleId;
    this.enqueue(declined?cover.requestedBy:cover.memberId,`cover.${state}`,declined?`Cover declined: ${name}`:`Cover withdrawn: ${name}`,`cover:${id}:${state}`);
    return cover;
  });}
  declineCover(id,principal){return this.closeCover(id,'declined',principal);}
  withdrawCover(id,principal){return this.closeCover(id,'withdrawn',principal);}
  // Cloud events are best-effort and never fail the page change that caused them.
  emit(event,page,memberIds){try{this.notify?.(event,page,memberIds);}catch{}}
  async page(input,principal){serviceAccess(principal,'respond');let created=false;const page=await this.change(()=>{
    const id=input.id || randomUUID();requireValue(slug.test(id),'Invalid page id.');
    if(this.data.pages[id])return this.data.pages[id];
    const schedule=this.data.schedules[input.scheduleId];requireValue(schedule,'Schedule not found.',404);
    requireValue(typeof input.title==='string'&&input.title.trim(),'Page needs a title.');
    const page={id,title:input.title,scheduleId:schedule.id,monitorId:input.monitorId || null,status:'triggered',createdAt:this.now(),escalated:[],recipients:[],...(this.dryRun?{dryRun:true}:{}),
      ...(input.detail?{detail:input.detail}:{}),...(input.agent?{agent:input.agent}:{})};
    this.data.pages[id]=page;const memberId=this.who(schedule,this.now());
    if(memberId){page.recipients.push(memberId);this.enqueue(memberId,'page.triggered',page.title,`page:${id}:initial`,id);}
    created=true;return page;
  });if(created)this.emit('page.triggered',page);return page;}
  // A page without a monitor (an agent or a person asks for help) uses the same routes as a failed check.
  async pageOnCall(input,principal){serviceAccess(principal,'agent');
    requireValue(typeof input.title==='string'&&input.title.trim()&&input.title.length<=200,'Page needs a title (up to 200 characters).');
    requireValue(input.detail===undefined||typeof input.detail==='string'&&input.detail.length<=4000,'Page detail is too long.');
    requireValue(input.agent===undefined||typeof input.agent==='string'&&input.agent.length<=100,'Agent name is too long.');
    const route=this.data.routes.find(r=>routeMatches(r,{monitorId:null,affected:[],severity:'down',kind:'agent'},this.now()));
    requireValue(route,'No paging route accepts this page. Add an on-call route without monitor filters.',409);
    return this.page({title:input.title.trim(),detail:input.detail,agent:input.agent,scheduleId:route.scheduleId});
  }
  async transition(id,action,memberId,principal){serviceAccess(principal,'respond');let resolved=false,acknowledged=false;const page=await this.change(()=>{
    const page=this.data.pages[id];requireValue(page,'Page not found.',404);
    requireValue(['acknowledge','resolve'].includes(action),'Unknown page action.');
    if(action==='acknowledge'){
      if(principal?.memberId&&principal.role!=='owner')requireValue(memberId===principal.memberId,'Acknowledge as your own member identity.',403);
      requireValue(this.data.members[memberId],'Choose the acknowledging member.');
      if(page.status!=='resolved'){acknowledged=page.status==='triggered';page.status='acknowledged';page.acknowledgedBy=memberId;page.acknowledgedAt=this.now();}
    }else if(page.status!=='resolved'){
      page.status='resolved';page.resolvedAt=this.now();resolved=true;
      for(const id of page.recipients)this.enqueue(id,'page.resolved',`Resolved: ${page.title}`,`page:${page.id}:resolved`,page.id);
    }return page;
  });if(resolved)this.emit('page.resolved',page);if(acknowledged)this.emit('page.acknowledged',page);return page;}
  async result(monitor,result){
    if(typeof result?.ok!=='boolean')return;
    const open=Object.values(this.data.pages).filter(p=>p.monitorId===monitor.id&&p.status!=='resolved');
    if(result.ok){for(const page of open)await this.transition(page.id,'resolve');return;}
    if(open.length)return;
    for(const route of this.data.routes){
      if(!routeMatches(route,{monitorId:monitor.id,affected:[monitor.site.name],severity:result.publications?.at(-1)?.severity || monitor.site.severity || 'disrupted',kind:result.publications?.at(-1)?.kind || monitor.site.outputMode || 'incident'},this.now()))continue;
      await this.page({title:`${monitor.site.name} check failed`,scheduleId:route.scheduleId,monitorId:monitor.id});
    }
  }
  async tick(){
    if(this.ticking)return;this.ticking=true;
    try{
      const escalations=[];
      await this.change(()=>{
        const now=this.now(),previous=Math.max(this.data.lastTick ?? now-1000,now-7*86400000);
        for(const schedule of Object.values(this.data.schedules)){
          if(schedule.end && Date.parse(schedule.end)<=now)continue;
          const current=this.who(schedule,now),old=this.who(schedule,previous);
          if(current!==old){
            if(old)this.enqueue(old,'shift.ended',`Shift ended: ${schedule.name}`,`shift:${schedule.id}:${previous}:${now}:end`);
            if(current)this.enqueue(current,'shift.started',`On call: ${schedule.name}`,`shift:${schedule.id}:${previous}:${now}:start`);
          }
          const routed=this.data.routes.some(r=>r.scheduleId===schedule.id);
          const upcoming=this.shifts(schedule,now,now+86400000);
          const gaps=upcoming.filter(s=>!s.memberId);
          if(!routed || !current || gaps.length){
            const gapKey=`gap:${schedule.id}:${!routed?'unrouted':!current?'current':gaps[0]?.start || 'now'}:${new Date(now).toISOString().slice(0,10)}`;
            for(const memberId of schedule.members)this.enqueue(memberId,'schedule.gap',!routed?`No paging route: ${schedule.name}`:`On-call gap: ${schedule.name}`,gapKey);
          }
          const longest=Math.max(0,...schedule.members.flatMap(id=>this.data.members[id].preferences.reminders || []));
          for(const shift of this.shifts(schedule,previous-7*86400000,now+(longest+1)*minute)){
            if(!shift.memberId)continue;
            for(const before of this.data.members[shift.memberId].preferences.reminders || []){
              const at=Date.parse(shift.start)-before*minute;
              if(at>previous&&at<=now)this.enqueue(shift.memberId,'shift.reminder',`Shift in ${before} min: ${schedule.name}`,`reminder:${schedule.id}:${shift.start}:${before}`);
            }
          }
        }
        for(const page of Object.values(this.data.pages)){
          if(page.status==='resolved')continue;
          const schedule=this.data.schedules[page.scheduleId];
          if(page.status==='triggered')for(const [i,step] of (schedule.escalations || []).entries()){
            if(now-page.createdAt>=step.afterMinutes*minute&&!page.escalated.includes(i)){
              for(const id of step.members){if(!page.recipients.includes(id))page.recipients.push(id);this.enqueue(id,'page.triggered',`Escalated: ${page.title}`,`page:${page.id}:escalate:${i}`,page.id);}
              page.escalated.push(i);escalations.push([page,step.members]);
            }
          }
          if(page.status==='triggered'&&schedule.repeat){
            page.repeated ||= [];
            const last=Math.max(0,...(schedule.escalations || []).map(s=>s.afterMinutes));
            for(let i=1;i<=schedule.repeat.count;i++)if(now-page.createdAt>=(last+i*schedule.repeat.everyMinutes)*minute&&!page.repeated.includes(i)){
              for(const id of page.recipients)this.enqueue(id,'page.triggered',`Repeat ${i}: ${page.title}`,`page:${page.id}:repeat:${i}`,page.id);
              page.repeated.push(i);
            }
          }
          for(const id of page.recipients)for(const after of this.data.members[id].preferences.longRunning || []){
            if(now-page.createdAt>=after*minute)this.enqueue(id,'page.long-running',`Active ${after} min: ${page.title}`,`page:${page.id}:long:${after}`,page.id);
          }
        }
        this.data.lastTick=now;
        if(now-this.prunedAt>=60*minute){this.prunedAt=now;this.prune(now);}
      },{idle:true});
      for(const [page,members] of escalations)this.emit('page.triggered',page,members);
    }finally{this.ticking=false;}
    // Outside the lock above, so a slow mail server never holds up the next look at pages and shifts.
    await this.flush();
  }
  // History that nobody needs any more leaves, so the state stays small. A sent mark outlives its notification.
  prune(now){
    const {notifications,sent,pages}=this.data,old=new Set(notifications.filter(n=>closed.has(n.status)).slice(0,-keepNotifications).map(n=>n.id));
    for(const id of old)sent[id] ||= now;
    if(old.size)this.data.notifications=notifications.filter(n=>!old.has(n.id));
    for(const [id,page] of Object.entries(pages))if(page.status==='resolved'&&now-page.resolvedAt>keepPages)delete pages[id];
    const open=Object.values(pages).filter(page=>page.status!=='resolved').map(page=>`page:${page.id}:`);
    for(const [id,at] of Object.entries(sent))if(now-at>keepSent&&!open.some(prefix=>id.startsWith(prefix)))delete sent[id];
  }
  // Each channel sends on its own, so a dead mail server never holds back a push or a call.
  async flush(){
    for(const channel of new Set(this.data.notifications.filter(n=>!closed.has(n.status)).map(n=>n.channel)))
      if(!this.sending.has(channel))this.sending.set(channel,this.send(channel).finally(()=>this.sending.delete(channel)));
    await Promise.all(this.sending.values());
  }
  // A bounded batch for each channel: pages first, then what was never tried, then the newest.
  async send(channel){
    const now=this.now(),rank=n=>n.type==='page.triggered'?0:n.type.startsWith('page.')?1:2;
    const due=this.data.notifications.filter(n=>n.channel===channel&&!closed.has(n.status)&&n.nextAt<=now)
      .sort((a,b)=>rank(a)-rank(b)||a.attempts-b.attempts||b.createdAt-a.createdAt).slice(0,5);
    // Find the notification again for every change, because a failed save puts a copy of the state back.
    const mark=(item,values,sent)=>this.change(()=>{const live=this.data.notifications.find(n=>n.id===item.id);if(live)Object.assign(live,values);if(sent)this.data.sent[item.id]=this.now();});
    await Promise.all(due.map(async item=>{
      if(this.stopping)return;
      const page=this.data.pages[item.pageId];
      // Acknowledged/resolved pages must not send stale queued page/escalation calls. News older than a day helps nobody.
      if(item.type==='page.triggered'&&page?.status!=='triggered'||item.type==='page.long-running'&&page?.status==='resolved'||item.type!=='page.triggered'&&now-item.createdAt>day)return mark(item,{status:'cancelled'},true);
      if(this.dryRun)return mark(item,{status:'dry-run'});
      try{await this.deliver(item,this.data.members[item.memberId]);}
      catch{return mark(item,{attempts:item.attempts+1,status:'failed',lastError:'Delivery failed',nextAt:this.now()+Math.min(60*minute,30000*2**Math.min(item.attempts+1,7))});}
      await mark(item,{status:'delivered',lastError:undefined},true);
    }));
  }
}
