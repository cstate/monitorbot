import {randomUUID} from 'node:crypto';
import {requireValue} from '../api/errors.js';
import {calendar} from './calendar.js';
export class Maintenance{
 constructor({store,records,events,now=Date.now}){Object.assign(this,{store,records,events,now});store.data.maintenance ||= {};this.running=false;}
 list(){return Object.values(this.store.data.maintenance);}
 async configure(input){
  const record=this.records.get(input.recordId);requireValue(record.kind==='maintenance','Choose a managed maintenance record.');
  const start=Date.parse(input.start || record.scheduledStart),end=Date.parse(input.end || record.scheduledEnd);
  requireValue(Number.isFinite(start)&&end>start,'Maintenance end must follow start.');
  requireValue(start===Date.parse(record.scheduledStart)&&end===Date.parse(record.scheduledEnd),'Publish the scheduled maintenance window on the record before enabling its automation.');
  const reminders=input.reminders ?? [1440,60];requireValue(Array.isArray(reminders)&&reminders.length<=10&&reminders.every(m=>Number.isFinite(m)&&m>=0&&m<=43200),'Choose up to 10 reminders in minutes (0–43200).');
  requireValue(input.automatic===undefined || typeof input.automatic==='boolean','automatic must be boolean.');
  const value={recordId:record.id,start:new Date(start).toISOString(),end:new Date(end).toISOString(),reminders:[...new Set(reminders)],automatic:input.automatic ?? false,revision:randomUUID(),sent:[],createdAt:this.now()};
  return this.store.exclusive(()=>{const before=this.store.data.maintenance;this.store.data.maintenance={...before,[record.id]:value};try{this.store.save();}catch(error){this.store.data.maintenance=before;throw error;}return value;});
 }
 calendar(){return {ics:calendar(this.list().map(m=>({...m,id:m.recordId,title:this.records.get(m.recordId).title})),{name:'cState maintenance',now:this.now()})};}
 async notice(job,phase){return this.store.exclusive(async()=>{
  const current=this.store.data.maintenance[job.recordId];if(current.sent.includes(phase))return;
  const record=this.records.get(job.recordId),before=this.store.data;this.store.data={...before,maintenance:structuredClone(before.maintenance),events:[...before.events],subscriberMessages:structuredClone(before.subscriberMessages),subscriberTokens:structuredClone(before.subscriberTokens)};
  const {privateSource,...publicRecord}=record;
  try{await this.events?.enqueue('record.published',{...publicRecord,title:`${phase==='start'?'Starting':phase==='end'?'Completed':'Reminder'}: ${record.title}`,kind:'maintenance',maintenancePhase:phase,summary:`${job.start} – ${job.end}\n${record.summary || ''}`});this.store.data.maintenance[job.recordId].sent.push(phase);this.store.save();}catch(error){this.store.data=before;throw error;}
 });}
 async tick(){if(this.running||this.records.dryRun)return;this.running=true;try{
  for(const job of this.list()){
   const now=this.now(),start=Date.parse(job.start),end=Date.parse(job.end);
   for(const before of job.reminders)if(now>=start-before*60000&&now<start&&job.createdAt<=start-before*60000)await this.notice(job,`reminder-${before}`);
   if(now>=end&&!this.store.data.maintenance[job.recordId].sent.includes('start'))await this.store.exclusive(()=>{this.store.data.maintenance[job.recordId].sent.push('start');this.store.save();});
   for(const phase of ['start','end'])if(now>=(phase==='start'?start:end)&&!this.store.data.maintenance[job.recordId].sent.includes(phase)){
    if(job.automatic){const record=this.records.get(job.recordId),input={state:phase==='start'?'active':'completed'};const key=`maintenance-${job.revision}-${phase}`;
     await this.records.write(input,{id:record.id,expectedRevision:record.revision,requestKey:key,fingerprint:key});
     await this.store.exclusive(()=>{this.store.data.maintenance[job.recordId].sent.push(phase);this.store.save();});
    }else await this.notice(job,phase);
   }
  }
 }finally{this.running=false;}}
}
