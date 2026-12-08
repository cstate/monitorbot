import {randomUUID,createHash,timingSafeEqual} from 'node:crypto';
import {isDeepStrictEqual} from 'node:util';
import {requireValue} from '../api/errors.js';import {recordSections} from '../api/records.js';import {captureResponse,redactText,requestSecrets} from '../monitoring/diagnostics.js';
const hash=x=>createHash('sha256').update(String(x)).digest();
const assignmentSite=site=>{const result=structuredClone(site);for(const key of ['record','outputMode','description','workers'])delete result[key];return result;};
export class WorkerCoordinator{
 constructor({store,runtime,records,workers=[],now=Date.now}){Object.assign(this,{store,runtime,records,workers,now});this.tail=Promise.resolve();requireValue(Array.isArray(workers)&&new Set(workers.map(w=>w.id)).size===workers.length,'Workers need unique ids.');for(const w of workers)requireValue(/^[a-z0-9][a-z0-9-]{0,79}$/.test(w.id)&&typeof w.token==='string'&&w.token.length>=32&&typeof w.location==='string'&&w.location.length<=100,'Workers need an id, location and a 32-character token.');store.data.workerState ||= {peers:{},jobs:{},monitors:{}};
  runtime.validateWorkers=site=>{for(const id of site.workers || [])requireValue(site.type!=='heartbeat'&&workers.some(w=>w.id===id),'Monitor selects an unconfigured worker or heartbeat: '+id);};for(const m of runtime.monitors)runtime.validateWorkers({...m.site,type:m.type});
 }
 get data(){return this.store.data.workerState;}
 currentAssignment(job){const monitor=this.runtime.monitors.find(m=>m.id===job.monitorId);return !!monitor&&monitor.type===job.type&&isDeepStrictEqual(assignmentSite(monitor.site),job.site);}
 authenticate(authorization){return this.workers.find(w=>timingSafeEqual(hash('Bearer '+w.token),hash(authorization || '')));}
 serial(action){const p=this.tail.then(action);this.tail=p.catch(()=>{});return p;}
 save(action){return this.store.exclusive(()=>{const before=structuredClone(this.data);try{const value=action();this.store.save();return value;}catch(error){this.store.data.workerState=before;throw error;}});}
 list(){const now=this.now();return {workers:this.workers.map(w=>({id:w.id,location:w.location,lastSeen:this.data.peers[w.id]?.lastSeen || null,online:now-(this.data.peers[w.id]?.lastSeen || 0)<60000})),monitors:this.runtime.monitors.filter(m=>m.site.workers?.length).map(m=>{const s=this.data.monitors[m.id],fresh=s?.at&&now-s.at<=Math.max(60000,2*(m.site.interval || this.runtime.config.checkInterval || 30000));return {id:m.id,workers:m.site.workers,status:fresh?(s.ok?'ok':'down'):'unknown',lastObserved:s?.at || null,workerId:s?.workerId || null};})};}
 pull(worker){return this.serial(async()=>{let job;await this.save(()=>{
  const now=this.now();this.data.peers[worker.id]={lastSeen:now};for(const [id,j]of Object.entries(this.data.jobs))if((j.status==='done'&&now-j.finishedAt>86400000)||(j.status==='assigned'&&(j.expires<now||!this.currentAssignment(j))))delete this.data.jobs[id];
  const existing=Object.values(this.data.jobs).find(j=>j.workerId===worker.id&&j.status!=='done'&&(j.status==='prepared'||j.expires>now));if(existing){job=existing;return;}
  for(const m of this.runtime.monitors){if(!m.site.workers?.includes(worker.id)||m.site.enabled===false||this.store.data.paused.includes(m.id))continue;
   const state=this.data.monitors[m.id] || {cursor:0};if(now-(state.at || 0)<(m.site.interval || this.runtime.config.checkInterval || 30000))continue;
   if(Object.values(this.data.jobs).some(j=>j.monitorId===m.id&&j.status!=='done'&&(j.status==='prepared'||j.expires>now)))continue;
   const candidates=m.site.workers.filter(id=>now-(this.data.peers[id]?.lastSeen || 0)<60000);if(candidates[state.cursor%candidates.length]!==worker.id)continue;
   const site=assignmentSite(m.site);
   requireValue(Object.keys(this.data.jobs).length<2000,'Worker job capacity reached; wait for old jobs to expire.',503);job={id:randomUUID(),workerId:worker.id,monitorId:m.id,site,type:m.type,issuedAt:now,expires:now+Math.max(30000,(site.timeout || 15000)+15000),status:'assigned'};this.data.jobs[job.id]=job;break;
  }
 });return job?{assignment:{id:job.id,monitorId:job.monitorId,type:job.type,site:job.site,resume:job.status==='prepared',expiresAt:new Date(job.expires).toISOString()},pollAfterMs:1000}:{assignment:null,pollAfterMs:1000};});}
 receive(worker,input){return this.serial(async()=>{
  requireValue(input&&typeof input==='object'&&Object.keys(input).every(k=>['assignmentId','monitorId','workerId','sampledAt','ok','latencyMs','reason','diagnostics'].includes(k)),'Unexpected worker result fields.');
  const job=this.data.jobs[input.assignmentId];requireValue(job&&job.workerId===worker.id&&input.workerId===worker.id&&job.monitorId===input.monitorId,'Assignment not found for this worker.',404);
  if(job.status==='done')return {accepted:true,replayed:true};
  const monitor=this.runtime.find(job.monitorId);requireValue(monitor.site.workers?.includes(worker.id)&&monitor.site.enabled!==false&&!this.store.data.paused.includes(monitor.id),'Monitor is no longer assigned/enabled.',409);
  if(job.status!=='prepared'){
   requireValue(this.currentAssignment(job),'Monitor definition changed; discard this result and request a new assignment.',409);
   requireValue(job.expires>=this.now(),'Assignment expired; no observation was accepted.',409);
   const at=Date.parse(input.sampledAt);requireValue(Number.isFinite(at)&&at>=job.issuedAt-60000&&at<=this.now()+60000,'Invalid sample timestamp.');requireValue(typeof input.ok==='boolean'&&(input.latencyMs===null||Number.isFinite(input.latencyMs)&&input.latencyMs>=0&&input.latencyMs<=300000),'Invalid probe result.');
   const result={ok:input.ok,latencyMs:input.latencyMs,reason:redactText(String(input.reason || '').slice(0,1000),requestSecrets(monitor.site)),at,workerId:worker.id,location:worker.location,assignmentId:job.id};
   if(input.diagnostics){requireValue(Number.isInteger(input.diagnostics.statusCode)&&input.diagnostics.statusCode>=100&&input.diagnostics.statusCode<=599,'Invalid HTTP diagnostics.');result.diagnostics=captureResponse(monitor.site,{status:input.diagnostics.statusCode,headers:input.diagnostics.headers || {},data:input.diagnostics.body || ''});}
   const previous=this.data.monitors[monitor.id] || {cursor:0,failures:0};const next={...previous,at,ok:result.ok,workerId:worker.id,cursor:previous.cursor+1,failures:result.ok?0:previous.failures+1};
   let write=null;const mode=monitor.site.outputMode || this.runtime.config.outputMode || 'incident',type=Object.hasOwn(recordSections,mode)?mode:'incident',kind=['announcement','maintenance'].includes(mode)?mode:type;
   if(!result.ok&&(previous.recordId||next.failures>=Math.max(1,this.runtime.config.initialDelay || 1))){
    const id=previous.recordId || ('worker-'+monitor.id).slice(0,40)+'-'+job.id,old=this.store.data.records[id];next.recordId=id;
    write={id:old?id:undefined,expectedRevision:old?.revision,input:old?{state:['incident','experiment','roadmap'].includes(type)?'active':'completed',severity:next.failures>=(this.runtime.config.escalationThreshold || 5)?'down':'disrupted',body:result.reason || 'Check failed.'}:{id,title:monitor.site.name+' check failed',recordType:type,kind,affected:[monitor.site.name],state:['incident','experiment','roadmap'].includes(type)?'active':'completed',severity:type==='incident'?'disrupted':'none',body:result.reason || 'Check failed.'}};
   }else if(result.ok&&previous.recordId){const old=this.store.data.records[previous.recordId];if(old)write={id:old.id,expectedRevision:old.revision,input:{state:'completed',body:old.body+'\n\nRecovered at '+input.sampledAt+'.'}};next.recordId=null;}
   await this.save(()=>{requireValue(this.currentAssignment(job),'Monitor definition changed; discard this result and request a new assignment.',409);Object.assign(job,{result,next,write,status:'prepared'});});
  }
  if(job.write){const publication=await this.records.write(job.write.input,{id:job.write.id,expectedRevision:job.write.expectedRevision,requestKey:'worker:'+job.id,fingerprint:JSON.stringify(job.write)});if(!publication.dryRun)job.result.publications=[{...publication.record,filePath:publication.filePath}];}
  await this.runtime.acceptResult(monitor,job.result,{remote:true,recordEvents:false});
  await this.save(()=>{this.data.monitors[monitor.id]=job.next;this.data.peers[worker.id]={lastSeen:this.now()};job.status='done';job.finishedAt=this.now();delete job.result;delete job.write;delete job.site;});return {accepted:true,replayed:false};
 });}
}
