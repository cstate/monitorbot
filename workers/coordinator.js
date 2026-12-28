import {randomUUID,createHash,timingSafeEqual} from 'node:crypto';
import {isDeepStrictEqual} from 'node:util';
import {requireValue} from '../api/errors.js';import {isToolList} from '../monitors/mcpTools.js';import {recordSections} from '../api/records.js';import {captureResponse,redactText,requestSecrets} from '../monitoring/diagnostics.js';
const hash=x=>createHash('sha256').update(String(x)).digest();
const assignmentSite=site=>{const result=structuredClone(site);for(const key of ['record','outputMode','description','workers','publish'])delete result[key];return result;};
export class WorkerCoordinator{
 constructor({store,runtime,records,workers=[],now=Date.now}){Object.assign(this,{store,runtime,records,workers,now});this.tail=Promise.resolve();this.started=now();requireValue(Array.isArray(workers)&&new Set(workers.map(w=>w.id)).size===workers.length,'Workers need unique ids.');for(const w of workers)requireValue(/^[a-z0-9][a-z0-9-]{0,79}$/.test(w.id)&&typeof w.token==='string'&&w.token.length>=32&&typeof w.location==='string'&&w.location.length<=100,'Workers need an id, location and a 32-character token.');store.data.workerState ||= {peers:{},jobs:{},monitors:{}};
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
  this.release();
  // A result that cannot be published yet waits for its next try. The worker checks its other monitors in the meantime.
  const mine=Object.values(this.data.jobs).filter(j=>j.workerId===worker.id),existing=mine.find(j=>j.status==='prepared'&&this.accepts(j)&&(j.retryAt || 0)<=now) || mine.find(j=>j.status==='assigned'&&j.expires>now);if(existing){job=existing;return;}
  for(const m of this.runtime.monitors){if(!m.site.workers?.includes(worker.id)||m.site.enabled===false||this.store.data.paused.includes(m.id))continue;
   const state=this.data.monitors[m.id] || {cursor:0};if(!state.soon&&now-(state.at || 0)<(m.site.interval || this.runtime.config.checkInterval || 30000))continue;
   if(Object.values(this.data.jobs).some(j=>j.monitorId===m.id&&j.status!=='done'&&(j.status==='prepared'||j.expires>now)))continue;
   const candidates=m.site.workers.filter(id=>now-(this.data.peers[id]?.lastSeen || 0)<60000);if(candidates[state.cursor%candidates.length]!==worker.id)continue;
   const site=assignmentSite(m.site);
   requireValue(Object.keys(this.data.jobs).length<2000,'Worker job capacity reached; wait for old jobs to expire.',503);job={id:randomUUID(),workerId:worker.id,monitorId:m.id,site,type:m.type,issuedAt:now,expires:now+Math.max(30000,(site.timeout || 15000)+15000),status:'assigned'};this.data.jobs[job.id]=job;break;
  }
 });return job?{assignment:{id:job.id,monitorId:job.monitorId,type:job.type,site:job.site,resume:job.status==='prepared',expiresAt:new Date(job.expires).toISOString()},pollAfterMs:1000}:{assignment:null,pollAfterMs:1000};});}
 receive(worker,input){return this.serial(async()=>{
  requireValue(input&&typeof input==='object'&&Object.keys(input).every(k=>['assignmentId','monitorId','workerId','sampledAt','ok','latencyMs','reason','severity','diagnostics','tools'].includes(k)),'Unexpected worker result fields.');
  const job=this.data.jobs[input.assignmentId];requireValue(job&&job.workerId===worker.id&&input.workerId===worker.id&&job.monitorId===input.monitorId,'Assignment not found for this worker.',404);
  if(job.status==='done')return {accepted:true,replayed:true};
  const monitor=this.runtime.find(job.monitorId);requireValue(monitor.site.workers?.includes(worker.id)&&monitor.site.enabled!==false&&!this.store.data.paused.includes(monitor.id),'Monitor is no longer assigned/enabled.',409);
  if(job.status!=='prepared'){
   requireValue(this.currentAssignment(job),'Monitor definition changed; discard this result and request a new assignment.',409);
   requireValue(job.expires>=this.now(),'Assignment expired; no observation was accepted.',409);
   const at=Date.parse(input.sampledAt);requireValue(Number.isFinite(at)&&at>=job.issuedAt-60000&&at<=this.now()+60000,'Invalid sample timestamp.');requireValue(typeof input.ok==='boolean'&&(input.latencyMs===null||Number.isFinite(input.latencyMs)&&input.latencyMs>=0&&input.latencyMs<=300000)&&[undefined,'notice'].includes(input.severity)&&!(input.ok&&input.severity),'Invalid probe result.');
   const result={ok:input.ok,latencyMs:input.latencyMs,reason:redactText(String(input.reason || '').slice(0,1000),requestSecrets(monitor.site)),at,workerId:worker.id,location:worker.location,assignmentId:job.id,...(input.severity?{severity:input.severity}:{})};
   if(input.tools!==undefined){requireValue(monitor.type==='mcp'&&isToolList(input.tools),'Invalid list of tools.');result.tools=input.tools;}
   if(input.diagnostics){requireValue(Number.isInteger(input.diagnostics.statusCode)&&input.diagnostics.statusCode>=100&&input.diagnostics.statusCode<=599,'Invalid HTTP diagnostics.');result.diagnostics=captureResponse(monitor.site,{status:input.diagnostics.statusCode,headers:input.diagnostics.headers || {},data:input.diagnostics.body || ''});}
   const plan=this.plan(monitor,job,result);
   await this.save(()=>{requireValue(this.currentAssignment(job),'Monitor definition changed; discard this result and request a new assignment.',409);Object.assign(job,{result,...plan,preparedAt:this.now(),status:'prepared'});});
  }
  await this.finish(monitor,job);return {accepted:true,replayed:false};
 });}
 // The monitor still exists, runs, and belongs to this worker.
 accepts(job){const monitor=this.runtime.monitors.find(m=>m.id===job.monitorId);return !!monitor&&!!monitor.site.workers?.includes(job.workerId)&&monitor.site.enabled!==false&&!this.store.data.paused.includes(monitor.id);}
 // What the status site must show after a result: a new record, a worse severity, or the end. Every other result publishes nothing,
 // so a monitor that stays down sends no notice on each check, and the text and severity that an operator set stay.
 // The reason of a failure can hold internal addresses. It stays in the private history; the public text is the configured one.
 plan(monitor,job,result,recordId=('worker-'+monitor.id).slice(0,40)+'-'+job.id){
  const {config}=this.runtime,previous=this.data.monitors[monitor.id] || {cursor:0,failures:0},warning=result.severity==='notice';
  // The newest word of each place. One place alone does not make an incident when there are more of them.
  const now=result.at,peers=monitor.site.workers || [],interval=monitor.site.interval || config.checkInterval || 30000,online=peers.filter(id=>this.now()-(this.data.peers[id]?.lastSeen || 0)<60000).length;
  const old=now-Math.max(180000,2*interval*Math.max(1,online)),places={...Object.fromEntries(Object.entries(previous.places || {}).filter(([,place])=>place.at>=old)),[job.workerId]:{ok:result.ok,at:now}};
  const failing=Object.values(places).filter(place=>!place.ok).length;
  // Right after a start the other places had no time to report. Then one place waits for them.
  const needed=Math.min(2,Math.max(1,this.now()-this.started<90000?peers.length:online)),of=failing+'/'+Math.max(online,Object.keys(places).length);
  const answer=this.store.data.postAnswers?.[monitor.id],way=this.runtime.quiet?.(monitor)?'never':monitor.site.publish || config.publish || 'auto';
  const next={...previous,places,placesText:of,soon:!result.ok&&failing<needed&&peers.length>1,seenAt:result.ok?null:previous.seenAt || new Date(now).toISOString(),at:result.at,ok:result.ok,workerId:job.workerId,cursor:previous.cursor+1,failures:result.ok?0:previous.failures+1,outages:result.ok||warning?0:(previous.outages ?? previous.failures)+1};
  const text=(name,fallback)=>(config.incidentMessages?.[name] || fallback).replace('{{type}}',()=>job.type).replace('{{site.name}}',()=>monitor.site.name);
  const record=previous.recordId?this.store.data.records[previous.recordId]:null,open=record?.state==='active';
  const change=input=>({id:record.id,expectedRevision:record.revision,input});
  let write=null;
  if(result.ok&&open&&record.recordType==='incident'){
   // One good check is not the end. The checks pass for some time first.
   const hold=config.clearAfter ?? 120000,since=previous.okSince || now;let wait=failing>=needed;
   if(!wait){next.okSince=since;wait=interval<hold&&now-since<hold;}
   if(wait)return {next:Object.assign(next,{failures:previous.failures,outages:previous.outages,seenAt:previous.seenAt}),write:null};
  }
  // One place that still fails alone does not stop the clock of the others.
  if(result.ok||failing>=needed)next.okSince=null;
  if(result.ok){
   next.waiting=false;if(answer)delete this.store.data.postAnswers[monitor.id];
   if(open)write=change({state:'completed',...(record.recordType==='incident'?{unconfirmed:false}:{}),body:record.body+'\n\n'+text('resolved','Recovered.')+' Recovered at '+new Date(result.at).toISOString()+'.'});
   Object.assign(next,{recordId:null,escalated:false});
  }else if(!previous.recordId){
   const due=next.failures>=Math.max(1,config.initialDelay || 1)&&failing>=needed&&way!=='never'&&answer!=='no',open=way!=='ask'||answer==='yes';
   next.waiting=due&&!open;
   if(due&&open){
    const mode=monitor.site.outputMode || config.outputMode || 'incident',type=Object.hasOwn(recordSections,mode)?mode:'incident',kind=['announcement','maintenance'].includes(mode)?mode:type;
    write={input:{id:recordId,title:monitor.site.name+(warning?' needs attention':' check failed'),recordType:type,kind,affected:[monitor.site.name],state:kind===type&&['incident','experiment','roadmap'].includes(type)?'active':'completed',severity:type!=='incident'?'none':warning?'notice':'disrupted',body:text('initial','A check of this system fails.')}};
    if(kind==='incident')Object.assign(write.input,{seenAt:next.seenAt,...(online>1?{places:of}:{}),...(answer==='yes'?{confirmedAt:new Date(this.now()).toISOString()}:warning?{}:{unconfirmed:true})});
    Object.assign(next,{recordId,escalated:false});
   }
  }else if(open&&record.recordType==='incident'){
   if(warning&&previous.escalated){if(record.severity==='down')write=change({severity:'notice'});next.escalated=false;}
   else if(!previous.escalated&&next.outages>=(config.escalationThreshold || 5)){if(record.severity!=='down')write=change({severity:'down',body:record.body+'\n\n'+text('escalated','This problem continues.')});next.escalated=true;}
  }
  return {next,write};
 }
 // Publish the reserved write. When the record changed in the meantime, plan again from the record as it is now.
 async publish(monitor,job){
  const key='worker:'+job.id;
  for(let tries=0;job.write;tries++){
   try{const publication=await this.records.write(job.write.input,{id:job.write.id,expectedRevision:job.write.expectedRevision,requestKey:key,fingerprint:JSON.stringify(job.write)});if(!publication.dryRun)job.result.publications=[{...publication.record,filePath:publication.filePath}];return;}
   catch(error){
    // The status site or the state file does not answer, or an earlier publication is still open. The same write goes out later.
    if(this.store.data.pending||!(error.status>=400&&error.status<500))throw error;
    let plan;
    if(tries<3&&[404,409,412].includes(error.status))plan=this.plan(monitor,job,job.result,('worker-'+monitor.id).slice(0,40)+'-'+randomUUID());
    else{console.error(`[${monitor.id}] The status site does not show this worker result: ${error.message}`);plan={next:{...job.next,recordId:job.write.id&&!job.result.ok?job.write.id:null},write:null};}
    await this.save(()=>Object.assign(job,plan));
   }
  }
 }
 async finish(monitor,job){
  try{await this.publish(monitor,job);}
  catch(error){
   // The observation counts also when the status site cannot be reached, and the people on call still hear of it.
   await this.runtime.acceptResult(monitor,job.result,{remote:true,recordEvents:false});
   await this.save(()=>{job.tries=(job.tries || 0)+1;job.retryAt=this.now()+Math.min(300000,5000*2**Math.min(job.tries-1,6));});
   throw error;
  }
  await this.runtime.acceptResult(monitor,job.result,{remote:true,recordEvents:false});
  await this.save(()=>{this.data.monitors[monitor.id]=job.next;if(this.data.peers[job.workerId])this.data.peers[job.workerId].lastSeen=this.now();job.status='done';job.finishedAt=this.now();delete job.result;delete job.write;delete job.site;});
 }
 // A monitor that was removed, paused or given to other workers takes no more results, so its prepared result must not wait for ever.
 // A publication that is already reserved goes out by itself; the monitor then keeps the record that belongs to it.
 release(){for(const [id,job]of Object.entries(this.data.jobs)){const key='worker:'+id;if(job.status!=='prepared'||this.accepts(job)||this.store.data.pending?.key===key)continue;
  if(this.store.data.deliveries[key]&&this.runtime.monitors.some(m=>m.id===job.monitorId))this.data.monitors[job.monitorId]=job.next;
  delete this.data.jobs[id];}}
 // The main loop calls this. It finishes the results whose worker did not come back for them.
 async tick(){
  if(this.running||!Object.values(this.data.jobs).some(j=>j.status==='prepared'))return;this.running=true;
  try{await this.serial(async()=>{
   if(Object.values(this.data.jobs).some(j=>j.status==='prepared'&&!this.accepts(j)))await this.save(()=>this.release());
   for(const job of Object.values(this.data.jobs))if(job.status==='prepared'&&this.accepts(job)&&(job.retryAt || job.preparedAt || 0)+30000<=this.now())await this.finish(this.runtime.find(job.monitorId),job);
  });}finally{this.running=false;}
 }
}
