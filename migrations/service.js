import {createHash} from 'node:crypto';
import {requireValue} from '../api/errors.js';
import {normalizeRecord,recordSections} from '../api/records.js';
import {redactDefinition} from '../monitoring/diagnostics.js';
import {validateMonitor} from '../monitoring/catalog.js';
import {parseSubscriberCSV,parseCSV,preferences} from '../response/subscribers.js';
const hash=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');
const fields=['id','recordType','kind','title','date','state','severity','pin','affected','summary','body','scheduledStart','scheduledEnd','resolvedAt'];
const canonical=raw=>{const r=normalizeRecord(raw);if(r.recordType==='incident'&&r.state!=='active'&&!raw.resolvedAt)r.resolvedAt=null;return r;};
const inputOf=record=>Object.fromEntries(fields.filter(k=>record[k]!==undefined&&record[k]!==null).map(k=>[k,record[k]]));
export function sourceDocument(input){
 if(input.format==='statuspage-incidents'){
  requireValue(Array.isArray(input.incidents),'Statuspage history needs incidents.');
  return {schemaVersion:1,kind:'cstate-export',records:input.incidents.map(i=>({id:'statuspage-'+String(i.id).toLowerCase().replace(/[^a-z0-9-]/g,'-'),recordType:'incident',title:i.name,date:i.created_at,state:i.resolved_at?'completed':'active',...(i.resolved_at?{resolvedAt:i.resolved_at}:{}),severity:['major','critical'].includes(i.impact)?'down':i.impact==='minor'?'disrupted':'notice',affected:(i.components || []).map(c=>c.name || input.componentNames?.[c.id] || String(c.id)),body:[...(i.incident_updates || [])].sort((a,b)=>Date.parse(a.created_at)-Date.parse(b.created_at)).map(u=>`### ${u.created_at}\n\n${u.body}`).join('\n\n')})),warnings:['Statuspage import maps public incident fields only. Missing component names retain their original ids; supply componentNames for explicit mapping.']};
 }
 return input;
}
export class MigrationService{
 constructor({store,records,runtime,subscribers}){Object.assign(this,{store,records,runtime,subscribers});}
 preview(original){
  const input={...sourceDocument(original)};
  if(input.incidentCSV!==undefined)input.records=parseCSV(input.incidentCSV,['id','title','date','state']).map(r=>({...Object.fromEntries(Object.entries(r).filter(([,v])=>v!=='')),recordType:'incident',affected:r.affected?JSON.parse(r.affected):[],...(r.pin?{pin:r.pin==='true'}:{})}));
  if(input.sampleCSV!==undefined)input.samples=parseCSV(input.sampleCSV,['monitorId','at','ok','latencyMs']).map(r=>({...r,ok:r.ok==='true'?true:r.ok==='false'?false:r.ok,latencyMs:r.latencyMs===''?null:Number(r.latencyMs)}));requireValue(input?.schemaVersion===1&&input.kind==='cstate-export','Use canonical cstate-export schemaVersion 1 or a documented history format.');
  const warnings=[...(input.warnings || [])],conflicts=[],records=[],monitors=[];
  requireValue(Array.isArray(input.records || [])&&(input.records || []).length<=1000,'Import up to 1000 records per batch.');
  for(const raw of input.records || []){
   const extra=Object.keys(raw).filter(k=>!fields.includes(k)&&!['revision','updatedAt','filePath','privateSource'].includes(k));if(extra.length)warnings.push(`Record ${raw.id || raw.title}: unsupported fields ${extra.join(', ')}.`);
   requireValue(typeof raw.id==='string'&&raw.date,'Canonical records need explicit ids and original dates.');
   const value=inputOf(raw),record=canonical(value);records.push(value);const existing=this.store.data.records[record.id];
   if(existing&&hash(inputOf(canonical(inputOf(existing))))!==hash(inputOf(record)))conflicts.push({type:'record',id:record.id,reason:'Existing managed record differs; import never overwrites it.'});
  }
  requireValue(new Set(records.map(r=>r.id)).size===records.length,'Canonical records need explicit unique ids.');
  requireValue(Array.isArray(input.monitors || [])&&(input.monitors || []).length<=1000,'Import up to 1000 monitors.');
  for(const raw of input.monitors || []){monitors.push(validateMonitor({...raw,enabled:false}));if(JSON.stringify(raw).includes('[redacted]'))warnings.push(`Monitor ${raw.id}: redacted credentials must be restored privately before enabling.`);if(this.runtime.monitors.some(m=>m.id===raw.id))warnings.push(`Monitor ${raw.id}: already exists and will be skipped.`);}
  const samples=input.samples || [];requireValue(Array.isArray(samples)&&samples.length<=100000,'Import up to 100000 samples.');
  const known=new Set([...this.runtime.monitors.map(m=>m.id),...monitors.map(m=>m.id),...Object.keys(this.store.data.monitorArchives || {})]);
  const normalizedSamples=samples.map(s=>{const at=typeof s.at==='number'?s.at:Date.parse(s.at);requireValue(known.has(s.monitorId)&&Number.isFinite(at)&&typeof s.ok==='boolean'&&(s.latencyMs==null||typeof s.latencyMs==='number'&&Number.isFinite(s.latencyMs)&&s.latencyMs>=0),'Samples need a known monitor, timestamp, boolean ok and nonnegative latency or null.');return {monitorId:s.monitorId,at,ok:s.ok,latencyMs:s.latencyMs ?? null};});
  for(const id of new Set(normalizedSamples.map(s=>s.monitorId))){const timestamps=new Set([...(this.store.data.samples[id] || []).map(s=>s.at),...normalizedSamples.filter(s=>s.monitorId===id).map(s=>s.at)]);requireValue(timestamps.size<=50000,`Monitor ${id}: merged sample history exceeds the 50000-sample limit.`);}
  if(samples.some(s=>s.diagnostics||s.reason))warnings.push('Private diagnostics/reasons are excluded from migration samples.');
  const rows=input.subscriberCSV!==undefined?parseSubscriberCSV(input.subscriberCSV):input.subscribers || [];requireValue(Array.isArray(rows)&&rows.length<=10000,'Import up to 10000 email subscribers.');
  const subscribers=rows.map(row=>{requireValue(typeof row.email==='string'&&row.email.length<=254&&/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(row.email),'Subscribers need a valid email.');requireValue(!row.status||['active','pending','unsubscribed','suppressed'].includes(row.status),'Invalid subscriber status.');const parse=k=>Array.isArray(row[k])?row[k]:row[k]?JSON.parse(row[k]):undefined;return {email:row.email,status:row.status,preferences:preferences(row.preferences || {components:parse('components'),events:parse('events'),recordTypes:parse('recordTypes')})};});
  if(subscribers.length)warnings.push('New active addresses become pending. Existing unsubscribed/suppressed records stay suppressed. No mail is sent.');
  return {hash:hash(original),counts:{records:records.length,monitors:monitors.length,samples:samples.length,subscribers:subscribers.length},records,monitors,samples:normalizedSamples,subscribers,warnings,conflicts,canApply:conflicts.length===0};
 }
 export({includeSecrets=false}={}){
  return {schemaVersion:1,kind:'cstate-export',exportedAt:new Date().toISOString(),records:this.records.list().map(inputOf),monitors:[...this.runtime.export({includeSecrets}).monitors,...Object.values(this.store.data.monitorArchives || {}).map(m=>({...((includeSecrets?m.site:redactDefinition(m.site))),id:m.id,type:m.type==='port'?'tcp':m.type,enabled:false,archived:true}))],
   samples:Object.entries(this.store.data.samples || {}).flatMap(([monitorId,samples])=>samples.map(({at,ok,latencyMs})=>({monitorId,at:new Date(at).toISOString(),ok,latencyMs}))),
   subscribers:this.subscribers?.list().filter(s=>s.channel==='email').map(s=>({email:s.email,status:s.status,preferences:s.preferences})) || [],warnings:['Private export: contains subscriber addresses. Tokens, response notes, source metadata and detailed diagnostics are omitted. Monitors have redacted credentials unless a full export was explicitly selected. Archived source monitors restore paused; their samples are retained.']};
 }
 async apply(original,{expectedHash,principal}={}){
  const preview=this.preview(original);requireValue(expectedHash===preview.hash,'Preview this exact document before applying.',409);requireValue(preview.canApply,'Resolve the listed import conflicts first.',409);
  requireValue(!this.records.dryRun,'Migration apply requires publication mode; preview remains available in dry-run.',409);
  const monitors=preview.monitors.length?await this.runtime.addMonitors(preview.monitors,principal):{added:[],skipped:[]},published=[];
  for(const record of preview.records){if(this.store.data.records[record.id])continue;await this.records.write(record,{requestKey:`migration:${preview.hash}:${record.id}`,fingerprint:preview.hash,emitEvents:false,preserveUnknownResolution:true});published.push(record.id);}
  await this.store.exclusive(()=>{const before=this.store.data.samples,next=structuredClone(before || {});for(const sample of preview.samples){const {monitorId,...value}=sample;const byTime=new Map((next[monitorId] || []).map(v=>[v.at,v]));if(!byTime.has(value.at))byTime.set(value.at,{...value,imported:true});next[monitorId]=[...byTime.values()].sort((a,b)=>a.at-b.at).slice(-50000);}this.store.data.samples=next;try{this.store.save();}catch(error){this.store.data.samples=before;throw error;}});
  const subscribers=preview.subscribers.length?await this.subscribers.import({subscribers:preview.subscribers.map(s=>({...s,...s.preferences}))}):{added:0,skipped:0,sent:0};
  return {imported:{records:published,monitors,samples:preview.samples.length,subscribers},notifications:0,monitorsEnabled:0};
 }
}
