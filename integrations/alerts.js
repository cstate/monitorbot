import {createHash} from 'node:crypto';
import {providerKinds,providerAlerts} from './providers.js';
import {requireValue} from '../api/errors.js';

export const alertKinds=['alertmanager','grafana','pagerduty','google-cloud','datadog','generic',...providerKinds];
const hash=value=>createHash('sha256').update(value).digest('hex');
export function normalizeAlerts(kind,payload){
 requireValue(payload&&typeof payload==='object','Expected provider JSON.');
 if(providerKinds.includes(kind))return providerAlerts(kind,payload);
 if(['alertmanager','grafana'].includes(kind)){
  requireValue(Array.isArray(payload.alerts),'Expected an alerts array.');
  return payload.alerts.filter(a=>['firing','resolved'].includes(a.status)).map(a=>({
   // startsAt distinguishes separate outage cycles of the same rule.
   key:`${a.fingerprint || JSON.stringify(a.labels)}:${a.startsAt}`,
   ok:a.status==='resolved',title:a.annotations?.summary || a.annotations?.description || a.labels?.alertname || 'Monitoring alert',
   date:a.startsAt}));
 }
 if(kind==='pagerduty'){
  const event=payload.event;
  if(!['incident.triggered','incident.resolved'].includes(event?.event_type))return [];
  return [{key:String(event.data?.id || ''),ok:event.event_type==='incident.resolved',title:event.data?.title || 'PagerDuty incident',date:event.data?.created_at}];
 }
 if(kind==='google-cloud'){
  const incident=payload.incident;if(!incident)return [];
  requireValue(['open','closed'].includes(incident.state),'Unknown Google Cloud incident state.');
  return [{key:String(incident.incident_id || ''),ok:incident.state==='closed',title:incident.summary || 'Google Cloud incident',date:new Date(Number(incident.started_at)*1000).toISOString()}];
 }
 if(kind==='datadog'){
  // Use the explicit template in docs/integrations-v7.md, not a guessed provider default.
  if(!['Triggered','Re-Triggered','Recovered'].includes(payload.transition))return [];
  return [{key:String(payload.cycle || ''),ok:payload.transition==='Recovered',title:payload.title || 'Datadog incident'}];
 }
 requireValue(kind==='generic','Unknown integration kind.');
 requireValue(typeof payload.ok==='boolean','Supply a boolean ok.');
 return [{key:payload.id,ok:payload.ok,title:payload.title || 'Monitoring alert',date:payload.date}];
}
export class AlertReceiver{
 constructor({records,oncall,bindings=[]}){
  Object.assign(this,{records,oncall,bindings});
  requireValue(Array.isArray(bindings)&&new Set(bindings.map(b=>b.id)).size===bindings.length,'Integration ids must be unique.');
  for(const b of bindings)requireValue(/^[a-z0-9-]{1,35}$/.test(b.id)&&alertKinds.includes(b.kind)&&typeof b.component==='string'&&b.component.trim()&&b.component.length<=200&&['notice','disrupted','down'].includes(b.severity || 'disrupted'),'Configure an integration id, supported kind, component and severity.');
 }
 async receive(id,payload,digest){
  const binding=this.bindings.find(b=>b.id===id);requireValue(binding,'Integration not found.',404);
  const alerts=normalizeAlerts(binding.kind,payload);requireValue(alerts.length<=100,'Send at most 100 alerts per request.');
  // A recovery needs its incident. When that incident is not published yet, publish it first.
  const waiting=()=>this.records.store.data.pending?.result.record.id.startsWith(`alert-${id}-`);
  if(waiting()){await this.records.retry();requireValue(!waiting()||!alerts.some(a=>a.ok),'The status site cannot be reached now. Send this alert again.',503);}
  const results=[];
  for(const [index,alert] of alerts.entries()){
   let privateSource,correlated;
   if(alert.subject!==undefined){
    requireValue(typeof alert.subject==='string'&&alert.subject.length>0&&alert.subject.length<=300,'Provider event requires a monitor/check id.');
    const candidates=this.records.list().filter(r=>r.privateSource?.binding===id&&r.privateSource?.subject===alert.subject).sort((a,b)=>Date.parse(b.privateSource.latestAt)-Date.parse(a.privateSource.latestAt));
    correlated=candidates[0];
    if(correlated&&Date.parse(alert.eventAt)<Date.parse(correlated.privateSource.latestAt) || correlated?.state==='completed'&&Date.parse(alert.eventAt)<=Date.parse(correlated.privateSource.latestAt)) {results.push({id:correlated.id,ignored:true});continue;}
    if(alert.ok&&!correlated || alert.ok&&correlated?.state==='completed'){results.push({ignored:true});continue;}
    if(!correlated || correlated.state==='completed')correlated=null;
    alert.key=correlated?.privateSource.cycle || `${alert.subject}:${alert.eventAt}`;
    alert.date=correlated?.date || alert.eventAt;
    privateSource={binding:id,subject:alert.subject,cycle:alert.key,latestAt:alert.eventAt};
   }
   requireValue(typeof alert.key==='string'&&alert.key.length>0&&alert.key.length<=2000,'Alert needs a stable outage-cycle id.');
   if(['grafana','alertmanager'].includes(binding.kind))requireValue(Number.isFinite(Date.parse(alert.date)),'Alert needs startsAt.');
   const recordId=`alert-${binding.id}-${hash(alert.key).slice(0,32)}`;
   const previous=correlated || this.records.list().find(r=>r.id===recordId);
   if(alert.ok&&!previous || previous?.state==='completed'){
    if(alert.ok&&previous&&!this.records.dryRun)await this.oncall?.result({id:recordId,site:{name:binding.component}},{ok:true});
    results.push({id:recordId,ignored:true});continue;
   }
   // A status site that cannot be reached must not keep the page from the person on call.
   const page=result=>this.records.dryRun?null:this.oncall?.result({id:recordId,site:{name:binding.component,severity:binding.severity}},{ok:alert.ok,...(result?{publications:[result.record]}:{})});
   let result;
   try{result=await this.records.write({id:recordId,recordType:'incident',title:String(alert.title).slice(0,300),
    affected:[binding.component],severity:binding.severity || 'disrupted',state:alert.ok?'completed':'active',
    ...(!previous&&alert.date?{date:alert.date}:{})},
    {id:previous?.id,expectedRevision:previous?.revision,requestKey:`alert:${binding.id}:${digest}:${index}`,fingerprint:digest,privateSource});}
   catch(error){await page();throw error;}
   await page(result);
   results.push({id:recordId,state:result.record.state,dryRun:result.dryRun,replayed:!!result.replayed});
  }
  return {accepted:true,results};
 }
}
