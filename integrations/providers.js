import {requireValue} from '../api/errors.js';
const text=value=>value==null?'':String(value);
function iso(value){const number=Number(value),at=value!==''&&value!==null&&Number.isFinite(number)?number*(number<1e12?1000:1):Date.parse(value);requireValue(Number.isFinite(at),'Provider event requires an explicit timestamp.');return new Date(at).toISOString();}
const named=(value,fallback)=>text(value || fallback).slice(0,300);
export const providerKinds=['updown','better-stack','uptimerobot','hetrixtools','pingdom','checkly','new-relic','site24x7','dynatrace','jira'];
export function providerAlerts(kind,payload){
 if(kind==='updown'){
  requireValue(Array.isArray(payload),'Updown sends an event array.');return payload.filter(e=>['check.down','check.up'].includes(e.event)).map(e=>({key:text(e.downtime?.id),ok:e.event==='check.up',date:iso(e.downtime?.started_at),title:named(e.check?.alias,'Updown check')}));
 }
 requireValue(payload&&typeof payload==='object'&&!Array.isArray(payload),'Expected a provider object.');
 if(kind==='better-stack'){
  if(payload.data?.type!=='incident' || ['comment','acknowledged'].includes(payload.event))return [];
  const a=payload.data.attributes || {};return [{key:text(payload.data.id),ok:!!a.resolved_at&&a.resolved_at!=='null',date:iso(a.started_at),title:named(a.name,'Better Stack incident')}];
 }
 if(kind==='uptimerobot'){
  if(![1,2].includes(Number(payload.alertType)))return [];
  requireValue(text(payload.monitorID).trim(),'UptimeRobot needs a monitorID.');
  return [{key:`${text(payload.monitorID)}:${iso(payload.incidentStartTime)}`,ok:Number(payload.alertType)===2,date:iso(payload.incidentStartTime),title:named(payload.monitorFriendlyName,'UptimeRobot incident')}];
 }
 if(kind==='hetrixtools'){
  requireValue(['online','offline'].includes(payload.monitor_status),'Unknown HetrixTools status.');
  return [{subject:text(payload.monitor_id),eventAt:iso(payload.timestamp),ok:payload.monitor_status==='online',title:named(payload.monitor_name,'HetrixTools monitor')}];
 }
 if(kind==='pingdom'){
  if(payload.description==='test')return [];
  requireValue(['UP','DOWN','SUCCESS','FAILING'].includes(payload.current_state),'Unknown Pingdom state.');
  return [{subject:text(payload.check_id),eventAt:iso(payload.state_changed_timestamp),ok:['UP','SUCCESS'].includes(payload.current_state),title:named(payload.check_name,'Pingdom check')}];
 }
 if(kind==='checkly'){
  if(payload.isReminder===true || payload.isReminder==='true')return [];
  if(!['ALERT_FAILURE','ALERT_RECOVERY'].includes(payload.alertType))return [];
  return [{subject:text(payload.checkId),eventAt:iso(payload.startedAt),ok:payload.alertType==='ALERT_RECOVERY',title:named(payload.title,'Checkly check')}];
 }
 if(kind==='new-relic'){
  if(!['ACTIVATED','CLOSED'].includes(payload.state))return [];
  return [{key:text(payload.issueId),ok:payload.state==='CLOSED',date:iso(payload.createdAt),title:named(payload.title,'New Relic issue')}];
 }
 if(kind==='site24x7'){
  if(!['DOWN','UP','CRITICAL','TROUBLE'].includes(payload.status))return [];
  requireValue(text(payload.monitor).trim(),'Site24x7 needs a stable monitor identifier.');
  return [{key:`${text(payload.monitor)}:${iso(payload.outageTime)}`,date:iso(payload.outageTime),ok:payload.status==='UP',title:named(payload.title || payload.monitor,'Site24x7 monitor')}];
 }
 if(kind==='dynatrace'){
  if(!['OPEN','RESOLVED'].includes(payload.State))return [];
  return [{key:text(payload.PID),ok:payload.State==='RESOLVED',title:named(payload.ProblemTitle,'Dynatrace problem')}];
 }
 if(kind==='jira'){
  if(!['open','resolved'].includes(payload.state))return [];
  return [{key:text(payload.cycle),ok:payload.state==='resolved',title:named(payload.title || payload.issueKey,'Jira incident')}];
 }
 return null;
}
