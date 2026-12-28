import nodemailer from 'nodemailer';
import {cloudHeaders} from '../security/github.js';
import {chatText,isChat,sendChatMessage,targetProblem} from '../integrations/chat-alerts.js';

const xml=value=>String(value).replace(/[<>&"']/g,c=>({'<':'&lt;','>':'&gt;','&':'&amp;','"':'&quot;',"'":'&apos;'}[c]));
export function createDelivery({env=process.env,fetchImpl=fetch,mailTransport}={}){
  let smtp=mailTransport;
  return async function deliver(notification,member){
    const title=notification.title,body=notification.body || `${title}\n${notification.pageId?'Page: '+notification.pageId:'cState MonitorBot'}`;
    const post=async(url,options)=>{
      const target=new URL(url);
      if(target.protocol!=='https:'&&!(target.protocol==='http:'&&['localhost','127.0.0.1','[::1]'].includes(target.hostname)))throw new Error('Use HTTPS for notification delivery.');
      const response=await fetchImpl(target,{method:'POST',redirect:'error',signal:AbortSignal.timeout(15000),...options});
      if(!response.ok)throw new Error('Notification provider rejected delivery.');return response;
    };
    if(notification.channel==='email'){
      if(!smtp){if(!env.MONITORBOT_SMTP_URL)throw new Error('Configure MONITORBOT_SMTP_URL.');smtp=nodemailer.createTransport({url:env.MONITORBOT_SMTP_URL,connectionTimeout:15000,greetingTimeout:15000,socketTimeout:15000});}
      if(!env.MONITORBOT_EMAIL_FROM)throw new Error('Configure MONITORBOT_EMAIL_FROM.');
      return smtp.sendMail({from:env.MONITORBOT_EMAIL_FROM,to:member.email,subject:title,text:body});
    }
    if(notification.channel==='push'){
      const token=env[member.push.tokenEnv];
      return post(member.push.url,{headers:{Title:Buffer.from(title).toString('utf8').replace(/[^\x20-\x7E]/g,' '),Priority:notification.type==='page.triggered'?'urgent':'default',
        ...(token?{Authorization:`Bearer ${token}`}:{})},body});
    }
    if(notification.channel==='sms'){
      if(!env.TWILIO_ACCOUNT_SID||!env.TWILIO_AUTH_TOKEN||!env.TWILIO_FROM)throw new Error('Configure the SMS provider.');
      return post(`https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(env.TWILIO_ACCOUNT_SID)}/Messages.json`,{
        headers:{Authorization:'Basic '+Buffer.from(env.TWILIO_ACCOUNT_SID+':'+env.TWILIO_AUTH_TOKEN).toString('base64'),'Content-Type':'application/x-www-form-urlencoded'},
        body:new URLSearchParams({To:member.phone,From:env.TWILIO_FROM,Body:body})});
    }
    if(notification.channel==='phone'){
      if(!env.TWILIO_ACCOUNT_SID||!env.TWILIO_AUTH_TOKEN||!env.TWILIO_FROM)throw new Error('Configure the voice provider.');
      return post(`https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(env.TWILIO_ACCOUNT_SID)}/Calls.json`,{
        headers:{Authorization:'Basic '+Buffer.from(env.TWILIO_ACCOUNT_SID+':'+env.TWILIO_AUTH_TOKEN).toString('base64'),'Content-Type':'application/x-www-form-urlencoded'},
        body:new URLSearchParams({To:member.phone,From:env.TWILIO_FROM,Twiml:`<Response><Say>${xml(body)}</Say></Response>`})});
    }
    throw new Error('Unknown delivery channel.');
  };
}

// One plain message to a managed subscriber. Alerts go through api/events.js instead.
export async function sendChat(target,event,fetchImpl=fetch,env=process.env){
  if(isChat(target)){
    const problem=targetProblem({...target,id:target.id || 'chat'},env);if(problem)throw new Error('Chat target is not usable: '+problem+'.');
    return sendChatMessage(target,chatText(target,event.title || event.type),{fetchImpl,env,timeoutMs:15000});
  }
  if(target.kind!=='webhook')throw new Error('Unknown chat integration.');
  const response=await fetchImpl(target.url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(event),redirect:'error',signal:AbortSignal.timeout(15000)});
  if(!response.ok)throw new Error('Chat delivery failed.');
}

export async function sendX(target,event,fetchImpl=fetch,env=process.env){
 const token=env[target.tokenEnv];if(!token)throw new Error('Configure an X OAuth user access token.');
 // X applies its current text/weighted-length rules. Provider rejection remains a
 // failed durable delivery; this module never silently claims a published post.
 const response=await fetchImpl('https://api.x.com/2/tweets',{method:'POST',redirect:'error',signal:AbortSignal.timeout(15000),headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},body:JSON.stringify({text:event.title || event.data?.title || event.type})});
 if(!response.ok){await response.body?.cancel();throw new Error('X rejected the status post.');}const result=await response.json();if(!result.data?.id)throw new Error('X did not confirm a post id.');return {id:result.data.id};
}

// Hosted-backend webhook for asks and pages. Both versions of the signature go with it (security/github.js): the old one covers the exact body.
// Delivery never blocks or fails its caller: one attempt plus bounded retries, then the event is dropped.
export function createCloudWebhook({url,secret,fetchImpl=fetch,dryRun=false,retries=2,timeout=5000,backoff=1000,logger=console}={}){
  if(!url&&!secret)return null;
  let target;try{target=new URL(url);}catch{throw new Error('Cloud webhook needs a valid URL.');}
  if(target.protocol!=='https:'&&!(target.protocol==='http:'&&['localhost','127.0.0.1','[::1]'].includes(target.hostname))||target.username||target.password)throw new Error('Cloud webhook needs an HTTPS URL without credentials.');
  if(typeof secret!=='string'||secret.length<32)throw new Error('Cloud webhook needs a secret of at least 32 characters.');
  return async function send(payload){
    if(dryRun)return false;
    const body=JSON.stringify(payload);
    for(let attempt=0;attempt<=retries;attempt++){
      if(attempt)await new Promise(resolve=>setTimeout(resolve,backoff*2**(attempt-1)).unref?.());
      try{
        // Each try signs again, so a late retry still has a fresh time.
        const response=await fetchImpl(target,{method:'POST',redirect:'error',signal:AbortSignal.timeout(timeout),headers:{'Content-Type':'application/json',...cloudHeaders(secret,'POST',target.pathname+target.search,body)},body});
        await response.body?.cancel();if(response.ok)return true;
      }catch{/* Retry; destination details never enter logs. */}
    }
    logger.error(`Cloud webhook delivery failed for ${String(payload.event).replace(/[^\w.]/g,'')}; the event was dropped.`);return false;
  };
}
// Optional fields of a security push. Only short plain strings pass; the hosted backend reads them to open the right screen.
const securityFields=subject=>({
  ...(['critical','high','medium','low','info'].includes(subject.severity)?{severity:subject.severity}:{}),
  ...(typeof subject.findingId==='string'&&/^[\w-]{1,80}$/.test(subject.findingId)?{findingId:subject.findingId}:{}),
  ...(typeof subject.responseId==='string'&&/^[\w-]{1,80}$/.test(subject.responseId)?{responseId:subject.responseId}:{}),
  ...(subject.responseId&&typeof subject.state==='string'&&/^[a-z]{1,20}$/.test(subject.state)?{state:subject.state}:{}),
  ...(typeof subject.repo==='string'&&subject.repo&&subject.repo.length<=100?{repo:subject.repo}:{}),
});
// Checks and incidents for the hosted backend, which pushes them to the apps and emails the people who turned email on.
// An incident that a check opened says the same as the check, so only the check goes out. Maintenance is no alert.
export function cloudEvents(send){
  if(!send)return ()=>{};
  const text=(value,max)=>typeof value==='string'?value.trim().slice(0,max):'';
  return (type,data={})=>{
    let payload;
    if(type==='monitor.state.changed'&&typeof data.ok==='boolean')payload={event:data.ok?'monitor.recovered':'monitor.down',id:`${data.id}:${Date.now()}`,title:text(data.name,300) || data.id,monitorId:data.id};
    else if(type==='record.published'&&data.recordType==='incident'&&['incident','outage',undefined].includes(data.kind)&&!data.automated&&data.state!=='archived'&&text(data.title,300)){
      const opened=data.state==='active'&&('previousState' in data?data.previousState!=='active':data.revision===1);
      const resolved=data.state==='completed'&&data.previousState!=='completed';
      payload={event:opened?'incident.opened':resolved?'incident.resolved':'incident.updated',id:`${data.id}:${data.revision ?? Date.now()}`,title:text(data.title,300),recordId:data.id,detail:text(data.summary,2000),
        ...(text(data.severity,20)?{severity:text(data.severity,20)}:{}),...(Array.isArray(data.affected)&&data.affected.length?{affected:data.affected.map(name=>text(name,100)).filter(Boolean).slice(0,20)}:{})};
    }
    if(payload)send({...payload,target:'all',user_emails:[]}).catch(()=>{});
  };
}
// Maps ask/page changes to the hosted-backend payload. Member emails are the only addresses this service knows.
// cState Cloud gets the start of the detail only: it can hold a command or a path. MonitorBot keeps the whole detail.
// hasDetail of an ask stays true for any detail: Cloud offers Approve in a phone alert only when it is false, because the alert shows the title only.
export function cloudNotifier({send,members=()=>({})}){
  if(!send)return ()=>{};
  return (event,subject,memberIds)=>{
    const page=event.startsWith('page.'),all=members(),ids=page?memberIds || subject.recipients || []:Object.keys(all),detail=String(subject.detail || '');
    send({event,id:subject.id,title:subject.title,detail:detail.slice(0,280),...(page?detail.length>280?{hasDetail:true}:{}:{hasDetail:Boolean(detail)}),...(subject.recordId?{recordId:subject.recordId}:{}),...securityFields(subject),target:page?'oncall':'all',
      user_emails:[...new Set(ids.map(id=>all[id]?.email).filter(Boolean))]}).catch(()=>{});
  };
}
// Asks and pages reach the native apps through cState Cloud, and chat channels and signed webhooks through the outbox.
// The outbox never gets the detail of an ask or a page: it can hold commands. Security events enter the outbox themselves.
export function teamNotifier({cloud=()=>{},events,store,members=()=>({}),logger=console}){
  return (event,subject,memberIds)=>{
    if(event!=='page.acknowledged')cloud(event,subject,memberIds);
    if(!/^(ask|page)\./.test(event)||events.dryRun)return;
    const name=id=>members()[id]?.name || id,shared={id:subject.id,title:subject.title,...(subject.agent?{agent:subject.agent}:{})};
    const data=event.startsWith('page.')?{...shared,status:subject.status,monitorId:subject.monitorId ?? null,people:(memberIds || subject.recipients || []).map(name),escalated:!!memberIds,...(subject.acknowledgedBy?{by:name(subject.acknowledgedBy)}:{})}
      : {...shared,kind:subject.kind,state:subject.state,device:subject.device ?? null,hasDetail:!!subject.detail,expiresAt:new Date(subject.expiresAt).toISOString(),...(subject.answeredBy?{by:subject.answeredBy}:{})};
    store.exclusive(async()=>{await events.enqueue(event,data);store.save();}).catch(error=>logger.error(`The ${event} alert was not queued: ${error.message}`));
  };
}
