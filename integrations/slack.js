import {createHmac,createHash,timingSafeEqual} from 'node:crypto';
import {requireValue} from '../api/errors.js';
const hash=value=>createHash('sha256').update(value).digest('hex');
const equal=(a,b)=>timingSafeEqual(Buffer.from(hash(a)),Buffer.from(hash(b)));
export class SlackApp{
 constructor({store,records,oncall,coordination,maintenance,config={},now=Date.now,fetchImpl=fetch}){
  Object.assign(this,{store,records,oncall,coordination,maintenance,config,now,fetchImpl});store.data.slackJobs ||= {};this.running=false;
  if(config.enabled)requireValue(config.signingSecret?.length>=16&&config.teamId&&Object.keys(config.users || {}).length,'Slack needs a signing secret, fixed team and allowed users.');
 }
 async receive(raw,headers){
  requireValue(this.config.enabled,'Slack is not enabled.',404);
  const timestamp=headers['x-slack-request-timestamp'],signature=headers['x-slack-signature'];
  requireValue(/^\d+$/.test(timestamp || '')&&Math.abs(this.now()/1000-Number(timestamp))<=300,'Slack request is stale.',401);
  const expected='v0='+createHmac('sha256',this.config.signingSecret).update(`v0:${timestamp}:`).update(raw).digest('hex');
  requireValue(typeof signature==='string'&&equal(signature,expected),'Invalid Slack signature.',401);
  const form=new URLSearchParams(raw.toString());let input;
  try{input=form.has('payload')?JSON.parse(form.get('payload')):Object.fromEntries(form);}catch{throw Object.assign(new Error('Invalid Slack payload.'),{status:400});}
  const team=input.team_id || input.team?.id,userId=input.user_id || input.user?.id,principal=this.config.users[userId];
  requireValue(team===this.config.teamId&&principal,'Slack workspace/user is not allowed.',403);
  requireValue(!this.config.appId || input.api_app_id===this.config.appId,'Unexpected Slack app.',403);
  let text=input.text || '';
  if(input.actions){requireValue(input.type==='block_actions'&&input.actions.length===1,'Unsupported Slack interaction.');const action=input.actions[0];requireValue(['cstate.ack','cstate.resolve'].includes(action.action_id),'Unsupported Slack action.');text=`${action.action_id.slice(7)} ${action.value}`;}
  else requireValue(input.command===(this.config.command || '/cstate'),'Unexpected slash command.');
  const command=this.parse(text),scope=['help','list'].includes(command.action)?'read':['ack','cover'].includes(command.action)?'control':'write';
  requireValue(Array.isArray(principal.scopes)&&principal.scopes.includes(scope),'Slack user cannot perform this action.',403);
  if(command.action==='ack')requireValue(principal.memberId&&this.oncall.data.members[principal.memberId],'Map this Slack user to an on-call member.');
  let responseURL;try{responseURL=new URL(input.response_url);}catch{throw Object.assign(new Error('Slack response URL is missing or invalid.'),{status:400});}requireValue(responseURL.protocol==='https:'&&['hooks.slack.com','hooks.slack-gov.com'].includes(responseURL.hostname)&&!responseURL.username&&!responseURL.password,'Unexpected Slack response URL.');
  const id=hash(timestamp+':'+raw.toString());return this.store.exclusive(()=>{
   const before=this.store.data.slackJobs,next=Object.fromEntries(Object.entries(before).filter(([,j])=>!['sent','failed'].includes(j.status)||j.createdAt>this.now()-86400000));
   if(next[id])return {response_type:'ephemeral',text:'Request already queued.',duplicate:true};requireValue(Object.keys(next).length<1000,'Slack request queue is full.',503);
   next[id]={id,userId,principal:`slack:${team}:${userId}`,memberId:principal.memberId,command,responseURL:responseURL.href,createdAt:this.now(),status:'queued',attempts:0,nextAt:0};
   this.store.data.slackJobs=next;try{this.store.save();}catch(error){this.store.data.slackJobs=before;throw error;}
   return {response_type:'ephemeral',text:'Queued. You will receive the result here.'};
  });
 }
 parse(text){
  requireValue(typeof text==='string'&&text.length<=100000,'Slack command is too long.');const match=text.trim().match(/^(\S+)?\s*([\s\S]*)$/),action=match?.[1] || 'help',rest=match?.[2] || '';
  requireValue(['help','list','create','maintenance','update','resolve','ack','lead','responders','task','done','note','cover'].includes(action),'Use help for supported cState commands.');
  if(['help','list'].includes(action))return {action};
  if(['create','maintenance','cover'].includes(action)){let data;try{data=JSON.parse(rest);}catch{throw Object.assign(new Error('Use a JSON object after this command.'),{status:400});}return {action,data};}
  const [id,...parts]=rest.split(/\s+/);requireValue(/^[a-z0-9][a-z0-9-]{0,79}$/.test(id || ''),'Choose an existing record/page id.');const value=parts.join(' ');let data=value;
  if(['update','task'].includes(action))try{data=JSON.parse(value);}catch{throw Object.assign(new Error('Use a JSON object after the id.'),{status:400});}
  return {action,id,data};
 }
 member(value){const user=String(value).replace(/^<@|>$/g,'');const member=this.config.users[user]?.memberId || value;requireValue(this.oncall.data.members[member],'Choose a configured Slack/on-call member.');return member;}
 async execute(job){
  const c=job.command,key='slack-'+job.id;
  if(c.action==='help')return {text:'list · create JSON · update ID JSON · resolve ID · ack PAGE_ID · lead ID MEMBER · responders ID MEMBER,MEMBER · task ID JSON · done ID TASK_ID · note ID TEXT · maintenance JSON · cover JSON'};
  if(c.action==='list')return {text:this.records.list().filter(r=>r.state==='active').slice(0,20).map(r=>`${r.id}: ${r.title}`).join('\n') || 'No active records.',pages:Object.values(this.oncall.data.pages).filter(p=>p.status==='triggered').slice(0,5)};
  if(['create','maintenance','update','resolve'].includes(c.action)){
   const previous=c.id?this.records.get(c.id):undefined;let input=c.data;
   if(c.action==='resolve')input={state:'completed'};
   if(c.action==='maintenance'){const {automatic,reminders,...record}=c.data;input={...record,recordType:'incident',kind:'maintenance'};}
   const result=await this.records.write(input,{id:previous?.id,expectedRevision:previous?.revision,requestKey:key,fingerprint:key});
   if(c.action==='maintenance'&&!result.dryRun&&c.data.automatic!==undefined)await this.maintenance.configure({recordId:result.record.id,automatic:c.data.automatic,reminders:c.data.reminders});
   return {text:`${result.dryRun?'Dry run':'Published'}: ${result.record.title} (${result.record.id})`,record:result.record};
  }
  if(c.action==='ack'){await this.oncall.transition(c.id,'acknowledge',job.memberId);return {text:'Page acknowledged.'};}
  if(c.action==='cover'){const result=await this.oncall.cover(c.data);return {text:`Cover requested: ${result.id}`};}
  let input;
  if(c.action==='lead')input={lead:this.member(c.data)};
  if(c.action==='responders')input={responders:c.data.split(',').map(v=>this.member(v.trim()))};
  if(c.action==='task')input={task:{...c.data,...(c.data.assignee?{assignee:this.member(c.data.assignee)}:{})}};
  if(c.action==='done'){const task=this.coordination.get(c.id).tasks.find(t=>t.id===c.data);requireValue(task,'Action item not found.',404);input={task:{...task,status:'done'}};}
  if(c.action==='note')input={note:c.data};
  await this.coordination.update(c.id,input,job.principal);return {text:'Private incident response updated.'};
 }
 async flush(){if(this.running||this.stopping||!this.config.enabled)return;this.running=true;
  try{for(const job of Object.values(this.store.data.slackJobs).filter(j=>['queued','running','reply'].includes(j.status)&&j.nextAt<=this.now()).slice(0,5)){
   if(this.stopping)break;
   if(job.status!=='reply'){
    // Record writes are idempotent. A crash during another command is surfaced for
    // review rather than silently repeating a private task/page mutation.
    if(job.status==='running'&&!['create','maintenance','update','resolve','list','help'].includes(job.command.action))job.result={text:'This command was interrupted. Review the dashboard before retrying.'};
    else{await this.store.exclusive(()=>{job.status='running';this.store.save();});try{job.result=await this.execute(job);}catch(error){job.result={text:this.store.data.pending?.key==='slack-'+job.id?'The status site could not be reached. MonitorBot publishes this by itself as soon as it can. Do not send it again.':error.status&&error.status<500?error.message:'The operation failed. Inspect MonitorBot privately before retrying.'};}}
    await this.store.exclusive(()=>{job.status='reply';this.store.save();});
   }
   const payload={response_type:'ephemeral',text:job.result.text,blocks:[{type:'section',text:{type:'plain_text',text:job.result.text.slice(0,3000)}}]};
   for(const page of job.result.pages || [])payload.blocks.push({type:'section',text:{type:'plain_text',text:page.title.slice(0,300)},accessory:{type:'button',text:{type:'plain_text',text:'Acknowledge'},action_id:'cstate.ack',value:page.id}});
   if(job.result.record?.recordType==='incident'&&job.result.record.state==='active')payload.blocks.push({type:'actions',elements:[{type:'button',text:{type:'plain_text',text:'Resolve'},action_id:'cstate.resolve',value:job.result.record.id}]});
   try{const response=await this.fetchImpl(job.responseURL,{method:'POST',redirect:'error',signal:AbortSignal.timeout(5000),headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});if(!response.ok)throw new Error('Reply rejected');await response.body?.cancel();await this.store.exclusive(()=>{job.status='sent';delete job.responseURL;delete job.result;this.store.save();});}
   catch{await this.store.exclusive(()=>{job.attempts++;job.nextAt=this.now()+Math.min(300000,1000*2**job.attempts);if(job.attempts>=5){job.status='failed';delete job.responseURL;}this.store.save();});}
  }}finally{this.running=false;}
 }
}
