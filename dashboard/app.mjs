import {setupFormTools,formatAge} from './form-tools.mjs';
import {createTeamView} from './team-view.mjs';
import {createResponseView} from './response-view.mjs';
import {createOperations} from './operations.mjs';
import {createSecurityView} from './security-view.mjs';
import {monitorFields} from './monitor-form.mjs';
import {createInboxView} from './inbox-view.mjs';
import {createChannelsView} from './channels-view.mjs';
import {createSkillsView} from './skills-view.mjs';
import {createOncallManage} from './oncall-manage.mjs';
let token='',principal={},scopes=[],capabilities={},preview=null,oncall={members:{},schedules:{},pages:{},routes:[],notifications:[],current:[],covers:{}};
const $=selector=>document.querySelector(selector),message=$('#message');
const viewLoadedAt={},activeView=()=>document.querySelector('[data-view][aria-current]')?.dataset.view || 'monitors';
function updateAge(){const at=viewLoadedAt[activeView()],age=$('#refresh-age');age.textContent=at?'Updated '+formatAge(at):'Not loaded';if(at)age.title=new Date(at).toLocaleString();document.querySelectorAll('#monitor-list time[datetime]').forEach(time=>time.textContent=formatAge(time.dateTime));}
setInterval(updateAge,10000);
function node(tag,text,attrs={}){const el=document.createElement(tag);if(text!==undefined)el.textContent=text;for(const [key,value]of Object.entries(attrs))el.setAttribute(key,value);return el;}
function show(text,error=false,context=null){
 message.textContent=text;message.classList.toggle('error',error);
 const form=context?.closest('form') || document.activeElement?.closest('form');
 if(form){message.textContent='';let feedback=form.querySelector('.form-message');if(!feedback){feedback=node('p',undefined,{class:'form-message',tabindex:'-1'});form.append(feedback);}feedback.textContent=text;feedback.classList.toggle('error',error);feedback.setAttribute('role',error?'alert':'status');
  form.querySelectorAll('[aria-invalid=true]').forEach(f=>f.removeAttribute('aria-invalid'));
  if(error){const field=[...form.elements].find(f=>f.name&&new RegExp('\\b'+f.name+'\\b','i').test(text));if(field){field.setAttribute('aria-invalid','true');feedback.id=form.id+'-error';field.setAttribute('aria-describedby',feedback.id);const label=field.closest('label');if(label){let group=label.parentElement;if(!group.classList.contains('field-group')){group=node('div',undefined,{class:'field-group'});label.before(group);group.append(label);}group.append(feedback);}field.focus();}else feedback.focus();feedback.scrollIntoView({block:'nearest'});}
 }
}
document.addEventListener('submit',event=>{const form=event.target;form.querySelectorAll('.form-message').forEach(el=>el.textContent='');form.querySelectorAll('[aria-invalid=true]').forEach(el=>el.removeAttribute('aria-invalid'));},true);
document.addEventListener('input',event=>{const field=event.target;if(field.getAttribute('aria-invalid')==='true'){field.removeAttribute('aria-invalid');field.closest('.field-group')?.querySelector('.form-message')?.replaceChildren();}});
async function request(route,{method='GET',body,revision,requestId}={}){
 const response=await fetch('/v1/'+route,{method,headers:{...(token?{Authorization:`Bearer ${token}`} : {}),...(body?{'Content-Type':'application/json'}:{}),...(method!=='GET'?{'Idempotency-Key':requestId || crypto.randomUUID()}:{}),...(revision?{'If-Match':String(revision)}:{})},body:body?JSON.stringify(body):undefined});
 const data=await response.json().catch(()=>({}));if(!response.ok){const failure=new Error(data.error || 'Request failed.');failure.status=response.status;throw failure;}if(method==='GET'){viewLoadedAt[activeView()]=Date.now();updateAge();}return data;
}
const can=scope=>scopes.includes(scope)||scope==='monitors'&&scopes.includes('control')||scope==='respond'&&(scopes.includes('write')||scopes.includes('control'));
function icon(name){const svg=document.createElementNS('http://www.w3.org/2000/svg','svg'),use=document.createElementNS(svg.namespaceURI,'use');svg.setAttribute('class','icon');svg.setAttribute('viewBox','0 0 256 256');svg.setAttribute('aria-hidden','true');svg.setAttribute('focusable','false');use.setAttribute('href','#ph-'+name);svg.append(use);return svg;}
const actionIcons={Pause:'pause',Enable:'play',Run:'play',Edit:'pencil-simple',Clone:'copy',Archive:'archive',Close:'x'};
const action=(label,callback)=>{const button=node('button',label,{type:'button',class:'secondary'});if(actionIcons[label])button.prepend(icon(actionIcons[label]));button.addEventListener('click',()=>Promise.resolve().then(callback).catch(e=>show(e.message,true)));return button;};
function table(target,columns,rows){
 const root=$(target);root.replaceChildren();if(!rows.length){root.append(node('p','No entries yet.',{class:'empty'}));return;}
 const table=node('table'),head=node('thead'),tr=node('tr');for(const title of columns)tr.append(node('th',title));head.append(tr);table.append(head);
 const body=node('tbody');for(const row of rows){const tr=node('tr');for(const [index,value] of row.entries()){const td=node('td',undefined,{'data-label':columns[index] || ''});if(value instanceof Node)td.append(value);else td.textContent=String(value??'');tr.append(td);}body.append(tr);}table.append(body);root.append(table);
}
const teamView=createTeamView({request,node,table,action,show,can});
const responseView=createResponseView({request,node,table,action,show,can});
const securityView=createSecurityView({request,node,table,action,show,can});
const formTools=setupFormTools({request,node,show});
const inboxView=createInboxView({request,node,table,action,show,can,capabilities:()=>capabilities});
const channelsView=createChannelsView({request,node,table,action,show,can,capabilities:()=>capabilities});
const skillsView=createSkillsView({request,node,table,action,show});
const oncallManage=createOncallManage({request,node,table,action,show,can,capabilities:()=>capabilities,principal:()=>principal,reload:()=>loadOncall()});
const operations=createOperations({request,node,table,action,show,monitors,can,formTools,openResponse:responseView.openResponse});
async function monitors(){
 const data=await request('monitors');formTools.monitors(data.monitors);
 table('#monitor-list',['Monitor','Type','State','Last check',''],data.monitors.map(m=>{
  const state=node('span',m.paused?'Paused':m.unknown?'Unknown':m.last?(m.last.ok?'Healthy':'Down'):'Waiting',{class:'status '+(!m.paused&&!m.unknown&&m.last?(m.last.ok?'healthy':'down'):'')});
  const controls=node('div',undefined,{class:'actions'});
  controls.append(action(m.paused?'Enable':'Pause',async()=>{await request(`monitors/${m.id}/${m.paused?'enable':'disable'}`,{method:'POST'});await monitors();}),
   action('Run',async()=>{const result=await request(`monitors/${m.id}/run`,{method:'POST'});show(result.failed.length?'Check execution failed. Inspect service logs.':result.skipped.length?'Paused monitor was skipped.':'Check completed.');await monitors();await operations.refreshMonitor();}));
  if(m.type==='heartbeat')controls.append(action('Ping URL',async()=>{const data=await request(`monitors/${m.id}/heartbeat`);show(data.url);}));
  const title=action(m.name,()=>operations.openMonitor(m.id));title.className='text-button monitor-link';title.append(icon('caret-right'));
  if(!can('monitors'))controls.replaceChildren();
  const checked=m.last?node('time',formatAge(m.last.at),{datetime:m.last.at,title:new Date(m.last.at).toLocaleString()}):'—';
  const type={http:'HTTP',api:'API',dns:'DNS',tcp:'TCP',udp:'UDP',ping:'Ping',ssl:'SSL',heartbeat:'Heartbeat'}[m.type] || m.type;
  return [title,type,state,checked,controls];
 }));
 $('#new-monitor').hidden=!can('monitors');$('#export-monitors').hidden=!can('control');
 await operations.loadArchived();const dataWorkers=await request('workers');$('#worker-state').hidden=!dataWorkers.workers.length;table('#worker-list',['Worker','Location','State','Last seen'],dataWorkers.workers.map(w=>[w.id,w.location,w.online?'Connected':'Offline',w.lastSeen?new Date(w.lastSeen).toLocaleString():'—']));
}
async function loadOncall(){
 oncall=await request('oncall');
 const schedules=$('#schedule-list');schedules.replaceChildren();
 for(const current of oncall.current){const schedule=oncall.schedules[current.scheduleId],row=node('div',undefined,{class:'schedule-row'});
  row.append(node('strong',schedule.name),node('span',current.member?`${oncall.members[current.member]?.name || current.member} is on call`:'Nobody is on call'));schedules.append(row);}
 document.querySelectorAll('[data-members],[data-schedules]').forEach(select=>{
  const previous=[...select.selectedOptions].map(o=>o.value);select.replaceChildren();
  const entries=select.hasAttribute('data-members')?oncall.members:oncall.schedules;
  if(select.hasAttribute('data-optional'))select.append(node('option','Everyone',{value:''}));
  for(const value of Object.values(entries)){const option=node('option',value.name,{value:value.id});option.selected=previous.includes(value.id);select.append(option);}
 });
 table('#page-list',['Page','Schedule','State',''],Object.values(oncall.pages).sort((a,b)=>b.createdAt-a.createdAt).map(p=>{
  const controls=node('div',undefined,{class:'actions'});
  if(p.status!=='resolved'){
   if(p.status==='triggered'){const member=node('select',undefined,{'aria-label':'Acknowledge as'});for(const m of Object.values(oncall.members).filter(m=>!principal.memberId || principal.role==='owner' || m.id===principal.memberId))member.append(node('option',m.name,{value:m.id}));controls.append(member,
    action('Acknowledge',async()=>{await request(`oncall/pages/${p.id}/acknowledge`,{method:'POST',body:{memberId:member.value}});await loadOncall();}));}
   controls.append(action('Resolve',async()=>{await request(`oncall/pages/${p.id}/resolve`,{method:'POST',body:{}});await loadOncall();}));
  }if(!can('respond'))controls.replaceChildren();return [p.title,oncall.schedules[p.scheduleId]?.name,p.status,controls];
 }));
 oncallManage.covers(oncall);oncallManage.people(oncall);
 $('#page-list').hidden=!Object.keys(oncall.pages).length;$('#cover-list').hidden=!Object.keys(oncall.covers).length;
 table('#notification-list',['Notification','Member','Channel','Delivery'],oncall.notifications.slice().reverse().map(n=>[n.title,oncall.members[n.memberId]?.name,n.channel,n.status]));
 if(can('control')){try{const deliveries=await request('subscribers/deliveries');$('#customer-queue-title').hidden=false;$('#customer-delivery-list').hidden=false;table('#customer-delivery-list',['Update','State','Attempts','Next attempt'],deliveries.deliveries.map(d=>[d.title,d.status,d.attempts,new Date(d.nextAttempt).toLocaleString()]));}catch{}}
 await responseView.render(oncall);oncallManage.schedules(oncall);
}
async function loadProviders(){
 const {providers,suggestServiceURL}=await request('imports'),select=$('#provider');viewLoadedAt.imports=Date.now();select.replaceChildren();
 for(const provider of providers)select.append(node('option',provider.name,{value:provider.id}));
 $('#suggest').href=suggestServiceURL;
 const update=()=>{$('#provider-docs').href=providers.find(p=>p.id===select.value).docs;preview=null;$('#apply-import').disabled=true;};select.addEventListener('change',update);update();
}
document.querySelectorAll('[data-view]').forEach(button=>button.addEventListener('click',async()=>{
 if(button.hidden)return;history.replaceState(null,'',(button.dataset.view==='security'?'':location.pathname)+'#'+button.dataset.view);$('#mobile-view').value=button.dataset.view;
 show('');
 document.querySelectorAll('[data-view]').forEach(b=>b.removeAttribute('aria-current'));button.setAttribute('aria-current','page');
 document.querySelectorAll('[data-panel]').forEach(panel=>panel.hidden=panel.dataset.panel!==button.dataset.view);updateAge();
 if(scopes.length)try{if(['oncall','notifications'].includes(button.dataset.view))await loadOncall();if(button.dataset.view==='monitors')await monitors();const loaders={inbox:inboxView.load,skills:skillsView.load,notifications:channelsView.load,records:operations.loadRecords,components:operations.loadComponents,subscribers:operations.loadSubscribers,metrics:operations.loadMetrics,team:teamView.load,security:securityView.load};if(loaders[button.dataset.view])await loaders[button.dataset.view]();}catch(error){show(error.message,true);}
}));
async function connected(){const status=await request('status');principal=status.principal || {};scopes=status.scopes || [];capabilities=status.capabilities || {};
 document.querySelector('[data-view=inbox]').hidden=!can('respond') || !(capabilities.asks || capabilities.alerts);document.querySelector('[data-view=skills]').hidden=!capabilities.skills;const connectionLabel=status.dryRun?'Connected · Dry run':'Connected';
 document.querySelector('[data-view=subscribers]').hidden=!status.capabilities?.subscriptions || !can('control');document.querySelector('[data-view=metrics]').hidden=!status.capabilities?.metrics || !can('control');document.querySelector('[data-view=imports]').hidden=!can('control');document.querySelector('[data-view=team]').hidden=!status.capabilities?.team || !can('admin');
 if(!token){$('#connect').hidden=true;$('#local-signin').hidden=true;$('#identity').hidden=false;$('#identity-name').textContent=status.principal?.name || status.principal?.id || 'Signed in';$('#signout').hidden=status.principal?.id?.startsWith('proxy:');}
 document.querySelector('[data-view=security]').hidden=!await securityView.probe();
 await monitors();if(can('monitors'))await loadProviders();await formTools.components();const select=$('#mobile-view');select.replaceChildren();for(const b of document.querySelectorAll('[data-view]'))if(!b.hidden)select.append(node('option',b.textContent,{value:b.dataset.view}));const requested=location.hash.slice(1),button=[...document.querySelectorAll('[data-view]')].find(b=>b.dataset.view===requested&&!b.hidden);select.value=button?.dataset.view||'monitors';if(button)button.click();$('#connection-settings').hidden=true;$('#workspace').hidden=false;document.body.dataset.connected='true';$('#connection').textContent=connectionLabel;$('#disconnect').hidden=!token;show('');return status;}
$('#mobile-view').addEventListener('change',e=>document.querySelector(`[data-view="${e.target.value}"]`)?.click());
$('#refresh-view').addEventListener('click',()=>document.querySelector('[data-view][aria-current]')?.click());
window.addEventListener('hashchange',()=>{const button=[...document.querySelectorAll('[data-view]')].find(b=>b.dataset.view===location.hash.slice(1)&&!b.hidden);button?.click();});
$('#connect').addEventListener('submit',async event=>{event.preventDefault();const button=event.target.querySelector('button');button.disabled=true;button.textContent='Connecting…';token=$('#token').value;try{await connected();$('#token').value='';}catch(error){const text=/Bearer authentication required|unauthorized/i.test(error.message)?'The API token was not accepted. Check it and try again.':error.message;show(text,true,event.target);}finally{button.disabled=false;button.textContent='Connect';}});
$('#signin-form').addEventListener('submit',async event=>{event.preventDefault();const button=event.target.querySelector('button');button.disabled=true;button.textContent='Signing in…';token='';try{const f=event.target.elements;await request('auth/login',{method:'POST',body:{username:f.username.value,password:f.password.value}});f.password.value='';await connected();}catch(error){show(error.message,true,event.target);}finally{button.disabled=false;button.textContent='Sign in';}});
$('#disconnect').addEventListener('click',()=>{token='';location.reload();});
$('#signout').addEventListener('click',async()=>{try{await request('auth/logout',{method:'POST',body:{}});location.reload();}catch(error){show(error.message,true);}});
$('#refresh-team').addEventListener('click',()=>teamView.load().catch(e=>show(e.message,true)));
fetch('/v1/auth/capabilities',{cache:'no-store'}).then(r=>r.ok?r.json():null).then(async c=>{if(!c)return;$('#local-signin').hidden=!c.localSignIn;if(c.localSignIn || c.identityProxy)try{await connected();}catch{/* Connect/sign-in remains available. */}}).catch(()=>{});

$('#import-file').addEventListener('change',async event=>{const file=event.target.files[0];if(file)$('#import-json').value=await file.text();});
$('#import-json').addEventListener('input',()=>{preview=null;$('#apply-import').disabled=true;});
$('#import-form').addEventListener('submit',async event=>{event.preventDefault();try{
 preview=await request('imports/preview',{method:'POST',body:{source:$('#provider').value,export:JSON.parse($('#import-json').value)}});
 table('#import-preview',['Monitor','Type','State'],preview.monitors.map(m=>[m.name,m.type,'Paused']));
 if(preview.warnings.length||preview.skipped.length){const list=node('ul');for(const w of preview.warnings)list.append(node('li',`${w.id}: ${w.message}`));for(const s of preview.skipped)list.append(node('li',`${s.name || s.id}: ${s.reason}`));$('#import-preview').append(list);}
 $('#apply-import').disabled=!preview.monitors.length;show(`${preview.monitors.length} monitors ready. ${preview.skipped.length} skipped.`);
 }catch(error){show(error.message,true);}});
$('#apply-import').addEventListener('click',async()=>{try{const result=await request('monitors',{method:'POST',body:{monitors:preview.monitors}});show(`Imported ${result.added.length} paused monitors. ${result.skipped.length} already existed.`);$('#apply-import').disabled=true;await monitors();}catch(error){show(error.message,true);}});
function submit(id,callback){$(id).addEventListener('submit',async event=>{event.preventDefault();try{await callback(event.target.elements);show('Saved.');await Promise.all([monitors(),loadOncall()]);}catch(error){show(error.message,true,event.target);}});}
const numbers=value=>value.split(',').map(s=>s.trim()).filter(Boolean).map(Number);
const selected=field=>[...field.selectedOptions].map(o=>o.value);
submit('#add-monitor',async f=>{await request('monitors',{method:'POST',body:operations.monitorValues(f)});});
submit('#member',async f=>request('oncall/members',{method:'POST',body:{id:f.id.value,name:f.name.value,email:f.email.value,push:{channel:'ntfy',url:f.push.value},phone:f.phone.value,preferences:{phoneCalls:f.calls.checked,reminders:numbers(f.reminders.value),longRunning:numbers(f.longRunning.value)}}}));
submit('#schedule',async f=>request('oncall/schedules',{method:'POST',body:responseView.scheduleInput(f)}));
submit('#route',async f=>request('oncall/routes',{method:'POST',body:{routes:[...oncall.routes,{scheduleId:f.scheduleId.value,monitors:selected(f.monitors),affected:selected(f.affected),severities:selected(f.severities),kinds:f.kinds.value.split(',').map(v=>v.trim()).filter(Boolean),timezone:f.timezone.value,restrictions:f.restrictions.value.trim()?JSON.parse(f.restrictions.value):[]}]}}));
submit('#page',async f=>request('oncall/pages',{method:'POST',body:{title:f.title.value,scheduleId:f.scheduleId.value}}));
submit('#cover',async f=>request('oncall/covers',{method:'POST',body:{scheduleId:f.scheduleId.value,requestedBy:f.requestedBy.value,memberId:f.memberId.value,start:new Date(f.start.value).toISOString(),end:new Date(f.end.value).toISOString()}}));

$('#add-monitor select[name="type"]').addEventListener('change',()=>monitorFields($('#add-monitor')));monitorFields($('#add-monitor'));

if('serviceWorker' in navigator && isSecureContext)navigator.serviceWorker.register('/dashboard/sw.js',{scope:'/dashboard/'}).catch(()=>{});
