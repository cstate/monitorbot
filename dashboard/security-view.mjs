// Security view of the MonitorBot console. Built against docs/security-v7.md.
// This file holds the shell, the findings, the repositories and the helpers that the section files share.
// The other sections load on demand, so one missing file never stops the console.
import {h,put,icon,Button,IconButton,busy,flash,ConfirmAction,Switch,Tabs,Chips,ToggleChip,Counter,Badge,Progress,Meter,EmptyState,Collapse,LiveText,SplitButton,Skeleton,Status,Disclosure,CodeExcerpt,Diff,Stepper,Row,settleRows,removeRow,Sheet,SheetTitle,toast,field,fmt,reduced,focusSoft} from './ui.mjs';
import {formatAge} from './form-tools.mjs';

export const SEVERITIES=['critical','high','medium','low','info'];
export const SEVERITY_NAME={critical:'Critical',high:'High',medium:'Medium',low:'Low',info:'Info'};
const KIND_NAME={advisory:'Dependency',secret:'Secret',pattern:'Code pattern',ai:'AI review',import:'Imported',server:'Server',surface:'Host',supplier:'Supplier',pentest:'Test',decoy:'Decoy'};
const ASSET_NAME={server:'Server',host:'Host',supplier:'Supplier',decoy:'Decoy'};
export const STEP_NAME={waiting:'Waiting for the provider',queued:'Waiting in the queue',fetching:'Fetching the code',inventory:'Listing files',dependencies:'Checking dependencies',secrets:'Looking for secrets',patterns:'Matching code patterns',reachability:'Checking which packages the code uses',mapping:'Mapping the code',hunting:'Reviewing code',verifying:'Verifying findings'};
const WAIT_STEP={mapping:'mapping the code',hunting:'reviewing code',verifying:'verifying findings'};
const REACH_BASIS={static:'Checked by text search',ai:'Checked by AI'};
const REACH_TEXT={used:'The code uses this package.',not_used:'The code does not appear to use this package.',unknown:'cState could not tell whether the code uses this package.'};
// Providers that offer a batch API. The kinds list may say so itself; this is the fallback.
const BATCH_KINDS=['anthropic','openai','gemini'];
export const canBatch=item=>!!item&&(item.batch_supported??BATCH_KINDS.includes(item.kind));
const END_NAME={batch_failed:'the provider’s batch job failed or expired',budget:'stopped at the budget cap',limit_size:'repository is too large',limit_files:'too many files',limit_time:'ran out of time',stopped:'stopped by a person',no_ai:'ran without AI',error:'failed'};
const EVENT_NAME={opened:'Found',fixed:'Fixed',reopened:'Reopened',dismissed:'Dismissed',snoozed:'Snoozed',sent_to_agent:'Copied as a prompt',fix_pr_opened:'Fix pull request opened'};
const VIEWS={open:['Open',{state:'open',verdict:'confirmed'}],unconfirmed:['Unconfirmed',{state:'open',verdict:'plausible'}],snoozed:['Snoozed',{state:'snoozed'}],dismissed:['Dismissed',{state:'dismissed'}],fixed:['Fixed',{state:'fixed'}]};
const DEFAULT_FILTERS={repo:'',asset:'',kind:'',severity:'',q:'',view:'open',group:'severity',hideUnused:false};
const HINT_KEY='monitorbot-security-ai-hint';

export const query=params=>{const s=new URLSearchParams();for(const [k,v] of Object.entries(params))if(v!==''&&v!=null)s.set(k,v);const t=s.toString();return t?'?'+t:'';};
const where=f=>f.file?(f.start_line?`${f.file}:${f.start_line}`:f.file):'';
export const total=counts=>SEVERITIES.reduce((n,s)=>n+(counts?.[s]||0),0);
export const longDate=iso=>new Date(iso.length===10?iso+'T12:00':iso).toLocaleDateString([],{month:'short',day:'numeric'});
const dayTime=iso=>new Date(iso).toLocaleString([],{month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'});
// A snooze without an end lasts until the problem is fixed.
const snoozeText=until=>until?'until '+dayTime(until):'until it is fixed';
export const ageEl=iso=>iso?h('time',{datetime:iso,'data-age':true,title:new Date(iso).toLocaleString()},formatAge(iso)):'';
export const mono=text=>h('span',{class:'sec-mono',translate:'no'},text);
export const plural=(n,one,many=one+'s')=>`${fmt.number(n)}\u00a0${n===1?one:many}`;
const reachOf=f=>f?.reachability?.state||null;
// Quiet chip for the reachability of an advisory. Nothing shows for unknown or no check.
const reachBadge=r=>r&&(r.state==='not_used'||r.state==='used')?Badge({value:r.state,quiet:true,title:r.note||REACH_TEXT[r.state]}):null;
const isWaiting=s=>s?.state==='waiting';
const nextCheck=iso=>{const ms=Date.parse(iso)-Date.now();if(!(ms>0))return 'Checking now.';const m=Math.max(1,Math.round(ms/6e4));return m<90?`Next check in ${m}\u00a0min.`:`Next check in ${Math.round(m/60)}\u00a0h.`;};
export const dollars=cents=>fmt.money(cents);
const moneyRange=(low,high)=>low===high?dollars(low):`${dollars(low)} to ${dollars(high)}`;
const safeStorage={get:k=>{try{return localStorage.getItem(k);}catch{return null;}},set:(k,v)=>{try{localStorage.setItem(k,v);}catch{/* private mode */}}};

/* ================= Helpers that the section files share ================= */
// Everything the server sends is untrusted. Text becomes a text node, and only a web address becomes a link.
export const isWeb=url=>/^https?:\/\//i.test(url||'');
export const outLink=(url,text)=>isWeb(url)?h('a',{class:'sec-link',href:url,target:'_blank',rel:'noopener noreferrer'},icon('arrow-square-out'),text||url):h('span',{},text||url||'');
export const untilText=iso=>{const ms=Date.parse(iso)-Date.now();if(!(ms>0))return 'now';const m=Math.ceil(ms/6e4);return m<90?`in ${m}\u00a0min`:m<2880?`in ${Math.round(m/60)}\u00a0h`:`in ${Math.round(m/1440)}\u00a0days`;};
export const lasted=ms=>ms<1000?`${Math.round(ms)}\u00a0ms`:ms<6e4?`${Math.round(ms/1000)}\u00a0s`:ms<36e5?`${Math.round(ms/6e4)}\u00a0min`:`${Math.round(ms/36e5)}\u00a0h`;
export const clock=iso=>{const d=new Date(iso),today=d.toDateString()===new Date().toDateString();return h('time',{datetime:iso,title:d.toLocaleString()},d.toLocaleString([],today?{hour:'2-digit',minute:'2-digit'}:{month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'}));};
// A list can draw its rows again while a sheet is open. Then the browser cannot give the focus back, so this does.
export const refocus=key=>{if(key&&(!document.activeElement||document.activeElement===document.body))document.querySelector(`[data-panel=security] [data-key="${CSS.escape(key)}"]`)?.focus({preventScroll:true});};
export const block=(title,...content)=>h('section',{class:'sec-block'},h('h2',{},title),...content);
export const section=(title,...content)=>h('section',{class:'sec-sheet-section'},h('h3',{},title),...content);
// Rows of [name, value]. A row without a value drops out.
export const facts=rows=>h('dl',{class:'sec-facts'},...rows.filter(([,value])=>value!=null&&value!==''&&value!==false).map(([name,value])=>h('div',{},h('dt',{},name),h('dd',{},value))));
export const counted=counts=>SEVERITIES.filter(s=>counts?.[s]).map(s=>h('span',{class:'sec-count','data-sev':s},`${counts[s]} ${SEVERITY_NAME[s].toLowerCase()}`));
export const choose=(name,options,value,onChange,extra={})=>{const el=h('select',{name,...extra},...options.map(([v,text,off])=>h('option',{value:v,selected:String(value??'')===String(v)?'':null,disabled:!!off},text)));if(onChange)el.addEventListener('change',()=>onChange(el.value));return el;};
export function sheetHead(sheet,title,{lead,meta}={}){
 const had=sheet.head.contains(document.activeElement),close=IconButton({icon:'x',ariaLabel:'Close',onClick:()=>sheet.close()});
 sheet.head.replaceChildren(h('div',{class:'ui-sheet-bar'},lead||h('span'),h('div',{class:'ui-sheet-nav'},close)),SheetTitle(sheet,title),meta||'');
 if(had)close.focus({preventScroll:true});
}
const closeSheets=()=>document.querySelectorAll('dialog.ui-sheet[open]').forEach(dialog=>dialog.dispatchEvent(new Event('cancel',{cancelable:true})));
export const failed=(title,error,again)=>EmptyState({icon:'warning',title,text:error.message,action:{label:'Try again',icon:'arrows-clockwise',onClick:again}});
// A text the person copies: a token, a command or a record. The button says when it worked.
export function copyBox(label,value,{multiline=false}={}){
 const input=multiline?h('textarea',{readonly:true,rows:'6',class:'sec-mono-field',spellcheck:'false','aria-label':label,prop:{value}}):h('input',{type:'text',readonly:true,class:'sec-mono-field',spellcheck:'false','aria-label':label,prop:{value}});
 input.addEventListener('focus',()=>input.select());
 return h('div',{class:'sec-copy'},h('span',{class:'ui-field-label'},label),h('div',{class:'sec-copy-row'},input,Button({label:'Copy',icon:'copy',ariaLabel:'Copy: '+label,onClick:async(e,b)=>{try{await navigator.clipboard.writeText(value);flash(b,'Copied');}catch{input.focus();toast({text:'Could not copy. Copy the selected text by hand.',tone:'error'});}}})));
}
// A part of a page that changes while people read it. It draws again only when its data changed.
// Focus stays on the same control when that control has a data-key.
export function slot(tag='div',className=''){
 const el=h(tag,{class:className||null});let last;
 el.draw=(data,build)=>{
  const now=JSON.stringify(data);if(now===last)return false;last=now;
  const key=el.contains(document.activeElement)?document.activeElement.closest('[data-key]')?.dataset.key:null;
  el.replaceChildren();put(el,[build()]);el.hidden=!el.childNodes.length;
  if(key)el.querySelector(`[data-key="${CSS.escape(key)}"]`)?.focus({preventScroll:true});
  return true;
 };
 return el;
}

export function createSecurityView({request,node,table,action,show,can}){
 const $=s=>document.querySelector(s);
 const api=(path,options)=>request('security'+path,options);
 const admin=()=>can('admin');
 const state={tab:'findings',overview:null,repos:[],findings:[],order:[],cursor:null,filters:{...DEFAULT_FILTERS},assetName:'',settings:null,providers:null,
  loaded:false,built:false,token:0,findingsToken:0,known:new Set(),running:new Map(),focusId:null,patches:new Map(),usageMonth:null};
 let root,ov,tabs,panel,pollTimer,findingSheet,repoSheet,listHost,reachChip,repoRows=new Map(),lastRepos=0;

 /* ================= Scans that are active: running now, or waiting for the provider ================= */
 // A waiting scan holds no slot, so it may only show in the repository summary. Look at both.
 const active=()=>{
  const map=new Map();
  for(const s of state.overview?.running||[])map.set(s.id,s);
  for(const r of state.repos)if(isWaiting(r.last_scan)&&!r.last_scan.ended_at)map.set(r.last_scan.id,r.last_scan);
  return [...map.values()].sort((a,b)=>isWaiting(a)-isWaiting(b));
 };
 const providerList=()=>state.providers?.providers||[];
 const batchProviders=()=>providerList().filter(canBatch);
 const providerName=()=>(batchProviders()[0]||providerList()[0])?.name||'the provider';

 /* ================= Entry points ================= */
 // Decides whether the nav item shows. It hides on 403, 404 or a network error.
 async function probe(){
  try{const data=await api('');state.overview=data;return data.enabled===false?admin():true;}
  catch{return false;}
 }
 async function load(){
  root=$('#security-root');
  if(!state.built)root.replaceChildren(Skeleton({rows:4}));
  const overview=await api('');
  if(overview.enabled===false){state.built=false;state.loaded=false;stopPoll();renderOff();return;}
  const [repos,providers]=await Promise.all([api('/repos'),admin()?api('/providers').catch(()=>null):null]);
  state.overview=overview;state.repos=repos.repos;if(providers)state.providers=providers;
  if(!state.built){
   // A link to the Threats tab, or to one threat in it.
   const asked=new URL(location.href).searchParams;
   if(asked.has('threats')){state.tab='threats';(await sectionOf('threats')).choose({filter:asked.get('threats'),open:asked.get('threat')});}
   build();
  }
  ov.update(overview);
  await renderTab(state.tab,{quiet:state.loaded});
  state.loaded=true;
  rememberRunning();schedule();
 }
 function renderOff(){
  root.replaceChildren(EmptyState({icon:'prohibit',title:'Security scanning is off.',text:'Set MONITORBOT_SECURITY_ENABLED=true and restart MonitorBot.',action:{label:'Check again',icon:'arrows-clockwise',onClick:()=>load().catch(e=>show(e.message,true))}}));
 }

 /* ================= Shell: overview strip, tabs, panel ================= */
 function build(){
  ov=buildOverview();
  const ids={findings:'Findings',responses:'Responses',updates:'Updates',servers:'Servers',surface:'Surface',tests:'Tests',repositories:'Repositories',threats:'Threats',setup:'Setup'};
  tabs=Tabs({label:'Security sections',idPrefix:'sec-tab',value:state.tab,items:Object.entries(ids).map(([id,label])=>({id,label,panel:'sec-panel',count:id==='findings'||id==='responses'?0:undefined})),onChange:id=>{state.tab=id;state.focusId=null;renderTab(id).catch(error=>show(error.message,true));}});
  panel=h('div',{class:'sec-panel',id:'sec-panel',role:'tabpanel','aria-labelledby':'sec-tab-'+state.tab});
  root.replaceChildren(ov.el,h('div',{class:'sec-tabs-wrap'},tabs),panel);
  state.built=true;
  document.addEventListener('keydown',onGlobalKey);
 }
 // The calm line for a scan that waits for the provider. The overview and the repository row share it.
 function waitLine(){
  const name=h('strong',{}),step=LiveText(),requests=h('span',{}),sent=h('span',{});
  const sep=()=>h('span',{class:'sec-sep','aria-hidden':'true'},'·');
  // The details sit in one group. On a phone the group drops to its own line, so no dot starts a line.
  const el=h('p',{class:'sec-scan-text sec-scan-wait'},icon('hourglass-medium'),h('span',{class:'sec-wait-lead'},'Waiting for ',name),h('span',{class:'sec-wait-detail'},h('span',{class:'sec-sep sec-sep-lead','aria-hidden':'true'},'·'),step,sep(),requests,sep(),sent));
  el.set=scan=>{
   const w=scan.waiting||{};
   name.textContent=providerName();step.set(WAIT_STEP[w.step]||w.step||'working');
   requests.textContent=plural(w.requests||0,'request');
   sent.replaceChildren(...(w.submitted_at?['sent ',ageEl(w.submitted_at)]:['just sent']));
  };
  return el;
 }
 const waitNote=scan=>`Results usually arrive within a day. ${scan.waiting?.next_check_at?nextCheck(scan.waiting.next_check_at):''}`.trim();

 function buildOverview(){
  const stats=SEVERITIES.map(sev=>{
   const num=Counter({value:0,className:'sec-sev-num'});
   const button=h('button',{type:'button',class:'sec-sev ui-reset','data-sev':sev,'aria-pressed':'false',on:{click:()=>{state.filters.severity=state.filters.severity===sev?'':sev;state.filters.view='open';goFindings();}}},num,h('span',{class:'sec-sev-label'},SEVERITY_NAME[sev]));
   return {sev,num,button};
  });
  const unNum=Counter({value:0,className:'sec-sev-num'});
  const unconfirmed=h('button',{type:'button',class:'sec-sev sec-sev-un ui-reset','aria-pressed':'false',on:{click:()=>{state.filters={...state.filters,severity:'',view:'unconfirmed'};goFindings();}}},unNum,h('span',{class:'sec-sev-label'},'Unconfirmed'));
  const segs=SEVERITIES.map(sev=>h('span',{class:'sec-hist-seg','data-sev':sev}));
  const hist=h('div',{class:'sec-hist','aria-hidden':'true'},...segs);
  // The scan line has three modes: idle, running and waiting for the provider. Each fades in when it takes over.
  const done=Counter({value:0}),totalUnits=Counter({value:0});
  const name=h('strong',{},''),units=h('span',{class:'sec-units'},' · ',done,' of ',totalUnits),more=h('span',{class:'sec-more'});
  const runningLine=h('p',{class:'sec-scan-text'},'Scanning ',name,units,more);
  const waiting$=waitLine();
  const progress=Progress({label:'Scan progress',className:'sec-scan-bar'});
  const stepText=LiveText(),step=h('p',{class:'sec-scan-step'},stepText);
  const idle=h('p',{class:'sec-scan-text sec-idle'});
  const scan=h('div',{class:'sec-scan','aria-live':'polite','data-mode':'idle'},idle,runningLine,waiting$,progress,step);
  const setMode=mode=>{
   scan.dataset.mode=mode;
   idle.hidden=mode!=='idle';runningLine.hidden=mode!=='live';waiting$.hidden=mode!=='waiting';progress.hidden=mode==='idle';step.hidden=mode==='idle';
  };
  setMode('idle');
  const spendText=h('span',{class:'sec-spend-text'}),spendSub=h('span',{class:'sec-spend-sub'}),meter=Meter({label:'Spend this month',className:'sec-spend-meter'});
  const spend=h('div',{class:'sec-spend'},h('span',{class:'sec-spend-label'},'AI spend this month'),spendText,meter,spendSub);
  const statusRow=h('div',{class:'sec-status'},scan,spend);
  const el=h('div',{class:'sec-overview'},h('div',{class:'sec-sevs',role:'group','aria-label':'Open findings by severity'},...stats.map(s=>s.button),unconfirmed),hist,statusRow);
  // The first line answers the question people come with: does anything need me?
  const needsText=h('strong',{}),needsWhat=h('span',{});
  const needs=h('div',{class:'sec-needs'},icon('hand-palm'),h('p',{},needsText,' ',needsWhat),Button({label:'Open responses',icon:'arrow-right',variant:'primary',onClick:()=>goTab('responses',{filter:'needs'})}));
  const calm=h('p',{class:'sec-calm'},icon('check-circle'),'Nothing needs you.');
  // Holes that a person can close. The Threats tab says which one comes first.
  const holesText=h('strong',{}),holes=h('div',{class:'sec-holes'},icon('list-checks'),h('p',{},holesText),Button({label:'Open threats',onClick:()=>goTab('threats')}));
  const answer=h('div',{class:'sec-answer','aria-live':'polite'},needs,holes,calm);
  el.prepend(answer);
  return {el,update(data){
   const n=data.needs_you||0,r=data.responses||{},asks=r.asking||0;
   const open_=data.threats?.first?data.threats.open||0:0;
   needs.hidden=!n;holes.hidden=!open_;calm.hidden=!!n||!!open_||!(data.runners?.total||data.connections||r.done_30d);answer.hidden=needs.hidden&&holes.hidden&&calm.hidden;
   holesText.textContent=`${plural(open_,'hole')} to close first`;
   needsText.textContent=n===1?'1 response needs you.':`${n} responses need you.`;needsWhat.textContent=asks?`${asks===1?'One waits':asks+' wait'} for your approval.`:'Look at what stopped it.';
   tabs?.setCount('responses',n);
   const open=data.counts?.open||{};
   for(const s of stats){s.num.update(open[s.sev]||0);s.button.setAttribute('aria-pressed',String(state.filters.severity===s.sev&&state.filters.view==='open'));s.button.dataset.zero=String(!(open[s.sev]));}
   unNum.update(data.counts?.unconfirmed||0);
   unconfirmed.setAttribute('aria-pressed',String(state.filters.view==='unconfirmed'));unconfirmed.dataset.zero=String(!(data.counts?.unconfirmed));
   segs.forEach((seg,i)=>{const n=open[SEVERITIES[i]]||0;seg.style.flexGrow=String(n);seg.dataset.n=String(n);});
   tabs?.setCount('findings',total(open));
   const running=active(),live=running.filter(x=>!isWaiting(x)),waiting=running.filter(isWaiting);
   const first=live[0]||waiting[0],mode=live.length?'live':waiting.length?'waiting':'idle';
   setMode(mode);
   if(mode==='live'){
    name.textContent=first.repo_name||first.repo_id;
    units.hidden=!(first.total_units>0);done.update(first.done_units||0);totalUnits.update(first.total_units||0);
    more.textContent=running.length>1?` and ${running.length-1} more`:'';
    progress.update({value:first.done_units,max:first.total_units});
    stepText.set(STEP_NAME[first.state]||first.label||'');
   }else if(mode==='waiting'){
    const extra=waiting.length>1?` ${waiting.length-1} more waiting.`:'';
    waiting$.set(first);
    progress.update({calm:true,text:'Waiting for the provider'});
    stepText.set(`${first.repo_name||first.repo_id}. ${waitNote(first)}${extra}`);
   }else idle.textContent=lastScanLine();
   const s=data.spend||{cents:0,cap_cents:0};
   statusRow.hidden=!state.repos.length&&!running.length&&!s.cents;
   spendText.textContent=s.cap_cents?`${dollars(s.cents)} of ${dollars(s.cap_cents)}`:dollars(s.cents);
   const [sy,sm]=String(s.month||'').split('-').map(Number);
   spendSub.textContent=s.cap_cents&&sy&&sm?`Resets ${new Date(Date.UTC(sy,sm,1)).toLocaleDateString([],{month:'short',day:'numeric',timeZone:'UTC'})}`:'';spendSub.hidden=!spendSub.textContent;
   meter.update(s.cents,s.cap_cents);
  }};
 }
 function lastScanLine(){
  const scans=state.repos.map(r=>r.last_scan).filter(s=>s&&s.ended_at).sort((a,b)=>Date.parse(b.ended_at)-Date.parse(a.ended_at));
  if(!state.repos.length)return 'No repositories yet.';
  if(!scans.length)return 'No scan has finished yet.';
  const s=scans[0],c=s.counts||{};
  const parts=[`${c.opened||0} new`,`${c.fixed||0} fixed`];if(c.refuted)parts.push(`${c.refuted} ruled out by the verifier`);
  return `Last scan: ${s.repo_name||s.repo_id}, ${formatAge(s.ended_at)}. ${parts.join(', ')}.`;
 }
 function goFindings(){goTab('findings');ov.update(state.overview);}
 // The sections in their own files. Each file exports createView(ctx) and gives {render, poll, live}.
 const files={responses:()=>import('./security-responses.mjs'),updates:()=>import('./security-updates.mjs'),servers:()=>import('./security-servers.mjs'),surface:()=>import('./security-surface.mjs'),tests:()=>import('./security-tests.mjs'),threats:()=>import('./security-threats.mjs'),setup:()=>import('./security-setup.mjs')};
 const sections=new Map();
 async function sectionOf(id){
  if(!sections.has(id)){
   let file;try{file=await files[id]();}catch{throw new Error('A file of this section is missing on the server. Update MonitorBot, then reload the page.');}
   if(!sections.has(id))sections.set(id,file.createView(ctx));
  }
  return sections.get(id);
 }
 async function renderTab(id,{quiet=false}={}){
  const token=++state.token,url=new URL(location.href);
  if(id!=='threats'&&url.searchParams.has('threats')){url.searchParams.delete('threats');url.searchParams.delete('threat');history.replaceState(null,'',url);}
  panel.setAttribute('aria-labelledby','sec-tab-'+id);
  if(!quiet)panel.replaceChildren(Skeleton({rows:5}));
  panel.setAttribute('aria-busy',String(!quiet));
  try{
   const render={findings:renderFindings,repositories:renderRepositories}[id]||(await sectionOf(id)).render;
   const content=await render(()=>token===state.token);if(token===state.token&&content)swapPanel(content,{animate:!quiet});
  }catch(error){
   if(token!==state.token)return;
   swapPanel(failed('This section did not load.',error,()=>renderTab(id).catch(e=>show(e.message,true))));
  }finally{if(token===state.token)panel.removeAttribute('aria-busy');}
 }
 function swapPanel(content,{animate=true}={}){
  panel.replaceChildren(content);
  // A quiet refresh keeps the screen as it is. Only a real change of view fades in.
  if(animate&&!reduced()){panel.classList.remove('is-swapped');void panel.offsetWidth;panel.classList.add('is-swapped');}
 }

 /* ================= Polling: 5 s while something runs, 30 s otherwise ================= */
 const panelActive=()=>{const el=$('[data-panel=security]');return el&&!el.hidden&&state.built;};
 function schedule(){
  clearTimeout(pollTimer);
  if(!panelActive())return;
  // A scan that waits for the provider changes slowly, so it polls every 30 seconds.
  const fast=active().some(x=>!isWaiting(x))||state.overview?.responses?.running||[...sections].some(([id,part])=>part.live?.(id===state.tab));
  pollTimer=setTimeout(tick,fast?5000:30000);
 }
 function stopPoll(){clearTimeout(pollTimer);}
 async function tick(){
  if(!panelActive())return;
  if(document.hidden)return;
  try{await refreshLight();}catch{/* the next tick tries again */}
  schedule();
 }
 document.addEventListener('visibilitychange',()=>{if(!document.hidden&&panelActive())tick();});
 function rememberRunning(){state.running=new Map(active().map(s=>[s.id,s]));}
 async function refreshLight(){
  const before=state.running;
  const data=await api('');
  state.overview=data;
  // A waiting scan shows in the repository summary, not always in the running list, so read both.
  // Without a scan the repositories change rarely, so one read in 30 seconds is enough.
  if(before.size||data.running?.length||Date.now()-lastRepos>25000){lastRepos=Date.now();try{state.repos=(await api('/repos')).repos;}catch{/* the next tick tries again */}}
  const now=active(),nowIds=new Set(now.map(s=>s.id));
  const finished=[...before.values()].filter(s=>!nowIds.has(s.id));
  rememberRunning();
  ov.update(data);
  if(finished.length){await onFinished(finished);return;}
  for(const scan of now)repoRows.get(scan.repo_id)?.scan(scan);
  // A sheet can be open over another tab, so every loaded section gets its turn. It knows if it is on screen.
  for(const [id,part] of sections)await part.poll?.(id===state.tab);
  document.querySelectorAll('time[data-age]').forEach(t=>{t.textContent=formatAge(t.dateTime);});
 }
 async function onFinished(finished){
  const repos=await api('/repos');state.repos=repos.repos;
  ov.update(state.overview);
  for(const old of finished){
   let scan=old;try{scan=(await api('/scans/'+old.id)).scan;}catch{/* keep the last summary */}
   const c=scan.counts||{},name=scan.repo_name||scan.repo_id;
   const text=scan.state==='failed'?`Scan of ${name} failed.`:scan.state==='partial'?`Scan of ${name} ended early: ${END_NAME[scan.end_reason]||'partial'}.`:`Scan of ${name} finished. ${c.opened||0} new, ${c.fixed||0} fixed.`;
   toast({text,tone:scan.state==='failed'?'error':'neutral',action:state.tab!=='findings'&&c.opened?{label:'Show findings',onClick:()=>{state.filters.view='open';goFindings();}}:undefined});
  }
  await renderTab(state.tab,{quiet:true});
 }

 /* ================= Keyboard triage: j and k move, Enter opens, d dismisses, s snoozes ================= */
 function onGlobalKey(event){
  if(!panelActive()||state.tab!=='findings'||event.metaKey||event.ctrlKey||event.altKey)return;
  if(document.querySelector('dialog.ui-sheet[open]'))return;
  const target=event.target;
  if(target.matches?.('input,textarea,select,[contenteditable]'))return;
  const rows=[...document.querySelectorAll('.sec-finding')];
  if(!rows.length)return;
  const at=rows.indexOf(document.activeElement);
  const move=to=>{event.preventDefault();rows.forEach(r=>r.tabIndex=-1);const row=rows[Math.max(0,Math.min(rows.length-1,to))];row.tabIndex=0;row.focus();row.scrollIntoView({block:'nearest'});};
  if(event.key==='j'||event.key==='ArrowDown'&&at>=0)move(at+1);
  else if(event.key==='k'||event.key==='ArrowUp'&&at>=0)move(at<0?0:at-1);
  else if((event.key==='d'||event.key==='s')&&at>=0){event.preventDefault();openFinding(rows[at].dataset.id,{mode:event.key==='d'?'dismiss':'snooze'});}
 }

 /* ================= Findings tab ================= */
 // Another section can open with a choice made, for example the findings of one server.
 async function goTab(id,options){
  closeSheets();state.tab=id;state.focusId=null;tabs.select(id);
  try{if(options&&files[id])(await sectionOf(id)).choose?.(options);await renderTab(id);schedule();}catch(error){show(error.message,true);}
 }
 const showFindings=({asset='',name='',kind='',view='open',repo=''})=>{Object.assign(state.filters,DEFAULT_FILTERS,{group:state.filters.group,asset,kind,view,repo});state.assetName=name;goFindings();};
 // Where the scans stand: none started, one still running, or at least one finished.
 function scanPhase(){
  if(active().length)return 'running';
  if(state.repos.some(r=>r.last_scan&&r.last_scan.ended_at))return 'done';
  return state.repos.some(r=>r.last_scan)?'running':'never';
 }
 // First run: one block. The action sits on the first step, so there is one place to click.
 function firstRun(){
  const isAdmin=admin();
  const act=isAdmin?Button({label:'Add repository',icon:'plus',variant:'primary',onClick:()=>openRepoSheet(null)}):Button({label:'Refresh',icon:'arrows-clockwise',onClick:()=>renderTab('findings').catch(e=>show(e.message,true))});
  const steps=[
   {title:'Add a repository',note:isAdmin?'Paste the git address and a read-only token.':'An admin adds the first repository.',state:'current',action:act},
   {title:'Get a first result in about a minute',note:'Dependency advisories and secrets. No AI key is needed.'},
   {title:'Add an AI key to scan the code',note:'Optional. You choose the provider and the monthly budget.'}
  ];
  return h('div',{class:'sec-first'},EmptyState({icon:'git-branch',title:'Scan your first repository.',text:'cState lists known advisories, leaked secrets and risky code patterns.',children:Stepper({steps})}),
   isAdmin?h('div',{class:'sec-also'},h('p',{},'No repository to scan? Start with a server or a domain.'),h('div',{class:'actions'},Button({label:'Watch a server',icon:'hard-drives',onClick:()=>goTab('servers')}),Button({label:'Watch a domain',icon:'globe',onClick:()=>goTab('surface')}))):null);
 }
 async function renderFindings(live){
  const o=state.overview||{};
  if(!state.repos.length&&!o.servers?.total&&!o.surface?.domains&&!o.suppliers?.total&&!total(o.counts?.open))return firstRun();
  const f=state.filters;
  const search=h('input',{type:'search',name:'q',placeholder:'Search findings…','aria-label':'Search findings',autocomplete:'off',spellcheck:'false',prop:{value:f.q}});
  let debounce;search.addEventListener('input',()=>{clearTimeout(debounce);debounce=setTimeout(()=>{f.q=search.value;loadFindings();syncClear();},250);});
  const select=(label,key,options)=>{
   const el=h('select',{name:key,'aria-label':label},...options.map(([value,text])=>h('option',{value,selected:f[key]===value?'':null},text)));
   el.addEventListener('change',()=>{f[key]=el.value;ov.update(state.overview);loadFindings();syncClear();});return el;
  };
  const counts=state.overview?.counts||{};
  const viewCount={unconfirmed:counts.unconfirmed,snoozed:counts.snoozed,dismissed:counts.dismissed,fixed:counts.fixed};
  const viewSelect=select('State','view',Object.entries(VIEWS).map(([id,[name]])=>[id,viewCount[id]!=null?`${name} (${viewCount[id]})`:name]));
  const repoSelect=select('Repository','repo',[['','All repositories'],...state.repos.map(r=>[r.id,r.name])]);
  const kindSelect=select('Kind','kind',[['','All kinds'],...Object.entries(KIND_NAME)]);
  const group=Tabs({mode:'radio',label:'Group findings',idPrefix:'sec-group',value:f.group,items:[{id:'severity',label:'By severity'},{id:'file',label:'By file'}],onChange:id=>{f.group=id;drawFindings();}});
  reachChip=ToggleChip({label:'Hide not used',icon:'eye-slash',pressed:f.hideUnused,onChange:value=>{f.hideUnused=value;syncClear();drawFindings();topUp();}});
  reachChip.title='Hide dependency findings where the code does not use the package';
  reachChip.hidden=true;
  // One server, host or supplier. It comes from the page of that asset, and the chip takes it away again.
  const assetChip=h('button',{type:'button',class:'ui-chip ui-toggle-chip ui-reset','aria-pressed':'true',title:'Show the findings of everything',hidden:!f.asset,on:{click:()=>{f.asset='';assetChip.hidden=true;loadFindings();syncClear();}}},h('span',{},state.assetName||f.asset.replace(/^\w+:/,'')),icon('x'));
  const clear=Button({label:'Clear filters',icon:'x',variant:'text',onClick:()=>{Object.assign(f,{...DEFAULT_FILTERS,group:f.group});search.value='';assetChip.hidden=true;repoSelect.value='';kindSelect.value='';viewSelect.value='open';reachChip.setPressed(false);ov.update(state.overview);loadFindings();syncClear();}});
  const syncClear=()=>{clear.hidden=!(f.repo||f.asset||f.kind||f.severity||f.q||f.view!=='open'||f.hideUnused);};
  syncClear();
  listHost=h('div',{class:'sec-list-host'});
  const keys=h('p',{class:'sec-keys'},h('kbd',{},'j'),' ',h('kbd',{},'k'),' move · ',h('kbd',{},'Enter'),' open · ',h('kbd',{},'d'),' dismiss · ',h('kbd',{},'s'),' snooze');
  const wrap=h('div',{class:'sec-findings'},h('div',{class:'sec-toolbar'},h('label',{class:'sec-search'},icon('magnifying-glass'),search),repoSelect,kindSelect,viewSelect,group,assetChip,reachChip,clear),keys,listHost);
  await loadFindings({quiet:true});
  return live()?wrap:null;
 }
 function viewParams(){return VIEWS[state.filters.view][1];}
 // Findings the list shows. Not-used advisories drop out when the chip is on. Other kinds never drop out.
 const visibleFindings=()=>state.filters.hideUnused?state.findings.filter(x=>reachOf(x)!=='not_used'):state.findings;
 // When hiding leaves a short page, read the next pages so the list does not look empty by mistake.
 async function topUp(){
  let guard=0;
  while(state.filters.hideUnused&&state.cursor&&visibleFindings().length<12&&guard++<5)await loadFindings({append:true,quiet:true,auto:true});
 }
 async function loadFindings({append=false,quiet=false,auto=false}={}){
  if(!listHost)return;
  const token=++state.findingsToken,f=state.filters;
  if(!quiet&&!append)listHost.replaceChildren(Skeleton({rows:5}));
  try{
   const data=await api('/findings'+query({repo:f.repo,asset:f.asset,kind:f.kind,severity:f.severity,q:f.q.trim(),limit:50,cursor:append?state.cursor:'',...viewParams()}));
   if(token!==state.findingsToken)return;
   state.cursor=data.next_cursor||null;
   state.findings=append?[...state.findings,...data.findings]:data.findings;
   drawFindings({append});
   if(!append)topUp();
  }catch(error){
   if(token!==state.findingsToken)return;
   listHost.replaceChildren(EmptyState({icon:'warning',title:'Findings did not load.',text:error.message,action:{label:'Try again',icon:'arrows-clockwise',onClick:()=>loadFindings()}}));
  }
 }
 function aiHintVisible(){
  const o=state.overview;
  return state.filters.view==='open'&&!o?.ai?.configured&&!safeStorage.get(HINT_KEY)&&state.repos.some(r=>r.last_scan&&['done','partial'].includes(r.last_scan.state));
 }
 const placeOf=f=>f.asset?.name||f.repo_name||f.repo_id||'';
 function findingRow(f,entering,order){
  const meta=h('span',{class:'sec-f-meta'},placeOf(f));
  if(where(f))meta.append(' · ',mono(where(f)));
  meta.append(' · ',KIND_NAME[f.kind]||f.kind);
  const marks=h('span',{class:'sec-f-marks'});
  if(f.exploited||f.advisory?.kev)marks.append(Badge({value:'danger',text:'Known exploited'}));
  if(f.verdict==='plausible'&&state.filters.view!=='unconfirmed')marks.append(Badge({value:'plausible'}));
  if(f.state!=='open')marks.append(Badge({value:f.state}));
  if(f.state==='snoozed')marks.append(h('span',{class:'sec-f-until'},snoozeText(f.snoozed_until)));
  const reach=reachBadge(f.reachability);if(reach)marks.append(reach);
  const button=h('button',{type:'button',class:'sec-finding ui-reset','data-id':f.id,tabindex:'-1','aria-haspopup':'dialog',on:{click:()=>openFinding(f.id,{order})}},
   Badge({value:f.severity}),h('span',{class:'sec-f-main'},h('span',{class:'sec-f-title'},f.title),meta,marks),h('span',{class:'sec-f-age'},ageEl(f.first_seen)));
  const row=Row(button,{entering});row.dataset.id=f.id;return row;
 }
 function emptyFindings(){
  const f=state.filters,filtered=f.repo||f.asset||f.kind||f.severity||f.q;
  const clearAll=()=>{Object.assign(f,{...DEFAULT_FILTERS,group:f.group});ov.update(state.overview);renderTab('findings').catch(e=>show(e.message,true));};
  if(state.findings.length&&!visibleFindings().length)return EmptyState({icon:'eye-slash',title:state.cursor?'Nothing on this page is in use.':`${plural(state.findings.length,'finding')} hidden. The code does not use ${state.findings.length===1?'this package':'these packages'}.`,text:'They stay in the list when you turn the filter off.',action:{label:'Show them',icon:'eye-slash',onClick:()=>{f.hideUnused=false;reachChip?.setPressed(false);drawFindings();}}});
  if(filtered)return EmptyState({icon:'funnel',title:'No findings match these filters.',action:{label:'Clear filters',icon:'x',onClick:clearAll}});
  if(f.view==='open'&&!state.repos.length)return EmptyState({icon:'tray',title:'No open findings.',text:'New findings of your servers, hosts and suppliers appear here.',action:{label:'View servers',icon:'hard-drives',onClick:()=>goTab('servers')}});
  if(f.view==='open'){
   const phase=scanPhase();
   if(phase==='never')return EmptyState({icon:'play-circle',title:'No scan has run yet.',text:'Start one from Repositories. Dependency results arrive in about a minute.',action:{label:'Open repositories',icon:'git-branch',onClick:()=>goTab('repositories')}});
   if(phase==='running')return EmptyState({icon:'hourglass-medium',title:'The first scan is still running.',text:'Dependency results arrive in about a minute.',action:{label:'See progress',icon:'git-branch',onClick:()=>goTab('repositories')}});
   return EmptyState({icon:'tray',title:'No open findings in the last scan.',text:'New advisories appear here as cState checks them.',action:{label:'View repositories',icon:'git-branch',onClick:()=>goTab('repositories')}});
  }
  const text={unconfirmed:'No unconfirmed findings.',snoozed:'Nothing is snoozed.',dismissed:'Nothing is dismissed.',fixed:'No finding has been fixed yet.'}[f.view];
  return EmptyState({icon:'tray',title:text,action:{label:'Show open findings',icon:'list-checks',onClick:()=>{f.view='open';ov.update(state.overview);renderTab('findings').catch(e=>show(e.message,true));}}});
 }
 // Shows the reachability chip only when some advisory was checked. It counts what it hides.
 function syncReach(){
  if(!reachChip)return;
  const checked=state.findings.some(x=>x.reachability);
  reachChip.hidden=!checked&&!state.filters.hideUnused;
  reachChip.setCount(state.filters.hideUnused?state.findings.length-visibleFindings().length:0);
 }
 function drawFindings({append=false}={}){
  const list=visibleFindings();
  state.order=list.map(x=>x.id);
  syncReach();
  const listKey=JSON.stringify([state.filters.repo,state.filters.asset,state.filters.kind,state.filters.severity,state.filters.q,state.filters.view]);
  if(listKey!==state.listKey){state.listKey=listKey;state.known=new Set();}
  // A changed filter or grouping fades the list in. A refresh or "Show more" does not.
  const swapKey=listKey+state.filters.group+state.filters.hideUnused;
  const swapped=swapKey!==state.swapKey&&!append;state.swapKey=swapKey;
  if(!list.length){listHost.replaceChildren(emptyFindings());return;}
  const firstDraw=!state.known.size&&!append;
  const focusId=document.activeElement?.closest?.('.sec-finding')?.dataset.id;
  const rows=[];
  const sections=h('div',{class:'sec-sections'});
  const groups=new Map();
  for(const f of list){
   const key=state.filters.group==='file'?(f.file||f.asset?.name||'No file'):f.severity;
   if(!groups.has(key))groups.set(key,[]);groups.get(key).push(f);
  }
  const keys=state.filters.group==='file'?[...groups.keys()].sort():SEVERITIES.filter(s=>groups.has(s));
  const hintRow=admin()&&aiHintVisible()?aiHint():null;
  for(const key of keys){
   const items=groups.get(key);
   const id='sec-group-'+key.replace(/[^a-z0-9]/gi,'-');
   const ul=h('ul',{class:'sec-list','aria-labelledby':id});
   for(const f of items){const row=findingRow(f,!firstDraw&&!state.known.has(f.id));rows.push(row);ul.append(row);}
   const title=state.filters.group==='file'?mono(key):SEVERITY_NAME[key];
   sections.append(h('section',{class:'sec-group','data-sev':state.filters.group==='severity'?key:null},h('h2',{class:'sec-group-title',id},title,h('span',{class:'sec-group-count'},String(items.length))),ul));
  }
  const more=state.cursor?Button({label:'Show more',icon:'caret-down',onClick:(e,b)=>busy(b,()=>loadFindings({append:true}),'Loading…')}):null;
  listHost.replaceChildren(...[hintRow,sections,more].filter(Boolean));
  if(swapped&&!reduced()){listHost.classList.remove('is-swapped');void listHost.offsetWidth;listHost.classList.add('is-swapped');}
  state.known=new Set(list.map(f=>f.id));
  settleRows(rows);
  const buttons=listHost.querySelectorAll('.sec-finding');
  const target=[...buttons].find(b=>b.dataset.id===focusId)||buttons[0];
  if(target)target.tabIndex=0;
  if(focusId&&target?.dataset.id===focusId)target.focus({preventScroll:true});
 }
 function aiHint(){
  const dismiss=()=>{safeStorage.set(HINT_KEY,'1');hint.remove();};
  const hint=h('div',{class:'sec-aihint'},h('span',{class:'sec-aihint-icon','aria-hidden':'true'},icon('sparkle')),h('p',{},'Add an AI key to scan the code'),
   Button({label:'Add AI key',icon:'key',variant:'secondary',onClick:()=>{dismiss();goTab('setup',{part:'ai',add:true});}}),
   IconButton({icon:'x',ariaLabel:'Hide this suggestion',onClick:dismiss}));
  return hint;
 }

 /* ================= Finding sheet ================= */
 async function openFinding(id,{mode=null,order=null}={}){
  if(order)state.order=order;
  if(!findingSheet){findingSheet=Sheet({className:'sec-finding-sheet',onClose:()=>{}});}
  const sheet=findingSheet;
  sheet.open();
  await showFinding(id,mode);
 }
 async function showFinding(id,mode){
  const sheet=findingSheet;
  sheetHead(sheet,'Loading finding…');sheet.foot.replaceChildren();
  sheet.swap(Skeleton({rows:3}));
  let finding;
  try{finding=(await api('/findings/'+id)).finding;}
  catch(error){
   sheetHead(sheet,'This finding did not load.');
   sheet.swap(EmptyState({icon:'warning',title:error.message,action:{label:'Close',icon:'x',onClick:()=>sheet.close()}}));return;
  }
  renderFindingSheet(finding,mode);
 }
 function renderFindingSheet(f,mode){
  const sheet=findingSheet,index=state.order.indexOf(f.id);
  const go=step=>{const to=state.order[index+step];if(to)showFinding(to,null);};
  const nav=h('div',{class:'ui-sheet-nav'});
  if(index>=0)nav.append(h('span',{class:'ui-sheet-pos'},`${index+1} of ${state.order.length}`),
   IconButton({icon:'caret-up',ariaLabel:'Previous finding',disabled:index<=0,onClick:()=>go(-1)}),IconButton({icon:'caret-down',ariaLabel:'Next finding',disabled:index>=state.order.length-1,onClick:()=>go(1)}));
  nav.append(IconButton({icon:'x',ariaLabel:'Close',onClick:()=>sheet.close()}));
  const badges=h('div',{class:'sec-sheet-badges'},Badge({value:f.severity}),f.state!=='open'&&Badge({value:f.state}),f.verdict==='plausible'&&Badge({value:'plausible'}),(f.exploited||f.advisory?.kev)&&Badge({value:'danger',text:'Known exploited'}),reachBadge(f.reachability));
  const metaLine=h('p',{class:'sec-sheet-meta'},f.asset?`${ASSET_NAME[f.asset.type]||'Asset'} ${f.asset.name}`:placeOf(f),' · ',KIND_NAME[f.kind]||f.kind);
  if(where(f))metaLine.append(' · ',mono(where(f)));
  if(f.cwe)metaLine.append(' · ',f.cwe);
  sheet.head.replaceChildren(h('div',{class:'ui-sheet-bar'},badges,nav),SheetTitle(sheet,f.title),metaLine);

  const body=[];
  if(f.detail)body.push(section('What was found',h('p',{class:'sec-prose sec-lines'},f.detail)));
  if(f.threat)body.push(h('p',{class:'sec-prose sec-part'},'Part of: ',h('button',{type:'button',class:'sec-part-link ui-reset',on:{click:()=>goTab('threats',{open:f.threat.id})}},f.threat.title)));
  const c=f.component,a=f.advisory,p=f.package,known=(f.advisories||[]).filter(x=>x.id!==a?.id);
  if(c||a||p||known.length)body.push(section('What it is',facts([
   ['Package',c?mono(`${c.name} ${c.version}`):p?mono(`${p.name} ${p.version||''}`.trim()):null],
   ['Found in',c?`${c.ecosystem}, ${c.direct?'direct':'indirect'} dependency`:p?.source||null],
   ['Fixed in',c||p?(c||p).fixed_version?mono((c||p).fixed_version):'No fixed version yet':null],
   ['Advisory',a?mono(a.id):null],['Also known as',a?.aliases?.length?a.aliases.join(', '):null],
   ['Advisories',known.length?h('span',{},...known.slice(0,20).map((x,i)=>[i?', ':'',mono(x.id),x.kev?' (exploited now)':'']),known.length>20?` and ${known.length-20} more`:''):null],
   ['Severity score',a?.cvss!=null?`CVSS ${a.cvss}`:null],['Exploit chance',a?.epss!=null?`EPSS ${fmt.percent(a.epss)}`:null],
   ['Exploited now',a?.kev?'Listed in the CISA catalog of exploited vulnerabilities.':f.exploited?'Attackers use this now.':null]])));
  if(f.reachability){
   // Does the code use the package? A text search or the AI answers. Unknown is shown, never hidden.
   const r=f.reachability,files=(r.files||[]).slice(0,5);
   body.push(section('Reachability',h('div',{class:'sec-reach'},
    h('div',{class:'sec-reach-head'},Badge({value:r.state,quiet:true}),h('span',{class:'sec-reach-basis'},REACH_BASIS[r.basis]||'Checked',r.checked_at?[' · ',ageEl(r.checked_at)]:null)),
    h('p',{class:'sec-prose'},r.note||REACH_TEXT[r.state]||''),
    files.length?h('div',{},h('p',{class:'sec-reach-basis'},'Where the package appears'),h('ul',{class:'sec-files'},...files.map(file=>h('li',{},icon('file-code'),mono(file))))):null,
    r.state==='not_used'?h('p',{class:'sec-cost'},'The severity stays the same. No push alert is sent unless the advisory is on the CISA exploited list.'):null)));
  }
  if(f.excerpt?.length)body.push(section('Where',CodeExcerpt({file:where(f),lines:f.excerpt,href:isWeb(f.git_url)?f.git_url:null})));
  else if(isWeb(f.git_url))body.push(section('Where',outLink(f.git_url,'Open in the git host')));
  if(f.kind==='secret')body.push(h('p',{class:'sec-note'},icon('lock-key'),'The value is hidden here. Rotate the secret first, then dismiss this finding.'));
  if(f.trace?.length){
   const trace=h('div',{class:'sec-trace'});
   if(f.source||f.sink)trace.append(h('p',{class:'sec-flow'},f.source&&h('span',{},'From ',mono(f.source)),f.source&&f.sink&&' to ',f.sink&&mono(f.sink)));
   trace.append(Stepper({steps:f.trace.map(t=>({title:`${t.file}:${t.line}`,note:t.note,mono:true}))}));
   body.push(section('How it gets there',trace));
  }
  if(f.exploit)body.push(section('How it could be abused',h('p',{class:'sec-prose sec-lines'},f.exploit)));
  if(f.verifier_note||f.verdict==='plausible')body.push(section(f.verdict==='confirmed'?'Why it is confirmed':'Why it is unconfirmed',h('p',{class:'sec-prose'},f.verifier_note||(f.verdict==='plausible'?'The verifier could not confirm this. It stays here and sends no alert.':'')) ));
  const fixHost=h('div',{class:'sec-fix'});
  if(f.fix)fixHost.append(h('p',{class:'sec-prose sec-lines'},f.fix));
  const patchHost=h('div',{class:'sec-patch'});
  const showPatch=patch=>{
   patchHost.replaceChildren(Diff({text:patch.diff}),h('div',{class:'sec-patch-foot'},patch.note&&h('p',{class:'sec-prose'},patch.note),h('p',{class:'sec-cost'},`Patch cost about ${dollars(patch.cost_cents||0)}. The checkout is unchanged.`),
    Button({label:'Copy patch',icon:'copy',onClick:async(e,b)=>{try{await navigator.clipboard.writeText(patch.diff);flash(b,'Copied');status.say('Patch copied.','ok');}catch{status.say('Could not copy. Select the patch and copy it.','error');}}})));
  };
  if(state.patches.has(f.id))showPatch(state.patches.get(f.id));
  else if(admin()&&f.state==='open'&&['ai','pattern','import'].includes(f.kind)){
   const canPatch=!!state.overview?.ai?.configured;
   const patchButton=Button({label:'Suggest a patch',icon:'sparkle',disabled:!canPatch,title:canPatch?'':'Add an AI key in Setup first',onClick:(e,b)=>busy(b,async()=>{
    try{const patch=await api(`/findings/${f.id}/fix`,{method:'POST',body:{}});state.patches.set(f.id,patch);showPatch(patch);}
    catch(error){status.say(error.message,'error');}
   },'Asking…')});
   put(fixHost,[h('div',{class:'actions'},patchButton),!canPatch&&h('p',{class:'sec-cost'},'A patch needs an AI key. Add one in Setup.')]);
  }
  fixHost.append(patchHost);
  // A fix pull request: a branch and a pull request in the repository. A person reviews it before it merges.
  const prHost=h('div',{class:'sec-fix-pr'});
  const prLink=pr=>/^https:\/\//.test(pr?.url||'')?h('a',{class:'sec-link',href:pr.url,target:'_blank',rel:'noopener noreferrer'},icon('arrow-square-out'),`Fix pull request #${pr.number}`):null;
  if(f.fix_pr)put(prHost,[prLink(f.fix_pr)]);
  else if(admin()&&f.fix_pr_available){
   const canFix=!!state.overview?.ai?.configured;
   const prButton=Button({label:'Open a fix pull request',icon:'git-diff',variant:'secondary',disabled:!canFix,title:canFix?'':'Add an AI key in Setup first',onClick:(e,b)=>busy(b,async()=>{
    try{
     const pr=await api(`/findings/${f.id}/fix-pr`,{method:'POST',body:{}});
     f.fix_pr={url:pr.url,number:pr.number};
     prHost.replaceChildren(prLink(f.fix_pr)||'',h('p',{class:'sec-cost'},'A person must review it before it merges.'));
     toast({text:`Opened fix pull request #${pr.number}.`});
    }catch(error){status.say(error.message,'error');}
   },'Opening…')});
   put(prHost,[h('div',{class:'actions'},prButton),h('p',{class:'sec-cost'},canFix?'Writes to the repository: a new branch and a pull request. A person must review it.':'A fix pull request needs an AI key. Add one in Setup.')]);
  }
  if(prHost.childNodes.length)fixHost.append(prHost);
  if(fixHost.childNodes.length>1||f.fix)body.push(section('Fix',fixHost));
  if(f.events?.length||f.state_reason){
   const items=h('ul',{class:'sec-events'});
   for(const e of [...(f.events||[])].reverse())items.append(h('li',{},h('span',{class:'sec-event-kind'},EVENT_NAME[e.kind]||e.kind),' by ',e.by==='scan'?'a scan':e.by,' · ',ageEl(e.at),e.note&&h('span',{class:'sec-event-note'},e.kind==='snoozed'&&Date.parse(e.note)?'Until '+dayTime(e.note):e.note)));
   const reason=f.state_reason&&['snoozed','dismissed'].includes(f.state)?h('p',{class:'sec-prose'},`${f.state==='snoozed'?'Snoozed':'Dismissed'}${f.state_by?' by '+f.state_by:''}: ${f.state_reason}`):null;
   body.push(h('section',{class:'sec-sheet-section'},reason,Disclosure({title:'History',meta:String(f.events?.length||0),children:[items]})));
  }
  findingSheet.swap(...body);

  // Footer: triage panel above the actions.
  const status=Status();
  const triage=Collapse({className:'sec-triage'}),triageIn=triage.inner;
  const closeTriage=()=>triage.set(false);
  const openTriage=content=>{triageIn.replaceChildren(content);triage.set(true);content.querySelector('button,input')?.focus({preventScroll:true});};
  const actions=h('div',{class:'ui-sheet-actions'});
  // A person can start the work on this finding by hand. The page of its server or host is one step away.
  const begin=admin()&&f.state==='open'?Button({label:'Start a response',icon:'play',variant:'primary',onClick:async()=>{try{(await sectionOf('responses')).start({finding:f});}catch(error){status.say(error.message,'error');}}}):null;
  const asset=f.asset&&['server','host'].includes(f.asset.type)?Button({label:f.asset.type==='server'?'Open server':'Open host',icon:f.asset.type==='server'?'hard-drives':'globe',onClick:()=>goTab(f.asset.type==='server'?'servers':'surface',{open:f.asset.id})}):null;
  const copy=Button({label:'Copy as prompt',icon:'copy',onClick:(e,b)=>busy(b,async()=>{
   try{
    const {prompt}=await api(`/findings/${f.id}/agent`,{method:'POST',body:{}});
    try{await navigator.clipboard.writeText(prompt);flash(b,'Copied');status.say('Prompt copied. Paste it into your coding agent.','ok');}
    catch{openTriage(h('div',{class:'sec-promptbox'},h('p',{},'Copy the prompt by hand.'),h('textarea',{readonly:true,rows:6,'aria-label':'Prompt',prop:{value:prompt}})));}
   }catch(error){status.say(error.message,'error');}
  })});
  const link=isWeb(f.git_url)?h('a',{class:'button secondary ui-btn',href:f.git_url,target:'_blank',rel:'noopener noreferrer'},icon('arrow-square-out'),h('span',{class:'ui-btn-label'},'Open in git host')):null;
  const afterChange=async(text,undo)=>{
   const next=state.order[index+1]||state.order[index-1];
   await sheet.close();
   const row=listHost?.querySelector(`.ui-row[data-id="${CSS.escape(f.id)}"]`);
   state.order=state.order.filter(x=>x!==f.id);state.findings=state.findings.filter(x=>x!==f&&x.id!==f.id);
   if(row){await removeRow(row);state.known.delete(f.id);if(!state.findings.length)drawFindings();}
   toast({text,action:undo?{label:'Undo',onClick:undo}:undefined});
   await refreshCounts();
   const buttons=[...(listHost?.querySelectorAll('.sec-finding')||[])];
   const target=buttons.find(b=>b.dataset.id===next);
   if(target){buttons.forEach(b=>b.tabIndex=-1);target.tabIndex=0;target.focus();}
  };
  const reopen=async()=>{await api('/findings/'+f.id,{method:'PATCH',body:{state:'open'}});};
  const undo=async()=>{try{await reopen();toast({text:'Finding reopened.'});await refreshCounts();if(state.tab==='findings')await loadFindings({quiet:true});}catch(error){toast({text:error.message,tone:'error'});}};
  const short=f.title.length>48?f.title.slice(0,47)+'…':f.title;
  const dismissPanel=()=>{
   const chips=Chips({label:'Reason',options:[{value:'test fixture',label:'Test fixture'},{value:'accepted risk',label:'Accepted risk'},{value:'wrong',label:'Wrong'}],onChange:sync});
   const note=h('input',{type:'text',placeholder:'Add a note…','aria-label':'Note for the reason',autocomplete:'off',maxlength:'200'});note.addEventListener('input',sync);
   const go=Button({label:'Dismiss finding',icon:'eye-slash',variant:'primary',disabled:true,onClick:(e,b)=>busy(b,async()=>{
    const reason=[chips.value(),note.value.trim()].filter(Boolean).join(': ');
    try{await api('/findings/'+f.id,{method:'PATCH',body:{state:'dismissed',reason}});}catch(error){status.say(error.message,'error');return;}
    await afterChange(`Dismissed “${short}”.`,undo);
   },'Dismissing…')});
   function sync(){go.disabled=!(chips.value()||note.value.trim());}
   return h('div',{class:'sec-triage-panel'},h('p',{class:'sec-triage-title'},'Why dismiss this?'),chips,note,h('p',{class:'sec-sub'},'It stays quiet for good, also when the problem comes back. To be quiet for a time, use Snooze.'),h('div',{class:'actions'},go,Button({label:'Cancel',variant:'text',onClick:closeTriage})));
  };
  const snoozePanel=()=>{
   const hours=[['hour','1 hour',1],['hours','8 hours',8],['day','1 day',24],['week','1 week',168],['month','30 days',720]];
   const local=ms=>{const d=new Date(ms);return new Date(d-d.getTimezoneOffset()*6e4).toISOString().slice(0,16);};
   const own=h('input',{type:'datetime-local',min:local(Date.now()),'aria-label':'Snooze until'}),hint=h('p',{class:'sec-sub'});
   const chips=Chips({label:'Snooze',options:[...hours.map(([value,label])=>({value,label})),{value:'fixed',label:'Until it is fixed'}],onChange:()=>{own.value='';sync();}});
   own.addEventListener('input',()=>{chips.choose(null);sync();});
   // null: until it is fixed. undefined: nothing chosen yet.
   const until=()=>{const pick=hours.find(p=>p[0]===chips.value());return pick?new Date(Date.now()+pick[2]*36e5).toISOString():chips.value()==='fixed'?null:Date.parse(own.value)>Date.now()?new Date(own.value).toISOString():undefined;};
   const go=Button({label:'Snooze finding',icon:'clock',variant:'primary',disabled:true,onClick:(e,b)=>busy(b,async()=>{
    const end=until();if(end===undefined)return;
    try{await api('/findings/'+f.id,{method:'PATCH',body:{state:'snoozed',snoozed_until:end}});}catch(error){status.say(error.message,'error');return;}
    await afterChange(`Snoozed ${snoozeText(end)}.`,undo);
   },'Snoozing…')});
   function sync(){
    const end=until();go.disabled=end===undefined;
    hint.textContent=end===undefined?'Choose how long this finding stays quiet.':end===null?'Quiet until the problem is gone. If it comes back later, it opens again.':`Quiet until ${dayTime(end)}, also when the problem goes away and comes back. If it is still there then, it opens again.`;
    if(end!==undefined&&['critical','high'].includes(f.severity))hint.textContent+=' You get a new alert.';
   }
   sync();
   return h('div',{class:'sec-triage-panel'},h('p',{class:'sec-triage-title'},'Snooze this finding'),chips,field('Or pick a date and time',own),hint,h('div',{class:'actions'},go,Button({label:'Cancel',variant:'text',onClick:closeTriage})));
  };
  if(f.state==='open')put(actions,[begin,copy,asset,link,Button({label:'Snooze',icon:'clock',onClick:()=>openTriage(snoozePanel())}),admin()?Button({label:'Dismiss',icon:'eye-slash',onClick:()=>openTriage(dismissPanel())}):null]);
  else put(actions,[Button({label:'Reopen',icon:'arrow-counter-clockwise',variant:'primary',onClick:(e,b)=>busy(b,async()=>{try{await reopen();}catch(error){status.say(error.message,'error');return;}await afterChange('Finding reopened.',null);},'Reopening…')}),copy,link]);
  sheet.foot.replaceChildren(triage,status,actions);
  if(mode==='dismiss'&&f.state==='open'&&admin())openTriage(dismissPanel());
  if(mode==='snooze'&&f.state==='open')openTriage(snoozePanel());
 }
 async function refreshCounts(){
  try{state.overview=await api('');ov.update(state.overview);const repos=await api('/repos');state.repos=repos.repos;}catch{/* the next poll fixes it */}
 }

 /* ================= Repositories tab ================= */
 async function renderRepositories(live){
  const [data,providers]=await Promise.all([api('/repos'),admin()?api('/providers').catch(()=>null):null]);
  if(!live())return null;
  if(providers)state.providers=providers;
  state.repos=data.repos;repoRows=new Map();
  const head=h('div',{class:'sec-subhead'},h('p',{class:'sec-sub'},admin()?'Add a repository to scan it. Tokens are stored encrypted and never shown again.':'You can view repositories. An admin adds or changes them.'),
   admin()?Button({label:'Add repository',icon:'plus',variant:'primary',onClick:()=>openRepoSheet(null)}):null);
  if(!state.repos.length)return h('div',{},EmptyState({icon:'git-branch',title:'No repositories yet.',text:'Add one to see what cState finds.',action:admin()?{label:'Add repository',icon:'plus',variant:'primary',onClick:()=>openRepoSheet(null)}:undefined}));
  const list=h('ul',{class:'sec-list sec-repos'});
  for(const repo of state.repos){const row=repoRow(repo);repoRows.set(repo.id,row);list.append(row.el);}
  for(const scan of state.overview?.running||[])repoRows.get(scan.repo_id)?.scan(scan);
  return h('div',{},head,list);
 }
 const SCAN_KIND={full:'Full scan',incremental:'Quick scan',advisory:'Advisory check',pr:'Pull request check'};
 // How a pull request check ended: the badge on the scan and the line under it.
 const PR_BADGE={success:['healthy','Passed'],neutral:['neutral','Not blocking'],failure:['danger','Failed'],cancelled:['neutral','Stopped'],skipped:['neutral','Skipped']};
 const prDetail=scan=>{
  const p=scan.pr||{},n=p.new_findings||0;
  if(scan.state==='failed')return 'The check could not finish. It did not block the pull request.';
  if(!p.conclusion)return 'In progress.';
  if(p.conclusion==='success')return 'No new findings in this change.';
  if(p.conclusion==='failure')return `${plural(n,'new finding')}. The check failed.`;
  if(p.conclusion==='neutral')return n?`${plural(n,'new finding')}, below the level that fails the check.`:'Nothing new to report.';
  return p.conclusion==='cancelled'?'Replaced by a newer commit, or stopped.':'Skipped.';
 };
 const batchOffered=repo=>admin()&&repo.ai_enabled&&!!state.overview?.ai?.configured&&batchProviders().length>0;
 function repoRow(repo){
  const running=()=>active().find(s=>s.repo_id===repo.id);
  const idBlock=h('div',{class:'sec-repo-id'},h('strong',{},repo.name),h('span',{class:'sec-repo-url'},repo.github?`GitHub · ${repo.github.full_name}`:repo.url),h('span',{class:'sec-repo-line'},mono(repo.default_branch),` · ${repo.schedule} scans`,repo.ai_enabled?' · AI on':' · AI off',repo.pr_check?.enabled?` · PR checks (fail on ${repo.pr_check.fail_on==='none'?'nothing':repo.pr_check.fail_on})`:'',repo.fix_prs?' · Fix PRs on':'',repo.autopilot?.enabled?' · Updates by itself':'',repo.last_commit?h('span',{},' · ',mono(repo.last_commit)):null));
  const last=repo.last_scan,counts=repo.counts||{};
  const scanText=!last?'Not scanned yet.':isWaiting(last)?'Waiting for the provider.':last.state==='failed'?'The last scan failed.':last.state==='partial'?`Last scan ended early: ${END_NAME[last.end_reason]||'partial'}.`:`Scanned ${formatAge(last.ended_at||last.started_at)}.`;
  const counted=SEVERITIES.filter(s=>counts[s]);
  const countLine=h('span',{class:'sec-repo-counts'},...(counted.length?counted.map(s=>h('span',{class:'sec-count','data-sev':s},`${counts[s]} ${SEVERITY_NAME[s].toLowerCase()}`)):[last&&last.ended_at?'No open findings in the last scan':'']));
  const scanBlock=h('div',{class:'sec-repo-scan'},h('span',{},scanText,last?.mode==='batch'?h('span',{class:'sec-repo-mode'},Badge({value:'batch',quiet:true,title:'This scan used the provider’s batch API at half price.'})):null),countLine);
  const cap=repo.budget_month_cents;
  const meter=Meter({label:`Spend this month for ${repo.name}`,value:repo.spend_month_cents,max:cap});
  const spendBlock=h('div',{class:'sec-repo-spend'},h('span',{},repo.ai_enabled?(cap?`${dollars(repo.spend_month_cents)} of ${dollars(cap)}`:dollars(repo.spend_month_cents)):'No AI spend'),repo.ai_enabled&&cap?meter:null,repo.checkout?.present?h('span',{class:'sec-repo-size'},`Checkout ${(repo.checkout.bytes/1048576).toFixed(1)} MB`):null);
  // Progress while a scan runs, or a calm line while it waits for the provider.
  const runDone=Counter({value:0}),runTotal=Counter({value:0}),runName=LiveText();
  const bar=Progress({label:`Scan progress for ${repo.name}`});
  const units=h('span',{class:'sec-units'},' · ',runDone,' of ',runTotal);
  const runLine=h('p',{class:'sec-scan-text'},runName,units),waiting$=waitLine(),waitText=LiveText(),waitNoteEl=h('p',{class:'sec-scan-step'},waitText);
  const runCollapse=Collapse({className:'sec-repo-run',children:[h('div',{class:'sec-repo-wait'},runLine,waiting$,bar,waitNoteEl)]});
  const stop=Button({label:'Stop scan',icon:'stop',onClick:(e,b)=>busy(b,async()=>{const s=running();if(!s)return;try{await api('/scans/'+s.id,{method:'DELETE'});toast({text:`Stopping the scan of ${repo.name}…`});await refreshLight();}catch(error){toast({text:error.message,tone:'error'});}},'Stopping…')});
  // A batch job can run for hours, so stopping it asks first.
  const stopWaiting=ConfirmAction({label:'Stop scan',icon:'stop',variant:'secondary',message:'Stop this scan? It keeps what it already confirmed.',confirmLabel:'Stop scan',keepLabel:'Keep waiting',onConfirm:async()=>{const s=running();if(!s)return;await api('/scans/'+s.id,{method:'DELETE'});toast({text:`Stopped the scan of ${repo.name}.`});await refreshLight();}});
  const estimate=Collapse({className:'sec-estimate'});
  const scanNow=()=>startScan(repo,'full',{batch:false},estimate),scanHalf=()=>startScan(repo,'full',{batch:true},estimate);
  const full=batchOffered(repo)?SplitButton({label:'Scan now',icon:'play',onClick:scanNow,menuLabel:'More ways to scan',items:[
   {label:'Scan now',icon:'play',hint:'Runs at once at the normal price.',onClick:scanNow},
   {label:'Scan at half price',icon:'coins',hint:'The same scan at half the AI cost. Results come within a day.',onClick:scanHalf}]}):Button({label:'Scan now',icon:'play',variant:'secondary',onClick:scanNow});
  const advisory=Button({label:'Advisories only',icon:'package',variant:'text',onClick:(e,b)=>busy(b,()=>postScan(repo,'advisory'))});
  const edit=Button({label:'Edit',icon:'pencil-simple',variant:'text',onClick:()=>openRepoSheet(repo)});
  const actionsEl=h('div',{class:'sec-repo-actions'});
  let mode=null;
  const paint=scan=>{
   const next=!scan?'idle':isWaiting(scan)?'waiting':'live';
   runCollapse.set(!!scan);
   // Swap the buttons only when the mode changes, so a poll never steals focus from them.
   if(next!==mode){
    mode=next;
    actionsEl.replaceChildren(...(!admin()?[]:next==='idle'?[full,advisory,edit]:next==='live'?[stop]:[stopWaiting]));
    runLine.hidden=next!=='live';waiting$.hidden=next!=='waiting';waitNoteEl.hidden=next!=='waiting';
   }
   if(!scan)return;
   if(next==='waiting'){waiting$.set(scan);bar.update({calm:true,text:'Waiting for the provider'});waitText.set(waitNote(scan));}
   else{runName.set((scan.kind==='pr'?`Pull request #${scan.pr?.number}: `:'')+(STEP_NAME[scan.state]||scan.label||'Scanning'));units.hidden=!(scan.total_units>0);runDone.update(scan.done_units||0);runTotal.update(scan.total_units||0);bar.update({value:scan.done_units,max:scan.total_units});}
  };
  paint(running());
  // History loads when it opens. Each scan shows its mode, its result and why it ended early.
  const historyHost=h('div',{class:'sec-history-host'});
  const history=Disclosure({title:'Recent scans',className:'sec-repo-history',children:[historyHost],onToggle:open=>{if(open)loadHistory(repo,historyHost);}});
  const row=Row(h('div',{class:'sec-repo'},h('div',{class:'sec-repo-main'},idBlock,scanBlock,spendBlock,actionsEl),runCollapse,estimate,history));
  row.dataset.id=repo.id;
  return {el:row,scan:paint};
 }
 async function loadHistory(repo,host){
  host.replaceChildren(h('p',{class:'sec-history-empty',role:'status'},'Loading…'));
  try{
   const {scans}=await api('/scans'+query({repo:repo.id,limit:10}));
   if(!scans.length){host.replaceChildren(h('p',{class:'sec-history-empty'},'No scans yet.'));return;}
   host.replaceChildren(h('ul',{class:'sec-history'},...scans.map(historyItem)));
  }catch(error){host.replaceChildren(h('p',{class:'sec-history-empty',role:'alert'},error.message));}
 }
 function historyItem(scan){
  const c=scan.counts||{};
  const prBadge=scan.kind==='pr'&&scan.pr?.conclusion&&PR_BADGE[scan.pr.conclusion];
  const result=scan.kind==='pr'&&scan.state==='failed'?Badge({value:'warning',text:'Not checked'}):prBadge?Badge({value:prBadge[0],text:prBadge[1]}):scan.state==='done'?Badge({value:'healthy',text:'Done'}):scan.state==='partial'?Badge({value:'warning',text:'Ended early'}):scan.state==='failed'?Badge({value:'danger',text:'Failed'}):Badge({value:'neutral',text:isWaiting(scan)?'Waiting':STEP_NAME[scan.state]||scan.label||'Running'});
  const detail=scan.kind==='pr'?prDetail(scan):scan.state==='partial'||scan.state==='failed'?`${scan.state==='failed'?'Failed':'Ended early'}: ${END_NAME[scan.end_reason]||'see the scan steps'}.`:scan.ended_at?`${c.opened||0} new, ${c.fixed||0} fixed${c.refuted?`, ${c.refuted} ruled out`:''}.`:isWaiting(scan)?'Waiting for the provider. The scan carries on by itself.':'In progress.';
  return h('li',{},
   h('div',{class:'sec-history-main'},h('span',{class:'sec-history-title',title:scan.kind==='pr'?scan.pr?.title:undefined},scan.kind==='pr'?`${SCAN_KIND.pr} #${scan.pr?.number}`:SCAN_KIND[scan.kind]||scan.kind,scan.kind==='pr'&&scan.pr?.head_sha?mono(scan.pr.head_sha.slice(0,7)):null,scan.ai===false?Badge({value:'neutral',quiet:true,text:'no AI',title:'This scan ran without the AI steps.'}):null,scan.mode==='batch'?Badge({value:'batch',quiet:true,title:'This scan used the provider’s batch API at half price.'}):null,result),h('span',{class:'sec-history-meta'},ageEl(scan.ended_at||scan.started_at))),
   h('span',{class:'sec-history-meta'},detail),
   h('span',{class:'sec-history-cost'},scan.cost_cents>0?dollars(scan.cost_cents):'No AI cost'));
 }
 async function postScan(repo,kind,{batch=false}={}){
  try{
   await api(`/repos/${repo.id}/scans`,{method:'POST',body:batch?{kind,batch:true}:{kind}});
   toast({text:kind==='advisory'?`Checking advisories for ${repo.name}.`:batch?`Half-price scan started for ${repo.name}. Results come within a day.`:`Scan started for ${repo.name}.`});
   await refreshLight();schedule();
  }catch(error){toast({text:error.message,tone:'error'});}
 }
 // Shows the estimate before an AI scan: the live price, and the half price next to it when the provider offers batch.
 async function startScan(repo,kind,{batch=false}={},wrap){
  if(!(repo.ai_enabled&&state.overview?.ai?.configured))return postScan(repo,kind);
  let est;try{est=await api(`/repos/${repo.id}/estimate`);}catch(error){toast({text:error.message,tone:'error'});return;}
  if(!est.ai)return postScan(repo,kind);
  const canBatch=!!est.batch?.available;
  if(batch&&!canBatch){toast({text:'Half-price scans are not available for this repository right now.',tone:'error'});return;}
  let choice=batch?'batch':'live';
  const close=()=>wrap.set(false);
  const go=Button({label:'Start scan',icon:'play',variant:'primary',onClick:(e,b)=>busy(b,async()=>{close();await postScan(repo,kind,{batch:choice==='batch'});},'Starting…')});
  const text=h('p',{class:'sec-estimate-text'}),capLine=h('p',{class:'sec-cost'});
  const liveRange=moneyRange(est.cents_low,est.cents_high),halfRange=canBatch?moneyRange(est.batch.cents_low,est.batch.cents_high):'';
  const chips=canBatch?Chips({label:'When to scan',value:choice,options:[{value:'live',label:`Now · ${liveRange}`},{value:'batch',label:`Half price · ${halfRange}`}],onChange:value=>{choice=value;paintChoice();}}):null;
  const paintChoice=()=>{
   const half=choice==='batch',high=half?est.batch.cents_high:est.cents_high;
   text.textContent=half?`At half price this scan costs about ${halfRange}. Results come back within a day, usually sooner. Live price: ${liveRange}.`:`This scan uses about ${fmt.tokens(est.tokens_low)} to ${fmt.tokens(est.tokens_high)} tokens. Estimated cost: ${liveRange}.${canBatch?` At half price: ${halfRange}.`:''}`;
   capLine.textContent=high<=est.cap_cents?`The scan cap is ${dollars(est.cap_cents)}.`:`The upper estimate is over the ${dollars(est.cap_cents)} cap. The scan stops at the cap and keeps what it confirmed.`;
   go.querySelector('.ui-btn-label').textContent=half?'Start at half price':'Start scan';
  };
  paintChoice();
  wrap.inner.replaceChildren(h('div',{class:'sec-estimate-body',role:'group','aria-label':'Scan estimate'},chips,text,capLine,h('div',{class:'actions'},go,Button({label:'Cancel',variant:'text',onClick:close}))));
  wrap.set(true);go.focus({preventScroll:true});
 }

 /* ----- Repository sheet (add and edit) ----- */
 function openRepoSheet(repo){
  if(!repoSheet)repoSheet=Sheet({className:'sec-form-sheet'});
  const sheet=repoSheet,editing=!!repo,f=repo||{};
  const budgets=state.settings?.budgets||{repo_month_cents:2000};
  const url=h('input',{name:'url',type:'text',required:true,autocomplete:'off',spellcheck:'false',placeholder:'https://github.com/acme/api.git',prop:{value:f.url||''}});
  const name=h('input',{name:'name',type:'text',required:true,autocomplete:'off',prop:{value:f.name||''}});
  let nameTouched=editing;name.addEventListener('input',()=>{nameTouched=true;});
  url.addEventListener('input',()=>{if(!nameTouched)name.value=url.value.replace(/\.git$/,'').split(/[/:]/).filter(Boolean).pop()||'';});
  const linked=!!f.github,githubOn=!!state.overview?.github?.configured;
  let mode=linked?'github':githubOn&&!editing?'github':'git';
  const auth=h('select',{name:'auth_kind'},...[['token','Access token over HTTPS'],['ssh','Deploy key over SSH'],['local','Folder on this server']].map(([v,t])=>h('option',{value:v,selected:(f.auth_kind||'token')===v?'':null},t)));
  const secretToken=h('input',{name:'secret',type:'password',autocomplete:'off',spellcheck:'false',placeholder:editing&&f.secret_hint?`Unchanged (${f.secret_hint})`:'github_pat_…'});
  const secretKey=h('textarea',{name:'secret_key',rows:'4',autocomplete:'off',spellcheck:'false',class:'sec-mono-field',placeholder:editing&&f.secret_hint?`Unchanged (${f.secret_hint})`:'-----BEGIN OPENSSH PRIVATE KEY-----'});
  const secretToken$=field('Access token',secretToken,'Read-only access is enough. cState stores it encrypted and never shows it again.');
  const secretKey$=field('Private deploy key',secretKey,'A read-only deploy key. cState stores it encrypted and never shows it again.');
  const localNote=h('p',{class:'ui-hint'},'Use the absolute path of a folder on the MonitorBot server.');
  const url$=field('Repository address',url,'An HTTPS or SSH git address, or an absolute folder path.'),auth$=field('Access',auth);
  // GitHub App: pick one of the repositories the App can see. cState Cloud gives MonitorBot short-lived access, so no token is stored.
  const ghSelect=h('select',{name:'github_repo','aria-label':'GitHub repository'},h('option',{value:''},'Loading…'));
  const ghNote=h('p',{class:'ui-hint',role:'status'});
  const ghField=field('GitHub repository',ghSelect,'The repositories the cState GitHub App can see. cState stores no token for them.');
  const ghPane=h('div',{class:'sec-github-pane'},linked?h('p',{class:'ui-hint'},'GitHub repository ',mono(f.github.full_name),'. Its address and access cannot change. Remove the repository and add it again to link another.'):[ghField,ghNote]);
  const ghMeta=new Map();
  if(mode==='github'&&!linked)api('/github/repositories').then(({installations})=>{
   const groups=[];ghMeta.clear();
   for(const item of installations||[]){
    const free=(item.repositories||[]).filter(r=>!r.linked);
    if(!free.length)continue;
    for(const r of free)ghMeta.set(`${item.id}|${r.full_name}`,r);
    groups.push(h('optgroup',{label:item.account||`Installation ${item.id}`},...free.map(r=>h('option',{value:`${item.id}|${r.full_name}`},r.full_name+(r.private?' (private)':'')))));
   }
   ghSelect.replaceChildren(h('option',{value:''},groups.length?'Choose a repository':'No repository available'),...groups);
   ghNote.textContent=groups.length?'':'Every repository the App can see is added already. Give the App access to more repositories in GitHub.';
  }).catch(error=>{ghSelect.replaceChildren(h('option',{value:''},'Could not load'));ghNote.textContent=error.message;});
  ghSelect.addEventListener('change',()=>{
   const meta=ghMeta.get(ghSelect.value);if(!meta)return;
   if(!nameTouched)name.value=meta.full_name.split('/')[1];
   if(meta.default_branch)branch.value=meta.default_branch;
  });
  const branch=h('input',{name:'default_branch',type:'text',autocomplete:'off',prop:{value:f.default_branch||'main'}});
  const schedule=h('select',{name:'schedule'},...[['daily','Every day'],['weekly','Every week'],['manual','Only when I start one']].map(([v,t])=>h('option',{value:v,selected:(f.schedule||'weekly')===v?'':null},t)));
  const hasAi=!!state.overview?.ai?.configured;
  const aiSwitch=Switch({label:'Scan the code with AI',hint:hasAi?'Uses your AI key and costs money, up to the monthly budget.':'Add an AI key in Setup first.',checked:!!f.ai_enabled&&hasAi,disabled:!hasAi,onChange:v=>{budgetField.hidden=!v;prAi.setDisabled(!v);if(!v)prAi.update(false);}});
  const budget=h('input',{name:'budget',type:'number',min:'0',step:'1',inputmode:'numeric',prop:{value:String(Math.round((f.budget_month_cents??budgets.repo_month_cents??2000)/100))}});
  const budgetField=field('Monthly AI budget (US dollars)',budget,'Scans stop at this amount and keep what they confirmed.');
  budgetField.hidden=!(f.ai_enabled&&hasAi);
  // Pull requests: a check on each pull request that lists only what the change adds, and optional fix pull requests.
  const prOn=Switch({label:'Check pull requests',hint:'Posts a check named cState Security on each pull request. It lists only the findings the change adds.',checked:!!f.pr_check?.enabled,onChange:v=>{prOptions.hidden=!v;}});
  const failTabs=Tabs({mode:'radio',label:'Fail the check on',value:f.pr_check?.fail_on||'high',items:[{id:'high',label:'High and critical'},{id:'critical',label:'Critical only'},{id:'none',label:'Never fail'}]});
  const failField=h('div',{class:'ui-field'},h('span',{class:'ui-field-label'},'Fail the check on'),failTabs,h('span',{class:'ui-hint'},'A check that does not fail still shows its findings.'));
  const prAi=Switch({label:'Review pull requests with AI',hint:hasAi?'Costs money for each pull request, up to the monthly budget.':'Add an AI key in Setup first.',checked:!!f.pr_check?.ai&&hasAi&&!!f.ai_enabled,disabled:!hasAi||!(f.ai_enabled&&hasAi)});
  const prOptions=h('div',{class:'sec-pr-options'},failField,prAi);prOptions.hidden=!f.pr_check?.enabled;
  const fixOn=Switch({label:'Open fix pull requests',hint:'Writes to the repository: a branch and a pull request for each fix you ask for. A person must review it.',checked:!!f.fix_prs});
  const prPane=h('div',{class:'sec-pr-pane'},prOn,prOptions,fixOn);
  const notes=h('textarea',{name:'notes',rows:'3',maxlength:'2000',placeholder:'For example: tests live in /spec. Ignore the demo folder.',prop:{value:f.notes||''}});
  const rights=h('input',{type:'checkbox',name:'confirm_rights'});
  const rightsRow=h('label',{class:'check ui-check'},rights,h('span',{},'I have the right to scan this code.'));
  const error=h('p',{class:'ui-error',role:'alert'});
  // New repository: GitHub App or a plain git address. Shown only when cState Cloud is linked.
  const modeTabs=!editing&&githubOn?Tabs({mode:'radio',label:'Where the code lives',value:mode,items:[{id:'github',label:'GitHub App'},{id:'git',label:'Git address'}],onChange:id=>{mode=id;syncAuth();}}):null;
  const syncAuth=()=>{
   const k=auth.value,gh=mode==='github';
   url$.hidden=gh;auth$.hidden=gh;secretToken$.hidden=gh||k!=='token';secretKey$.hidden=gh||k!=='ssh';localNote.hidden=gh||k!=='local';
   ghPane.hidden=!gh;prPane.hidden=!gh;
  };
  auth.addEventListener('change',syncAuth);syncAuth();
  const submit=Button({label:editing?'Save changes':'Add repository',icon:editing?'check':'plus',variant:'primary',type:'submit'});
  const form=h('form',{class:'ui-form',novalidate:true,on:{submit:async event=>{
   event.preventDefault();error.textContent='';
   const github=mode==='github';
   if(github&&!editing&&!ghSelect.value){error.textContent='Choose a GitHub repository.';ghSelect.focus();return;}
   if(!github&&!url.value.trim()){error.textContent='Enter the repository address.';url.focus();return;}
   if(!github&&auth.value==='local'&&!url.value.trim().startsWith('/')){error.textContent='A local folder needs an absolute path that starts with /.';url.focus();return;}
   if(!editing&&!rights.checked){error.textContent='Confirm that you have the right to scan this code.';rights.focus();return;}
   const common={name:name.value.trim()||undefined,default_branch:branch.value.trim()||'main',schedule:schedule.value,ai_enabled:aiSwitch.value(),budget_month_cents:Math.round((Number(budget.value)||0)*100),notes:notes.value};
   const prFields=()=>({pr_check:{enabled:prOn.value(),fail_on:failTabs.value(),ai:prOn.value()&&prAi.value()&&aiSwitch.value()},fix_prs:fixOn.value()});
   let body;
   if(github){
    // A linked repository keeps its address and access. A new one names the installation and the repository.
    body={...common,...prFields()};
    if(!editing){const [installation,...rest]=ghSelect.value.split('|');Object.assign(body,{host:'github',github:{installation_id:Number(installation),full_name:rest.join('|')}});}
   }else{
    body={...common,url:url.value.trim(),auth_kind:auth.value};
    const secret=auth.value==='token'?secretToken.value:auth.value==='ssh'?secretKey.value:'';
    if(secret)body.secret=secret;
   }
   if(!editing)body.confirm_rights=true;
   try{
    await busy(submit,async()=>{
     const result=editing?await api('/repos/'+repo.id,{method:'PATCH',body}):await api('/repos',{method:'POST',body});
     await sheet.close();
     const saved=result.repo||{...repo,...body};
     toast({text:editing?`Saved ${saved.name}.`:`Added ${saved.name}.`});
     const repos=await api('/repos');state.repos=repos.repos;
     state.overview=await api('');ov.update(state.overview);
     const added=state.repos.find(r=>r.id===saved.id)||saved;
     if(!editing&&!added.last_scan_id&&!added.last_scan){
      state.tab='repositories';tabs.select('repositories');
      await renderTab('repositories',{quiet:true});
      if(added.ai_enabled&&state.overview.ai?.configured){const row=repoRows.get(added.id);row?.el.querySelector('.sec-repo-actions button')?.click();}
      else await postScan(added,'full');
     }else await renderTab(state.tab,{quiet:true});
    },editing?'Saving…':'Adding…');
   }catch(e){error.textContent=e.message;}
  }}},
   modeTabs,ghPane,url$,field('Name',name),auth$,secretToken$,secretKey$,localNote,
   h('div',{class:'ui-form-row'},field('Branch',branch),field('Scan schedule',schedule)),aiSwitch,budgetField,prPane,field('Notes for the scanner (optional)',notes,'The AI reads these notes. Mention test folders and accepted risks.'),
   editing?null:rightsRow,error,h('div',{class:'actions'},submit,Button({label:'Cancel',variant:'text',onClick:()=>sheet.close()})));
  const extra=[];
  if(editing){
   const exports=Disclosure({title:'Export',children:[h('p',{class:'ui-hint'},'Download the component list or the findings.'),h('div',{class:'actions'},
    Button({label:'Component list (CycloneDX)',icon:'package',onClick:(e,b)=>busy(b,()=>exportRepo(repo,'cyclonedx'))}),Button({label:'Findings (SARIF)',icon:'file-code',onClick:(e,b)=>busy(b,()=>exportRepo(repo,'sarif'))}))]});
   const danger=Disclosure({title:'Remove',children:[
    h('div',{class:'sec-remove'},
     repo.checkout?.present?ConfirmAction({label:'Delete checkout',icon:'trash',message:'Delete the stored copy of the code? Findings keep their short excerpts.',confirmLabel:'Delete checkout',onConfirm:async()=>{await api(`/repos/${repo.id}?checkout=only`,{method:'DELETE'});toast({text:`Deleted the checkout of ${repo.name}.`});await sheet.close();await renderTab('repositories',{quiet:true});}}):h('p',{class:'ui-hint'},'No checkout is stored.'),
     ConfirmAction({label:'Delete repository',icon:'trash',message:'Delete this repository and all its findings? This cannot be undone.',confirmLabel:'Delete repository',onConfirm:async()=>{await api('/repos/'+repo.id,{method:'DELETE'});toast({text:`Deleted ${repo.name}.`});await sheet.close();await refreshCounts();await renderTab(state.tab,{quiet:true});}}))]});
   extra.push(exports,danger);
  }
  sheetHead(sheet,editing?`Edit ${repo.name}`:'Add repository');
  sheet.foot.replaceChildren();sheet.swap(form,...extra);sheet.open();
  focusSoft(editing?name:url);
 }
 async function exportRepo(repo,format){
  const doc=await api(`/repos/${repo.id}/export${query({format})}`);
  const blobUrl=URL.createObjectURL(new Blob([JSON.stringify(doc,null,2)],{type:'application/json'}));
  const link=h('a',{href:blobUrl,download:`${repo.id}-${format}.json`});link.click();setTimeout(()=>URL.revokeObjectURL(blobUrl),1000);
 }

 // What the section files get. They never reach into this file in another way.
 const ctx={api,request,admin,show,state,goTab,goFindings,showFindings,openFinding,findingRow,refreshCounts,openRepoSheet:()=>openRepoSheet(null),
  redraw:(quiet=true)=>renderTab(state.tab,{quiet}),wake:schedule,openHost:async(name)=>(await sectionOf('surface')).open(name),response:async(id)=>(await sectionOf('responses')).open(id),start:async(what)=>(await sectionOf('responses')).start(what)};
 return {probe,load,stop:stopPoll};
}
