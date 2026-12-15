// Security view of the MonitorBot console. Built against docs/security-v7.md.
import {h,put,icon,Button,IconButton,busy,ConfirmAction,Switch,Tabs,Chips,Counter,Badge,Progress,Meter,EmptyState,Skeleton,Status,Disclosure,CodeExcerpt,Diff,Stepper,Row,settleRows,removeRow,Sheet,SheetTitle,toast,field,fmt,reduced} from './ui.mjs';
import {formatAge} from './form-tools.mjs';

const SEVERITIES=['critical','high','medium','low','info'];
const SEVERITY_NAME={critical:'Critical',high:'High',medium:'Medium',low:'Low',info:'Info'};
const KIND_NAME={advisory:'Dependency',secret:'Secret',pattern:'Code pattern',ai:'AI review',import:'Imported'};
const STEP_NAME={queued:'Waiting in the queue',fetching:'Fetching the code',inventory:'Listing files',dependencies:'Checking dependencies',secrets:'Looking for secrets',patterns:'Matching code patterns',mapping:'Mapping the code',hunting:'Reviewing code',verifying:'Verifying findings'};
const END_NAME={budget:'stopped at the budget cap',limit_size:'repository is too large',limit_files:'too many files',limit_time:'ran out of time',stopped:'stopped by a person',no_ai:'ran without AI',error:'failed'};
const EVENT_NAME={opened:'Found',fixed:'Fixed',reopened:'Reopened',dismissed:'Dismissed',snoozed:'Snoozed',sent_to_agent:'Copied as a prompt'};
const VIEWS={open:['Open',{state:'open',verdict:'confirmed'}],unconfirmed:['Unconfirmed',{state:'open',verdict:'plausible'}],snoozed:['Snoozed',{state:'snoozed'}],dismissed:['Dismissed',{state:'dismissed'}],fixed:['Fixed',{state:'fixed'}]};
const DEFAULT_FILTERS={repo:'',kind:'',severity:'',q:'',view:'open',group:'severity'};
const HINT_KEY='monitorbot-security-ai-hint';

const query=params=>{const s=new URLSearchParams();for(const [k,v] of Object.entries(params))if(v!==''&&v!=null)s.set(k,v);const t=s.toString();return t?'?'+t:'';};
const where=f=>f.file?(f.start_line?`${f.file}:${f.start_line}`:f.file):'';
const total=counts=>SEVERITIES.reduce((n,s)=>n+(counts?.[s]||0),0);
const isoDate=days=>{const d=new Date(Date.now()+days*864e5);return new Date(d-d.getTimezoneOffset()*6e4).toISOString().slice(0,10);};
const longDate=iso=>new Date(iso.length===10?iso+'T12:00':iso).toLocaleDateString([],{month:'short',day:'numeric'});
const ageEl=iso=>iso?h('time',{datetime:iso,title:new Date(iso).toLocaleString()},formatAge(iso)):'';
const mono=text=>h('span',{class:'sec-mono'},text);
const dollars=cents=>fmt.money(cents);
const safeStorage={get:k=>{try{return localStorage.getItem(k);}catch{return null;}},set:(k,v)=>{try{localStorage.setItem(k,v);}catch{/* private mode */}}};

export function createSecurityView({request,node,table,action,show,can}){
 const $=s=>document.querySelector(s);
 const api=(path,options)=>request('security'+path,options);
 const admin=()=>can('admin');
 const state={tab:'findings',overview:null,repos:[],findings:[],order:[],cursor:null,filters:{...DEFAULT_FILTERS},settings:null,providers:null,
  loaded:false,built:false,token:0,findingsToken:0,known:new Set(),running:new Map(),focusId:null,patches:new Map(),usageMonth:null};
 let root,ov,tabs,panel,pollTimer,findingSheet,repoSheet,providerSheet,listHost,repoRows=new Map();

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
  const repos=await api('/repos');
  state.overview=overview;state.repos=repos.repos;
  if(!state.built)build();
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
  const ids={findings:'Findings',dependencies:'Dependencies',repositories:'Repositories',setup:'Setup'};
  tabs=Tabs({label:'Security sections',idPrefix:'sec-tab',value:state.tab,items:Object.entries(ids).map(([id,label])=>({id,label,panel:'sec-panel',count:id==='findings'?0:undefined})),onChange:id=>{state.tab=id;state.focusId=null;renderTab(id).catch(error=>show(error.message,true));}});
  panel=h('div',{class:'sec-panel',id:'sec-panel',role:'tabpanel','aria-labelledby':'sec-tab-'+state.tab});
  root.replaceChildren(ov.el,h('div',{class:'sec-tabs-wrap'},tabs),panel);
  state.built=true;
  document.addEventListener('keydown',onGlobalKey);
 }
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
  const done=Counter({value:0}),totalUnits=Counter({value:0});
  const name=h('strong',{},''),units=h('span',{class:'sec-units'},' · ',done,' of ',totalUnits),more=h('span',{class:'sec-more'});
  const runningLine=h('p',{class:'sec-scan-text'},'Scanning ',name,units,more);
  const progress=Progress({label:'Scan progress',className:'sec-scan-bar'});
  const step=h('p',{class:'sec-scan-step'});
  const idle=h('p',{class:'sec-scan-text sec-idle'});
  const scan=h('div',{class:'sec-scan','aria-live':'polite'},runningLine,progress,step,idle);
  const spendText=h('span',{class:'sec-spend-text'}),meter=Meter({label:'Spend this month',className:'sec-spend-meter'});
  const spend=h('div',{class:'sec-spend'},h('span',{class:'sec-spend-label'},'AI spend this month'),spendText,meter);
  const statusRow=h('div',{class:'sec-status'},scan,spend);
  const el=h('div',{class:'sec-overview'},h('div',{class:'sec-sevs',role:'group','aria-label':'Open findings by severity'},...stats.map(s=>s.button),unconfirmed),hist,statusRow);
  return {el,update(data){
   const open=data.counts?.open||{};
   for(const s of stats){s.num.update(open[s.sev]||0);s.button.setAttribute('aria-pressed',String(state.filters.severity===s.sev&&state.filters.view==='open'));s.button.dataset.zero=String(!(open[s.sev]));}
   unNum.update(data.counts?.unconfirmed||0);
   unconfirmed.setAttribute('aria-pressed',String(state.filters.view==='unconfirmed'));unconfirmed.dataset.zero=String(!(data.counts?.unconfirmed));
   segs.forEach((seg,i)=>{const n=open[SEVERITIES[i]]||0;seg.style.flexGrow=String(n);seg.dataset.n=String(n);});
   tabs?.setCount('findings',total(open));
   const running=data.running||[];
   scan.dataset.running=String(!!running.length);
   if(running.length){
    const first=running[0];
    name.textContent=first.repo_name||first.repo_id;
    units.hidden=!(first.total_units>0);done.update(first.done_units||0);totalUnits.update(first.total_units||0);
    more.textContent=running.length>1?` and ${running.length-1} more`:'';
    progress.update({value:first.done_units,max:first.total_units});
    step.textContent=STEP_NAME[first.state]||first.label||'';
   }else idle.textContent=lastScanLine();
   const s=data.spend||{cents:0,cap_cents:0};
   statusRow.hidden=!state.repos.length&&!running.length&&!s.cents;
   spendText.textContent=s.cap_cents?`${dollars(s.cents)} of ${dollars(s.cap_cents)}`:dollars(s.cents);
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
 function goFindings(){
  state.tab='findings';tabs.select('findings');panel.setAttribute('aria-labelledby','sec-tab-findings');
  ov.update(state.overview);
  renderTab('findings').catch(error=>show(error.message,true));
 }
 async function renderTab(id,{quiet=false}={}){
  const token=++state.token;
  panel.setAttribute('aria-labelledby','sec-tab-'+id);
  const render={findings:renderFindings,dependencies:renderDependencies,repositories:renderRepositories,setup:renderSetup}[id];
  if(!quiet)panel.replaceChildren(Skeleton({rows:5}));
  panel.setAttribute('aria-busy',String(!quiet));
  try{const content=await render(()=>token===state.token);if(token===state.token&&content)swapPanel(content);}
  catch(error){
   if(token!==state.token)return;
   swapPanel(EmptyState({icon:'warning',title:'This section did not load.',text:error.message,action:{label:'Try again',icon:'arrows-clockwise',onClick:()=>renderTab(id).catch(e=>show(e.message,true))}}));
  }finally{if(token===state.token)panel.removeAttribute('aria-busy');}
 }
 function swapPanel(content){
  panel.replaceChildren(content);
  if(!reduced()){panel.classList.remove('is-swapped');void panel.offsetWidth;panel.classList.add('is-swapped');}
 }

 /* ================= Polling: 5 s while a scan runs, 30 s otherwise ================= */
 const panelActive=()=>{const el=$('[data-panel=security]');return el&&!el.hidden&&state.built;};
 function schedule(){
  clearTimeout(pollTimer);
  if(!panelActive())return;
  pollTimer=setTimeout(tick,state.overview?.running?.length?5000:30000);
 }
 function stopPoll(){clearTimeout(pollTimer);}
 async function tick(){
  if(!panelActive())return;
  if(document.hidden)return;
  try{await refreshLight();}catch{/* the next tick tries again */}
  schedule();
 }
 document.addEventListener('visibilitychange',()=>{if(!document.hidden&&panelActive())tick();});
 function rememberRunning(){state.running=new Map((state.overview?.running||[]).map(s=>[s.id,s]));}
 async function refreshLight(){
  const before=state.running;
  const data=await api('');
  state.overview=data;
  const nowIds=new Set((data.running||[]).map(s=>s.id));
  const finished=[...before.values()].filter(s=>!nowIds.has(s.id));
  rememberRunning();
  ov.update(data);
  if(finished.length){await onFinished(finished);return;}
  for(const scan of data.running||[])repoRows.get(scan.repo_id)?.scan(scan);
  document.querySelectorAll('.sec-panel time[datetime]').forEach(t=>{t.textContent=formatAge(t.dateTime);});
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
  if(findingSheet?.isOpen||repoSheet?.isOpen||providerSheet?.isOpen)return;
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
 function firstRun(){
  const add=admin()?{label:'Add repository',icon:'plus',variant:'primary',onClick:()=>openRepoSheet(null)}:{label:'Refresh',icon:'arrows-clockwise',onClick:()=>renderTab('findings').catch(e=>show(e.message,true))};
  const steps=[
   {title:'Add a repository',note:admin()?'Paste the git address and a read-only token.':'An admin adds the first repository.',state:'current'},
   {title:'First result in about a minute',note:'Dependency advisories and secrets. No AI key is needed.'},
   {title:'Add an AI key to scan the code',note:'Optional. You choose the provider and the monthly budget.'}
  ];
  return h('div',{class:'sec-first'},EmptyState({icon:'git-branch',title:'No repositories yet.',text:'Add one to see what MonitorBot finds.',action:add}),Stepper({steps,className:'sec-first-steps'}));
 }
 async function renderFindings(live){
  if(!state.repos.length)return firstRun();
  const f=state.filters;
  const search=h('input',{type:'search',name:'q',placeholder:'Search findings…','aria-label':'Search findings',autocomplete:'off',spellcheck:'false','prop':{value:f.q}});
  let debounce;search.addEventListener('input',()=>{clearTimeout(debounce);debounce=setTimeout(()=>{f.q=search.value;loadFindings();},250);});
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
  const clear=Button({label:'Clear filters',icon:'x',variant:'text',onClick:()=>{Object.assign(f,{...DEFAULT_FILTERS,group:f.group});search.value='';repoSelect.value='';kindSelect.value='';viewSelect.value='open';ov.update(state.overview);loadFindings();syncClear();}});
  const syncClear=()=>{clear.hidden=!(f.repo||f.kind||f.severity||f.q||f.view!=='open');};
  syncClear();
  listHost=h('div',{class:'sec-list-host'});
  const keys=h('p',{class:'sec-keys'},h('kbd',{},'j'),' ',h('kbd',{},'k'),' move · ',h('kbd',{},'Enter'),' open · ',h('kbd',{},'d'),' dismiss · ',h('kbd',{},'s'),' snooze');
  const wrap=h('div',{class:'sec-findings'},h('div',{class:'sec-toolbar'},h('label',{class:'sec-search'},icon('magnifying-glass'),search),repoSelect,kindSelect,viewSelect,group,clear),keys,listHost);
  await loadFindings({quiet:true});
  return live()?wrap:null;
 }
 function viewParams(){return VIEWS[state.filters.view][1];}
 async function loadFindings({append=false,quiet=false}={}){
  if(!listHost)return;
  const token=++state.findingsToken,f=state.filters;
  if(!quiet&&!append)listHost.replaceChildren(Skeleton({rows:5}));
  try{
   const data=await api('/findings'+query({repo:f.repo,kind:f.kind,severity:f.severity,q:f.q.trim(),limit:50,cursor:append?state.cursor:'',...viewParams()}));
   if(token!==state.findingsToken)return;
   state.cursor=data.next_cursor||null;
   state.findings=append?[...state.findings,...data.findings]:data.findings;
   state.order=state.findings.map(x=>x.id);
   drawFindings({append});
  }catch(error){
   if(token!==state.findingsToken)return;
   listHost.replaceChildren(EmptyState({icon:'warning',title:'Findings did not load.',text:error.message,action:{label:'Try again',icon:'arrows-clockwise',onClick:()=>loadFindings()}}));
  }
 }
 function aiHintVisible(){
  const o=state.overview;
  return state.filters.view==='open'&&!o?.ai?.configured&&!safeStorage.get(HINT_KEY)&&state.repos.some(r=>r.last_scan&&['done','partial'].includes(r.last_scan.state));
 }
 function findingRow(f,entering){
  const meta=h('span',{class:'sec-f-meta'},f.repo_name||f.repo_id);
  if(where(f))meta.append(' · ',mono(where(f)));
  meta.append(' · ',KIND_NAME[f.kind]||f.kind);
  const marks=h('span',{class:'sec-f-marks'});
  if(f.advisory?.kev)marks.append(Badge({value:'danger',text:'Known exploited'}));
  if(f.verdict==='plausible'&&state.filters.view!=='unconfirmed')marks.append(Badge({value:'plausible'}));
  if(f.state!=='open')marks.append(Badge({value:f.state}));
  if(f.state==='snoozed'&&f.snoozed_until)marks.append(h('span',{class:'sec-f-until'},'until '+longDate(f.snoozed_until)));
  const button=h('button',{type:'button',class:'sec-finding ui-reset','data-id':f.id,tabindex:'-1','aria-haspopup':'dialog',on:{click:()=>openFinding(f.id)}},
   Badge({value:f.severity}),h('span',{class:'sec-f-main'},h('span',{class:'sec-f-title'},f.title),meta,marks),h('span',{class:'sec-f-age'},ageEl(f.first_seen)));
  const row=Row(button,{entering});row.dataset.id=f.id;return row;
 }
 function emptyFindings(){
  const f=state.filters,filtered=f.repo||f.kind||f.severity||f.q;
  if(filtered)return EmptyState({icon:'funnel',title:'No findings match these filters.',action:{label:'Clear filters',icon:'x',onClick:()=>{Object.assign(f,{...DEFAULT_FILTERS,group:f.group});ov.update(state.overview);renderTab('findings').catch(e=>show(e.message,true));}}});
  if(f.view==='open'){
   if(!state.repos.some(r=>r.last_scan&&r.last_scan.ended_at))return EmptyState({icon:'hourglass',title:'The first scan is still running.',text:'Dependency results arrive in about a minute.',action:{label:'See progress',icon:'git-branch',onClick:()=>{state.tab='repositories';tabs.select('repositories');renderTab('repositories');}}});
   return EmptyState({icon:'tray',title:'No open findings in the last scan.',action:{label:'View repositories',icon:'git-branch',onClick:()=>{state.tab='repositories';tabs.select('repositories');renderTab('repositories');}}});
  }
  const text={unconfirmed:'No unconfirmed findings.',snoozed:'Nothing is snoozed.',dismissed:'Nothing is dismissed.',fixed:'No finding has been fixed yet.'}[f.view];
  return EmptyState({icon:'tray',title:text,action:{label:'Show open findings',icon:'list-checks',onClick:()=>{f.view='open';ov.update(state.overview);renderTab('findings').catch(e=>show(e.message,true));}}});
 }
 function drawFindings({append=false}={}){
  const list=state.findings;
  const listKey=JSON.stringify([state.filters.repo,state.filters.kind,state.filters.severity,state.filters.q,state.filters.view]);
  if(listKey!==state.listKey){state.listKey=listKey;state.known=new Set();}
  if(!list.length){listHost.replaceChildren(emptyFindings());return;}
  const firstDraw=!state.known.size&&!append;
  const focusId=document.activeElement?.closest?.('.sec-finding')?.dataset.id;
  const rows=[];
  const sections=h('div',{class:'sec-sections'});
  const groups=new Map();
  for(const f of list){
   const key=state.filters.group==='file'?(f.file||'No file'):f.severity;
   if(!groups.has(key))groups.set(key,[]);groups.get(key).push(f);
  }
  const keys=state.filters.group==='file'?[...groups.keys()].sort():SEVERITIES.filter(s=>groups.has(s));
  const hintRow=aiHintVisible()?aiHint():null;
  for(const key of keys){
   const items=groups.get(key);
   const id='sec-group-'+key.replace(/[^a-z0-9]/gi,'-');
   const ul=h('ul',{class:'sec-list','aria-labelledby':id});
   for(const f of items){const row=findingRow(f,!firstDraw&&!state.known.has(f.id));rows.push(row);ul.append(row);}
   const title=state.filters.group==='file'?mono(key):SEVERITY_NAME[key];
   sections.append(h('section',{class:'sec-group','data-sev':state.filters.group==='severity'?key:null},h('h3',{class:'sec-group-title',id},title,h('span',{class:'sec-group-count'},String(items.length))),ul));
  }
  const more=state.cursor?Button({label:'Show more',icon:'caret-down',onClick:(e,b)=>busy(b,()=>loadFindings({append:true}),'Loading…')}):null;
  listHost.replaceChildren(...[hintRow,sections,more].filter(Boolean));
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
   Button({label:'Add AI key',icon:'key',variant:'secondary',onClick:()=>{dismiss();state.tab='setup';tabs.select('setup');renderTab('setup').then(()=>openProviderSheet(null));}}),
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
  sheet.head.replaceChildren(SheetTitle(sheet,'Loading finding…'));sheet.foot.replaceChildren();
  sheet.swap(Skeleton({rows:3}));
  let finding;
  try{finding=(await api('/findings/'+id)).finding;}
  catch(error){
   sheet.head.replaceChildren(h('div',{class:'ui-sheet-bar'},h('span'),IconButton({icon:'x',ariaLabel:'Close',onClick:()=>sheet.close()})),SheetTitle(sheet,'This finding did not load.'));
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
  const badges=h('div',{class:'sec-sheet-badges'},Badge({value:f.severity}),f.state!=='open'&&Badge({value:f.state}),f.verdict==='plausible'&&Badge({value:'plausible'}),f.advisory?.kev&&Badge({value:'danger',text:'Known exploited'}));
  const metaLine=h('p',{class:'sec-sheet-meta'},f.repo_name||f.repo_id,' · ',KIND_NAME[f.kind]||f.kind);
  if(where(f))metaLine.append(' · ',mono(where(f)));
  if(f.cwe)metaLine.append(' · ',f.cwe);
  sheet.head.replaceChildren(h('div',{class:'ui-sheet-bar'},badges,nav),SheetTitle(sheet,f.title),metaLine);

  const body=[];
  const section=(title,...content)=>h('section',{class:'sec-sheet-section'},h('h3',{},title),...content);
  if(f.component||f.advisory){
   const c=f.component,a=f.advisory,facts=h('dl',{class:'sec-facts'});
   const fact=(k,v)=>{if(v!=null&&v!=='')facts.append(h('div',{},h('dt',{},k),h('dd',{},v)));};
   if(c){fact('Package',mono(`${c.name} ${c.version}`));fact('Found in',`${c.ecosystem}, ${c.direct?'direct':'indirect'} dependency`);fact('Fixed in',c.fixed_version?mono(c.fixed_version):'No fixed version yet');}
   if(a){fact('Advisory',mono(a.id));fact('Also known as',a.aliases?.length?a.aliases.join(', '):null);fact('Severity score',a.cvss!=null?`CVSS ${a.cvss}`:null);fact('Exploit chance',a.epss!=null?`EPSS ${fmt.percent(a.epss)}`:null);
    if(a.kev)fact('Exploited now','Listed in the CISA catalog of exploited vulnerabilities.');}
   body.push(section('What it is',facts));
  }
  if(f.excerpt?.length)body.push(section('Where',CodeExcerpt({file:where(f),lines:f.excerpt,href:f.git_url})));
  else if(f.git_url)body.push(section('Where',h('a',{class:'sec-link',href:f.git_url,target:'_blank',rel:'noopener noreferrer'},icon('arrow-square-out'),'Open in the git host')));
  if(f.kind==='secret')body.push(h('p',{class:'sec-note'},icon('lock-key'),'The value is hidden here. Rotate the secret first, then dismiss this finding.'));
  if(f.trace?.length){
   const trace=h('div',{class:'sec-trace'});
   if(f.source||f.sink)trace.append(h('p',{class:'sec-flow'},f.source&&h('span',{},'From ',mono(f.source)),f.source&&f.sink&&' to ',f.sink&&mono(f.sink)));
   trace.append(Stepper({steps:f.trace.map(t=>({title:`${t.file}:${t.line}`,note:t.note,mono:true}))}));
   body.push(section('How it gets there',trace));
  }
  if(f.exploit)body.push(section('How it could be abused',h('p',{class:'sec-prose'},f.exploit)));
  if(f.verifier_note||f.verdict==='plausible')body.push(section(f.verdict==='confirmed'?'Why it is confirmed':'Why it is unconfirmed',h('p',{class:'sec-prose'},f.verifier_note||(f.verdict==='plausible'?'The verifier could not confirm this. It stays here and sends no alert.':'')) ));
  const fixHost=h('div',{class:'sec-fix'});
  if(f.fix)fixHost.append(h('p',{class:'sec-prose'},f.fix));
  const patchHost=h('div',{class:'sec-patch'});
  const showPatch=patch=>{
   patchHost.replaceChildren(Diff({text:patch.diff}),h('div',{class:'sec-patch-foot'},patch.note&&h('p',{class:'sec-prose'},patch.note),h('p',{class:'sec-cost'},`Patch cost about ${dollars(patch.cost_cents||0)}. The checkout is unchanged.`),
    Button({label:'Copy patch',icon:'copy',onClick:async()=>{try{await navigator.clipboard.writeText(patch.diff);status.say('Patch copied.','ok');}catch{status.say('Could not copy. Select the patch and copy it.','error');}}})));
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
  if(fixHost.childNodes.length>1||f.fix)body.push(section('Fix',fixHost));
  if(f.events?.length||f.state_reason){
   const items=h('ul',{class:'sec-events'});
   for(const e of [...(f.events||[])].reverse())items.append(h('li',{},h('span',{class:'sec-event-kind'},EVENT_NAME[e.kind]||e.kind),' by ',e.by==='scan'?'a scan':e.by,' · ',ageEl(e.at),e.note&&h('span',{class:'sec-event-note'},e.note)));
   const reason=f.state_reason?h('p',{class:'sec-prose'},`${f.state==='snoozed'?'Snoozed':'Dismissed'}${f.state_by?' by '+f.state_by:''}: ${f.state_reason}`):null;
   body.push(h('section',{class:'sec-sheet-section'},reason,Disclosure({title:'History',meta:String(f.events?.length||0),children:[items]})));
  }
  findingSheet.swap(...body);

  // Footer: triage panel above the actions.
  const status=Status();
  const triage=h('div',{class:'sec-triage'}),triageIn=h('div',{class:'sec-triage-in'});triage.append(triageIn);
  const closeTriage=()=>{triage.dataset.open='false';};
  const openTriage=content=>{triageIn.replaceChildren(content);triage.dataset.open='true';content.querySelector('button,input')?.focus({preventScroll:true});};
  const actions=h('div',{class:'ui-sheet-actions'});
  const copy=Button({label:'Copy as prompt',icon:'copy',onClick:(e,b)=>busy(b,async()=>{
   try{
    const {prompt}=await api(`/findings/${f.id}/agent`,{method:'POST',body:{}});
    try{await navigator.clipboard.writeText(prompt);status.say('Prompt copied. Paste it into your coding agent.','ok');}
    catch{openTriage(h('div',{class:'sec-promptbox'},h('p',{},'Copy the prompt by hand.'),h('textarea',{readonly:true,rows:6,'aria-label':'Prompt','prop':{value:prompt}})));}
   }catch(error){status.say(error.message,'error');}
  })});
  const link=f.git_url?h('a',{class:'button secondary ui-btn',href:f.git_url,target:'_blank',rel:'noopener noreferrer'},icon('arrow-square-out'),h('span',{class:'ui-btn-label'},'Open in git host')):null;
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
   return h('div',{class:'sec-triage-panel'},h('p',{class:'sec-triage-title'},'Why dismiss this?'),chips,note,h('div',{class:'actions'},go,Button({label:'Cancel',variant:'text',onClick:closeTriage})));
  };
  const snoozePanel=()=>{
   const presets=[['tomorrow','Tomorrow',1],['week','1 week',7],['two','2 weeks',14],['month','30 days',30]];
   const date=h('input',{type:'date',min:isoDate(1),'aria-label':'Snooze until'});
   const chips=Chips({label:'Snooze for',options:presets.map(([value,label])=>({value,label})),onChange:value=>{date.value=isoDate(presets.find(p=>p[0]===value)[2]);sync();}});
   date.addEventListener('input',()=>{chips.choose(null);sync();});
   const go=Button({label:'Snooze finding',icon:'clock',variant:'primary',disabled:true,onClick:(e,b)=>busy(b,async()=>{
    try{await api('/findings/'+f.id,{method:'PATCH',body:{state:'snoozed',snoozed_until:date.value}});}catch(error){status.say(error.message,'error');return;}
    await afterChange(`Snoozed until ${longDate(date.value)}.`,undo);
   },'Snoozing…')});
   function sync(){go.disabled=!date.value;}
   return h('div',{class:'sec-triage-panel'},h('p',{class:'sec-triage-title'},'Snooze until'),chips,field('Or pick a date',date),h('div',{class:'actions'},go,Button({label:'Cancel',variant:'text',onClick:closeTriage})));
  };
  if(f.state==='open')put(actions,[copy,link,Button({label:'Snooze',icon:'clock',onClick:()=>openTriage(snoozePanel())}),Button({label:'Dismiss',icon:'eye-slash',onClick:()=>openTriage(dismissPanel())})]);
  else put(actions,[Button({label:'Reopen',icon:'arrow-counter-clockwise',variant:'primary',onClick:(e,b)=>busy(b,async()=>{try{await reopen();}catch(error){status.say(error.message,'error');return;}await afterChange('Finding reopened.',null);},'Reopening…')}),copy,link]);
  sheet.foot.replaceChildren(triage,status,actions);
  if(mode==='dismiss'&&f.state==='open')openTriage(dismissPanel());
  if(mode==='snooze'&&f.state==='open')openTriage(snoozePanel());
 }
 async function refreshCounts(){
  try{state.overview=await api('');ov.update(state.overview);const repos=await api('/repos');state.repos=repos.repos;}catch{/* the next poll fixes it */}
 }

 /* ================= Dependencies tab ================= */
 async function renderDependencies(live){
  const repo=state.depRepo||'';
  const data=await api('/dependencies'+query({repo}));
  if(!live())return null;
  const repoSelect=h('select',{name:'repo','aria-label':'Repository'},h('option',{value:''},'All repositories'),...state.repos.map(r=>h('option',{value:r.id,selected:repo===r.id?'':null},r.name)));
  repoSelect.addEventListener('change',()=>{state.depRepo=repoSelect.value;renderTab('dependencies');});
  const goRepos=()=>{state.tab='repositories';tabs.select('repositories');renderTab('repositories');};
  const advisoryIds=data.advisories.map(a=>a.finding_id);
  const advisories=data.advisories.length?h('ul',{class:'sec-list'},...data.advisories.map(a=>{
   const fix=a.fixed_version?h('span',{},' → ',mono(a.fixed_version)):h('span',{class:'sec-nofix'},' · no fix yet');
   const marks=h('span',{class:'sec-f-marks'});
   if(a.kev)marks.append(Badge({value:'danger',text:'Known exploited'}));
   if(a.epss!=null)marks.append(Badge({value:a.epss>0.1?'warning':'neutral',text:`EPSS ${fmt.percent(a.epss)}`}));
   const button=h('button',{type:'button',class:'sec-finding sec-dep ui-reset','aria-haspopup':'dialog',on:{click:()=>openFinding(a.finding_id,{order:advisoryIds})}},
    Badge({value:a.severity}),
    h('span',{class:'sec-f-main'},h('span',{class:'sec-f-title'},mono(`${a.package} ${a.version}`),fix),h('span',{class:'sec-f-meta'},mono(a.advisory_id),a.aliases?.[0]?` · ${a.aliases[0]}`:'',` · ${a.repo_name||a.repo_id} · ${a.ecosystem} · ${a.direct?'direct':'indirect'}`),marks));
   return Row(button);
  })):EmptyState({icon:'package',title:'No known advisories in the last scan.',action:{label:'View repositories',icon:'git-branch',onClick:goRepos}});
  const updates=data.updates.length?h('ul',{class:'sec-list'},...data.updates.map(u=>{
   const inRange=u.newest_in_range&&u.newest_in_range!==u.current;
   const text=h('span',{class:'sec-f-title'},mono(u.package),' ',mono(u.current),inRange?h('span',{},' → ',mono(u.newest_in_range)):null);
   const meta=h('span',{class:'sec-f-meta'},u.repo_id,' · ',u.direct?'direct':'indirect',u.newest&&u.newest!==u.newest_in_range?h('span',{},' · newest ',mono(u.newest)):null);
   const marks=h('span',{class:'sec-f-marks'});
   if(u.removes?.length)marks.append(Badge({value:'healthy',text:`Removes ${u.removes.length} advisor${u.removes.length===1?'y':'ies'}`}));
   if(u.too_new)marks.append(Badge({value:'warning',text:'Released under 7 days ago'}));
   return Row(h('div',{class:'sec-finding sec-update'},h('span',{class:'sec-update-icon','aria-hidden':'true'},icon('arrow-right')),h('span',{class:'sec-f-main'},text,meta,marks)));
  })):EmptyState({icon:'package',title:'No updates found in the last scan.',action:{label:'View repositories',icon:'git-branch',onClick:goRepos}});
  return h('div',{class:'sec-deps'},h('div',{class:'sec-toolbar'},repoSelect),
   h('section',{class:'sec-group'},h('h3',{class:'sec-group-title'},'Advisories',h('span',{class:'sec-group-count'},String(data.advisories.length))),advisories),
   h('section',{class:'sec-group'},h('h3',{class:'sec-group-title'},'Updates',h('span',{class:'sec-group-count'},String(data.updates.length))),updates));
 }

 /* ================= Repositories tab ================= */
 async function renderRepositories(live){
  const data=await api('/repos');
  if(!live())return null;
  state.repos=data.repos;repoRows=new Map();
  const head=h('div',{class:'sec-subhead'},h('p',{class:'sec-sub'},admin()?'Add a repository to scan it. Tokens are stored encrypted and never shown again.':'You can view repositories. An admin adds or changes them.'),
   admin()?Button({label:'Add repository',icon:'plus',variant:'primary',onClick:()=>openRepoSheet(null)}):null);
  if(!state.repos.length)return h('div',{},EmptyState({icon:'git-branch',title:'No repositories yet.',text:'Add one to see what MonitorBot finds.',action:admin()?{label:'Add repository',icon:'plus',variant:'primary',onClick:()=>openRepoSheet(null)}:undefined}));
  const list=h('ul',{class:'sec-list sec-repos'});
  for(const repo of state.repos){const row=repoRow(repo);repoRows.set(repo.id,row);list.append(row.el);}
  for(const scan of state.overview?.running||[])repoRows.get(scan.repo_id)?.scan(scan);
  return h('div',{},head,list);
 }
 function repoRow(repo){
  const running=()=>(state.overview?.running||[]).find(s=>s.repo_id===repo.id);
  const idBlock=h('div',{class:'sec-repo-id'},h('strong',{},repo.name),h('span',{class:'sec-repo-url'},repo.url),h('span',{class:'sec-repo-line'},mono(repo.default_branch),` · ${repo.schedule} scans`,repo.ai_enabled?' · AI on':' · AI off',repo.last_commit?h('span',{},' · ',mono(repo.last_commit)):null));
  const last=repo.last_scan,counts=repo.counts||{};
  const scanText=!last?'Not scanned yet.':last.state==='failed'?'The last scan failed.':last.state==='partial'?`Last scan ended early: ${END_NAME[last.end_reason]||'partial'}.`:`Scanned ${formatAge(last.ended_at||last.started_at)}.`;
  const counted=SEVERITIES.filter(s=>counts[s]);
  const countLine=h('span',{class:'sec-repo-counts'},...(counted.length?counted.map(s=>h('span',{class:'sec-count','data-sev':s},`${counts[s]} ${SEVERITY_NAME[s].toLowerCase()}`)):[last&&last.ended_at?'No open findings in the last scan':'']));
  const scanBlock=h('div',{class:'sec-repo-scan'},h('span',{},scanText),countLine);
  const cap=repo.budget_month_cents;
  const meter=Meter({label:`Spend this month for ${repo.name}`,value:repo.spend_month_cents,max:cap});
  const spendBlock=h('div',{class:'sec-repo-spend'},h('span',{},repo.ai_enabled?(cap?`${dollars(repo.spend_month_cents)} of ${dollars(cap)}`:dollars(repo.spend_month_cents)):'No AI spend'),repo.ai_enabled&&cap?meter:null,repo.checkout?.present?h('span',{class:'sec-repo-size'},`Checkout ${(repo.checkout.bytes/1048576).toFixed(1)} MB`):null);
  // Progress line while a scan runs.
  const runDone=Counter({value:0}),runTotal=Counter({value:0}),runName=h('span',{});
  const bar=Progress({label:`Scan progress for ${repo.name}`});
  const units=h('span',{class:'sec-units'},' · ',runDone,' of ',runTotal);
  const stop=Button({label:'Stop scan',icon:'stop',onClick:(e,b)=>busy(b,async()=>{const s=running();if(!s)return;try{await api('/scans/'+s.id,{method:'DELETE'});toast({text:`Stopping the scan of ${repo.name}…`});await refreshLight();}catch(error){toast({text:error.message,tone:'error'});}},'Stopping…')});
  const runBlock=h('div',{class:'sec-repo-run',hidden:true},h('p',{class:'sec-scan-text'},runName,units),bar);
  const estimate=h('div',{class:'sec-estimate'}),estimateIn=h('div',{class:'sec-estimate-in'});estimate.append(estimateIn);
  const full=Button({label:'Scan now',icon:'play',variant:'secondary',onClick:()=>startScan(repo,'full',estimateIn,estimate)});
  const advisory=Button({label:'Advisories only',icon:'package',variant:'text',onClick:(e,b)=>busy(b,()=>postScan(repo,'advisory'))});
  const edit=Button({label:'Edit',icon:'pencil-simple',variant:'text',onClick:()=>openRepoSheet(repo)});
  const actionsEl=h('div',{class:'sec-repo-actions'});
  const paint=scan=>{
   runBlock.hidden=!scan;actionsEl.replaceChildren(...(scan?[stop]:admin()?[full,advisory,edit]:[]));
   if(scan){runName.textContent=`${STEP_NAME[scan.state]||scan.label||'Scanning'}`;units.hidden=!(scan.total_units>0);runDone.update(scan.done_units||0);runTotal.update(scan.total_units||0);bar.update({value:scan.done_units,max:scan.total_units});}
  };
  paint(running());
  const row=Row(h('div',{class:'sec-repo'},h('div',{class:'sec-repo-main'},idBlock,scanBlock,spendBlock,actionsEl),runBlock,estimate));
  row.dataset.id=repo.id;
  return {el:row,scan:paint};
 }
 async function postScan(repo,kind){
  try{
   await api(`/repos/${repo.id}/scans`,{method:'POST',body:{kind}});
   toast({text:kind==='advisory'?`Checking advisories for ${repo.name}.`:`Scan started for ${repo.name}.`});
   await refreshLight();schedule();
  }catch(error){toast({text:error.message,tone:'error'});}
 }
 // Shows the estimate range before an AI scan. A scan without AI starts at once.
 async function startScan(repo,kind,host,wrap){
  if(!(repo.ai_enabled&&state.overview?.ai?.configured))return postScan(repo,kind);
  let est;try{est=await api(`/repos/${repo.id}/estimate`);}catch(error){toast({text:error.message,tone:'error'});return;}
  if(!est.ai)return postScan(repo,kind);
  const close=()=>{wrap.dataset.open='false';};
  const go=Button({label:'Start scan',icon:'play',variant:'primary',onClick:(e,b)=>busy(b,async()=>{close();await postScan(repo,kind);},'Starting…')});
  host.replaceChildren(h('div',{class:'sec-estimate-body',role:'group','aria-label':'Scan estimate'},
   h('p',{class:'sec-estimate-text'},`This scan uses about ${fmt.tokens(est.tokens_low)} to ${fmt.tokens(est.tokens_high)} tokens. Estimated cost: ${dollars(est.cents_low)} to ${dollars(est.cents_high)}.`),
   h('p',{class:'sec-cost'},est.within_cap?`The scan cap is ${dollars(est.cap_cents)}.`:`The upper estimate is over the ${dollars(est.cap_cents)} cap. The scan stops at the cap and keeps what it confirmed.`),
   h('div',{class:'actions'},go,Button({label:'Cancel',variant:'text',onClick:close}))));
  wrap.dataset.open='true';go.focus({preventScroll:true});
 }

 /* ----- Repository sheet (add and edit) ----- */
 function openRepoSheet(repo){
  if(!repoSheet)repoSheet=Sheet({className:'sec-form-sheet'});
  const sheet=repoSheet,editing=!!repo,f=repo||{};
  const budgets=state.settings?.budgets||{repo_month_cents:2000};
  const url=h('input',{name:'url',type:'text',required:true,autocomplete:'off',spellcheck:'false',placeholder:'https://github.com/acme/api.git','prop':{value:f.url||''}});
  const name=h('input',{name:'name',type:'text',required:true,autocomplete:'off','prop':{value:f.name||''}});
  let nameTouched=editing;name.addEventListener('input',()=>{nameTouched=true;});
  url.addEventListener('input',()=>{if(!nameTouched)name.value=url.value.replace(/\.git$/,'').split(/[/:]/).filter(Boolean).pop()||'';});
  const auth=h('select',{name:'auth_kind'},...[['token','Access token over HTTPS'],['ssh','Deploy key over SSH'],['local','Folder on this server']].map(([v,t])=>h('option',{value:v,selected:(f.auth_kind||'token')===v?'':null},t)));
  const secretToken=h('input',{name:'secret',type:'password',autocomplete:'off',spellcheck:'false',placeholder:editing&&f.secret_hint?`Unchanged (${f.secret_hint})`:'github_pat_…'});
  const secretKey=h('textarea',{name:'secret_key',rows:'4',autocomplete:'off',spellcheck:'false',class:'sec-mono-field',placeholder:editing&&f.secret_hint?`Unchanged (${f.secret_hint})`:'-----BEGIN OPENSSH PRIVATE KEY-----'});
  const secretToken$=field('Access token',secretToken,'Read-only access is enough. MonitorBot stores it encrypted and never shows it again.');
  const secretKey$=field('Private deploy key',secretKey,'A read-only deploy key. MonitorBot stores it encrypted and never shows it again.');
  const localNote=h('p',{class:'ui-hint'},'Use the absolute path of a folder on the MonitorBot server.');
  const branch=h('input',{name:'default_branch',type:'text',autocomplete:'off','prop':{value:f.default_branch||'main'}});
  const schedule=h('select',{name:'schedule'},...[['daily','Every day'],['weekly','Every week'],['manual','Only when I start one']].map(([v,t])=>h('option',{value:v,selected:(f.schedule||'weekly')===v?'':null},t)));
  const hasAi=!!state.overview?.ai?.configured;
  const aiSwitch=Switch({label:'Scan the code with AI',hint:hasAi?'Uses your AI key and costs money, up to the monthly budget.':'Add an AI key in Setup first.',checked:!!f.ai_enabled&&hasAi,disabled:!hasAi,onChange:v=>{budgetField.hidden=!v;}});
  const budget=h('input',{name:'budget',type:'number',min:'0',step:'1',inputmode:'numeric','prop':{value:String(Math.round((f.budget_month_cents??budgets.repo_month_cents??2000)/100))}});
  const budgetField=field('Monthly AI budget (US dollars)',budget,'Scans stop at this amount and keep what they confirmed.');
  budgetField.hidden=!(f.ai_enabled&&hasAi);
  const notes=h('textarea',{name:'notes',rows:'3',maxlength:'2000',placeholder:'For example: tests live in /spec. Ignore the demo folder.','prop':{value:f.notes||''}});
  const rights=h('input',{type:'checkbox',name:'confirm_rights'});
  const rightsRow=h('label',{class:'check ui-check'},rights,h('span',{},'I have the right to scan this code.'));
  const error=h('p',{class:'ui-error',role:'alert'});
  const syncAuth=()=>{const k=auth.value;secretToken$.hidden=k!=='token';secretKey$.hidden=k!=='ssh';localNote.hidden=k!=='local';};
  auth.addEventListener('change',syncAuth);syncAuth();
  const submit=Button({label:editing?'Save changes':'Add repository',icon:editing?'check':'plus',variant:'primary',type:'submit'});
  const form=h('form',{class:'ui-form',novalidate:true,on:{submit:async event=>{
   event.preventDefault();error.textContent='';
   if(!url.value.trim()){error.textContent='Enter the repository address.';url.focus();return;}
   if(auth.value==='local'&&!url.value.trim().startsWith('/')){error.textContent='A local folder needs an absolute path that starts with /.';url.focus();return;}
   if(!editing&&!rights.checked){error.textContent='Confirm that you have the right to scan this code.';rights.focus();return;}
   const body={name:name.value.trim()||undefined,url:url.value.trim(),auth_kind:auth.value,default_branch:branch.value.trim()||'main',schedule:schedule.value,ai_enabled:aiSwitch.value(),budget_month_cents:Math.round((Number(budget.value)||0)*100),notes:notes.value};
   const secret=auth.value==='token'?secretToken.value:auth.value==='ssh'?secretKey.value:'';
   if(secret)body.secret=secret;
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
   field('Repository address',url,'An HTTPS or SSH git address, or an absolute folder path.'),field('Name',name),field('Access',auth),secretToken$,secretKey$,localNote,
   h('div',{class:'ui-form-row'},field('Branch',branch),field('Scan schedule',schedule)),aiSwitch,budgetField,field('Notes for the scanner (optional)',notes,'The AI reads these notes. Mention test folders and accepted risks.'),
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
  sheet.head.replaceChildren(h('div',{class:'ui-sheet-bar'},h('span'),IconButton({icon:'x',ariaLabel:'Close',onClick:()=>sheet.close()})),SheetTitle(sheet,editing?`Edit ${repo.name}`:'Add repository'));
  sheet.foot.replaceChildren();sheet.swap(form,...extra);sheet.open();
  (editing?name:url).focus({preventScroll:true});
 }
 async function exportRepo(repo,format){
  const doc=await api(`/repos/${repo.id}/export${query({format})}`);
  const blobUrl=URL.createObjectURL(new Blob([JSON.stringify(doc,null,2)],{type:'application/json'}));
  const link=h('a',{href:blobUrl,download:`${repo.id}-${format}.json`});link.click();setTimeout(()=>URL.revokeObjectURL(blobUrl),1000);
 }

 /* ================= Setup tab ================= */
 async function renderSetup(live){
  const [providers,settings,usage]=await Promise.all([
   api('/providers').catch(error=>({error:error.message})),
   api('/settings').catch(error=>({error:error.message})),
   admin()?api('/usage'+query({month:state.usageMonth})).catch(error=>({error:error.message})):Promise.resolve(null)
  ]);
  if(!live())return null;
  state.providers=providers.error?null:providers;state.settings=settings.error?null:settings;
  const blocks=[providersBlock(providers),limitsBlock(settings)];
  if(usage)blocks.push(usageBlock(usage));
  blocks.push(toolsBlock());
  return h('div',{class:'sec-setup'},...blocks);
 }
 const block=(title,...content)=>h('section',{class:'sec-block'},h('h2',{},title),...content);
 function providersBlock(data){
  if(data.error)return block('AI providers',EmptyState({icon:'lock-key',title:'Providers are not available.',text:data.error}));
  const list=data.providers;
  const add=admin()?Button({label:'Add AI key',icon:'plus',variant:list.length?'secondary':'primary',onClick:()=>openProviderSheet(null)}):null;
  if(!list.length)return block('AI providers',EmptyState({icon:'key',title:'No AI provider.',text:'Dependency, secret and pattern checks still run without one.',action:admin()?{label:'Add AI key',icon:'plus',variant:'primary',onClick:()=>openProviderSheet(null)}:undefined}));
  const rows=h('ul',{class:'sec-list'},...list.map(p=>providerRow(p)));
  return block('AI providers',rows,h('div',{class:'actions sec-block-actions'},add));
 }
 function providerRow(p){
  const result=h('div',{class:'sec-test','aria-live':'polite'});
  const q=p.quality||{};
  const quality=q.confirmed?`${q.real} of ${q.confirmed} confirmed findings were real (${fmt.percent(q.share)}).`:'No confirmed findings yet.';
  const test=Button({label:'Test',icon:'plugs-connected',onClick:(e,b)=>busy(b,async()=>{
   result.replaceChildren(h('p',{class:'sec-test-line'},'Testing…'));
   try{
    const r=await api(`/providers/${p.id}/test`,{method:'POST',body:{}});
    result.replaceChildren(r.ok?h('div',{'data-tone':'ok'},h('p',{class:'sec-test-line'},icon('check-circle'),`Works. ${r.model} answered in ${fmt.number(r.latency_ms)} ms.`),h('p',{class:'sec-cost'},r.retention_note||p.retention_note)):h('p',{class:'sec-test-line','data-tone':'error'},icon('warning'),r.error||'The test failed.'));
   }catch(error){result.replaceChildren(h('p',{class:'sec-test-line','data-tone':'error'},icon('warning'),error.message));}
  },'Testing…')});
  return Row(h('div',{class:'sec-provider'},h('div',{class:'sec-provider-main'},
   h('div',{class:'sec-provider-id'},h('strong',{},p.name),h('span',{class:'sec-repo-url'},`Key ${p.key_hint||'saved'}`),h('span',{class:'sec-repo-line'},`Triage: `,mono(p.triage_model),' · Review: ',mono(p.review_model))),
   h('div',{class:'sec-provider-q'},h('span',{},quality),p.retention_note&&h('span',{class:'sec-cost'},p.retention_note)),
   admin()?h('div',{class:'sec-repo-actions'},test,Button({label:'Edit',icon:'pencil-simple',variant:'text',onClick:()=>openProviderSheet(p)})):null),
   q.warning?h('p',{class:'sec-warn'},icon('warning'),q.warning):null,result));
 }
 async function openProviderSheet(provider){
  if(!providerSheet)providerSheet=Sheet({className:'sec-form-sheet'});
  const sheet=providerSheet,editing=!!provider;
  const kinds=state.providers?.kinds||[];
  const kindSelect=h('select',{name:'kind',disabled:editing},...kinds.map(k=>h('option',{value:k.kind,selected:provider?.kind===k.kind?'':null},k.name||k.kind)));
  const key=h('input',{name:'key',type:'password',autocomplete:'off',spellcheck:'false',placeholder:editing?`Unchanged (${provider.key_hint||'saved'})`:'sk-…'});
  const retention=h('p',{class:'ui-hint'});
  const triage=h('select',{name:'triage_model'}),review=h('select',{name:'review_model'});
  const fillModels=(models)=>{
   for(const [select,current] of [[triage,provider?.triage_model],[review,provider?.review_model]]){
    const set=new Set([current,...models].filter(Boolean));select.replaceChildren(...[...set].map(m=>h('option',{value:m,selected:m===current?'':null},m)));
   }
  };
  const modelNote=h('p',{class:'ui-hint'});
  const batch=Switch({label:'Batch mode',hint:'Half price on supported providers. Results arrive within a day.',checked:!!provider?.batch});
  const zdr=Switch({label:'Ask for zero data retention',hint:'Sends a request flag where the provider supports it.',checked:!!provider?.zdr});
  const error=h('p',{class:'ui-error',role:'alert'});
  const showKind=()=>{const k=kinds.find(x=>x.kind===kindSelect.value);retention.textContent=k?.retention_note||provider?.retention_note||'';};
  kindSelect.addEventListener('change',showKind);showKind();
  const submit=Button({label:editing?'Save changes':'Add AI key',icon:editing?'check':'plus',variant:'primary',type:'submit'});
  const form=h('form',{class:'ui-form',novalidate:true,on:{submit:async event=>{
   event.preventDefault();error.textContent='';
   if(!editing&&!key.value.trim()){error.textContent='Enter the API key.';key.focus();return;}
   const body={batch:batch.value(),zdr:zdr.value()};
   if(key.value.trim())body.key=key.value.trim();
   if(editing){body.triage_model=triage.value;body.review_model=review.value;}else body.kind=kindSelect.value;
   try{await busy(submit,async()=>{
    editing?await api('/providers/'+provider.id,{method:'PATCH',body}):await api('/providers',{method:'POST',body});
    await sheet.close();toast({text:editing?'Saved the AI provider.':'AI key added. Test it from the list.'});
    await refreshCounts();await renderTab('setup',{quiet:true});
   },editing?'Saving…':'Adding…');}catch(e){error.textContent=e.message;}
  }}},
   field('Provider',kindSelect),retention,field(editing?'Replace the key (optional)':'API key',key,'MonitorBot stores the key encrypted. It is never shown again.'),
   editing?h('div',{class:'ui-form-row'},field('Triage model',triage,'Cheap model. Maps the code.'),field('Review model',review,'Strong model. Hunts and verifies.')):null,editing?modelNote:null,batch,zdr,error,
   h('div',{class:'actions'},submit,Button({label:'Cancel',variant:'text',onClick:()=>sheet.close()})),
   editing?ConfirmAction({label:'Remove this provider',icon:'trash',message:'Remove the key? Scans with AI stop until you add another.',confirmLabel:'Remove provider',onConfirm:async()=>{await api('/providers/'+provider.id,{method:'DELETE'});await sheet.close();toast({text:'Removed the AI provider.'});await refreshCounts();await renderTab('setup',{quiet:true});}}):null);
  sheet.head.replaceChildren(h('div',{class:'ui-sheet-bar'},h('span'),IconButton({icon:'x',ariaLabel:'Close',onClick:()=>sheet.close()})),SheetTitle(sheet,editing?`Edit ${provider.name}`:'Add AI key'));
  sheet.foot.replaceChildren();sheet.swap(form);sheet.open();
  (editing?triage:kindSelect).focus({preventScroll:true});
  if(editing){
   fillModels([]);modelNote.textContent='Loading models…';
   try{const {models}=await api(`/providers/${provider.id}/models`);fillModels(models||[]);modelNote.textContent='';}
   catch(e){modelNote.textContent='The model list did not load. The current models stay selected.';}
  }
 }
 function limitsBlock(settings){
  if(settings.error)return block('Budgets and alerts',EmptyState({icon:'gear',title:'Settings are not available.',text:settings.error}));
  const status=Status(),mayEdit=admin(),current=structuredClone(settings);
  // PATCH sends the whole section, so a partial write cannot drop the other keys.
  const save=async(section,patch)=>{
   try{
    const body=section?{[section]:{...current[section],...patch}}:patch;
    const next=await api('/settings',{method:'PATCH',body});
    if(next?.budgets)Object.assign(current,next);else if(section)current[section]={...current[section],...patch};else Object.assign(current,patch);
    state.settings=current;status.say('Saved.','ok');
   }catch(error){status.say(error.message,'error',true);throw error;}
  };
  const money=(label,key,hint)=>{
   const input=h('input',{type:'number',min:'0',step:'1',inputmode:'numeric',disabled:!mayEdit,'prop':{value:String(Math.round((settings.budgets[key]||0)/100))}});
   input.addEventListener('change',()=>save('budgets',{[key]:Math.round((Number(input.value)||0)*100)}).catch(()=>{}));
   return field(label,input,hint);
  };
  const toggle=(key,label,hint)=>Switch({label,hint,checked:!!settings.alerts[key],disabled:!mayEdit,onChange:v=>save('alerts',{[key]:v})});
  const digest=h('select',{disabled:!mayEdit,'aria-label':'Digest'},...[['off','No digest'],['daily','Every day'],['weekly','Every week']].map(([v,t])=>h('option',{value:v,selected:(settings.alerts.digest||'off')===v?'':null},t)));
  digest.addEventListener('change',()=>save('alerts',{digest:digest.value}).catch(()=>{}));
  const watch=h('select',{disabled:!mayEdit,'aria-label':'Advisory check interval'},...[...new Set([15,30,60,180,360,settings.watch_minutes])].sort((a,b)=>a-b).map(m=>h('option',{value:String(m),selected:m===settings.watch_minutes?'':null},m<60?`Every ${m} minutes`:`Every ${m/60} hour${m===60?'':'s'}`)));
  watch.addEventListener('change',()=>save(null,{watch_minutes:Number(watch.value)}).catch(()=>{}));
  const full=h('select',{disabled:!mayEdit,'aria-label':'Full scan'},...[['daily','Every day'],['weekly','Every week'],['manual','Only when I start one']].map(([v,t])=>h('option',{value:v,selected:settings.full_scan===v?'':null},t)));
  full.addEventListener('change',()=>save(null,{full_scan:full.value}).catch(()=>{}));
  return block('Budgets and alerts',
   mayEdit?null:h('p',{class:'sec-sub'},'An admin changes these settings.'),
   h('div',{class:'sec-grid'},money('Per scan (US dollars)','scan_cents','A scan stops at this amount.'),money('Per repository, per month','repo_month_cents'),money('Whole workspace, per month','workspace_month_cents')),
   h('h3',{class:'sec-subtitle'},'Alerts'),
   toggle('critical_push','Push for critical findings and exploited advisories','Sent as soon as a scan confirms them.'),
   toggle('secret_push','Push for secrets in the default branch'),
   toggle('page_oncall','Page the on-call person for critical findings','Off by default.'),
   toggle('scan_failed_inbox','Inbox item when a scan fails or stops at a budget'),
   h('div',{class:'sec-grid'},field('Digest of medium and low findings',digest),field('Advisory check',watch,'Looks up every stored package against known advisories.'),field('Full scan',full)),
   status);
 }
 function usageBlock(usage){
  const month=usage.month;
  const shift=delta=>{const [y,m]=month.split('-').map(Number),d=new Date(Date.UTC(y,m-1+delta,1));state.usageMonth=d.toISOString().slice(0,7);renderTab('setup',{quiet:true});};
  const thisMonth=new Date().toISOString().slice(0,7);
  if(usage.error)return block('AI usage',EmptyState({icon:'coins',title:'Usage is not available.',text:usage.error}));
  const meter=Meter({label:'Spend against the monthly cap',value:usage.total_cents,max:usage.cap_cents});
  const bars=(rows,labelOf,valueOf,fmtValue)=>{
   const max=Math.max(1,...rows.map(valueOf));
   return h('ul',{class:'sec-bars'},...rows.map(r=>h('li',{},h('span',{class:'sec-bar-label'},labelOf(r)),h('span',{class:'sec-bar-track'},h('span',{class:'sec-bar-fill',style:`--p:${valueOf(r)/max}`})),h('span',{class:'sec-bar-value'},fmtValue(r)))));
  };
  const nothing=!usage.by_repo?.length&&!usage.by_step?.length;
  return block('AI usage',
   h('div',{class:'sec-usage-head'},h('div',{class:'sec-month'},IconButton({icon:'caret-up',ariaLabel:'Previous month',className:'sec-rot-left',onClick:()=>shift(-1)}),h('strong',{},new Date(month+'-15').toLocaleDateString([],{month:'long',year:'numeric'})),IconButton({icon:'caret-down',ariaLabel:'Next month',className:'sec-rot-right',disabled:month>=thisMonth,onClick:()=>shift(1)})),
    h('p',{class:'sec-usage-total'},h('strong',{},dollars(usage.total_cents)),usage.cap_cents?` of ${dollars(usage.cap_cents)}`:''),meter),
   nothing?EmptyState({icon:'coins',title:'No AI spend this month.',text:'Spend appears here after a scan that uses AI.'}):h('div',{class:'sec-grid sec-usage-cols'},
    h('div',{},h('h3',{class:'sec-subtitle'},'By repository'),bars(usage.by_repo||[],r=>r.name,r=>r.cents,r=>dollars(r.cents))),
    h('div',{},h('h3',{class:'sec-subtitle'},'By step'),bars(usage.by_step||[],r=>STEP_NAME[r.step]||r.step,r=>r.cents,r=>`${dollars(r.cents)} · ${fmt.tokens(r.tokens_in+r.tokens_out)} tokens`)),
    usage.by_model?.length?h('div',{},h('h3',{class:'sec-subtitle'},'By model'),bars(usage.by_model,r=>r.model,r=>r.cents,r=>dollars(r.cents))):null),
   usage.estimate_note?h('p',{class:'sec-cost'},usage.estimate_note):null);
 }
 function toolsBlock(){
  const t=state.overview?.tools||{};
  const rows=[['git','git','Fetches the code.'],['gitleaks','gitleaks','Finds secrets.'],['opengrep','opengrep','Matches code patterns.']];
  return block('Tools',h('ul',{class:'sec-tools'},...rows.map(([id,name,what])=>h('li',{},h('span',{class:'sec-tool-name'},mono(name),h('span',{class:'sec-cost'},what)),t[id]?Badge({value:'healthy',text:'Installed'}):Badge({value:'warning',text:'Not installed, step skipped'})))));
 }

 return {probe,load,stop:stopPoll};
}
