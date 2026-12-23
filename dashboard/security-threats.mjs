// Threats: what AI made easier for attackers, which of it is open here, and what to do first.
// The texts and the state come from GET /v1/security/threats (security/guide.js on the server).
import {h,icon,Button,busy,ConfirmAction,SplitButton,MenuButton,Lanes,Tabs,Chips,Badge,EmptyState,Skeleton,Status,Row,Disclosure,Sheet,toast,field,focusSoft} from './ui.mjs';
import {ageEl,plural,section,sheetHead,failed,slot,copyBox,choose,outLink,refocus,longDate,SEVERITY_NAME} from './security-view.mjs';

const LANE={everyone:'Everyone',only_you:'Only you',off:'Off'};
const FILTERS={all:['All',t=>t.state!=='hidden'],open:['Open',t=>t.state==='open'],ask:['To answer',t=>t.state==='ask'],hidden:['Not for you',t=>t.state==='hidden']};
const minutes=n=>`${n}\u00a0min`;
const day=ms=>{const d=new Date(ms);return new Date(d-d.getTimezoneOffset()*6e4).toISOString().slice(0,10);};
const encode=encodeURIComponent;

export function createView(ctx){
 const {api,state,admin}=ctx;
 let data=null,filter='all',current=null,root=null,sheet=null,formSheet=null,wait=null;
 const first=slot('div'),reach=h('div',{}),list=slot('div'),about=slot('div'),live=h('p',{class:'ui-sr',role:'status'});let lanes=null;
 // The address holds the filter and the open threat, so a colleague can open the same place.
 const link=()=>{const url=new URL(location.href);url.searchParams.delete('threat');url.searchParams.delete('threats');if(state.tab==='threats'){url.searchParams.set('threats',filter);if(current)url.searchParams.set('threat',current);}history.replaceState(null,'',url);};
 const load=async()=>{data=await api('/threats');return data;};
 async function render(alive){
  await load();if(!alive())return null;
  root=h('div',{class:'sec-threats'},live,first,reach,list,about);lanes=null;reach.replaceChildren();draw();link();
  return root;
 }
 function draw(){
  if(!data)return;
  first.draw([data.first,data.alarm,data.clear,data.holes,admin()],firstPart);
  drawReach();
  list.draw([data.threats,filter,data.groups],listPart);
  about.draw([data.questions,data.reviewed,admin()],aboutPart);
 }
 const after=async()=>{await load();if(root?.isConnected)draw();await ctx.refreshCounts();ctx.wake();};
 const say=error=>toast({text:error.message,tone:'error'});
 const form=()=>{formSheet||=Sheet({className:'sec-form-sheet'});formSheet.foot.replaceChildren();return formSheet;};

 /* ================= Do first ================= */
 function firstPart(){
  const alarm=data.alarm&&h('div',{class:'sec-warn sec-alarm'},icon('shield-warning'),h('p',{},h('strong',{},data.alarm.title),data.alarm.place&&!data.alarm.title.includes(data.alarm.place)?` · ${data.alarm.place}`:'','. Look at this before anything else.'),
   Button({label:data.alarm.response_id?'Open the response':'Open the finding',variant:'primary',onClick:()=>data.alarm.response_id?ctx.goTab('responses',{open:data.alarm.response_id}):ctx.openFinding(data.alarm.finding)}));
  const calm=data.holes?null:data.clear===null?h('p',{class:'sec-calm sec-plain'},'cState has not checked anything yet.'):data.clear?h('p',{class:'sec-calm'},icon('check-circle'),'No open holes in the last check.'):
   h('p',{class:'sec-calm sec-plain'},'Other findings are still open. ',Button({label:'View findings',variant:'text',onClick:()=>ctx.goTab('findings')}));
  return h('section',{class:'sec-group'},h('h2',{class:'sec-part-title'},'Do first'),alarm,alarm?null:calm,data.first.length?h('ol',{class:'sec-first-list'},...data.first.map((row,index)=>firstRow(row,index,!alarm&&index===0))):null);
 }
 function firstRow(row,index,main){
  const buttons=row.kind==='question'?answerButtons(row.question):[doButton(row,main)].filter(Boolean);
  const title=row.threat?h('button',{type:'button',class:'sec-first-title ui-reset','data-key':'first:'+row.id,'aria-haspopup':'dialog',on:{click:()=>open(row.threat)}},row.title):h('p',{class:'sec-first-title'},row.title);
  return h('li',{class:'sec-first-row'},h('span',{class:'ui-step-marker','aria-hidden':'true'},String(index+1)),
   h('div',{class:'sec-f-main'},title,row.line?h('p',{class:'sec-f-meta'},row.severity?h('span',{class:'sec-sev-word','data-sev':row.severity},icon('warning'),SEVERITY_NAME[row.severity]):null,row.line):null),
   h('span',{class:'sec-first-time'},row.minutes?minutes(row.minutes):''),h('div',{class:'sec-item-act actions'},...buttons));
 }
 const answerButtons=id=>admin()?[['yes','Yes'],['no','No'],['unsure','Not sure']].map(([value,label])=>Button({label,onClick:(e,b)=>busy(b,()=>answer(id,value))})):[h('p',{class:'ui-hint'},'An admin answers this.')];
 async function answer(id,value){try{data=await api('/threats',{method:'PATCH',body:{answers:{[id]:value}}});draw();live.textContent='Saved your answer.';}catch(error){say(error);}}
 // The button of a row or a step. Without an action it opens the threat, which shows how.
 function doButton(row,main){
  const variant=main?'primary':'secondary',action=row.action;
  if(action&&(admin()||['open','finding','fix'].includes(action.kind)))return Button({label:action.label,variant,onClick:(e,b)=>run(action,{...row,button:b})});
  return row.threat?Button({label:'Show how',variant,onClick:()=>open(row.threat)}):null;
 }
 async function run(action,{asset=null,finding=null,threat=null,response_id=null,button=null}={}){
  const work={
   open:()=>ctx.goTab(action.tab,action.tab==='responses'&&response_id?{open:response_id}:action.part?{part:action.part}:{}),
   finding:()=>ctx.openFinding(finding),fix:()=>finding?ctx.openFinding(finding):ctx.goFindings(),
   reach:()=>{const row=rowOf(asset);if(row)return who(row);if(asset?.type==='server')return ctx.goTab('servers',{open:asset.id});return toLanes();},
   test:()=>ctx.goTab('tests',{start:{checks:action.checks}}),decoy:()=>addDecoy(),device:()=>editDevice(),monitor:()=>backupJob(),
   shield:async()=>{const {connections}=await api('/connections'),cloud=connections.find(c=>c.kind==='cloudflare');if(!cloud){toast({text:'This needs a Cloudflare connection.',action:{label:'Add a connection',onClick:()=>ctx.goTab('setup',{part:'connections'})}});return;}
    await ctx.start({title:action.shield==='under_attack'?'Bot checks for an hour':action.label,steps:[{action:'shield',phase:'contain',shield:action.shield,connection:cloud.id,minutes:action.minutes}]});}
  }[action.kind];
  try{await (button?busy(button,async()=>work?.()):work?.());}catch(error){say(error);}
 }
 // The thing in the lanes that a finding is about. A server has one row for each port.
 function rowOf(asset){
  if(!asset)return null;const rows=[...data.reach.everyone,...data.reach.unknown,...data.reach.only_you];
  return asset.type==='host'?rows.find(row=>row.type==='host'&&row.id===asset.id):rows.find(row=>row.type==='port'&&row.server_id===asset.id&&row.warn)||null;
 }
 async function toLanes(){await sheet?.close();reach.scrollIntoView({block:'start',behavior:'smooth'});}

 /* ================= Who can reach it ================= */
 function drawReach(){
  const r=data.reach,empty=!Object.values(r.counts).some(Boolean);
  if(!lanes){
   lanes=Lanes({label:'Who can reach it',value:'everyone'});const head=slot('div','sec-part-head'),pause=slot('div'),unknown=slot('div');
   reach.replaceChildren(h('section',{class:'sec-group'},head,pause,lanes,unknown));Object.assign(lanes,{head,pause,unknown});
  }
  lanes.head.draw([data.break,admin(),r.counts.everyone],()=>[h('h2',{class:'sec-part-title'},'Who can reach it'),admin()&&!data.break&&r.counts.everyone?Button({label:'Close for a break',icon:'lock-key',onClick:startBreak}):null]);
  lanes.pause.draw([data.break,admin()],()=>data.break?breakBand(data.break):null);
  const moved=lanes.draw(Object.entries(LANE).map(([id,title])=>({id,title,total:r.counts[id],rows:r[id].map(row=>laneRow(row,id)),empty:empty&&id==='everyone'?null:{everyone:'Nothing that cState knows about.',only_you:'Nothing yet.',off:'Nothing yet.'}[id],
   foot:id==='off'&&admin()?Button({label:'Add a device',icon:'plus',variant:'text',onClick:()=>editDevice()}):id==='everyone'&&empty&&admin()?Button({label:'Add a domain',icon:'plus',variant:'text',onClick:()=>ctx.goTab('surface',{part:'domains'})}):null})));
  if(moved.length)live.textContent=moved.map(({key,lane})=>`${key.slice(key.indexOf(':')+1)} moved to ${LANE[lane]}.`).join(' ');
  lanes.unknown.draw([r.unknown,r.counts.unknown,admin()],()=>r.counts.unknown?h('div',{class:'sec-unknown'},h('h3',{class:'ui-lane-title'},h('span',{},'cState cannot tell'),h('span',{class:'ui-lane-count'},String(r.counts.unknown))),h('ul',{class:'ui-lane-list'},...r.unknown.slice(0,12).map(row=>laneRow(row,'unknown'))),r.counts.unknown>12?h('p',{class:'ui-hint'},`${r.counts.unknown-12} more are not shown.`):null):null);
 }
 const details=row=>row.type==='host'?()=>ctx.openHost(row.id):row.type==='port'?()=>ctx.goTab('servers',{open:row.server_id}):row.type==='device'&&admin()?()=>editDevice(row):null;
 function laneRow(row,lane){
  const show=details(row),items=[],key=`${row.type}:${row.name}`;
  if(admin()&&['host','port'].includes(row.type)&&!row.gate&&row.note!=='Points to a name that is gone')items.push({label:'Choose who gets in',icon:'lock-key',onClick:()=>who(row).catch(say)});
  if(admin()&&row.gate)items.push({label:'End the gate',hint:'Everyone can open the page again.',icon:'x-circle',tone:'danger',onClick:()=>endGate(row)});
  if(admin()&&row.type==='host'&&row.stale)items.push({label:'Yes, still needed',hint:'cState asks again after 90 days.',icon:'check',onClick:()=>host(row,{needed:true},`${row.name} stays online.`)});
  if(admin()&&row.type==='host'&&lane==='everyone'&&!row.gate)items.push(row.public?{label:'It is not meant to be public',icon:'eye-slash',onClick:()=>host(row,{public:false},'Saved.')}:{label:'It is meant to be public',icon:'globe',onClick:()=>host(row,{public:true},'Saved.')});
  if(row.type==='device'&&admin())items.push({label:'Change',icon:'pencil-simple',onClick:()=>editDevice(row)},{label:'Remove',icon:'trash',tone:'danger',onClick:()=>removeDevice(row)});
  if(show&&row.type!=='device')items.push({label:'Open details',icon:'caret-right',onClick:show});
  return h('li',{class:'ui-lane-row','data-key':key},row.warn?h('span',{class:'sec-lane-warn','data-sev':row.warn,title:SEVERITY_NAME[row.warn]},icon('warning'),h('span',{class:'ui-sr'},`${SEVERITY_NAME[row.warn]}: `)):h('span',{}),
   h('div',{class:'ui-lane-main'},show?h('button',{type:'button',class:'ui-lane-name ui-reset',on:{click:show}},row.name):h('span',{class:'ui-lane-name'},row.name),h('span',{class:'ui-lane-note'},row.stale?'Online for 90 days. Still needed?':row.note,row.type==='gone'?[' since ',longDate(row.checked_at)]:null)),
   items.length?MenuButton({items,ariaLabel:`Actions for ${row.name}`}):h('span',{}));
 }
 async function host(row,body,text){try{await api('/hosts/'+encode(row.id),{method:'PATCH',body});toast({text});await after();}catch(error){say(error);}}
 async function endGate(row){try{await api(`/responses/${row.gate.response_id}/undo`,{method:'POST',body:{}});toast({text:`The gate of ${row.name} ends. cState tests it in a few seconds.`});again();}catch(error){say(error);}}
 // A gate counts only after the test from outside, so the lanes look again a little later.
 function again(){after().catch(()=>{});clearTimeout(wait);let left=3;const next=()=>{wait=setTimeout(async()=>{if(root?.isConnected)await after().catch(()=>{});if(--left)next();},6000);};next();}

 /* ================= Who needs this online? ================= */
 async function who(row){
  await sheet?.close();const f=form(),name=row.name;sheetHead(f,`Who needs ${name} online?`);f.swap(Skeleton({rows:3}));f.open();
  let gate=null,server=null;
  try{if(row.type==='host')gate=await api(`/hosts/${encode(row.id)}/gate`);else server=(await api('/servers/'+encode(row.server_id))).server;}catch(error){f.swap(failed('This did not load.',error,()=>who(row)));return;}
  const body=slot('div'),status=Status();let pick=gate?.can||gate?.up?'us':'nobody',until='open';
  const options=[['nobody','Nobody','Turn it off. cState shows the steps and checks again.'],['us','Only us',row.type==='host'?'Only your addresses can open it.':'Only this server, or your own network, can reach it.'],['everyone','Everyone','It is meant to be public.']];
  const radios=h('fieldset',{class:'sec-choices'},h('legend',{class:'ui-sr'},`Who needs ${name} online?`),...options.map(([value,title,text])=>h('label',{class:'sec-choice'},h('input',{type:'radio',name:'who',value,checked:value===pick,on:{change:()=>{pick=value;show();}}}),h('span',{},h('strong',{},title),h('span',{class:'ui-hint'},text)))));
  const check=()=>Button({label:'Check again',icon:'arrows-clockwise',variant:'primary',onClick:(e,b)=>busy(b,async()=>{try{
   if(row.type==='host'){const {host:now}=await api(`/hosts/${encode(row.id)}/check`,{method:'POST',body:{}});status.say(!now||now.state==='gone'?`${name} is gone from DNS.`:now.state==='live'?`${name} still answers everyone.`:`${name} does not answer any more.`,now?.state==='live'?'error':'ok');}
   else{const {open:ports}=await api(`/servers/${encode(row.server_id)}/check`,{method:'POST',body:{}}),still=ports.includes(row.port);status.say(still?`Port ${row.port} still answers from outside.`:`Port ${row.port} does not answer any more. The finding closes with the next report of the server.`,still?'error':'ok');}
   await after();}catch(error){status.say(error.message,'error');}},'Checking…')});
  const steps=(...rows)=>h('ol',{class:'sec-guide'},...rows.filter(Boolean).map(text=>h('li',{},typeof text==='string'?h('p',{},text):text)));
  const command=(label,value)=>copyBox(label,value);
  const process=server?.listeners?.find(entry=>entry.port===row.port)?.process;
  const parts={
   nobody:()=>row.type==='host'?[h('p',{class:'sec-prose'},'cState cannot turn it off for you. Do this where the site runs.'),steps('Save what you still need from it.','Stop the program or delete the site.',`Remove the DNS name ${name}. A name that stays can be taken over by others.`),h('div',{class:'actions'},check())]:
    [h('p',{class:'sec-prose'},`Do this on ${server.name}. Everything that uses port ${row.port} stops.`),steps(h('div',{},h('p',{},'Find the program behind the port.'),command('Command',`sudo ss -ltnp 'sport = :${row.port}'`)),process?h('div',{},h('p',{},'Stop it, and keep it off after a restart. The name of the service can differ.'),command('Command',`sudo systemctl disable --now ${process}`)):'Stop the program, and keep it off after a restart.'),h('div',{class:'actions'},check())],
   us:()=>row.type==='host'?usHost():[h('p',{class:'sec-prose'},`Do this on ${server.name}. Access from new places stops until you add them.`),steps(row.port===22?'Allow port 22 in the firewall only from your addresses. Keep one open session while you test a second one.':'Let the program listen on 127.0.0.1 only. Look for “bind” or “listen” in its settings.',row.port===22?null:'In Docker, write the port as 127.0.0.1:'+row.port+':'+row.port+'. Docker opens other ports past the firewall.','Reach it from outside through a VPN or an SSH tunnel.'),h('div',{class:'actions'},check())],
   everyone:()=>row.type==='host'?[h('p',{class:'sec-prose'},'cState stops to warn about the open sign-in page. It still checks this site for other holes.'),h('div',{class:'actions'},Button({label:'Mark as public',icon:'globe',variant:'primary',onClick:(e,b)=>busy(b,async()=>{try{await api('/hosts/'+encode(row.id),{method:'PATCH',body:{public:true}});await f.close();toast({text:`${name} is meant to be public.`});await after();}catch(error){status.say(error.message,'error');}})}))]:
    [h('p',{class:'sec-prose'},`cState stops to warn about port ${row.port} on ${server.name}.`),h('div',{class:'actions'},Button({label:'Mark as public',icon:'globe',variant:'primary',onClick:(e,b)=>busy(b,async()=>{try{const known=server.expected?.listeners||[];await api('/servers/'+encode(row.server_id),{method:'PATCH',body:{expected:{listeners:[...new Set([...known,String(row.port)])]}}});await f.close();toast({text:`Port ${row.port} is meant to be open.`});await after();}catch(error){status.say(error.message,'error');}})}))],
  };
  function usHost(){
   if(gate.up)return [h('p',{class:'sec-prose'},'The gate is on. Only your addresses can open this page.'),h('div',{class:'actions'},Button({label:'End the gate',icon:'x-circle',variant:'danger',onClick:async()=>{await f.close();await endGate({...row,gate:gate.up});}}))];
   if(!gate.can)return [h('p',{class:'sec-warn'},icon('info'),h('span',{},gate.why)),steps('Allow your own addresses in the firewall or the web server, and refuse all others.','Or put it behind a VPN, or behind a sign-in with passkeys in front of the page.'),h('div',{class:'actions'},/connection/.test(gate.why)?Button({label:'Open connections',icon:'plugs-connected',onClick:()=>ctx.goTab('setup',{part:'connections'})}):null,check())];
   return [section('These addresses stay in',h('ul',{class:'sec-lines-list'},...gate.allow_ips.map(ip=>h('li',{},h('span',{class:'sec-mono',translate:'no'},ip)))),h('p',{class:'sec-prose sec-none'},'Is the address that you use now in this list? If not, the site closes for you too. You can end this here at any time.'),
     gate.self&&!gate.self_allowed?h('p',{class:'sec-prose'},`cState checks this site from ${gate.self}. That address is not in the list, so its monitors will report the site as down.`):null),
    h('div',{class:'ui-field'},h('span',{class:'ui-field-label'},'Until'),Chips({label:'Until',value:until,options:[{value:'open',label:'I end it'},{value:'60',label:'1 hour'},{value:'1440',label:'1 day'}],onChange:value=>{until=value;}})),
    h('div',{class:'actions'},Button({label:'Let only us in',icon:'lock-key',variant:'primary',onClick:(e,b)=>busy(b,async()=>{try{
     await api('/responses',{method:'POST',body:{title:`Only us: ${name}`,host:row.id,steps:[{action:'shield',phase:'contain',shield:'ip_gate',connection:gate.connection_id,minutes:until==='open'?null:Number(until)}]}});
     await f.close();toast({text:`The gate of ${name} goes up. cState tests it in a few seconds.`});again();}catch(error){status.say(error.message,'error');}},'Closing…')}))];
  }
  const show=()=>{status.say('');body.draw(pick,()=>h('div',{class:'sec-stack-lg'},...parts[pick]()));};
  show();f.swap(radios,h('div',{class:'sec-who'},body),status);
  focusSoft(radios.querySelector('input:checked'));
 }

 /* ================= The list of threats ================= */
 function listPart(){
  const rows=data.threats,shown=rows.filter(FILTERS[filter][1]);
  const tabs=Tabs({mode:'radio',label:'Show threats',value:filter,items:Object.entries(FILTERS).map(([id,[label,test]])=>({id,label,count:rows.filter(test).length})),onChange:id=>{filter=id;link();draw();}});
  tabs.querySelectorAll('[role=radio]').forEach(button=>{button.dataset.key='filter:'+button.dataset.id;});
  const groups=data.groups.map(group=>[group,shown.filter(t=>t.group===group.id)]).filter(([,list])=>list.length);
  const nothing={open:['check-circle','No threat is open.','cState shows one here when a check finds a hole.'],ask:['check-circle','You answered every question.','You can change the answers at the end of this page.'],hidden:['eye-slash','Nothing is hidden.','A threat comes here when your answers say it does not concern you.'],all:['list-checks','No threats to show.','']}[filter];
  return h('section',{class:'sec-group'},h('div',{class:'sec-part-head'},h('h2',{class:'sec-part-title'},'Threats'),h('div',{class:'sec-toolbar'},tabs)),
   groups.length?groups.map(([group,list])=>h('div',{class:'sec-threat-group'},h('h3',{class:'sec-threat-heading'},group.title),h('ul',{class:'sec-list'},...list.map(threatRow)))):EmptyState({icon:nothing[0],title:nothing[1],text:nothing[2]}));
 }
 function lineOf(t){
  const out=[t.line];
  if(t.state==='accepted'&&t.until)out.push(` until ${longDate(t.until)}`);
  if(t.state==='done'&&t.said_at)out.push(`, ${longDate(t.said_at)}`);
  if(['clear','yours'].includes(t.state)&&t.checked_at)out.push(t.state==='clear'?', checked ':' · checked ',ageEl(t.checked_at));
  if(t.missed)out.push(` · ${t.missed} not reached`);
  return out;
 }
 function threatRow(t){
  return Row(h('button',{type:'button',class:'sec-threat ui-reset','data-key':t.id,'data-state':t.state,'aria-haspopup':'dialog',on:{click:()=>open(t.id)}},icon(t.icon),h('span',{class:'sec-f-main'},h('span',{class:'sec-f-title'},t.title),
   h('span',{class:'sec-f-meta'},t.state==='open'&&t.worst?h('span',{class:'sec-sev-word','data-sev':t.worst},icon('warning'),SEVERITY_NAME[t.worst]):null,lineOf(t))),icon('caret-right')));
 }
 function aboutPart(){
  const locked=!admin();
  return h('div',{class:'sec-about'},Disclosure({title:'What cState knows about you',children:[h('p',{class:'ui-hint'},'cState asks only what it cannot see. The answers stay on this MonitorBot.'),h('ul',{class:'sec-lines-list sec-answers'},...data.questions.map(q=>{
   const chips=Chips({label:q.text,value:q.answer,options:[{value:'yes',label:'Yes'},{value:'no',label:'No'},{value:'unsure',label:'Not sure'}],onChange:value=>answer(q.id,value)});chips.querySelectorAll('button').forEach(b=>{b.dataset.key=`${q.id}:${b.dataset.value}`;b.disabled=locked;});
   return h('li',{},h('span',{class:'sec-line-main'},q.text),chips);}))]}),h('p',{class:'sec-cost'},`The advice was last reviewed on ${new Date(data.reviewed+'T12:00').toLocaleDateString([],{year:'numeric',month:'long',day:'numeric'})}.`));
 }

 /* ================= One threat, in the sheet ================= */
 async function open(id){
  sheet||=Sheet({className:'sec-threat-sheet',onClose:()=>{const last=current;current=null;link();refocus(last);}});
  current=id;link();sheetHead(sheet,data?.threats.find(t=>t.id===id)?.title||'Threat');sheet.foot.replaceChildren();sheet.swap(Skeleton({rows:4}));sheet.open();
  try{const {threat}=await api('/threats/'+encode(id));if(current===id)paint(threat);}catch(error){if(current===id)sheet.swap(failed('This threat did not load.',error,()=>open(id)));}
 }
 function paint(t){
  const status=Status(),scroll=sheet.body.scrollTop;sheetHead(sheet,t.title,{meta:h('p',{class:'sec-sheet-meta'},t.state==='open'&&t.worst?h('span',{class:'sec-sev-word','data-sev':t.worst},icon('warning'),SEVERITY_NAME[t.worst]):null,lineOf(t))});
  const change=async body=>{const {threat}=await api('/threats/'+encode(t.id),{method:'PATCH',body});paint(threat);await after();return threat;};
  const ids=t.findings.map(f=>f.id),here=h('ul',{class:'sec-list'},...t.findings.map(f=>ctx.findingRow(f,false,ids)));here.querySelectorAll('.sec-finding').forEach(b=>{b.tabIndex=0;});
  const work=t.steps.filter(s=>!s.after),later=t.steps.filter(s=>s.after);let main=false;
  const row=(s,index)=>{const primary=!main&&['open','todo'].includes(s.state)&&!!s.action;if(primary)main=true;return stepRow(t,s,index,{change,status,primary});};
  const stepsOf=(list,from)=>h('ol',{class:'sec-steps'},...list.map((s,index)=>row(s,index+from)));
  const question=t.question&&data?.questions.find(q=>q.id===t.question);
  const decoys=t.id==='agent-attack'&&data?.decoys.length?section('Your decoys',h('ul',{class:'sec-lines-list'},...data.decoys.map(decoyRow))):null;
  sheet.swap(question?h('div',{class:'sec-ask'},h('h3',{},question.text),h('div',{class:'actions'},...answerButtonsIn(question.id,t.id))):null,
   t.accepted?h('div',{class:'sec-ask'},h('h3',{},`${t.accepted.name} accepted this risk until ${longDate(t.accepted.until)}`),h('p',{class:'sec-prose'},t.accepted.reason),h('p',{class:'ui-hint'},'A new finding opens the threat again.')):null,
   t.findings.length?section('Here',here,t.more?h('p',{class:'sec-cost'},`${t.more} more are in Findings.`):null):null,
   section('Do this',stepsOf(work,1)),later.length?section('If it happened',stepsOf(later,work.length+1)):null,decoys,
   t.avoid?section('Do not',h('p',{class:'sec-prose'},t.avoid)):null,
   section('Why now',h('p',{class:'sec-prose'},t.happens),h('p',{class:'sec-cost'},t.proof),h('ul',{class:'sec-sources'},...t.sources.map(([name,url])=>h('li',{},outLink(url,name))))));
  sheet.body.scrollTop=scroll;
  const foot=admin()?[t.steps.some(s=>s.auto)?Button({label:'Check again',icon:'arrows-clockwise',onClick:(e,b)=>busy(b,async()=>{try{const {started}=await api(`/threats/${encode(t.id)}/check`,{method:'POST',body:{}});status.say(`Checking ${started.slice(0,3).join(', ')}${started.length>3?` and ${started.length-3} more`:''}. This can take a few minutes.`);again();}catch(error){status.say(error.message,'error');}},'Starting…')}):null,
   t.accepted?Button({label:'End the accepted risk',variant:'text',onClick:(e,b)=>busy(b,()=>change({accept:null})).catch(error=>status.say(error.message,'error'))}):t.open?Button({label:'Accept this risk…',variant:'text',onClick:()=>accept(t,change)}):null,
   t.hidden?Button({label:'Show this threat',icon:'eye-slash',variant:'text',onClick:(e,b)=>busy(b,()=>change({hidden:false})).catch(error=>status.say(error.message,'error'))}):!t.open&&t.state!=='hidden'?Button({label:'Hide this threat',icon:'eye-slash',variant:'text',onClick:(e,b)=>busy(b,async()=>{await change({hidden:true});await sheet.close();toast({text:`Hid “${t.title}”.`,action:{label:'Undo',onClick:async()=>{await api('/threats/'+encode(t.id),{method:'PATCH',body:{hidden:false}});await after();}}});}).catch(error=>status.say(error.message,'error'))}):null].filter(Boolean):[];
  sheet.foot.replaceChildren(status,...(foot.length?[h('div',{class:'ui-sheet-actions'},...foot)]:[]));
 }
 const answerButtonsIn=(id,threat)=>admin()?[['yes','Yes'],['no','No'],['unsure','Not sure']].map(([value,label])=>Button({label,onClick:(e,b)=>busy(b,async()=>{await answer(id,value);if(current===threat)await open(threat);})})):[h('p',{class:'ui-hint'},'An admin answers this.')];
 function stepRow(t,s,index,{change,status,primary}){
  const done=s.state==='done'||s.state==='clear',set=value=>change({steps:{[s.id]:value}}).catch(error=>status.say(error.message,'error'));
  // One sentence about where the step stands. cState sets the tick of a step that it can check.
  const add={surface:['Add a domain','surface',{part:'domains'}],server:['Add a server','servers',{add:true}],repo:['Add a repository','repositories'],supplier:['Add a supplier','surface',{part:'suppliers'}]}[s.add];
  const line=s.after?null:s.state==='open'?h('span',{class:'sec-step-open'},icon('warning'),`${s.open} open. cState sets the tick when it is closed`):s.state==='working'?'cState is on it':s.state==='clear'?h('span',{},'Nothing open, checked ',ageEl(s.checked_at),s.missed?.length?`. Not reached: ${s.missed.slice(0,3).join(', ')}${s.missed.length>3?` and ${s.missed.length-3} more`:''}`:''):
   s.state==='unchecked'?h('span',{},'Not checked. ',add&&admin()?Button({label:add[0],variant:'text',className:'sec-inline-btn',onClick:()=>ctx.goTab(add[1],add[2])}):''):s.state==='done'?s.seen?h('span',{},'cState sees this, since ',longDate(s.at)):h('span',{},`Done by ${s.by}, ${longDate(s.at)}`):s.again?'You did this more than 180 days ago. Look again':null;
  const open_=t.findings.filter(f=>f.asset),assets=[...new Map(open_.filter(f=>['host','server'].includes(f.asset.type)).map(f=>[f.asset.type+':'+f.asset.id,f.asset])).values()].filter(rowOf),buttons=[];
  if(s.action&&(admin()||s.action.kind==='open')){
   const worst=t.findings[0];
   if(s.action.kind==='reach'){if(assets.length>1)buttons.push(SplitButton({label:s.action.label,variant:primary?'primary':'secondary',menuLabel:'Choose another one',onClick:()=>who(rowOf(assets[0])).catch(say),items:assets.slice(0,12).map(asset=>({label:rowOf(asset).name,icon:asset.type==='host'?'globe':'hard-drives',onClick:()=>who(rowOf(asset)).catch(say)}))}));else buttons.push(Button({label:assets.length?s.action.label:'See who can reach it',variant:primary&&assets.length?'primary':'secondary',onClick:()=>assets.length?who(rowOf(assets[0])).catch(say):toLanes()}));}
   else if(s.action.kind!=='fix'||worst)buttons.push(Button({label:s.action.label,variant:primary?'primary':'secondary',onClick:(e,b)=>run(s.action,{finding:worst?.id,threat:t.id,button:b})}));
  }
  if(admin()&&!s.auto&&!s.after&&!s.seen)buttons.push(done?Button({label:'Not done',variant:'text',icon:'arrow-counter-clockwise',ariaLabel:`Not done: ${s.title}`,onClick:(e,b)=>busy(b,()=>set('todo'))}):Button({label:'Mark as done',icon:'check',variant:!primary&&!s.action?'secondary':'text',ariaLabel:`Mark as done: ${s.title}`,onClick:(e,b)=>busy(b,()=>set('done'))}));
  const how=[s.how?h('p',{class:'sec-prose'},s.how):null,...s.commands.map(([label,value])=>copyBox(label,value))].filter(Boolean);
  return h('li',{class:'sec-step','data-state':done?'done':'todo'},h('span',{class:'ui-step-marker','aria-hidden':'true'},done?icon('check'):String(index)),
   h('div',{class:'ui-step-body'},h('div',{class:'sec-step-top'},h('p',{class:'ui-step-title'},done?h('span',{class:'ui-sr'},'Done: '):null,s.title),h('span',{class:'sec-first-time'},minutes(s.minutes))),s.stops?h('p',{class:'ui-step-note'},'Stops: ',s.stops):null,
    how.length?(s.commands.length||(s.how||'').length>140?Disclosure({title:'Show how',children:how}):how):null,line?h('p',{class:'sec-step-line'},line):null,buttons.length?h('div',{class:'actions'},...buttons):null));
 }
 function accept(t,change){
  const f=form(),reason=h('textarea',{rows:'3',maxlength:'300',name:'reason'}),error=h('p',{class:'ui-error',role:'alert'}),submit=Button({label:'Accept this risk',variant:'primary',type:'submit'});let days='90';
  sheetHead(f,'Accept this risk');
  f.swap(h('form',{class:'ui-form',novalidate:true,on:{submit:async event=>{event.preventDefault();error.textContent='';if(!reason.value.trim()){error.textContent='Say why you accept it.';reason.focus();return;}
   try{await busy(submit,async()=>{await change({accept:{reason:reason.value.trim(),until:new Date(Date.now()+Number(days)*864e5).toISOString()}});await f.close();},'Saving…');}catch(problem){error.textContent=problem.message;}}}},
   h('p',{class:'sec-prose'},`This covers the ${plural(t.open,'finding')} of today. A new finding opens “${t.title}” again.`),field('Why is it all right for now?',reason),h('div',{class:'ui-field'},h('span',{class:'ui-field-label'},'Ask again after'),Chips({label:'Ask again after',value:days,options:[['30','30 days'],['90','90 days'],['180','180 days']].map(([value,label])=>({value,label})),onChange:value=>{days=value;}})),error,h('div',{class:'actions'},submit,Button({label:'Cancel',variant:'text',onClick:()=>f.close()}))));
  f.open();focusSoft(reason);
 }

 /* ================= Devices, decoys and the backup job ================= */
 async function editDevice(row=null){
  await sheet?.close();const known=row&&row.id?row:null,kinds=data.device_kinds,f=form(),name=h('input',{type:'text',maxlength:'60',autocomplete:'off',placeholder:'Office fridge',prop:{value:known?.name||''}}),advice=slot('div'),error=h('p',{class:'ui-error',role:'alert'}),submit=Button({label:known?'Save':'Add device',icon:known?'check':'plus',variant:'primary',type:'submit'});
  let kind=known?.kind||kinds[0].id,lane=known?Object.keys(LANE).find(id=>data.reach[id].some(entry=>entry.id===known.id)):null;const kindOf=()=>kinds.find(entry=>entry.id===kind);
  const chips=Chips({label:'Who can reach it now?',value:lane,options:Object.entries(LANE).map(([value,label])=>({value,label})),onChange:value=>{lane=value;}});
  const tell=()=>advice.draw(kind,()=>h('div',{class:'sec-ask'},h('h3',{},kindOf().leave?'Leave it as it is':'Best place: '+LANE[kindOf().lane].toLowerCase()),h('p',{class:'sec-prose'},kindOf().advice),h('p',{class:'ui-hint'},'Stops: '+kindOf().stops)));tell();
  sheetHead(f,known?`Change ${known.name}`:'Add a device');
  f.swap(h('form',{class:'ui-form',novalidate:true,on:{submit:async event=>{event.preventDefault();error.textContent='';if(!name.value.trim()){error.textContent='Name the device.';name.focus();return;}if(!lane){error.textContent='Choose who can reach it now.';chips.querySelector('button').focus();return;}
   try{await busy(submit,async()=>{await api('/devices'+(known?'/'+known.id:''),{method:known?'PATCH':'POST',body:{name:name.value.trim(),kind,lane}});await f.close();toast({text:known?'Saved.':`Added ${name.value.trim()}.`});await after();},'Saving…');}catch(problem){error.textContent=problem.message;}}}},
   field('Name',name),field('What is it?',choose('kind',kinds.map(entry=>[entry.id,entry.name]),kind,value=>{kind=value;tell();})),advice,h('div',{class:'ui-field'},h('span',{class:'ui-field-label'},'Who can reach it now?'),chips,h('span',{class:'ui-hint'},'cState does not scan your network. It keeps what you say.')),
   Disclosure({title:'Two things to know about devices that go offline',children:[h('ul',{class:'sec-guide'},h('li',{},h('p',{},'A device that is offline gets no updates. Update it first when it goes online again.')),h('li',{},h('p',{},'Some devices join a known Wi-Fi again after a power cut. Remove the network on the device, not only in the app.')))]}),
   error,h('div',{class:'actions'},submit,Button({label:'Cancel',variant:'text',onClick:()=>f.close()}))));
  f.open();focusSoft(name);
 }
 async function removeDevice(row){const lane=Object.keys(LANE).find(id=>data.reach[id].some(entry=>entry.id===row.id));try{await api('/devices/'+row.id,{method:'DELETE'});toast({text:`Removed ${row.name}.`,action:{label:'Undo',onClick:async()=>{await api('/devices',{method:'POST',body:{name:row.name,kind:row.kind,lane}});await after();}}});await after();}catch(error){say(error);}}
 async function addDecoy(){
  await sheet?.close();const f=form(),name=h('input',{type:'text',maxlength:'60',autocomplete:'off',placeholder:'Notes on web-1'}),error=h('p',{class:'ui-error',role:'alert'}),submit=Button({label:'Create decoy',variant:'primary',type:'submit'});sheetHead(f,'Create a decoy');
  f.swap(h('form',{class:'ui-form',novalidate:true,on:{submit:async event=>{event.preventDefault();error.textContent='';if(!name.value.trim()){error.textContent='Say where you put it.';name.focus();return;}
   try{await busy(submit,async()=>{const made=await api('/decoys',{method:'POST',body:{name:name.value.trim()}}),value=made.lines.map(line=>line.replace('{origin}',location.origin)).join('\n');
    sheetHead(f,'Put this text in its place');f.swap(h('div',{class:'sec-stack-lg'},h('div',{class:'sec-once'},h('p',{},h('strong',{},'This text shows only once.'),' Copy it now.'),copyBox('Text of the decoy',value,{multiline:true})),h('p',{class:'sec-prose'},`Save it as a file such as admin-notes.txt: ${name.value.trim()}. Do not open the address yourself, and tell your team about it.`),h('div',{class:'actions'},Button({label:'Done',variant:'primary',onClick:()=>f.close()}))));await after();},'Creating…');}catch(problem){error.textContent=problem.message;}}}},
   h('p',{class:'sec-prose'},'A decoy is a note with an address that nobody needs. When someone opens the address, cState tells you. Put it where only an intruder would look.'),field('Where do you put it?',name),error,h('div',{class:'actions'},submit,Button({label:'Cancel',variant:'text',onClick:()=>f.close()}))));
  f.open();focusSoft(name);
 }
 const decoyRow=d=>h('li',{},h('span',{class:'sec-line-main'},d.name),h('span',{class:'sec-line-meta'},d.count?['Opened ',plural(d.count,'time'),d.hits[0]?[', last ',ageEl(d.hits[0].at)]:'']:'Nobody opened it'),admin()?ConfirmAction({label:'Remove',icon:'trash',message:`Remove the decoy ${d.name} and its finding? Delete the file as well.`,confirmLabel:'Remove decoy',onConfirm:async()=>{await api('/decoys/'+d.id,{method:'DELETE'});await after();if(current)await open(current);}}):null);
 async function backupJob(){
  await sheet?.close();const f=form(),name=h('input',{type:'text',maxlength:'60',autocomplete:'off',prop:{value:'Backup'}}),error=h('p',{class:'ui-error',role:'alert'}),submit=Button({label:'Watch this job',variant:'primary',type:'submit'});let hours='24';sheetHead(f,'Watch a backup job');
  f.swap(h('form',{class:'ui-form',novalidate:true,on:{submit:async event=>{event.preventDefault();error.textContent='';
   try{await busy(submit,async()=>{const made=await api('/backup-job',{method:'POST',body:{name:name.value.trim()||'Backup',hours:Number(hours)}});sheetHead(f,'Add this line to the end of the job');
    f.swap(h('div',{class:'sec-stack-lg'},copyBox('Command',`curl -fsS -X POST ${location.origin}${made.path}`),h('p',{class:'sec-prose'},'Put it after the backup command with && between them, so it runs only when the backup worked. When no call comes, cState opens an incident for this monitor.'),h('p',{class:'ui-hint'},'This proves that the job ran. Restore one file now and then to prove that the backup is good.'),h('div',{class:'actions'},Button({label:'Done',variant:'primary',onClick:()=>f.close()}))));await after();},'Adding…');}catch(problem){error.textContent=problem.message;}}}},
   field('Name',name),h('div',{class:'ui-field'},h('span',{class:'ui-field-label'},'How often does it run?'),Chips({label:'How often does it run?',value:hours,options:[{value:'1',label:'Every hour'},{value:'24',label:'Every day'},{value:'168',label:'Every week'}],onChange:value=>{hours=value;}})),error,h('div',{class:'actions'},submit,Button({label:'Cancel',variant:'text',onClick:()=>f.close()}))));
  f.open();focusSoft(name);
 }

 /* ================= Close for a break ================= */
 function breakBand(b){
  const closed=b.hosts.filter(row=>row.state==='closed').length,problem=b.hosts.filter(row=>row.state==='failed'),over=Date.parse(b.until)<Date.now();
  return h('div',{class:'sec-ask sec-break'},h('h3',{},over?'The break is over. Open again?':`Closed for a break until ${longDate(b.until)}`),h('p',{class:'sec-prose'},b.hosts.length?`${closed} of ${plural(b.hosts.length,'site')} ${closed===1?'is':'are'} closed.`:'No site is closed by cState.',b.duty?` On duty: ${b.duty}.`:''),
   problem.length?h('p',{class:'sec-step-open'},icon('warning'),`Not closed: ${problem.map(row=>`${row.name} (${row.error})`).join(', ')}`):null,admin()?h('div',{class:'actions'},Button({label:'Open again',icon:'arrow-counter-clockwise',variant:over?'primary':'secondary',onClick:(e,button)=>busy(button,async()=>{try{await api(`/breaks/${b.id}/open`,{method:'POST',body:{}});toast({text:'The sites open again.'});again();}catch(error){say(error);}},'Opening…')})):null);
 }
 function startBreak(){
  const rows=data.reach.everyone.filter(row=>!row.public),can=rows.filter(row=>row.type==='host'&&row.closable),hand=rows.filter(row=>!can.includes(row)),picked=new Set(can.map(row=>row.id)),f=form();
  const until=h('input',{type:'date',name:'until',min:day(Date.now()+864e5),max:day(Date.now()+59*864e5),prop:{value:day(Date.now()+7*864e5)}}),duty=h('input',{type:'text',maxlength:'120',autocomplete:'off',placeholder:'Ana, +370 600 00000'}),error=h('p',{class:'ui-error',role:'alert'}),submit=Button({label:can.length?`Close ${plural(can.length,'site')}`:'Start the break',icon:'lock-key',variant:'primary',type:'submit'}),text=submit.querySelector('.ui-btn-label');
  const box=(row,checked,onChange,note)=>h('label',{class:'check'},h('input',{type:'checkbox',checked,on:{change:event=>onChange?.(event.target.checked)}}),h('span',{},h('span',{class:'sec-check-name'},row.name),h('span',{class:'ui-hint'},note)));
  sheetHead(f,'Close for a break');
  f.swap(h('form',{class:'ui-form',novalidate:true,on:{submit:async event=>{event.preventDefault();error.textContent='';const at=new Date(until.value+'T08:00');if(!until.value||at<Date.now()){error.textContent='Choose the day when you are back.';until.focus();return;}
   try{await busy(submit,async()=>{await api('/breaks',{method:'POST',body:{until:at.toISOString(),hosts:[...picked],duty:duty.value.trim()||null}});await f.close();toast({text:'Closed for a break. Nothing opens again by itself.'});again();},'Closing…');}catch(problem){error.textContent=problem.message;}}}},
   h('p',{class:'sec-prose'},'Turn off what nobody needs while you are away. On the day you are back, cState asks before it opens anything.'),field('Back on',until),
   can.length?h('fieldset',{class:'sec-checks-set'},h('legend',{},'cState closes these for everyone except your addresses'),h('div',{class:'sec-check-list'},...can.map(row=>box(row,true,value=>{if(value)picked.add(row.id);else picked.delete(row.id);text.textContent=picked.size?`Close ${plural(picked.size,'site')}`:'Start the break';},row.note)))):h('p',{class:'sec-warn'},icon('info'),h('span',{},'cState can close only sites behind Cloudflare, with a connection that has your addresses.')),
   hand.length?h('fieldset',{class:'sec-checks-set'},h('legend',{},'Turn these off by hand'),h('div',{class:'sec-check-list'},...hand.slice(0,30).map(row=>box(row,false,null,row.note)))):null,
   field('Who is on duty? (optional)',duty),h('p',{class:'ui-hint'},'What cState may do without a call is under Setup, Automation.'),error,h('div',{class:'actions'},submit,Button({label:'Cancel',variant:'text',onClick:()=>f.close()}))));
  f.open();focusSoft(until);
 }

 // J, K and Enter work as in Findings.
 document.addEventListener('keydown',event=>{
  if(state.tab!=='threats'||!root?.isConnected||event.metaKey||event.ctrlKey||event.altKey||document.querySelector('dialog.ui-sheet[open]')||event.target.matches?.('input,textarea,select,[contenteditable]')||!['j','k'].includes(event.key))return;
  const rows=[...root.querySelectorAll('.sec-threat')],at=rows.indexOf(document.activeElement);if(!rows.length)return;event.preventDefault();const row=rows[Math.max(0,Math.min(rows.length-1,event.key==='j'?at+1:at<0?0:at-1))];row.focus();row.scrollIntoView({block:'nearest'});
 });
 return {render,open,choose:options=>{if(options.filter&&FILTERS[options.filter])filter=options.filter;if(options.open)queueMicrotask(()=>open(options.open));},live:()=>false,
  poll:async active=>{if(!active||!root?.isConnected||sheet?.isOpen||formSheet?.isOpen||root.querySelector('.ui-confirm,.ui-menu:popover-open'))return;await load();draw();}};
}
