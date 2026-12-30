// Threats: what AI made easier for attackers, which of it is open here, and what to do first.
// The texts and the state come from GET /v1/security/threats (security/guide.js on the server).
import {h,icon,Button,busy,ConfirmAction,SplitButton,MenuButton,Lanes,Tabs,Chips,Skeleton,Status,Row,removeRow,reduced,fromKeyboard,Disclosure,Sheet,toast,field,focusSoft} from './ui.mjs';
import {ageEl,plural,section,sheetHead,failed,slot,copyBox,choose,outLink,refocus,longDate,SEVERITY_NAME} from './security-view.mjs';

// Each severity has its own icon and always stands beside its word, so color is never the only sign.
const SEVERITY_ICON={critical:'x-circle',high:'warning',medium:'warning-circle',low:'info',info:'info'};
const LANE={everyone:'Everyone',only_you:'Only you',off:'Off'};
const FILTERS={all:['All',t=>t.state!=='hidden'],open:['Open',t=>t.state==='open'],ask:['To answer',t=>t.state==='ask'],hidden:['Not for you',t=>t.state==='hidden']};
const minutes=n=>`${n}\u00a0min`;
const day=ms=>{const d=new Date(ms);return new Date(d-d.getTimezoneOffset()*6e4).toISOString().slice(0,10);};
const encode=encodeURIComponent;
const pause=ms=>new Promise(resolve=>setTimeout(resolve,ms));
// Nothing that cState knows about: no site, no server, no device.
const isBare=data=>!Object.values(data.reach.counts).some(Boolean);
const fade=el=>{if(reduced()||fromKeyboard())return;el.classList.remove('is-swapped');void el.offsetWidth;el.classList.add('is-swapped');};

export function createView(ctx){
 const {api,state,admin}=ctx;
 let data=null,filter='all',current=null,root=null,sheet=null,formSheet=null,wait=null;
 const top=slot('div'),first=slot('div'),bare=slot('div'),reach=h('div',{}),list=h('div',{}),about=slot('div'),live=h('p',{class:'ui-sr',role:'status'});let lanes=null,threats=null;
 // The address holds the filter and the open threat, so a colleague can open the same place.
 const link=()=>{const url=new URL(location.href);url.searchParams.delete('threat');url.searchParams.delete('threats');if(state.tab==='threats'){url.searchParams.set('threats',filter);if(current)url.searchParams.set('threat',current);}history.replaceState(null,'',url);};
 const load=async()=>{data=named(await api('/threats'));return data;};
 // The server names a port "web-1 · PostgreSQL 5432". People read "PostgreSQL 5432 on web-1".
 const named=next=>{for(const rows of Object.values(next?.reach||{}))if(Array.isArray(rows))for(const row of rows){const parts=row.type==='port'?row.name.split(' \u00b7 '):[];if(parts.length===2){row.name=`${parts[1]} on ${parts[0]}`;row.on_server=true;}}return next;};
 async function render(alive){
  await load();if(!alive())return null;
  root=h('div',{class:'sec-threats'},live,top,first,bare,reach,list,about);lanes=null;threats=null;reach.replaceChildren();draw();link();
  return root;
 }
 function draw(){
  if(!data)return;
  // Before anything is connected, the page starts with the three things that give cState something to look at.
  const none=isBare(data),starts=none&&!data.holes&&!data.alarm;
  top.draw([starts,admin()],()=>starts?startPart('Start here',true):null);
  // The first row of the server repeats what Start here says.
  const rows=starts?data.first.filter(row=>row.kind!=='start'):data.first;
  first.draw([rows,data.alarm,data.clear,data.holes,starts,admin()],()=>starts&&!rows.length?null:firstPart(rows,!starts));
  bare.draw([none&&!starts,admin()],()=>none&&!starts?startPart('Who can reach it',false):null);
  reach.hidden=none;if(!none)drawReach();
  drawList();
  about.draw([data.questions,data.reviewed,admin()],aboutPart);
 }
 // A change plays in the order it happened: the row gets its tick, it leaves, and the lanes move the thing to its new place.
 async function play(next){
  const old=data;data=named(next);if(!root?.isConnected)return;
  const gone=old&&!document.hidden?old.first.filter(row=>!next.first.some(other=>other.id===row.id)&&(row.kind==='question'?next.questions.some(q=>q.id===row.question&&q.answer):row.kind==='hole'?next.holes<old.holes:next.holes<=old.holes&&next.first.length<old.first.length)).map(row=>first.querySelector(`[data-task="${CSS.escape(row.id)}"]`)).filter(Boolean):[];
  if(gone.length){
   for(const row of gone){const marker=row.querySelector('.ui-step-marker');row.dataset.state='done';marker.replaceChildren(icon('check'));marker.classList.add('is-new');}
   await pause(600);await Promise.all(gone.map(row=>removeRow(row.closest('.ui-row'))));
  }
  draw();
 }
 const after=async()=>{await play(await api('/threats'));await ctx.refreshCounts();ctx.wake();};
 const say=error=>toast({text:error.message,tone:'error'});
 const form=()=>{formSheet||=Sheet({className:'sec-form-sheet'});formSheet.foot.replaceChildren();return formSheet;};

 /* ================= Start here ================= */
 function startPart(title,main){
  const rows=[['Add your domain','cState looks from outside for sign-in pages and names that anyone can open.',2,'Add a domain',()=>ctx.goTab('surface',{part:'domains'})],
   ['Connect a server','It tells cState which programs listen and which updates wait.',5,'Add a server',()=>ctx.goTab('servers',{add:true})],
   ['List your devices','Fridges, cameras, printers. cState says which of them can stay offline.',3,'Add a device',()=>editDevice()]];
  return h('section',{class:'sec-group'},h('div',{class:'sec-part-head'},h('h2',{class:'sec-part-title'},title)),
   admin()?h('ol',{class:'sec-first-list'},...rows.map(([name,line,time,label,onClick],index)=>taskRow({marker:String(index+1),title:h('p',{class:'sec-first-title'},name),line,time,lead:main&&!index,buttons:[Button({label,icon:'plus',variant:main&&!index?'primary':'secondary',onClick})]})))
    :factRow('plugs-connected','Nothing is connected yet','An admin adds the first domain or server.'));
 }
 // One row of a queue: the marker, what to do, how long it takes, and its button.
 function taskRow({id,marker,title,line,time,buttons=[],lead}){
  return Row(h('div',{class:'sec-first-row','data-task':id,'data-lead':lead?'':null},h('span',{class:'ui-step-marker','aria-hidden':'true'},marker),
   h('div',{class:'sec-f-main'},title,line?h('p',{class:'sec-f-meta'},line):null),h('span',{class:'sec-first-time'},time?minutes(time):''),h('div',{class:'sec-item-act actions'},...buttons)));
 }
 // The same row without a number, for a state that needs nobody.
 const factRow=(name,title,text,{tone,button}={})=>h('div',{class:'sec-first-row sec-fact','data-tone':tone},h('span',{class:'ui-step-marker','aria-hidden':'true'},icon(name)),h('div',{class:'sec-f-main'},h('p',{class:'sec-first-title'},title),h('p',{class:'sec-f-meta'},text)),h('span',{}),button?h('div',{class:'sec-item-act actions'},button):h('span',{}));

 /* ================= Do first ================= */
 function firstPart(rows,leads){
  const alarm=data.alarm&&h('div',{class:'sec-warn sec-alarm'},icon('shield-warning'),h('p',{},h('strong',{},data.alarm.title),data.alarm.place&&!data.alarm.title.includes(data.alarm.place)?` on ${data.alarm.place}`:'','. Look at this before anything else.'),
   Button({label:data.alarm.response_id?'Open the response':'Open the finding',variant:'primary',onClick:()=>data.alarm.response_id?ctx.goTab('responses',{open:data.alarm.response_id}):ctx.openFinding(data.alarm.finding)}));
  const calm=data.holes||!leads?null:data.clear===null?factRow('hourglass-medium','The first check is not done yet','Holes show here as soon as cState finds one.'):data.clear?factRow('check','No open holes in the last check','A new one shows here first.',{tone:'good'}):
   factRow('info','No hole to close first','Other findings are still open.',{button:Button({label:'View findings',onClick:()=>ctx.goTab('findings')})});
  const time=rows.reduce((sum,row)=>sum+(row.minutes||0),0);
  return h('section',{class:'sec-group'},h('div',{class:'sec-part-head'},h('h2',{class:'sec-part-title'},'Do first'),rows.length>1&&time?h('span',{class:'sec-first-time'},`About ${minutes(time)}`):null),alarm,alarm?null:calm,rows.length?h('ol',{class:'sec-first-list'},...rows.map((row,index)=>firstRow(row,index,leads&&!alarm&&index===0))):null);
 }
 function firstRow(row,index,main){
  const buttons=row.kind==='question'?answerButtons(row.question):[doButton(row,main)].filter(Boolean);
  const title=row.threat?h('button',{type:'button',class:'sec-first-title ui-reset','data-key':'first:'+row.id,'aria-haspopup':'dialog',on:{click:()=>open(row.threat)}},row.title):h('p',{class:'sec-first-title'},row.title);
  return taskRow({id:row.id,marker:String(index+1),title,lead:main,time:row.minutes,buttons,line:row.line?[row.severity?h('span',{class:'sec-sev-word','data-sev':row.severity},icon(SEVERITY_ICON[row.severity]),SEVERITY_NAME[row.severity]):null,row.line]:null});
 }
 const answerButtons=id=>admin()?[['yes','Yes'],['no','No'],['unsure','Not sure']].map(([value,label])=>Button({label,onClick:(e,b)=>busy(b,()=>answer(id,value))})):[h('p',{class:'ui-hint'},'An admin answers this.')];
 async function answer(id,value){try{await play(await api('/threats',{method:'PATCH',body:{answers:{[id]:value}}}));live.textContent='Saved your answer.';}catch(error){say(error);}}
 // The icon of an action button.
 const actionIcon=action=>({reach:'lock-key',shield:'lock-key',fix:'wrench',finding:'magnifying-glass',test:'magnifying-glass',open:action.tab==='surface'?'plus':'info'})[action.kind]||'plus';
 // The button of a row or a step. Without an action it opens the threat, which shows how.
 function doButton(row,main){
  const variant=main?'primary':'secondary',action=row.action;
  if(action&&(admin()||['open','finding','fix'].includes(action.kind)))return Button({label:action.label,icon:actionIcon(action),variant,onClick:(e,b)=>run(action,{...row,button:b})});
  return row.threat?Button({label:'Show how',icon:'list-checks',variant,onClick:()=>open(row.threat)}):null;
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
  const r=data.reach;
  if(!lanes){
   lanes=Lanes({label:'Who can reach it',value:'everyone'});const head=slot('div','sec-part-head'),pause=slot('div'),unknown=slot('div');
   reach.replaceChildren(h('section',{class:'sec-group'},head,pause,lanes,unknown));Object.assign(lanes,{head,pause,unknown});
  }
  lanes.head.draw([data.break,admin(),r.counts.everyone],()=>[h('h2',{class:'sec-part-title'},'Who can reach it'),admin()?h('div',{class:'sec-part-tools'},Button({label:'Add a device',icon:'plus',onClick:()=>editDevice()}),!data.break&&r.counts.everyone?Button({label:'Close for a break',icon:'lock-key',onClick:startBreak}):null):null]);
  lanes.pause.draw([data.break,admin()],()=>data.break?breakBand(data.break):null);
  const moved=lanes.draw(Object.entries(LANE).map(([id,title])=>({id,title,total:r.counts[id],rows:r[id].map(row=>laneRow(row,id)),empty:{everyone:'Nothing that cState knows about.',only_you:'Close something and it moves here.',off:'What you turn off moves here.'}[id]})));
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
  return h('li',{class:'ui-lane-row','data-key':key},
   h('div',{class:'ui-lane-main'},h('span',{class:'ui-lane-line'},show?h('button',{type:'button',class:'ui-lane-name ui-reset',on:{click:show}},row.name):h('span',{class:'ui-lane-name'},row.name)),h('span',{class:'ui-lane-note'},row.warn?`${SEVERITY_NAME[row.warn]}. `:null,row.stale?'Online for 90 days. Still needed?':row.note,row.type==='gone'?[' since ',longDate(row.checked_at)]:null)),
   row.warn?h('span',{class:'sec-lane-warn','data-sev':row.warn,'aria-hidden':'true'},icon(SEVERITY_ICON[row.warn])):h('span',{}),items.length?MenuButton({items,ariaLabel:`Actions for ${row.name}`}):h('span',{}));
 }
 async function host(row,body,text){try{await api('/hosts/'+encode(row.id),{method:'PATCH',body});toast({text});await after();}catch(error){say(error);}}
 async function endGate(row){try{await api(`/responses/${row.gate.response_id}/undo`,{method:'POST',body:{}});toast({text:`The gate of ${row.name} ends. cState tests it in a few seconds.`});again();}catch(error){say(error);}}
 // A gate counts only after the test from outside, so the lanes look again a little later.
 function again(){after().catch(()=>{});clearTimeout(wait);let left=3;const next=()=>{wait=setTimeout(async()=>{if(root?.isConnected)await after().catch(()=>{});if(--left)next();},6000);};next();}

 /* ================= Who needs this online? ================= */
 async function who(row){
  await sheet?.close();const f=form(),name=row.name,question=row.on_server?`Who needs ${name}?`:`Who needs ${name} online?`;sheetHead(f,question);f.swap(Skeleton({rows:3}));f.open();
  let gate=null,server=null;
  try{if(row.type==='host')gate=await api(`/hosts/${encode(row.id)}/gate`);else server=(await api('/servers/'+encode(row.server_id))).server;}catch(error){f.swap(failed('This did not load.',error,()=>who(row)));return;}
  const body=slot('div'),status=Status();let pick=gate?.can||gate?.up?'us':'nobody',until='open';
  const options=[['nobody','Nobody','Turn it off. cState shows the steps and checks again.'],['us','Only us',row.type==='host'?'Only your addresses can open it.':'Only this server, or your own network, can reach it.'],['everyone','Everyone','It is meant to be public.']];
  const radios=h('fieldset',{class:'sec-choices'},h('legend',{class:'ui-sr'},question),...options.map(([value,title,text])=>h('label',{class:'sec-choice'},h('input',{type:'radio',name:'who',value,checked:value===pick,on:{change:()=>{pick=value;show();}}}),h('span',{},h('strong',{},title),h('span',{class:'ui-hint'},text)))));
  const check=()=>Button({label:'Check again',icon:'arrows-clockwise',variant:'primary',onClick:(e,b)=>busy(b,async()=>{try{
   if(row.type==='host'){const {host:now}=await api(`/hosts/${encode(row.id)}/check`,{method:'POST',body:{}});status.say(!now||now.state==='gone'?`${name} is gone from DNS.`:now.state==='live'?`${name} still answers everyone.`:`${name} does not answer any more.`,now?.state==='live'?'error':'ok');}
   else{const {open:ports}=await api(`/servers/${encode(row.server_id)}/check`,{method:'POST',body:{}}),still=ports.includes(row.port);status.say(still?`Port ${row.port} still answers from outside.`:`Port ${row.port} does not answer any more. The finding closes with the next report of the server.`,still?'error':'ok');}
   await after();}catch(error){status.say(error.message,'error');}},'Checking…')});
  const picture=reachPicture(row.type);
  const steps=(...rows)=>h('ol',{class:'sec-guide'},...rows.filter(Boolean).map(text=>h('li',{},typeof text==='string'?h('p',{},text):text)));
  const command=(label,value)=>copyBox(label,value);
  // The name comes from the report of the server. Only a plain name may stand in a command that a person copies.
  const found=server?.listeners?.find(entry=>entry.port===row.port)?.process,process=/^[\w@.-]{1,60}$/.test(found||'')?found:null;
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
    h('div',{class:'ui-field'},h('span',{class:'ui-field-label'},'For how long'),Chips({label:'For how long',value:until,options:[{value:'open',label:'Until I end it'},{value:'60',label:'1 hour'},{value:'1440',label:'1 day'}],onChange:value=>{until=value;}})),
    h('div',{class:'actions'},Button({label:'Let only us in',icon:'lock-key',variant:'primary',onClick:(e,b)=>busy(b,async()=>{try{
     await api('/responses',{method:'POST',body:{title:`Only us: ${name}`,host:row.id,steps:[{action:'shield',phase:'contain',shield:'ip_gate',connection:gate.connection_id,minutes:until==='open'?null:Number(until)}]}});
     await f.close();toast({text:`The gate of ${name} goes up. cState tests it in a few seconds.`});again();}catch(error){status.say(error.message,'error');}},'Closing…')}))];
  }
  const show=()=>{status.say('');picture.show({nobody:'off',us:'only_you',everyone:'everyone'}[pick]);body.draw(pick,()=>h('div',{class:'sec-stack-lg'},...parts[pick]()));};
  show();f.swap(picture,radios,h('div',{class:'sec-who'},body),status);
  focusSoft(radios.querySelector('input:checked'));
 }

 // Two ways in, everyone else and you. The choice opens and cuts the lines, and the rows under it say the same in words.
 function reachPicture(type){
  const NS='http://www.w3.org/2000/svg',svg=document.createElementNS(NS,'svg');svg.setAttribute('viewBox','0 0 200 88');svg.setAttribute('preserveAspectRatio','none');
  for(const [who,y] of [['else',22],['you',66]])for(const kind of ['way','go']){const path=document.createElementNS(NS,'path');path.setAttribute('d',`M2 ${y}C110 ${y} 90 44 200 44`);path.setAttribute('class',`sec-pic-${kind}`);path.setAttribute('pathLength','1');path.dataset.who=who;svg.append(path);}
  const el=h('div',{class:'sec-pic','aria-hidden':'true'},h('div',{class:'sec-pic-from'},h('span',{'data-who':'else'},icon('users-three'),'Everyone else'),h('span',{'data-who':'you'},icon('users'),'You')),h('div',{class:'sec-pic-ways'},svg,h('span',{class:'sec-pic-gate'},icon('lock-key'),icon('x'))),h('span',{class:'sec-pic-thing'},icon(type==='port'?'hard-drives':'globe')));
  el.show=lane=>{el.dataset.lane=lane;};return el;
 }

 /* ================= The list of threats ================= */
 // A filter with nothing in it is not offered, so nobody opens an empty list. The tabs stay in the page, so the mark slides between them.
 function drawList(){
  const count=Object.fromEntries(Object.entries(FILTERS).map(([id,[,test]])=>[id,data.threats.filter(test).length])),ids=Object.keys(FILTERS).filter(id=>id==='all'||count[id]);
  if(!ids.includes(filter)){filter='all';link();}
  if(!threats){threats={bar:h('div',{class:'sec-toolbar'}),ask:h('div',{}),body:slot('div'),ids:''};list.replaceChildren(h('section',{class:'sec-group'},h('div',{class:'sec-part-head'},h('h2',{class:'sec-part-title'},'All threats'),threats.bar),threats.ask,threats.body));}
  if(threats.ids!==ids.join()){
   threats.ids=ids.join();threats.tabs=Tabs({mode:'radio',label:'Show threats',value:filter,items:ids.map(id=>({id,label:FILTERS[id][0],count:count[id]})),onChange:id=>{filter=id;link();drawList();fade(threats.body);}});
   threats.bar.replaceChildren(...(ids.length>1?[threats.tabs]:[]));
  }else{ids.forEach(id=>threats.tabs.setCount(id,count[id]));threats.tabs.select(filter);}
  drawQuestion();
  const shown=data.threats.filter(FILTERS[filter][1]);
  threats.body.draw([shown,data.groups],()=>data.groups.map(group=>[group,shown.filter(t=>t.group===group.id)]).filter(([,rows])=>rows.length).map(([group,rows])=>h('div',{class:'sec-threat-group'},h('h3',{class:'sec-threat-heading'},group.title),h('ul',{class:'sec-list'},...rows.map(threatRow)))));
 }
 // One question at a time, above the threats that wait for it.
 function drawQuestion(){
  const open=data.questions.filter(q=>!q.answer),question=filter==='ask'?open[0]:null,card=threats.ask.firstElementChild;
  if(card?.dataset.id===question?.id&&(card||!question))return;
  if(!question){threats.ask.replaceChildren();return;}
  const next=h('div',{class:'sec-ask','data-id':question.id,role:'group','aria-label':question.text},h('p',{class:'sec-ask-count'},`Question ${data.questions.length-open.length+1} of ${data.questions.length}`),h('h3',{},question.text),h('div',{class:'actions'},...answerButtons(question.id))),had=card?.contains(document.activeElement);
  threats.ask.replaceChildren(next);if(had)next.querySelector('button')?.focus({preventScroll:true});
  if(card&&!reduced()&&!fromKeyboard())for(const el of [...next.children].slice(1))el.animate([{opacity:0,transform:'translateX(32px)'},{opacity:1,transform:'none'}],{duration:240,easing:'cubic-bezier(.23,1,.32,1)'});
 }
 // In the list the time of the check is left out: it is the same for most rows. The threat itself shows it.
 function lineOf(t,short=false){
  const out=[t.line];
  if(t.state==='accepted'&&t.until)out.push(` until ${longDate(t.until)}`);
  if(t.state==='done'&&t.said_at)out.push(`, ${longDate(t.said_at)}`);
  if(!short&&['clear','yours'].includes(t.state)&&t.checked_at)out.push(', checked ',ageEl(t.checked_at));
  if(t.missed)out.push(`, ${t.missed} not reached`);
  return out;
 }
 function threatRow(t){
  return Row(h('button',{type:'button',class:'sec-threat ui-reset','data-key':t.id,'data-state':t.state,'aria-haspopup':'dialog',on:{click:()=>open(t.id)}},icon(t.icon),h('span',{class:'sec-f-main'},h('span',{class:'sec-f-title'},t.title),
   h('span',{class:'sec-f-meta'},t.state==='open'&&t.worst?h('span',{class:'sec-sev-word','data-sev':t.worst},icon(SEVERITY_ICON[t.worst]),SEVERITY_NAME[t.worst]):null,lineOf(t,true))),icon('caret-right')));
 }
 function aboutPart(){
  const locked=!admin(),given=data.questions.filter(q=>q.answer);
  return h('div',{class:'sec-about'},given.length?Disclosure({title:'Your answers',children:[h('p',{class:'ui-hint'},'They stay on this server.'),h('ul',{class:'sec-lines-list sec-answers'},...given.map(q=>{
   const chips=Chips({label:q.text,value:q.answer,options:[{value:'yes',label:'Yes'},{value:'no',label:'No'},{value:'unsure',label:'Not sure'}],onChange:value=>answer(q.id,value)});chips.querySelectorAll('button').forEach(b=>{b.dataset.key=`${q.id}:${b.dataset.value}`;b.disabled=locked;});
   return h('li',{},h('span',{class:'sec-line-main'},q.text),chips);}))]}):null,h('p',{class:'sec-cost'},`The advice was last reviewed on ${new Date(data.reviewed+'T12:00').toLocaleDateString([],{year:'numeric',month:'long',day:'numeric'})}.`));
 }

 /* ================= One threat, in the sheet ================= */
 async function open(id){
  sheet||=Sheet({className:'sec-threat-sheet',onClose:()=>{const last=current;current=null;painted=null;link();refocus(last);}});
  current=id;link();sheetHead(sheet,data?.threats.find(t=>t.id===id)?.title||'Threat');sheet.foot.replaceChildren();sheet.swap(Skeleton({rows:4}));sheet.open();
  try{const {threat}=await api('/threats/'+encode(id));if(current===id)paint(threat);}catch(error){if(current===id)sheet.swap(failed('This threat did not load.',error,()=>open(id)));}
 }
 function paint(t){
  // After a change the steps stay where they are. Only a new tick moves.
  const again=painted?.id===t.id&&sheet.body.querySelector('.sec-steps'),was=again?painted.done:null,opened=again?[...sheet.body.querySelectorAll('.sec-step:has(details[open])')].map(el=>el.dataset.step):[];painted={id:t.id,done:new Set(t.steps.filter(isDone).map(s=>s.id))};
  const status=Status(),scroll=sheet.body.scrollTop;sheetHead(sheet,t.title,{meta:h('p',{class:'sec-sheet-meta'},t.state==='open'&&t.worst?h('span',{class:'sec-sev-word','data-sev':t.worst},icon(SEVERITY_ICON[t.worst]),SEVERITY_NAME[t.worst]):null,lineOf(t))});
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
   section(h('span',{class:'sec-part-line'},'Do this',work.length>1&&work.some(isDone)?h('span',{class:'sec-first-time'},`${work.filter(isDone).length} of ${work.length} done`):null),stepsOf(work,1)),later.length?section('If it happened',stepsOf(later,work.length+1)):null,decoys,
   t.avoid.length?section('What not to do',h('ul',{class:'sec-avoid'},...t.avoid.map(line=>h('li',{},line)))):null,
   section('Why now',h('p',{class:'sec-prose'},t.happens),h('p',{class:'sec-cost'},t.proof),h('ul',{class:'sec-sources'},...t.sources.map(s=>h('li',{},outLink(s.url,s.date.length===10?`${s.name}, ${new Date(s.date+'T12:00').toLocaleDateString([],{year:'numeric',month:'short',day:'numeric'})}`:`${s.name}, ${s.date}`))))));
  sheet.body.scrollTop=scroll;
  if(again){
   sheet.body.classList.remove('is-swapped');
   for(const el of sheet.body.querySelectorAll('.sec-step')){if(opened.includes(el.dataset.step))el.querySelector('details')?.setAttribute('open','');if(el.dataset.state==='done'&&!was.has(el.dataset.step))el.querySelector('.ui-step-marker').classList.add('is-new');}
  }
  const foot=admin()?[t.steps.some(s=>s.auto)?Button({label:'Check again',icon:'arrows-clockwise',onClick:(e,b)=>busy(b,async()=>{try{const {started}=await api(`/threats/${encode(t.id)}/check`,{method:'POST',body:{}});status.say(`Checking ${started.slice(0,3).join(', ')}${started.length>3?` and ${started.length-3} more`:''}. This can take a few minutes.`);again();}catch(error){status.say(error.message,'error');}},'Starting…')}):null,
   t.accepted?Button({label:'End the accepted risk',variant:'text',onClick:(e,b)=>busy(b,()=>change({accept:null})).catch(error=>status.say(error.message,'error'))}):t.open?Button({label:'Accept this risk…',variant:'text',onClick:()=>accept(t,change)}):null,
   t.hidden?Button({label:'Show this threat',icon:'eye-slash',variant:'text',onClick:(e,b)=>busy(b,()=>change({hidden:false})).catch(error=>status.say(error.message,'error'))}):!t.open&&t.state!=='hidden'?Button({label:'Hide this threat',icon:'eye-slash',variant:'text',onClick:(e,b)=>busy(b,async()=>{await change({hidden:true});await sheet.close();toast({text:`Hid “${t.title}”.`,action:{label:'Undo',onClick:async()=>{await api('/threats/'+encode(t.id),{method:'PATCH',body:{hidden:false}});await after();}}});}).catch(error=>status.say(error.message,'error'))}):null].filter(Boolean):[];
  sheet.foot.replaceChildren(status,...(foot.length?[h('div',{class:'ui-sheet-actions'},...foot)]:[]));
 }
 const answerButtonsIn=(id,threat)=>admin()?[['yes','Yes'],['no','No'],['unsure','Not sure']].map(([value,label])=>Button({label,onClick:(e,b)=>busy(b,async()=>{await answer(id,value);if(current===threat)await open(threat);})})):[h('p',{class:'ui-hint'},'An admin answers this.')];
 const isDone=s=>s.state==='done'||s.state==='clear';let painted=null;
 function stepRow(t,s,index,{change,status,primary}){
  const done=isDone(s),set=value=>change({steps:{[s.id]:value}}).catch(error=>status.say(error.message,'error'));
  // One sentence about where the step stands. cState marks a step done when it can check it.
  const add={surface:['Add a domain','surface',{part:'domains'}],server:['Add a server','servers',{add:true}],repo:['Add a repository','repositories'],supplier:['Add a supplier','surface',{part:'suppliers'}]}[s.add];
  const line=s.after?null:s.state==='open'?h('span',{class:'sec-step-open'},icon('warning'),`${s.open} still open. cState marks this step done when ${s.open===1?'it closes':'all of them close'}.`):s.state==='working'?'cState is on it':s.state==='clear'?h('span',{},'Nothing open, checked ',ageEl(s.checked_at),s.missed?.length?`. Not reached: ${s.missed.slice(0,3).join(', ')}${s.missed.length>3?` and ${s.missed.length-3} more`:''}`:''):
   s.state==='unchecked'?h('span',{},'Not checked. ',add&&admin()?Button({label:add[0],variant:'text',className:'sec-inline-btn',onClick:()=>ctx.goTab(add[1],add[2])}):''):s.state==='done'?s.seen?h('span',{},'cState sees this, since ',longDate(s.at)):h('span',{},`Done by ${s.by}, ${longDate(s.at)}`):s.again?'You did this more than 180 days ago. Look again':null;
  const open_=t.findings.filter(f=>f.asset),assets=[...new Map(open_.filter(f=>['host','server'].includes(f.asset.type)).map(f=>[f.asset.type+':'+f.asset.id,f.asset])).values()].filter(rowOf),buttons=[];
  if(s.action&&(admin()||s.action.kind==='open')){
   const worst=t.findings[0];
   if(s.action.kind==='reach'){if(assets.length>1)buttons.push(SplitButton({label:s.action.label,icon:actionIcon(s.action),variant:primary?'primary':'secondary',menuLabel:'Choose another one',onClick:()=>who(rowOf(assets[0])).catch(say),items:assets.slice(0,12).map(asset=>({label:rowOf(asset).name,icon:asset.type==='host'?'globe':'hard-drives',onClick:()=>who(rowOf(asset)).catch(say)}))}));else buttons.push(Button({label:assets.length?s.action.label:'See who can reach it',variant:primary&&assets.length?'primary':'secondary',onClick:()=>assets.length?who(rowOf(assets[0])).catch(say):toLanes()}));}
   else if(s.action.kind!=='fix'||worst)buttons.push(Button({label:s.action.label,icon:actionIcon(s.action),variant:primary?'primary':'secondary',onClick:(e,b)=>run(s.action,{finding:worst?.id,threat:t.id,button:b})}));
  }
  if(admin()&&!s.auto&&!s.after&&!s.seen)buttons.push(done?Button({label:'Not done',variant:'text',icon:'arrow-counter-clockwise',ariaLabel:`Not done: ${s.title}`,onClick:(e,b)=>busy(b,()=>set('todo'))}):Button({label:'Mark as done',icon:'check',variant:!primary&&!s.action?'secondary':'text',ariaLabel:`Mark as done: ${s.title}`,onClick:(e,b)=>busy(b,()=>set('done'))}));
  const how=[s.how?h('p',{class:'sec-prose'},s.how):null,...s.commands.map((line,at)=>copyBox(s.commands.length>1?`Command ${at+1}`:'Command',line))].filter(Boolean);
  return h('li',{class:'sec-step','data-step':s.id,'data-state':done?'done':'todo'},h('span',{class:'ui-step-marker','aria-hidden':'true'},done?icon('check'):String(index)),
   h('div',{class:'ui-step-body'},h('div',{class:'sec-step-top'},h('p',{class:'ui-step-title'},done?h('span',{class:'ui-sr'},'Done: '):null,s.title),h('span',{class:'sec-first-time'},minutes(s.minutes))),s.stops&&s.stops!=='Nothing.'?h('p',{class:'ui-step-note'},'Stops working: ',s.stops):null,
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
  const tell=()=>advice.draw(kind,()=>h('div',{class:'sec-ask'},h('h3',{},kindOf().leave?'Leave it as it is':'Best place: '+LANE[kindOf().lane].toLowerCase()),h('p',{class:'sec-prose'},kindOf().advice),h('p',{class:'ui-hint'},'Stops working: '+kindOf().stops)));tell();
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
   hand.length?h('fieldset',{class:'sec-checks-set'},h('legend',{},'Turn these off by hand'),h('ul',{class:'sec-hand-list'},...hand.slice(0,30).map(row=>h('li',{},h('span',{class:'sec-check-name'},row.name),h('span',{class:'ui-hint'},row.note))))):null,
   field('Who is on duty? (optional)',duty),h('p',{class:'ui-hint'},'To choose what cState does on its own, open Setup, then Automation.'),error,h('div',{class:'actions'},submit,Button({label:'Cancel',variant:'text',onClick:()=>f.close()}))));
  f.open();focusSoft(until);
 }

 // J, K and Enter work as in Findings.
 document.addEventListener('keydown',event=>{
  if(state.tab!=='threats'||!root?.isConnected||event.metaKey||event.ctrlKey||event.altKey||document.querySelector('dialog.ui-sheet[open]')||event.target.matches?.('input,textarea,select,[contenteditable]')||!['j','k'].includes(event.key))return;
  const rows=[...root.querySelectorAll('.sec-threat')],at=rows.indexOf(document.activeElement);if(!rows.length)return;event.preventDefault();const row=rows[Math.max(0,Math.min(rows.length-1,event.key==='j'?at+1:at<0?0:at-1))];row.focus();row.scrollIntoView({block:'nearest'});
 });
 return {render,open,choose:options=>{if(options.filter&&FILTERS[options.filter])filter=options.filter;if(options.open)queueMicrotask(()=>open(options.open));},live:()=>false,
  poll:async active=>{if(!active||!root?.isConnected||sheet?.isOpen||formSheet?.isOpen||root.querySelector('.ui-confirm,.ui-menu:popover-open'))return;await play(await api('/threats'));}};
}
