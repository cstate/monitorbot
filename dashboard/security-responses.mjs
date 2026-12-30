// Responses: what cState did, what it does now, and what it asks a person. Also the step editor that rules use.
import {h,put,icon,Button,IconButton,busy,ConfirmAction,Switch,Tabs,Badge,EmptyState,Skeleton,Status,Disclosure,Diff,Row,Sheet,toast,field,focusSoft} from './ui.mjs';
import {query,longDate,ageEl,mono,plural,dollars,outLink,isWeb,untilText,lasted,clock,section,facts,choose,sheetHead,failed,slot,refocus} from './security-view.mjs';

const RESPONSE_STATE={asking:['warning','Needs approval'],running:['info','Running'],watching:['info','Watching'],done:['healthy','Done'],blocked:['warning','Blocked'],failed:['danger','Failed'],stopped:['neutral','Stopped'],undoing:['info','Undoing'],undone:['neutral','Undone']};
const STEP_STATE={waiting:['neutral','Not started'],asking:['warning','Needs approval'],queued:['info','Waiting for a runner'],running:['info','Running'],done:['healthy','Done'],blocked:['warning','Blocked'],failed:['danger','Failed'],skipped:['neutral','Skipped'],undone:['neutral','Undone']};
const STEP_ICON={done:'check',asking:'hand-palm',blocked:'pause',failed:'x',running:'play',queued:'hourglass-medium',undone:'arrow-counter-clockwise',skipped:'caret-right'};
const ENDED=['done','failed','stopped','undone'];
const isEnded=r=>ENDED.includes(r.state);
export const SIGNAL_NAME={package:'Dependency',server:'Server',surface:'Host',finding:'Code finding',secret:'Secret',supplier:'Supplier',update:'Ordinary updates'};
export const PHASE_NAME={contain:'Contain',fix:'Fix',ship:'Ship',tell:'Tell',undo:'Undo'};
export const SHIELD_NAME={under_attack:'Under Attack mode',ip_gate:'Let only your addresses in',block_path:'Block a path'};
export const DELIVER_NAME={patch:'Show the diff only',pr:'Open a pull request',push:'Commit to the branch after the checks pass'};
export const ACTION_NAME={agent:'Let an agent write a fix',update:'Update the package',command:'Run a command on a runner',open:'Open an agent on your Mac',cloud_agent:'Start a cloud agent',shield:'Raise a shield',webhook:'Call a webhook',page:'Page the person on call'};
const CLOUD=['copilot','cursor','github_workflow'],WITH_AGENT=['agent','update','open'],WITH_RUNNER=['agent','update','open','command'],WITH_DELIVERY=['agent','update'],WITH_CONNECTION=['cloud_agent','shield','webhook'],WITH_TEXT=['agent','open','cloud_agent'];
const connectionKinds=action=>({cloud_agent:CLOUD,shield:['cloudflare'],webhook:['webhook']})[action]||[];
const SAME={agent:'fix',update:'fix',command:'fix',open:'contain',cloud_agent:'fix',shield:'contain',webhook:'tell',page:'tell'};

// One line about who decides now. Setup and the list share it.
export function modeText(overview){
 const a=overview?.autonomy||{};
 if(!overview?.runners?.total&&!overview?.connections)return 'There is no runner and no connection yet, so rules cannot start work.';
 return {learning:a.acts_from?`cState asks before it changes anything until ${longDate(a.acts_from)}. After that your rules decide.`:'cState asks before it changes anything.',auto:'cState acts by itself where a rule allows it.',ask:'cState asks before it changes anything.',off:'Rules start nothing. You can still start a response by hand.'}[a.mode]||'';
}
// A short question with yes and no, in place. It is for a form that needs one more confirmation.
export function confirmBox({message,confirmLabel,keepLabel='Go back',onConfirm,onKeep}){
 const error=h('p',{class:'ui-error',role:'alert'});
 const yes=Button({label:confirmLabel,variant:'danger',className:'ui-confirm-yes',onClick:(e,b)=>busy(b,async()=>{try{await onConfirm();}catch(problem){error.textContent=problem.message;}},'Working…')});
 const keep=Button({label:keepLabel,onClick:onKeep});
 const el=h('div',{class:'ui-confirm',role:'group','aria-label':message},h('p',{class:'ui-confirm-text'},message),h('div',{class:'actions'},yes,keep),error);
 el.focusKeep=()=>keep.focus();
 return el;
}
export const shieldQuestion=step=>({under_attack:`Raise Under Attack mode for ${step.minutes||60} minutes? Every visitor sees a check page first.`,ip_gate:`Let only your addresses in for ${step.minutes||60} minutes? Everyone else is blocked.`,block_path:`Block ${step.path||'this path'} for ${step.minutes||60} minutes? Nobody can open it.`})[step.shield]||'Raise this shield?';

/* ================= Step editor ================= */
// Rules and responses that start by hand use the same steps. `approval` adds the choice "ask first", which only a rule has.
export function stepEditor({steps=[],runners=[],connections=[],approval=false}){
 const list=steps.length?steps.map(step=>structuredClone(step)):[{action:'agent',phase:'fix',deliver:'pr',approval:'auto'}];
 const agents=[...new Map(runners.flatMap(r=>r.agents||[]).map(a=>[a.id,a.name||a.id]))],commands=new Map();
 for(const r of runners)for(const c of r.commands||[])if(!commands.has(c.name))commands.set(c.name,c);
 const el=h('div',{class:'sec-steps-edit'});
 const text=(step,key,props={})=>{const input=h('input',{type:'text',autocomplete:'off',spellcheck:'false',...props,prop:{value:step[key]??''}});input.addEventListener('input',()=>{step[key]=input.value;});return input;};
 const number=(step,key,props)=>{const input=h('input',{type:'number',inputmode:'numeric',min:'5',max:'1440',step:'5',...props,prop:{value:step[key]??''}});input.addEventListener('input',()=>{step[key]=input.value===''?null:Number(input.value);});return input;};
 function card(step,index){
  const fields=[],usable=action=>!WITH_CONNECTION.includes(action)||connections.some(c=>connectionKinds(action).includes(c.kind));
  const action=choose('action',Object.entries(ACTION_NAME).map(([id,name])=>[id,usable(id)?name:name+' (needs a connection)',!usable(id)&&step.action!==id]),step.action,value=>{step.action=value;step.phase=SAME[value];step.connection=null;draw(index);});
  fields.push(field('What to do',action));
  if(step.action==='command'){
   const known=commands.get(step.command);
   fields.push(commands.size?field('Command',choose('command',[['','Choose a command'],...[...commands.values()].map(c=>[c.name,c.title&&c.title!==c.name?`${c.title} (${c.name})`:c.name]),...(step.command&&!known?[[step.command,`${step.command} (no runner offers it now)`]]:[])],step.command,value=>{step.command=value;step.params={};step.phase=commands.get(value)?.phase||'fix';draw(index);}))
    :field('Command',text(step,'command',{placeholder:'update-packages'}),'The name of a command in the runner file. No runner offers a command yet.'));
   const names=[...new Set([...(known?.params||[]),...Object.keys(step.params||{})])];
   step.params||={};
   for(const name of names){const input=h('input',{type:'text',autocomplete:'off',spellcheck:'false',prop:{value:step.params[name]||''}});input.addEventListener('input',()=>{step.params[name]=input.value;});fields.push(field(name,input,name==='server'?'Leave it empty to use the server of the finding.':undefined));}
   if(!known||known.undo)fields.push(field('Undo after (minutes)',number(step,'minutes',{placeholder:'Keep it'}),'Leave it empty to keep the change.'));
  }
  if(WITH_CONNECTION.includes(step.action)){
   const fit=connections.filter(c=>connectionKinds(step.action).includes(c.kind));
   step.connection||=fit[0]?.id||null;
   fields.push(field('Connection',choose('connection',fit.length?fit.map(c=>[c.id,c.name]):[['','Add a connection in Setup first']],step.connection,value=>{step.connection=value;draw(index);})));
  }
  if(step.action==='shield'){
   step.shield||='under_attack';step.minutes??=60;
   const gate=connections.find(c=>c.id===step.connection)?.config?.allow_ips?.length;
   fields.push(field('Shield',choose('shield',Object.entries(SHIELD_NAME).map(([id,name])=>[id,id==='ip_gate'&&!gate?name+' (add your addresses first)':name,id==='ip_gate'&&!gate]),step.shield,value=>{step.shield=value;draw(index);})),
    field('Minutes',number(step,'minutes',{required:true}),'The shield lowers itself after this time.'));
   if(step.shield==='block_path')fields.push(field('Path',text(step,'path',{placeholder:'/admin'})));
  }
  if(WITH_DELIVERY.includes(step.action))fields.push(field('Result',choose('deliver',Object.entries(DELIVER_NAME),step.deliver||'pr',value=>{step.deliver=value;}),'The runner file must allow this too.'));
  if(WITH_AGENT.includes(step.action))fields.push(field('Agent',choose('agent',[['any','Any agent'],...agents,...(step.agent&&step.agent!=='any'&&!agents.some(a=>a[0]===step.agent)?[[step.agent,step.agent]]:[])],step.agent||'any',value=>{step.agent=value;})));
  if(WITH_RUNNER.includes(step.action)&&runners.length>1)fields.push(field('Runner',choose('runner',[['any','Any runner'],...runners.map(r=>[r.id,r.name])],step.runner||'any',value=>{step.runner=value;})));
  const more=[];
  if(WITH_TEXT.includes(step.action)){const area=h('textarea',{rows:'2',maxlength:'2000',prop:{value:step.instructions||''}});area.addEventListener('input',()=>{step.instructions=area.value;});more.push(field('Instructions (optional)',area));}
  if(approval&&step.action!=='page')more.push(Switch({label:'Ask first',hint:'A person approves this step before it runs.',checked:step.approval==='ask',onChange:value=>{step.approval=value?'ask':'auto';}}));
  const move=(from,to)=>{list.splice(to,0,...list.splice(from,1));draw(to);};
  return h('li',{class:'sec-step-card'},h('div',{class:'sec-step-card-head'},h('strong',{},`Step ${index+1}`),h('span',{class:'sec-cost'},PHASE_NAME[step.phase]||''),
   list.length>1?h('div',{class:'sec-order'},IconButton({icon:'caret-up',ariaLabel:`Move step ${index+1} up`,disabled:index===0,onClick:()=>move(index,index-1)}),IconButton({icon:'caret-down',ariaLabel:`Move step ${index+1} down`,disabled:index===list.length-1,onClick:()=>move(index,index+1)}),IconButton({icon:'trash',ariaLabel:`Remove step ${index+1}`,onClick:()=>{list.splice(index,1);draw(Math.max(0,index-1));}})):null),
   h('div',{class:'sec-step-fields'},...fields),...more);
 }
 function draw(focus=null){
  const add=Button({label:'Add a step',icon:'plus',disabled:list.length>=8,onClick:()=>{list.push({action:'page',phase:'tell',approval:'auto'});draw(list.length-1);}});
  el.replaceChildren(h('ol',{class:'sec-step-cards'},...list.map(card)),h('div',{class:'actions'},add));
  if(focus!=null)el.querySelectorAll('.sec-step-card select[name=action]')[focus]?.focus({preventScroll:true});
 }
 draw();
 // Only the fields that belong to the action leave the editor.
 el.value=()=>list.map(step=>{
  const out={phase:step.phase||SAME[step.action],action:step.action};
  if(approval)out.approval=step.approval==='ask'?'ask':'auto';
  if(WITH_AGENT.includes(step.action))out.agent=step.agent||'any';
  if(WITH_RUNNER.includes(step.action))out.runner=step.runner||'any';
  if(WITH_DELIVERY.includes(step.action))out.deliver=step.deliver||'pr';
  if(step.action==='command'){out.command=(step.command||'').trim();out.params=Object.fromEntries(Object.entries(step.params||{}).filter(([,value])=>value));}
  if(step.action==='shield'||step.action==='command'&&step.minutes)out.minutes=step.minutes;
  if(WITH_CONNECTION.includes(step.action))out.connection=step.connection;
  if(step.action==='shield'){out.shield=step.shield;if(step.shield==='block_path')out.path=(step.path||'').trim();}
  if(WITH_TEXT.includes(step.action)&&step.instructions?.trim())out.instructions=step.instructions.trim();
  return out;
 });
 el.problem=()=>{for(const [i,step] of el.value().entries()){
  if(step.action==='command'&&!step.command)return `Step ${i+1}: choose a command.`;
  if(WITH_CONNECTION.includes(step.action)&&!step.connection)return `Step ${i+1}: choose a connection.`;
  if(step.shield==='block_path'&&!/^\/[\w./-]{0,200}$/.test(step.path))return `Step ${i+1}: the path starts with / and has letters, digits, dots, dashes and slashes.`;
  if(step.minutes!=null&&!(Number.isInteger(step.minutes)&&step.minutes>=5&&step.minutes<=1440))return `Step ${i+1}: minutes is 5 to 1440.`;
 }return '';};
 return el;
}

/* ================= The section ================= */
export function createView(ctx){
 const {api,state,admin}=ctx;
 let filter='all',repo='',limit=50,items=[],host=null,sheet=null,currentId=null,current=null,parts=null;
 const opened=new Set();
 const placeOf=r=>{const s=r.signal||{};return s.repo_id?(state.repos.find(x=>x.id===s.repo_id)?.name||s.repo_id):s.host||s.server_id||s.supplier||'';};
 const startedBy=r=>r.rule?`rule “${r.rule.name}”`:r.by&&r.by!=='rule'?r.by:'a rule';
 const stateBadge=r=>Badge({value:RESPONSE_STATE[r.state]?.[0]||'neutral',text:RESPONSE_STATE[r.state]?.[1]||r.state});
 // The step that explains where the response stands.
 const nowStep=r=>['asking','blocked','failed','running','queued'].map(s=>r.steps.find(step=>step.state===s)).find(Boolean);

 async function read(){
  const all=(await api('/responses'+query({repo,limit}))).responses,needs=state.overview?.needs_you||0;
  // An old response can still wait for a person, so it must not fall off the page.
  if(!repo&&all.filter(r=>r.needs_you).length<needs){const seen=new Set(all.map(r=>r.id));for(const r of (await api('/responses?needs_you=true&limit=200')).responses)if(!seen.has(r.id))all.push(r);}
  items=all;
 }
 async function render(live){
  await read();if(!live())return null;
  host=slot('div','sec-list-host');
  const tabs=Tabs({mode:'radio',label:'Which responses',idPrefix:'sec-resp',value:filter,items:[{id:'all',label:'All'},{id:'needs',label:'Needs you'},{id:'now',label:'Under way'},{id:'ended',label:'Ended'}],onChange:id=>{filter=id;draw();}});
  const pick=choose('repo',[['','Everything'],...state.repos.map(r=>[r.id,r.name])],repo,async value=>{repo=value;host.draw(['wait',value],()=>Skeleton({rows:4}));try{await read();draw();}catch(error){host.draw(['error',error.message],()=>failed('Responses did not load.',error,()=>ctx.redraw(false)));}},{'aria-label':'Repository'});
  draw();
  const r=state.overview?.responses||{};
  const numbers=[r.done_30d?`${plural(r.done_30d,'response')} done in 30 days`:'',r.median_reaction_ms!=null?`median reaction ${lasted(r.median_reaction_ms)}`:''].filter(Boolean).join(', ');
  return h('div',{class:'sec-responses'},h('div',{class:'sec-subhead'},h('p',{class:'sec-sub'},modeText(state.overview),numbers?` ${numbers[0].toUpperCase()+numbers.slice(1)}.`:''),admin()?Button({label:'Rules',icon:'list-checks',variant:'text',onClick:()=>ctx.goTab('setup',{part:'rules'})}):null),
   items.length||repo?h('div',{class:'sec-toolbar'},tabs,state.repos.length>1?pick:null):null,host);
 }
 const GROUPS=[['needs','Needs you',r=>r.needs_you],['now','Under way',r=>!r.needs_you&&!isEnded(r)],['ended','Ended',r=>!r.needs_you&&isEnded(r)]];
 function draw(){
  if(!host)return;
  host.draw([filter,repo,limit,items.map(r=>[r.id,r.state,r.needs_you,r.title,r.watch,r.steps.map(s=>[s.state,s.note,s.runner?.name])])],()=>{
   if(!items.length)return empty();
   const groups=GROUPS.filter(([id])=>filter==='all'||filter===id).map(([id,name,test])=>[id,name,items.filter(test)]).filter(([,,rows])=>rows.length);
   if(!groups.length)return EmptyState({icon:'tray',title:{needs:'Nothing needs you.',now:'Nothing is under way.',ended:'No response has ended yet.'}[filter],action:{label:'Show all',icon:'list-checks',onClick:()=>{filter='all';ctx.redraw();}}});
   return [...groups.map(([id,name,rows])=>h('section',{class:'sec-group'},h('h2',{class:'sec-group-title',id:'sec-resp-group-'+id},name,h('span',{class:'sec-group-count'},String(rows.length))),h('ul',{class:'sec-list','aria-labelledby':'sec-resp-group-'+id},...rows.map(row)))),
    items.length>=limit&&limit<200?Button({label:'Show more',icon:'caret-down',onClick:(e,b)=>busy(b,async()=>{limit=200;await read();draw();},'Loading…')}):null];
  });
 }
 function empty(){
  if(repo)return EmptyState({icon:'tray',title:'No response for this repository.',action:{label:'Show everything',icon:'x',onClick:()=>{repo='';ctx.redraw();}}});
  const o=state.overview||{};
  if(!o.runners?.total&&!o.connections)return EmptyState({icon:'plugs-connected',title:'Nothing can act yet.',text:admin()?'Add a runner or a connection. Then your rules can start work here.':'An admin adds a runner or a connection. Then rules can start work here.',action:admin()?{label:'Add a runner',icon:'plus',variant:'primary',onClick:()=>ctx.goTab('setup',{part:'runners',add:true})}:undefined});
  return EmptyState({icon:'tray',title:'No response yet.',text:'A rule starts a response when a finding fits it. You can also start one from a finding.',action:{label:'Open findings',icon:'list-checks',onClick:()=>ctx.goFindings()}});
 }
 function row(r){
  const step=nowStep(r),marks=h('span',{class:'sec-f-marks'});
  if(r.signal?.exploited)marks.append(Badge({value:'danger',text:'Known exploited'}));
  const line=r.state==='watching'&&r.watch?.until?`Watching, ends ${untilText(r.watch.until)}. ${r.watch.note||''}`:step?`${STEP_STATE[step.state]?.[1]||step.state}: ${step.title}${step.runner?` on ${step.runner.name}`:''}${step.note&&step.state!=='asking'?`. ${step.note}`:''}`:'';
  return Row(h('button',{type:'button',class:'sec-finding sec-response ui-reset','data-key':r.id,'aria-haspopup':'dialog',on:{click:()=>open(r.id)}},stateBadge(r),
   h('span',{class:'sec-f-main'},h('span',{class:'sec-f-title'},r.title),h('span',{class:'sec-f-meta'},[SIGNAL_NAME[r.signal?.kind]||'By hand',placeOf(r),startedBy(r)].filter(Boolean).join(', ')),line&&h('span',{class:'sec-f-meta sec-now'},line),marks),h('span',{class:'sec-f-age'},ageEl(r.created_at))));
 }

 /* ----- One response ----- */
 async function open(id){
  sheet||=Sheet({className:'sec-response-sheet',onClose:()=>{const id=currentId;currentId=null;current=null;parts=null;refocus(id);}});
  currentId=id;current=null;parts=null;opened.clear();
  sheetHead(sheet,'Loading response…');sheet.foot.replaceChildren();sheet.swap(Skeleton({rows:4}));sheet.open();
  try{await reread();ctx.wake();}
  catch(error){if(currentId!==id)return;sheetHead(sheet,'This response did not load.');sheet.swap(failed('This response did not load.',error,()=>open(id)));}
 }
 async function reread(){
  const id=currentId;if(!id)return;
  const {response}=await api('/responses/'+id);
  if(id===currentId)paint(response);
 }
 function paint(r){
  current=r;
  if(!parts){
   parts={ask:slot('div','sec-ask'),why:slot('div'),steps:h('ol',{class:'sec-steps'}),items:new Map(),watch:slot('div'),events:slot('div'),buttons:slot('div','ui-sheet-actions'),status:Status(),head:slot('div'),note:null};
   sheet.swap(parts.ask,parts.watch,section('Steps',parts.steps),parts.why,parts.events);
   sheet.foot.replaceChildren(parts.status,parts.buttons);
  }
  parts.head.draw([r.state,r.title],()=>{sheetHead(sheet,r.title,{lead:h('div',{class:'sec-sheet-badges'},stateBadge(r),r.signal?.exploited&&Badge({value:'danger',text:'Known exploited'}),r.signal?.severity&&r.signal.severity!=='info'&&Badge({value:r.signal.severity})),meta:h('p',{class:'sec-sheet-meta'},[SIGNAL_NAME[r.signal?.kind],placeOf(r)].filter(Boolean).join(', '),', started ',ageEl(r.created_at),` by ${startedBy(r)}`)});return null;});
  const asking=r.steps.filter(s=>s.state==='asking'),stuck=r.steps.filter(s=>['blocked','failed'].includes(s.state));
  parts.ask.draw([r.state,r.needs_you,asking.map(s=>s.id),stuck.map(s=>[s.id,s.state,s.note]),admin()],()=>{
   parts.note=null;
   if(asking.length){
    parts.note=h('textarea',{rows:'2',maxlength:'500','data-key':'note',placeholder:'For example: checked with the team.'});
    return [h('h3',{},asking.length===1?'cState asks before this step':`cState asks before these ${asking.length} steps`),h('ul',{class:'sec-ask-list'},...asking.map(s=>h('li',{},h('strong',{},s.title),s.shield&&h('span',{class:'sec-cost'},shieldQuestion(s).split('? ')[1]),details(s)))),admin()?field('Note (optional)',parts.note):h('p',{class:'sec-cost'},'An admin approves or denies this.')];
   }
   if(r.needs_you&&stuck.length)return [h('h3',{},r.state==='blocked'?'This cannot go on by itself':'A step failed'),h('ul',{class:'sec-ask-list'},...stuck.map(s=>h('li',{},h('strong',{},s.title),h('span',{},s.note||(s.state==='blocked'?'Nothing can run this step now.':'The step gave no reason.')))))];
   return null;
  });
  parts.watch.draw(r.watch,()=>r.watch&&section('Watch',h('p',{class:'sec-prose'},r.watch.for==='merge'?'cState waits for the pull request to merge.':'cState waits for proof that the problem is gone.',r.watch.until?` It stops waiting ${untilText(r.watch.until)}, on ${new Date(r.watch.until).toLocaleString([],{month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'})}.`:''),r.watch.note&&h('p',{class:'sec-cost'},r.watch.note)));
  paintSteps(r);
  parts.why.draw([r.signal,r.rule,r.by,r.reaction_ms],()=>why(r));
  parts.events.draw(r.events,()=>r.events?.length?section('What happened',h('ol',{class:'sec-timeline'},...r.events.map(e=>h('li',{},clock(e.at),h('span',{},e.text,e.by&&e.by!=='cState'?h('span',{class:'sec-cost'},` by ${e.by}`):''))))):null);
  parts.buttons.draw([r.state,r.needs_you,r.can_undo,asking.map(s=>[s.id,s.shield,s.minutes,s.path]),admin()],()=>buttons(r,asking));
  // The button that was pressed can be gone now. Focus stays in the sheet.
  if(sheet.isOpen&&document.activeElement===document.body)sheet.body.focus({preventScroll:true});
 }
 function why(r){
  const s=r.signal||{},ids=s.finding_ids||[];
  const link=ids.length===1?Button({label:'Open the finding',icon:'arrow-right',onClick:()=>ctx.openFinding(ids[0],{order:ids})}):ids.length?Button({label:`Open the ${ids.length} findings`,icon:'arrow-right',onClick:()=>ctx.openFinding(ids[0],{order:ids})}):null;
  const packages=s.packages||[];
  return section('Why it started',h('p',{class:'sec-prose'},s.title||r.title),s.detail&&h('p',{class:'sec-prose sec-lines'},s.detail),
   facts([['Started by',r.rule?`The rule “${r.rule.name}”`:r.by&&r.by!=='rule'?`${r.by}, by hand`:'A rule'],['Repository',s.repo_id?placeOf(r):null],['Server',s.server_id],['Host',s.host],['Supplier',s.supplier],['Reaction',r.reaction_ms!=null?lasted(r.reaction_ms):null],
    [packages.length===1?'Package':'Packages',packages.length?h('span',{class:'sec-stack'},...packages.slice(0,12).map(p=>h('span',{},mono(`${p.name} ${p.from||''}`.trim()),p.to?[' to ',mono(p.to)]:'')),packages.length>12?h('span',{},`and ${packages.length-12} more`):null):null]]),link&&h('div',{class:'actions sec-block-actions'},link));
 }
 // What exactly runs: the names the runner file knows, never more than the server said.
 const small=text=>text.slice(0,1).toLowerCase()+text.slice(1);
 function details(s){
  const params=Object.entries(s.params||{});
  const words=[s.command?['Command ',mono(s.command),...params.flatMap(([k,v])=>[' ',mono(`${k}=${v}`)])]:null,s.path?['Path ',mono(s.path)]:null,s.agent&&s.agent!=='any'?`Agent ${s.agent}`:null,s.connection?`Through ${s.connection.name}`:null,s.minutes?(s.action==='shield'?`${s.minutes} minutes`:`Undone after ${s.minutes} minutes`):null].filter(Boolean);
  return [words.length?h('span',{class:'sec-cost'},...words.flatMap((w,i)=>i?[', ',typeof w==='string'?small(w):Array.isArray(w)?[small(w[0]),...w.slice(1)]:w]:[w])):null,s.instructions?h('span',{class:'sec-cost sec-lines'},s.instructions):null];
 }
 const fold=(key,options)=>Disclosure({...options,open:opened.has(key),onToggle:value=>{value?opened.add(key):opened.delete(key);if(value)options.onOpen?.();}});
 function paintSteps(r){
  for(const [index,step] of r.steps.entries()){
   let li=parts.items.get(step.id);
   if(!li){li=slot('li','sec-step');parts.items.set(step.id,li);parts.steps.append(li);}
   li.dataset.state=step.state;
   li.draw(step,()=>stepBody(step,index));
   const pre=li.querySelector('.sec-log');if(pre&&step.state==='running')pre.scrollTop=pre.scrollHeight;
  }
 }
 function stepBody(step,index){
  const [tone,label]=STEP_STATE[step.state]||['neutral',step.state],x=step.result;
  const meta=[PHASE_NAME[step.phase],step.runner?.name&&`on ${step.runner.name}`,step.started_at&&step.ended_at?`took ${lasted(Date.parse(step.ended_at)-Date.parse(step.started_at))}`:null].filter(Boolean).join(', ');
  const body=[h('div',{class:'sec-step-top'},h('p',{class:'ui-step-title'},step.title),Badge({value:tone,text:label})),h('p',{class:'ui-step-note'},meta,step.started_at&&!step.ended_at?[', started ',ageEl(step.started_at)]:''),...details(step)];
  if(step.note)body.push(h('p',{class:'sec-prose'},step.note));
  if(step.undo_at&&!step.lowered&&step.state==='done')body.push(h('p',{class:'sec-prose'},step.action==='shield'?'The shield lowers itself ':'cState undoes this ',untilText(step.undo_at),'.'));
  if(step.lowered)body.push(h('p',{class:'sec-prose'},step.action==='shield'?'The shield is down again.':'This was undone.'));
  if(isWeb(step.link)&&step.link!==x?.pr_url)body.push(outLink(step.link,'Open it'));
  if(x){
   if(x.summary)body.push(h('p',{class:'sec-prose sec-lines'},x.summary));
   body.push(facts([['Agent',[x.agent,x.model].filter(Boolean).join(', ')],['Branch',x.branch&&mono(x.branch)],['Commit',x.commit&&mono(String(x.commit).slice(0,12))],['Pull request',x.pr_url&&outLink(x.pr_url,x.pr_url.replace(/^https?:\/\/(www\.)?/,''))],['AI cost',x.cost_cents>0?dollars(x.cost_cents):null]]));
   if(x.checks?.length)body.push(h('ul',{class:'sec-checks','aria-label':'Checks'},...x.checks.map((c,i)=>h('li',{'data-ok':String(!!c.ok)},h('div',{class:'sec-check-line'},icon(c.ok?'check-circle':'x-circle'),h('span',{},c.name),h('span',{class:'sec-cost'},c.ok?'passed':'failed',c.ms!=null?` in ${lasted(c.ms)}`:'')),!c.ok&&c.tail?fold(`${step.id}-check-${i}`,{title:'Last lines',children:[h('pre',{class:'sec-log',tabindex:'0'},c.tail)]}):null))));
   if(x.diff){const lines=x.diff.split('\n'),cut=lines.length>1500;body.push(fold(step.id+'-diff',{title:'Changes',meta:x.files?.length?plural(x.files.length,'file'):null,children:[cut?h('p',{class:'sec-cost'},`The first 1,500 of ${lines.length} lines.`):null,Diff({text:lines.slice(0,1500).join('\n'),label:'Changes'})].filter(Boolean)}));}
   else if(x.files?.length)body.push(fold(step.id+'-files',{title:'Files',meta:String(x.files.length),children:[h('ul',{class:'sec-files'},...x.files.slice(0,100).map(f=>h('li',{},icon('file-code'),mono(typeof f==='string'?f:f.path||''))))]}));
  }
  if(step.log)body.push(fold(step.id+'-log',{title:'Log',children:[h('pre',{class:'sec-log',tabindex:'0'},step.log)]}));
  const mark=STEP_ICON[step.state];
  return [h('span',{class:'ui-step-marker','aria-hidden':'true'},mark?icon(mark):String(index+1)),h('div',{class:'ui-step-body'},...body)];
 }
 function buttons(r,asking){
  if(!admin())return null;
  const send=(verb,done,body)=>async()=>{await api(`/responses/${r.id}/${verb}`,{method:'POST',body:body?.()||{}});toast({text:done});await reread();await after();};
  const plain=(options,verb,done,body)=>Button({...options,onClick:(e,b)=>busy(b,async()=>{try{await send(verb,done,body)();}catch(error){parts?.status.say(error.message,'error');}},'Working…')});
  const note=()=>{const text=parts?.note?.value.trim();return text?{note:text}:{};};
  const shield=asking.find(s=>s.action==='shield'),out=[];
  if(asking.length){
   out.push(shield?ConfirmAction({label:'Approve',icon:'check',variant:'primary',message:shieldQuestion(shield),confirmLabel:'Raise the shield',keepLabel:'Not now',onConfirm:send('approve','Approved.',note)}):plain({label:'Approve',icon:'check',variant:'primary'},'approve','Approved.',note));
   out.push(plain({label:'Deny',icon:'x'},'deny','Denied.',note));
  }
  if(['failed','blocked','stopped'].includes(r.state))out.push(plain({label:'Try again',icon:'arrows-clockwise',variant:'primary',title:'This also approves the steps'},'retry','Started again.'));
  if(r.can_undo)out.push(ConfirmAction({label:'Undo',icon:'arrow-counter-clockwise',variant:'secondary',message:'Undo what this response changed? cState takes back every step that it can.',confirmLabel:'Undo it',onConfirm:send('undo','Undoing.')}));
  if(!isEnded(r))out.push(ConfirmAction({label:'Stop',icon:'stop',variant:'secondary',message:'Stop this response? A running step ends, and the other steps do not start.',confirmLabel:'Stop it',keepLabel:'Keep going',onConfirm:send('stop','Stopped.')}));
  if(r.needs_you&&r.state!=='asking')out.push(plain({label:'Mark as seen',icon:'check',variant:'text'},'seen','Marked as seen.'));
  return out;
 }
 async function after(){await ctx.refreshCounts();if(state.tab==='responses'&&host?.isConnected){await read();draw();}ctx.wake();}

 /* ----- Start by hand ----- */
 // what: {finding} or {repo_id | server_id | host, title}
 let startSheet=null;
 async function start({finding=null,repo_id=null,server_id=null,host:hostName=null,title='',steps=null}={}){
  startSheet||=Sheet({className:'sec-form-sheet'});const s=startSheet;
  sheetHead(s,'Start a response');s.foot.replaceChildren();s.swap(Skeleton({rows:3}));s.open();
  let runners,connections;
  try{[runners,connections]=await Promise.all([api('/runners').then(d=>d.runners),api('/connections').then(d=>d.connections)]);}
  catch(error){s.swap(failed('This form did not load.',error,()=>start({finding,repo_id,server_id,host:hostName,title,steps})));return;}
  if(!runners.length&&!connections.length){s.swap(EmptyState({icon:'plugs-connected',title:'Nothing can act yet.',text:'Add a runner or a connection first.',action:{label:'Add a runner',icon:'plus',variant:'primary',onClick:()=>ctx.goTab('setup',{part:'runners',add:true})}}));return;}
  const type=finding?.asset?.type||(server_id?'server':hostName?'host':'repo');
  const first=steps||(type==='server'?[{action:'command',phase:'fix',command:runners.some(r=>r.commands?.some(c=>c.name==='update-packages'))?'update-packages':''}]:type==='host'?[{action:connections.some(c=>c.kind==='cloudflare')?'shield':'open',phase:'contain'}]:finding?.package||finding?.component?[{action:'update',phase:'fix',deliver:'pr'}]:[{action:'agent',phase:'fix',deliver:'pr'}]);
  const editor=stepEditor({steps:first,runners,connections}),error=h('p',{class:'ui-error',role:'alert'}),confirmHost=h('div');
  const name=h('input',{type:'text',maxlength:'200',autocomplete:'off',prop:{value:title}});
  const submit=Button({label:'Start response',icon:'play',variant:'primary',type:'submit'});
  const go=async()=>{
   const body=finding?{finding_id:finding.id}:{...(repo_id?{repo_id}:{}),...(server_id?{server_id}:{}),...(hostName?{host:hostName}:{}),title:name.value.trim()};
   const {response}=await api('/responses',{method:'POST',body:{...body,steps:editor.value()}});
   await s.close();await open(response.id);await after();
  };
  const actions=h('div',{class:'actions'},submit,Button({label:'Cancel',variant:'text',onClick:()=>s.close()}));
  const form=h('form',{class:'ui-form',novalidate:true,on:{submit:async event=>{
   event.preventDefault();error.textContent='';
   if(!finding&&!name.value.trim()){error.textContent='Give the response a title.';name.focus();return;}
   const problem=editor.problem();if(problem){error.textContent=problem;return;}
   const shield=editor.value().find(step=>step.action==='shield');
   if(shield){
    actions.hidden=true;
    const box=confirmBox({message:shieldQuestion(shield),confirmLabel:'Raise the shield',onConfirm:go,onKeep:()=>{confirmHost.replaceChildren();actions.hidden=false;submit.focus();}});
    confirmHost.replaceChildren(box);box.focusKeep();return;
   }
   try{await busy(submit,go,'Starting…');}catch(problem2){error.textContent=problem2.message;}
  }}},
   finding?h('p',{class:'sec-prose'},'For the finding ',h('strong',{},finding.title)):field('Title',name),
   h('p',{class:'ui-hint'},'Starting it is your approval. cState does not ask again. The runner file still decides what may run.'),editor,error,confirmHost,actions);
  s.swap(form);focusSoft(finding?editor.querySelector('select'):name);
 }

 return {render,open,start,choose:options=>{if(options.filter)filter=options.filter;if(options.open)queueMicrotask(()=>open(options.open));},
  live:active=>!!(current&&sheet?.isOpen&&!isEnded(current))||active&&items.some(r=>['running','undoing'].includes(r.state)),
  // The open sheet covers the list, so only one of them reads at a time.
  poll:async active=>{if(sheet?.isOpen&&currentId){if(!current||!isEnded(current))await reread();}else if(active&&host?.isConnected){await read();draw();}}};
}
