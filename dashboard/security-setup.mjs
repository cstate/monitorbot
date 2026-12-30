// Setup: who decides, the rules, the runners, the connections, and the settings of the scans.
import {h,icon,Button,IconButton,busy,ConfirmAction,Switch,Tabs,Badge,Meter,EmptyState,Collapse,Skeleton,Status,Disclosure,Row,Sheet,toast,field,fmt,focusSoft} from './ui.mjs';
import {SEVERITIES,SEVERITY_NAME,STEP_NAME,canBatch,query,longDate,ageEl,mono,plural,dollars,block,facts,choose,sheetHead,failed,slot,copyBox,untilText} from './security-view.mjs';
import {stepEditor,confirmBox,ACTION_NAME,SIGNAL_NAME,SHIELD_NAME} from './security-responses.mjs';

const MODES=[['learning','Learn first','cState asks before it changes anything. After seven days it acts by itself.'],['auto','Act by itself','cState runs the steps of a rule at once. A step marked “ask first” still waits for you.'],['ask','Always ask','cState prepares the work and waits for your approval.'],['off','Rules off','Rules start nothing. Findings and alerts still arrive.']];
const APPROVERS=[['smart','It depends on the step','An admin approves what nobody can take back: a commit to the branch, a command without an undo, a shield without an end, an agent on your computer. A responder approves the rest.'],['responder','Any responder','Everyone who can answer an ask approves every step. An admin still approves an agent on your computer.'],['admin','Only an admin','A responder can still deny a step.']];
const WAY={patch:'show a diff',pr:'open a pull request',push:'commit to the branch'};
const TOPIC={software:'has software with a known bug',intrusion:'shows signs of a break-in',exposure:'has an open port or a weak setting',health:'has a service that does not run'};
const SCOPE={package:'repo',finding:'repo',secret:'repo',update:'repo',server:'server',supplier:'supplier'};

export function createView(ctx){
 const {api,state,admin}=ctx;
 let part='rules',host=null,tabs=null,token=0,formSheet=null,runners=[],listSlot=null;
 const form=()=>{formSheet||=Sheet({className:'sec-form-sheet',onClose:()=>formSheet.body.replaceChildren()});formSheet.foot.replaceChildren();return formSheet;};
 async function render(live){
  tabs=Tabs({mode:'radio',label:'Parts of the setup',idPrefix:'sec-setup',value:part,items:[{id:'rules',label:'Rules'},{id:'runners',label:'Runners'},{id:'connections',label:'Connections'},{id:'ai',label:'AI and alerts'}],onChange:id=>{part=id;fill();}});
  host=h('div',{class:'sec-list-host'});await fill(true);
  return live()?h('div',{},h('div',{class:'sec-toolbar'},tabs),host):null;
 }
 async function fill(quiet=false){
  const mine=++token,which=part;listSlot=null;
  if(!quiet)host.replaceChildren(Skeleton({rows:4}));
  try{const content=await PARTS[which]();if(mine===token)host.replaceChildren(content);}
  catch(error){if(mine===token)host.replaceChildren(failed('This part did not load.',error,()=>fill()));}
 }
 const cancel=f=>Button({label:'Cancel',variant:'text',onClick:()=>f.close()});
 const adminOnly=what=>h('p',{class:'sec-sub'},`An admin changes ${what}.`);

 /* ----- Who decides, and the rules ----- */
 async function rulesPart(){
  const [settings,{rules,templates}]=await Promise.all([api('/settings'),api('/rules')]);state.settings=settings;
  return h('div',{class:'sec-setup'},autonomyBlock(settings.autonomy),settings.approvals?approvalsBlock(settings.approvals):null,rulesBlock(rules,templates));
 }
 function autonomyBlock(a){
  const status=Status(),confirmHost=h('div'),may=admin();
  const setMode=async mode=>{const {autonomy}=await api('/settings',{method:'PATCH',body:{autonomy:{mode}}});toast({text:'Saved.'});await ctx.refreshCounts();await fill(true);return autonomy;};
  const options=MODES.map(([id,name,text])=>{
   const input=h('input',{type:'radio',name:'autonomy',value:id,checked:a.mode===id?'':null,disabled:!may});
   input.addEventListener('change',()=>{
    confirmHost.replaceChildren();
    const back=()=>{confirmHost.replaceChildren();set.querySelector(`input[value="${a.mode}"]`).checked=true;};
    // Only this choice lets work start without a person, so it asks once more.
    if(id==='auto'){const box=confirmBox({message:'Let rules act without asking? Runners then change code and servers as their files allow.',confirmLabel:'Let rules act',keepLabel:'Not now',onConfirm:()=>setMode('auto'),onKeep:back});confirmHost.replaceChildren(box);box.focusKeep();return;}
    setMode(id).catch(error=>{back();status.say(error.message,'error');});
   });
   const when=id==='learning'&&a.mode==='learning'?h('span',{class:'sec-choice-when'},a.acts_from?['Acts by itself from ',h('strong',{},new Date(a.acts_from).toLocaleString([],{weekday:'long',month:'long',day:'numeric',hour:'2-digit',minute:'2-digit'})),'.']:'The seven days start with your first runner or connection.'):null;
   return h('label',{class:'sec-choice'},input,h('span',{},h('strong',{},name),h('span',{class:'ui-hint'},text),when));
  });
  const set=h('fieldset',{class:'sec-choices'},h('legend',{class:'ui-sr'},'Who decides'),...options);
  return block('Who decides',may?null:adminOnly('this'),set,confirmHost,status);
 }
 function approvalsBlock(value){
  const status=Status(),may=admin();
  const set=h('fieldset',{class:'sec-choices'},h('legend',{class:'ui-sr'},'Who approves a step'),...APPROVERS.map(([id,name,text])=>{
   const input=h('input',{type:'radio',name:'approvals',value:id,checked:value===id?'':null,disabled:!may});
   input.addEventListener('change',()=>api('/settings',{method:'PATCH',body:{approvals:id}}).then(()=>{value=id;status.say('');toast({text:'Saved.'});},error=>{set.querySelector(`input[value="${value}"]`).checked=true;status.say(error.message,'error');}));
   return h('label',{class:'sec-choice'},input,h('span',{},h('strong',{},name),h('span',{class:'ui-hint'},text)));
  }));
  return block('Who approves a step',may?null:adminOnly('this'),set,status);
 }
 function whenText(w){
  const what={package:'a package has a known bug',server:`a server ${TOPIC[w.topic]||'has a finding'}`,surface:'a host has a finding',finding:'the code has a confirmed finding',secret:'a secret is in the code',supplier:'a supplier has a confirmed breach',update:'ordinary updates are ready'}[w.signal]||w.signal;
  const scope=w.repo?`in ${state.repos.find(r=>r.id===w.repo)?.name||w.repo}`:w.server?`on ${w.server}`:w.supplier?`at ${w.supplier}`:'';
  return ['When '+what,scope,w.exploited?'and attackers use it':'',w.min_severity&&w.min_severity!=='info'?(w.min_severity==='critical'?'(critical)':`(${w.min_severity} or worse)`):''].filter(Boolean).join(' ')+'.';
 }
 const stepText=s=>(s.action==='command'?`Run ${s.command}`:s.action==='shield'?`Raise ${SHIELD_NAME[s.shield]||'a shield'}`:ACTION_NAME[s.action]||s.action)+(s.deliver?` and ${WAY[s.deliver]}`:'')+(s.approval==='ask'?' (asks first)':'');
 function rulesBlock(rules,templates){
  const box=slot('div');let list=rules;
  const send=async(ids,key)=>{
   const {rules:next}=await api('/rules/order',{method:'POST',body:{ids}});list=next;paint();
   // At the end of the list the same button is off, so focus goes to the other one.
   const [way,id]=key,at=box.querySelector(`[data-key="${way}-${CSS.escape(id)}"]`);(at&&!at.disabled?at:box.querySelector(`[data-key="${way==='up'?'down':'up'}-${CSS.escape(id)}"]`))?.focus({preventScroll:true});
   say.textContent=`Rule ${next.findIndex(r=>r.id===id)+1} of ${next.length}.`;
  };
  const say=h('span',{class:'ui-sr','aria-live':'polite'});
  const move=(index,delta)=>{const ids=list.map(r=>r.id),[id]=ids.splice(index,1);ids.splice(index+delta,0,id);return send(ids,[delta<0?'up':'down',id]).catch(error=>toast({text:error.message,tone:'error'}));};
  const arrow=(way,r,index)=>{const b=IconButton({icon:way==='up'?'caret-up':'caret-down',ariaLabel:`Move “${r.name}” ${way}`,disabled:way==='up'?index===0:index===list.length-1,onClick:()=>move(index,way==='up'?-1:1)});b.dataset.key=`${way}-${r.id}`;return b;};
  const paint=()=>box.draw([list,admin()],()=>list.length?h('ol',{class:'sec-list sec-rules'},...list.map((r,index)=>h('li',{class:'sec-rule','data-off':String(!r.enabled)},
   h('span',{class:'sec-rule-n','aria-hidden':'true'},String(index+1)),
   h('div',{class:'sec-f-main'},h('span',{class:'sec-f-title'},r.name),h('span',{class:'sec-f-meta'},whenText(r.when)),h('ol',{class:'sec-rule-steps'},...r.steps.map(s=>h('li',{},stepText(s)))),h('span',{class:'sec-f-meta'},r.fired?[`Started ${plural(r.fired,'response')}, last `,ageEl(r.last_fired_at)]:'Has not started a response yet')),
   admin()?h('div',{class:'sec-rule-act'},Switch({label:h('span',{},'Active',h('span',{class:'ui-sr'},`: ${r.name}`)),checked:r.enabled,onChange:async value=>{await api('/rules/'+r.id,{method:'PATCH',body:{enabled:value}});list=list.map(x=>x.id===r.id?{...x,enabled:value}:x);paint();}}),h('div',{class:'sec-order'},arrow('up',r,index),arrow('down',r,index),IconButton({icon:'pencil-simple',ariaLabel:`Edit “${r.name}”`,onClick:()=>openRule(r,templates)}))):null)))
   :EmptyState({icon:'list-checks',title:'No rule.',text:'Without rules nothing starts by itself. Add one from a template.',action:admin()?{label:'Add rule',icon:'plus',variant:'primary',onClick:()=>openRule(null,templates)}:undefined}));
  paint();
  return block('Rules',h('div',{class:'sec-subhead'},h('p',{class:'sec-sub'},'cState reads them from the top. The first rule that fits starts the response.'),admin()&&rules.length?Button({label:'Add rule',icon:'plus',onClick:()=>openRule(null,templates)}):null),box,say,admin()?null:adminOnly('the rules'));
 }
 async function openRule(rule,templates){
  const f=form(),editing=!!rule;sheetHead(f,editing?'Edit rule':'Add a rule');f.swap(Skeleton({rows:4}));f.open();
  let machines,connections,servers,suppliers;
  try{[machines,connections,servers,suppliers]=await Promise.all([api('/runners').then(d=>d.runners),api('/connections').then(d=>d.connections),api('/servers').then(d=>d.servers),api('/suppliers').then(d=>d.suppliers)]);}
  catch(error){f.swap(failed('This form did not load.',error,()=>openRule(rule,templates)));return;}
  const make=source=>{
   const w={signal:'package',exploited:null,min_severity:null,repo:null,server:null,supplier:null,...source?.when};
   const name=h('input',{type:'text',name:'name',maxlength:'80',autocomplete:'off',prop:{value:source?.name||''}});
   const scopeHost=h('div',{class:'ui-form'});
   const scope=()=>{
    const kind=SCOPE[w.signal],lists={repo:['Repository','Any repository',state.repos],server:['Server','Any server',servers],supplier:['Supplier','Any supplier',suppliers]}[kind],out=[];
    if(w.signal==='server')out.push(field('What is wrong',choose('topic',[['','Anything'],...Object.entries(TOPIC).map(([id,text])=>[id,'It '+text])],w.topic||'',value=>{w.topic=value||undefined;})));
    if(lists)out.push(field(lists[0],choose(kind,[['',lists[1]],...lists[2].map(x=>[x.id,x.name])],w[kind]||'',value=>{w[kind]=value||null;})));
    scopeHost.replaceChildren(...out);scopeHost.hidden=!out.length;
   };
   const signal=choose('signal',Object.entries(SIGNAL_NAME),w.signal,value=>{Object.assign(w,{signal:value,repo:null,server:null,supplier:null,topic:undefined});scope();});scope();
   const severity=choose('min_severity',[['','Any severity'],...SEVERITIES.slice(0,4).map((s,i)=>[s,i?`${SEVERITY_NAME[s]} or worse`:SEVERITY_NAME[s]])],w.min_severity||'',value=>{w.min_severity=value||null;});
   const exploited=Switch({label:'Only when attackers use it',hint:'cState reads this from the CISA list of exploited bugs.',checked:!!w.exploited,onChange:value=>{w.exploited=value||null;}});
   const editor=stepEditor({steps:source?.steps||[],runners:machines,connections,approval:true}),error=h('p',{class:'ui-error',role:'alert'}),submit=Button({label:editing?'Save rule':'Add rule',icon:editing?'check':'plus',variant:'primary',type:'submit'});
   const el=h('form',{class:'ui-form',novalidate:true,on:{submit:async event=>{
    event.preventDefault();error.textContent='';
    if(!name.value.trim()){error.textContent='Name the rule.';name.focus();return;}
    const problem=editor.problem();if(problem){error.textContent=problem;return;}
    const when={signal:w.signal,exploited:w.exploited,min_severity:w.min_severity,repo:w.repo,server:w.server,supplier:w.supplier,topic:w.topic||null},body={name:name.value.trim(),when,steps:editor.value()};
    try{await busy(submit,async()=>{editing?await api('/rules/'+rule.id,{method:'PATCH',body}):await api('/rules',{method:'POST',body});await f.close();toast({text:editing?'Saved the rule.':'Added the rule at the top.'});await fill(true);},'Saving…');}catch(problem2){error.textContent=problem2.message;}
   }}},field('Name',name),h('div',{class:'ui-form-row'},field('Starts on',signal),field('From severity',severity,'An exploited bug always passes.')),scopeHost,exploited,h('div',{class:'ui-field'},h('span',{class:'ui-field-label'},'Steps, in this order'),editor),error,h('div',{class:'actions'},submit,cancel(f)),
    editing?ConfirmAction({label:'Delete rule',icon:'trash',message:`Delete the rule “${rule.name}”?`,confirmLabel:'Delete rule',onConfirm:async()=>{await api('/rules/'+rule.id,{method:'DELETE'});await f.close();toast({text:'Deleted the rule.'});await fill(true);}}):null);
   el.first=name;return el;
  };
  if(editing){const el=make(rule);f.swap(el);focusSoft(el.first);return;}
  const holder=h('div'),pick=choose('template',[['','Start empty'],...templates.map((t,i)=>[i,t.name])],'',value=>{const t=templates[Number(value)];holder.replaceChildren(make(value===''?null:structuredClone(t)));});
  holder.append(make(null));f.swap(h('div',{class:'sec-stack-lg'},field('Template',pick),holder));focusSoft(pick);
 }

 /* ----- Runners ----- */
 async function runnersPart(){
  runners=(await api('/runners')).runners;
  if(!runners.length)return EmptyState({icon:'terminal-window',title:'No runner yet.',text:'A runner is a program on your own Mac or server. It does the work that cState asks for, and its own file says what it may do.',action:admin()?{label:'Add a runner',icon:'plus',variant:'primary',onClick:addRunner}:undefined});
  const box=slot('div');listSlot=box;paintRunners();
  return h('div',{},h('div',{class:'sec-subhead'},h('p',{class:'sec-sub'},'The file on each computer decides what its runner may do. You cannot change it from here.'),admin()?Button({label:'Add a runner',icon:'plus',variant:'primary',onClick:addRunner}):null),box);
 }
 // The time of the last contact changes all the time. It is not a reason to draw the list again.
 function paintRunners(){listSlot?.draw(runners.map(({last_seen_at,...r})=>[r,!!last_seen_at]),()=>h('ul',{class:'sec-list'},...runners.map(runnerRow)));}
 const opened=new Set();
 function runnerRow(r){
  const badge=r.paused?Badge({value:'neutral',text:'Paused'}):r.online?Badge({value:'healthy',text:'Online'}):r.last_seen_at?Badge({value:'danger',text:'Offline'}):Badge({value:'warning',text:'Not connected yet'});
  const lines=rows=>h('ul',{class:'sec-lines-list'},...rows.map(([name,meta])=>h('li',{},h('span',{class:'sec-line-main'},name),h('span',{class:'sec-line-meta'},meta))));
  const may=[
   r.agents?.length?h('div',{},h('h4',{},'Agents'),lines(r.agents.map(a=>[a.name||a.id,[a.version,a.model,a.local?'the model runs on this computer':null].filter(Boolean).join(', ')]))):null,
   r.repos?.length?h('div',{},h('h4',{},'Repositories'),lines(r.repos.map(x=>[mono(x.address||x.name),`may ${(x.deliver||[]).map(w=>WAY[w]).join(', ')||'show a diff'}${x.checks?.length?`, checks: ${x.checks.join(', ')}`:', no checks'}`]))):null,
   r.commands?.length?h('div',{},h('h4',{},'Commands'),lines(r.commands.map(c=>[h('span',{},c.title,' ',mono(c.name)),[c.params?.length?`asks for ${c.params.join(', ')}`:null,c.undo?'can be undone':'cannot be undone'].filter(Boolean).join(', ')]))):null,
   r.servers?.length||r.live_tests?.length?facts([['Reads servers',r.servers?.join(', ')],['Tests live',r.live_tests?.join(', ')]]):null].filter(Boolean);
  const act=admin()?h('div',{class:'sec-item-act actions'},Button({label:r.paused?'Resume':'Pause',icon:r.paused?'play':'pause',onClick:(e,b)=>busy(b,async()=>{try{await api('/runners/'+r.id,{method:'PATCH',body:{paused:!r.paused}});await afterRunner();}catch(error){toast({text:error.message,tone:'error'});}})}),
   Button({label:'Rename',icon:'pencil-simple',onClick:()=>nameSheet('Rename runner',r.name,'Save name',async name=>{await api('/runners/'+r.id,{method:'PATCH',body:{name}});await formSheet.close();toast({text:'Saved the name.'});await afterRunner();})}),
   ConfirmAction({label:'Remove',icon:'trash',message:`Remove ${r.name}? Its token stops working and its current work fails.`,confirmLabel:'Remove runner',onConfirm:async()=>{await api('/runners/'+r.id,{method:'DELETE'});toast({text:`Removed ${r.name}.`});await afterRunner();}})):null;
  return Row(h('div',{class:'sec-item sec-item-tall'},h('span',{class:'sec-f-main'},h('span',{class:'sec-item-title'},h('span',{class:'sec-f-title'},r.name),badge),
   h('span',{class:'sec-f-meta'},[r.host,{darwin:'macOS',linux:'Linux'}[r.platform]||r.platform,r.version?`version ${r.version}`:null].filter(Boolean).join(', ')||'Run the command on the computer to connect it.',!r.online&&r.last_seen_at?[', last seen ',ageEl(r.last_seen_at)]:''),
   r.job?h('span',{class:'sec-f-meta sec-now'},`Works on: ${r.job.title}`):null,r.last_seen_at&&(!r.sandbox||r.sandbox==='off')?h('span',{class:'sec-f-meta sec-now'},'This runner reports no sandbox. An agent there can read what its user can read.'):null),act,
   may.length?h('div',{class:'sec-item-more'},Disclosure({title:'What it may do',meta:[plural(r.repos?.length||0,'repository','repositories'),plural(r.commands?.length||0,'command')].join(', '),open:opened.has(r.id),onToggle:value=>{value?opened.add(r.id):opened.delete(r.id);},children:may})):null));
 }
 async function afterRunner(){await ctx.refreshCounts();if(host?.isConnected&&part==='runners')await fill(true);}
 function nameSheet(title,value,label,save,{hint,intro,placeholder}={}){
  const f=form(),name=h('input',{type:'text',name:'name',maxlength:'60',autocomplete:'off',placeholder,prop:{value}}),error=h('p',{class:'ui-error',role:'alert'}),submit=Button({label,icon:'check',variant:'primary',type:'submit'});
  sheetHead(f,title);
  f.swap(h('form',{class:'ui-form',novalidate:true,on:{submit:async event=>{event.preventDefault();error.textContent='';if(!name.value.trim()){error.textContent='Enter a name.';name.focus();return;}try{await busy(submit,()=>save(name.value.trim()),'Saving…');}catch(problem){error.textContent=problem.message;}}}},intro?h('p',{class:'sec-prose'},intro):null,field('Name',name,hint),error,h('div',{class:'actions'},submit,cancel(f))));
  f.open();focusSoft(name);
 }
 function addRunner(){
  nameSheet('Add a runner','','Create runner',async name=>{
   const {runner,token:secret}=await api('/runners',{method:'POST',body:{name}});
   const f=form();sheetHead(f,`${runner.name} is ready to connect`);
   f.swap(h('div',{class:'sec-stack-lg'},h('div',{class:'sec-once'},h('p',{},h('strong',{},'Copy the token now.'),' cState shows it only this one time.'),copyBox('Token',secret)),
    h('ol',{class:'sec-guide'},h('li',{},h('p',{},'Run this command on the computer that does the work.'),copyBox('Command','cstate runner init')),h('li',{},h('p',{},'Give it this address and the token.'),copyBox('Address',location.origin)),h('li',{},h('p',{},'List in the runner file what the runner may do. It does nothing that is not in the file.'))),
    h('div',{class:'actions'},Button({label:'I saved the token',icon:'check',variant:'primary',onClick:()=>f.close()}))));
   await afterRunner();ctx.wake();
  },{intro:'The runner asks cState for work. cState never connects to the computer.',hint:'For example Studio Mac.',placeholder:'Studio Mac'});
 }

 /* ----- Connections and shields ----- */
 async function connectionsPart(){
  if(!admin())return EmptyState({icon:'lock-key',title:'Only an admin sees the connections.'});
  const [{connections,kinds},{responses}]=await Promise.all([api('/connections'),api('/responses?limit=200')]);
  const up=responses.flatMap(r=>r.steps.filter(s=>s.action==='shield'&&s.state==='done'&&s.undo_at&&!s.lowered).map(s=>({r,s})));
  if(!connections.length)return EmptyState({icon:'plugs-connected',title:'No connection yet.',text:'Connect Cloudflare to raise a shield, a cloud agent to fix code, or a webhook of your own.',action:{label:'Add a connection',icon:'plus',variant:'primary',onClick:()=>openConnection(null,kinds)}});
  const nameOf=kind=>kinds.find(k=>k.kind===kind)?.name||kind;
  return h('div',{class:'sec-setup'},
   up.length?h('section',{class:'sec-block'},h('h2',{},up.length===1?'A shield is up':`${up.length} shields are up`),h('ul',{class:'sec-list'},...up.map(({r,s})=>Row(h('div',{class:'sec-item'},h('span',{class:'sec-f-main'},h('span',{class:'sec-f-title'},SHIELD_NAME[s.shield]||s.title,s.path?[' ',mono(s.path)]:''),h('span',{class:'sec-f-meta'},s.connection?.name?`${s.connection.name}, lowers itself `:'Lowers itself ',untilText(s.undo_at))),h('div',{class:'sec-item-act actions'},ConfirmAction({label:'Lower now',icon:'shield-slash',variant:'secondary',message:r.steps.length>1?'Lower the shield now? cState also takes back the other changes of this response.':'Lower the shield now? Visitors reach the site directly again.',confirmLabel:'Lower the shield',onConfirm:async()=>{await api(`/responses/${r.id}/undo`,{method:'POST',body:{}});toast({text:'Lowering the shield.'});await ctx.refreshCounts();await fill(true);}}),Button({label:'Open response',icon:'arrow-right',onClick:()=>ctx.response(r.id)}))))))):null,
   h('section',{class:'sec-block'},h('div',{class:'sec-subhead'},h('p',{class:'sec-sub'},'These services act for you through their own API. Tokens are stored encrypted and never shown again.'),Button({label:'Add a connection',icon:'plus',variant:'primary',onClick:()=>openConnection(null,kinds)})),
    h('ul',{class:'sec-list'},...connections.map(c=>connectionRow(c,kinds,nameOf)))));
 }
 function connectionRow(c,kinds,nameOf){
  const result=h('div',{class:'sec-test','aria-live':'polite'}),kind=kinds.find(k=>k.kind===c.kind);
  const line=(ok,text)=>result.replaceChildren(h('p',{class:'sec-test-line','data-tone':ok?null:'error'},icon(ok?'check-circle':'warning'),text));
  const test=Button({label:'Test',icon:'plugs-connected',onClick:(e,b)=>busy(b,async()=>{try{const r=await api(`/connections/${c.id}/test`,{method:'POST',body:{}});line(r.ok,r.note||(r.ok?'It works.':'The test failed.'));}catch(error){line(false,error.message);}},'Testing…')});
  const config=(kind?.fields||[]).filter(x=>!x.secret&&c.config?.[x.name]?.length).map(x=>[x.label.split(',')[0],mono(Array.isArray(c.config[x.name])?c.config[x.name].join(', '):c.config[x.name])]);
  return Row(h('div',{class:'sec-item sec-item-tall'},h('span',{class:'sec-f-main'},h('span',{class:'sec-item-title'},h('span',{class:'sec-f-title'},c.name),c.name!==nameOf(c.kind)?Badge({value:'neutral',quiet:true,text:nameOf(c.kind)}):null),h('span',{class:'sec-f-meta'},kind?.does||''),h('span',{class:'sec-f-meta'},'Token ',mono(c.secret_hint||'saved'),c.last_used_at?[', last used ',ageEl(c.last_used_at)]:', not used yet'),result),
   h('div',{class:'sec-item-act actions'},c.kind==='cloudflare'?Button({label:'Raise a shield',icon:'shield',onClick:()=>ctx.start({title:`Shield through ${c.name}`,steps:[{phase:'contain',action:'shield',connection:c.id,shield:'under_attack',minutes:60}]})}):null,test,Button({label:'Edit',icon:'pencil-simple',onClick:()=>openConnection(c,kinds)}),
    ConfirmAction({label:'Remove',icon:'trash',message:`Remove ${c.name}? Rules that use it cannot run that step any more.`,confirmLabel:'Remove connection',onConfirm:async()=>{await api('/connections/'+c.id,{method:'DELETE'});toast({text:`Removed ${c.name}.`});await ctx.refreshCounts();await fill(true);}})),
   config.length?h('div',{class:'sec-item-more'},facts(config)):null));
 }
 function openConnection(c,kinds){
  const f=form(),editing=!!c;let kind=kinds.find(k=>k.kind===c?.kind)||kinds[0];
  sheetHead(f,editing?`Edit ${c.name}`:'Add a connection');
  const does=h('p',{class:'ui-hint'}),name=h('input',{type:'text',name:'name',maxlength:'60',autocomplete:'off',prop:{value:c?.name||''}}),fieldsHost=h('div',{class:'ui-form'}),error=h('p',{class:'ui-error',role:'alert'}),submit=Button({label:editing?'Save changes':'Add connection',icon:editing?'check':'plus',variant:'primary',type:'submit'});
  let inputs=new Map();
  const show=()=>{
   inputs=new Map();does.textContent=kind.does;name.placeholder=kind.name;
   fieldsHost.replaceChildren(...kind.fields.map(x=>{
    const now=c?.config?.[x.name],input=h('input',{type:x.secret?'password':'text',name:x.name,autocomplete:'off',spellcheck:'false',placeholder:x.secret&&editing?`Unchanged (${c.secret_hint||'saved'})`:null,prop:{value:x.secret?'':Array.isArray(now)?now.join(', '):now||''}});
    inputs.set(x.name,{x,input});return field(x.label+(x.required?'':' (optional)'),input,x.list?'Separate them with commas.':x.secret?'It is stored encrypted and never shown again.':undefined);
   }));
  };
  const pick=choose('kind',kinds.map(k=>[k.kind,k.name]),kind.kind,value=>{kind=kinds.find(k=>k.kind===value);show();},{disabled:editing});show();
  f.swap(h('form',{class:'ui-form',novalidate:true,on:{submit:async event=>{
   event.preventDefault();error.textContent='';const body=editing?{}:{kind:kind.kind};if(name.value.trim())body.name=name.value.trim();
   for(const {x,input} of inputs.values()){const value=input.value.trim();if(x.secret&&!value&&editing)continue;if(x.required&&!value){error.textContent=`${x.label} is needed.`;input.focus();return;}body[x.name]=x.list?value.split(/[\s,]+/).filter(Boolean):value;}
   try{await busy(submit,async()=>{editing?await api('/connections/'+c.id,{method:'PATCH',body}):await api('/connections',{method:'POST',body});await f.close();toast({text:editing?'Saved the connection.':'Added the connection. Test it from the list.'});await ctx.refreshCounts();await fill(true);},'Saving…');}catch(problem){error.textContent=problem.message;}
  }}},field('Service',pick),does,field('Name (optional)',name),fieldsHost,error,h('div',{class:'actions'},submit,cancel(f))));
  f.open();focusSoft(editing?name:pick);
 }

 /* ----- AI, budgets, alerts and tools ----- */
 async function aiPart(){
  const [providers,settings,usage]=await Promise.all([admin()?api('/providers').catch(error=>({error:error.message})):{error:'Only an admin sees the AI keys.'},api('/settings').catch(error=>({error:error.message})),admin()?api('/usage'+query({month:state.usageMonth})).catch(error=>({error:error.message})):Promise.resolve(null)]);
  state.providers=providers.error?null:providers;state.settings=settings.error?null:settings;
  return h('div',{class:'sec-setup'},providersBlock(providers),limitsBlock(settings),usage?usageBlock(usage):null,toolsBlock());
 }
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
    result.replaceChildren(r.ok?h('div',{'data-tone':'ok'},h('p',{class:'sec-test-line'},icon('check-circle'),`Works. ${r.model} answered in ${fmt.number(r.latency_ms)}\u00a0ms.`),h('p',{class:'sec-cost'},r.retention_note||p.retention_note)):h('p',{class:'sec-test-line','data-tone':'error'},icon('warning'),r.error||'The test failed.'));
   }catch(error){result.replaceChildren(h('p',{class:'sec-test-line','data-tone':'error'},icon('warning'),error.message));}
  },'Testing…')});
  return Row(h('div',{class:'sec-provider'},h('div',{class:'sec-provider-main'},
   h('div',{class:'sec-provider-id'},h('strong',{},p.name),h('span',{class:'sec-repo-url'},`Key ${p.key_hint||'saved'}`),h('span',{class:'sec-repo-line'},`Triage: `,mono(p.triage_model),', review: ',mono(p.review_model)),canBatch(p)?h('span',{class:'sec-repo-line'},p.batch?'Half-price batch scans on for scheduled scans.':'Batch scans off.'):null),
   h('div',{class:'sec-provider-q'},h('span',{},quality),p.retention_note&&h('span',{class:'sec-cost'},p.retention_note)),
   admin()?h('div',{class:'sec-repo-actions'},test,Button({label:'Edit',icon:'pencil-simple',variant:'text',onClick:()=>openProviderSheet(p)})):null),
   q.warning?h('p',{class:'sec-warn'},icon('warning'),q.warning):null,result));
 }
 async function openProviderSheet(provider){
  const sheet=form(),editing=!!provider;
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
  // Only providers with a batch API get the switch. It starts on for a new key, because it halves the AI cost.
  const batch=Switch({label:'Half-price batch scans for scheduled scans',hint:'Scheduled scans use the provider’s batch API at half the AI cost. Results arrive within a day. Manual scans stay live unless you choose half price.',checked:editing?!!provider.batch:true});
  const batchBox=Collapse({className:'sec-batch',open:false,children:[batch]});
  const batchOn=()=>canBatch(editing?provider:kinds.find(k=>k.kind===kindSelect.value));
  const zdr=Switch({label:'Ask for zero data retention',hint:'Sends a request flag where the provider supports it.',checked:!!provider?.zdr});
  const error=h('p',{class:'ui-error',role:'alert'});
  const showKind=()=>{const k=kinds.find(x=>x.kind===kindSelect.value);retention.textContent=k?.retention_note||provider?.retention_note||'';batchBox.set(batchOn());};
  kindSelect.addEventListener('change',showKind);showKind();
  const submit=Button({label:editing?'Save changes':'Add AI key',icon:editing?'check':'plus',variant:'primary',type:'submit'});
  const form=h('form',{class:'ui-form',novalidate:true,on:{submit:async event=>{
   event.preventDefault();error.textContent='';
   if(!editing&&!key.value.trim()){error.textContent='Enter the API key.';key.focus();return;}
   const body={zdr:zdr.value()};
   if(batchOn())body.batch=batch.value();
   if(key.value.trim())body.key=key.value.trim();
   if(editing){body.triage_model=triage.value;body.review_model=review.value;}else body.kind=kindSelect.value;
   try{await busy(submit,async()=>{
    editing?await api('/providers/'+provider.id,{method:'PATCH',body}):await api('/providers',{method:'POST',body});
    await sheet.close();toast({text:editing?'Saved the AI provider.':'AI key added. Test it from the list.'});
    await ctx.refreshCounts();await fill(true);
   },editing?'Saving…':'Adding…');}catch(e){error.textContent=e.message;}
  }}},
   field('Provider',kindSelect),retention,field(editing?'Replace the key (optional)':'API key',key,'cState stores the key encrypted. It is never shown again.'),
   editing?h('div',{class:'ui-form-row'},field('Triage model',triage,'Cheap model. Maps the code.'),field('Review model',review,'Strong model. Hunts and verifies.')):null,editing?modelNote:null,batchBox,zdr,error,
   h('div',{class:'actions'},submit,Button({label:'Cancel',variant:'text',onClick:()=>sheet.close()})),
   editing?ConfirmAction({label:'Remove this provider',icon:'trash',message:'Remove the key? Scans with AI stop until you add another.',confirmLabel:'Remove provider',onConfirm:async()=>{await api('/providers/'+provider.id,{method:'DELETE'});await sheet.close();toast({text:'Removed the AI provider.'});await ctx.refreshCounts();await fill(true);}}):null);
  sheetHead(sheet,editing?`Edit ${provider.name}`:'Add AI key');
  sheet.foot.replaceChildren();sheet.swap(form);sheet.open();
  focusSoft(editing?triage:kindSelect);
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
   const input=h('input',{type:'number',min:'0',step:'1',inputmode:'numeric',disabled:!mayEdit,prop:{value:String(Math.round((settings.budgets[key]||0)/100))}});
   input.addEventListener('change',()=>save('budgets',{[key]:Math.round((Number(input.value)||0)*100)}).catch(()=>{}));
   return field(label,input,hint);
  };
  const toggle=(key,label,hint)=>Switch({label,hint,checked:!!settings.alerts[key],disabled:!mayEdit,onChange:v=>save('alerts',{[key]:v})});
  const digest=h('select',{disabled:!mayEdit,'aria-label':'Digest'},...[['off','No digest'],['daily','Every day'],['weekly','Every week']].map(([v,t])=>h('option',{value:v,selected:(settings.alerts.digest||'off')===v?'':null},t)));
  digest.addEventListener('change',()=>save('alerts',{digest:digest.value}).catch(()=>{}));
  const watch=h('select',{disabled:!mayEdit,'aria-label':'Advisory check interval'},...[...new Set([5,15,30,60,180,360,settings.watch_minutes])].sort((a,b)=>a-b).map(m=>h('option',{value:String(m),selected:m===settings.watch_minutes?'':null},m<60?`Every ${m} minutes`:`Every ${m/60} hour${m===60?'':'s'}`)));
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
  const shift=delta=>{const [y,m]=month.split('-').map(Number),d=new Date(Date.UTC(y,m-1+delta,1));state.usageMonth=d.toISOString().slice(0,7);fill(true);};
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
    h('div',{},h('h3',{class:'sec-subtitle'},'By step'),bars(usage.by_step||[],r=>STEP_NAME[r.step]||r.step,r=>r.cents,r=>`${dollars(r.cents)}, ${fmt.tokens(r.tokens_in+r.tokens_out)} tokens`)),
    usage.by_model?.length?h('div',{},h('h3',{class:'sec-subtitle'},'By model'),bars(usage.by_model,r=>r.model,r=>r.cents,r=>dollars(r.cents))):null),
   usage.estimate_note?h('p',{class:'sec-cost'},usage.estimate_note):null);
 }
 function toolsBlock(){
  const t=state.overview?.tools||{};
  const rows=[['git','git','Fetches the code.'],['gitleaks','gitleaks','Finds secrets.'],['opengrep','opengrep','Matches code patterns.']];
  return block('Tools',h('ul',{class:'sec-tools'},...rows.map(([id,name,what])=>h('li',{},h('span',{class:'sec-tool-name'},mono(name),h('span',{class:'sec-cost'},what)),t[id]?Badge({value:'healthy',text:'Installed'}):Badge({value:'warning',text:'Not installed, step skipped'})))));
 }
 // The provider list has the kinds that the form offers, so it loads first.
 async function openAi(){if(!state.providers)state.providers=await api('/providers').catch(()=>null);openProviderSheet(null);}
 const PARTS={rules:rulesPart,runners:runnersPart,connections:connectionsPart,ai:aiPart};
 return {render,choose:options=>{if(options.part)part=options.part;if(options.add&&admin())queueMicrotask(()=>part==='runners'?addRunner():openAi());},live:active=>active&&part==='runners'&&runners.some(r=>!r.last_seen_at&&!r.paused),
  poll:async active=>{if(!active||part!=='runners'||!host?.isConnected||host.querySelector('.ui-confirm'))return;const before=runners.length;runners=(await api('/runners')).runners;if(!before!==!runners.length)await fill(true);else paintRunners();}};
}
