// Tests: an agent on a runner looks for ways in, in the code or on a live host. The report splits proof from claims.
import {h,icon,Button,busy,ConfirmAction,Tabs,Badge,EmptyState,Skeleton,Status,Disclosure,Row,Sheet,toast,field,fmt} from './ui.mjs';
import {query,ageEl,plural,dollars,facts,section,sheetHead,failed,slot,choose,lasted,refocus} from './security-view.mjs';

const STATE={queued:['info','Waiting for a runner'],running:['info','Running'],done:['healthy','Done'],failed:['danger','Failed'],stopped:['neutral','Stopped']};
const isEnded=t=>['done','failed','stopped'].includes(t.state);

export function createView(ctx){
 const {api,state,admin}=ctx;
 let items=[],host=null,sheet=null,currentId=null,current=null,parts=null,formSheet=null,checks=null;
 const read=async()=>{items=(await api('/tests')).tests;};
 const loadChecks=async()=>{checks||=(await api('/checks')).checks;return checks;};
 const badge=t=>Badge({value:STATE[t.state]?.[0]||'neutral',text:STATE[t.state]?.[1]||t.state});
 const targetOf=t=>t.level==='live'?t.host:state.repos.find(r=>r.id===t.repo_id)?.name||t.repo_id;
 async function render(live){
  await read();if(!live())return null;
  host=slot('div','sec-list-host');draw();
  return h('div',{class:'sec-tests'},items.length?h('div',{class:'sec-subhead'},h('p',{class:'sec-sub'},'An agent on your runner looks for ways in. Only what the runner can repeat counts as confirmed.'),admin()?Button({label:'Start a test',icon:'play',variant:'primary',onClick:()=>start()}):null):null,host);
 }
 function draw(){host?.draw(items,()=>items.length?h('ul',{class:'sec-list'},...items.map(row)):EmptyState({icon:'flask',title:'No test yet.',text:admin()?'Let an agent on your runner look for ways in, in a repository or on a live host.':'An admin starts the first test.',action:admin()?{label:'Start a test',icon:'play',variant:'primary',onClick:()=>start()}:undefined}));}
 function row(t){
  const line=t.state==='done'?plural(t.findings||0,'finding'):t.note||'';
  return Row(h('button',{type:'button',class:'sec-finding sec-response ui-reset','data-key':t.id,'aria-haspopup':'dialog',on:{click:()=>open(t.id)}},badge(t),
   h('span',{class:'sec-f-main'},h('span',{class:'sec-f-title'},t.title||`Test of ${targetOf(t)}`),h('span',{class:'sec-f-meta'},[t.runner?`on ${t.runner.name}`:null,t.agent&&t.agent!=='any'?t.agent:null,plural(t.checks?.length||0,'check'),t.cost_cents>0?dollars(t.cost_cents):null].filter(Boolean).join(' · ')),line?h('span',{class:'sec-f-meta sec-now'},line):null),h('span',{class:'sec-f-age'},ageEl(t.created_at))));
 }

 /* ----- Report ----- */
 async function open(id){
  sheet||=Sheet({className:'sec-test-sheet',onClose:()=>{const id=currentId;currentId=null;current=null;parts=null;refocus(id);}});
  currentId=id;current=null;parts=null;sheetHead(sheet,'Loading test…');sheet.foot.replaceChildren();sheet.swap(Skeleton({rows:4}));sheet.open();
  try{await loadChecks().catch(()=>{});await reread();ctx.wake();}catch(error){if(currentId!==id)return;sheetHead(sheet,'This test did not load.');sheet.swap(failed('This test did not load.',error,()=>open(id)));}
 }
 async function reread(){const id=currentId;if(!id)return;const {test}=await api('/tests/'+id);if(id===currentId)paint(test);}
 let logOpen=false;
 function paint(t){
  current=t;
  if(!parts){parts={head:slot(),sum:slot(),found:slot(),about:slot(),log:slot(),foot:slot('div','ui-sheet-actions'),status:Status()};sheet.swap(parts.sum,parts.found,parts.about,parts.log);sheet.foot.replaceChildren(parts.status,parts.foot);}
  parts.head.draw([t.title,t.state],()=>{sheetHead(sheet,t.title||`Test of ${targetOf(t)}`,{lead:h('div',{class:'sec-sheet-badges'},badge(t)),meta:h('p',{class:'sec-sheet-meta'},t.level==='live'?'Live test':'Code test',t.by?` · started by ${t.by}`:'',' · ',ageEl(t.created_at))});return null;});
  parts.sum.draw([t.state,t.summary,t.note],()=>section(isEnded(t)?'Result':'Now',t.summary?h('p',{class:'sec-prose sec-lines'},t.summary):null,!t.summary||t.state==='failed'?h('p',{class:'sec-prose'},t.note||{queued:'It starts when a runner is free.',running:'The agent is at work.',done:'The agent wrote no summary.',failed:'The test failed.',stopped:'A person stopped it.'}[t.state]):null));
  parts.found.draw([t.state,t.findings,t.ended_at],()=>{if(!isEnded(t)||t.state==='stopped')return null;const el=h('div',{},Skeleton({rows:2}));report(t,el);return el;});
  parts.about.draw([t.checks,t.runner,t.agent,t.minutes,t.budget_cents,t.cost_cents,t.started_at,t.ended_at],()=>section('About this test',facts([[t.level==='live'?'Host':'Repository',targetOf(t)],['Runner',t.runner?.name||'Any'],['Agent',t.agent==='any'?'Any':t.agent],['Time limit',`${t.minutes} minutes`],['Took',t.started_at&&t.ended_at?lasted(Date.parse(t.ended_at)-Date.parse(t.started_at)):null],['Budget',dollars(t.budget_cents||0)],['Cost',t.cost_cents!=null?dollars(t.cost_cents):null]]),
   Disclosure({title:'Checks',meta:String(t.checks?.length||0),children:[h('ul',{class:'sec-lines-list'},...(t.checks||[]).map(id=>{const c=checks?.find(x=>x.id===id);return h('li',{},h('span',{class:'sec-line-main'},c?.name||id),h('span',{class:'sec-line-meta'},c?.asks||''));}))]})));
  parts.log.draw(t.log||'',()=>t.log?Disclosure({title:'Log',open:logOpen,onToggle:value=>{logOpen=value;},children:[h('pre',{class:'sec-log',tabindex:'0'},t.log)]}):null);
  parts.foot.draw([t.state,admin()],()=>!admin()?null:isEnded(t)?[Button({label:'Test it again',icon:'arrows-clockwise',onClick:()=>start({level:t.level,repo_id:t.repo_id,host:t.host,checks:t.checks})})]
   :[ConfirmAction({label:'Stop test',icon:'stop',variant:'secondary',message:'Stop this test? What it found so far is lost.',confirmLabel:'Stop test',keepLabel:'Keep going',onConfirm:async()=>{await api('/tests/'+t.id,{method:'DELETE'});toast({text:'Stopped the test.'});await reread();await after();}})]);
 }
 // The report shows the findings of this test that are still open.
 async function report(t,el){
  try{
   const where=t.level==='live'?{asset:'host:'+t.host}:{repo:t.repo_id};
   const mine=new Set(t.finding_ids||[]),{findings:all}=await api('/findings'+query({kind:'pentest',limit:200,...where})),findings=all.filter(f=>mine.has(f.id)),ids=findings.map(f=>f.id);
   const group=(title,text,rows)=>rows.length?h('section',{class:'sec-sheet-section'},h('h3',{},title,h('span',{class:'sec-group-count'},` ${rows.length}`)),h('p',{class:'sec-cost'},text),(()=>{const ul=h('ul',{class:'sec-list'},...rows.map(f=>ctx.findingRow(f,false,ids)));ul.querySelectorAll('.sec-finding').forEach(b=>{b.tabIndex=0;});return ul;})()):null;
   const parts2=[group('Confirmed','The runner repeated these and got the same answer.',findings.filter(f=>f.verdict==='confirmed')),group('Not confirmed','The agent reported these. Nothing has repeated them yet.',findings.filter(f=>f.verdict!=='confirmed'))].filter(Boolean);
   el.replaceChildren(...(parts2.length?[...parts2,findings.length<mine.size?h('p',{class:'sec-cost sec-none'},'Findings that are fixed or dismissed are not in this list.'):null].filter(Boolean):[section('Findings',h('p',{class:'sec-prose'},t.state==='failed'?'The test failed, so there is no result.':mine.size?'Every finding of this test is fixed or dismissed.':'The agent found nothing with these checks. That does not prove that nothing is there.'))]));
  }catch(error){el.replaceChildren(failed('The findings did not load.',error,()=>report(t,el)));}
 }
 async function after(){await ctx.refreshCounts();if(state.tab==='tests'){const before=items.length;await read();if(!before!==!items.length)await ctx.redraw();else draw();}ctx.wake();}

 /* ----- Start ----- */
 async function start({level='code',repo_id='',host:hostName='',checks:picked=null}={}){
  formSheet||=Sheet({className:'sec-form-sheet'});const f=formSheet;sheetHead(f,'Start a test');f.foot.replaceChildren();f.swap(Skeleton({rows:4}));f.open();
  let runners,hosts,domains;
  try{[runners,hosts,domains]=await Promise.all([api('/runners').then(d=>d.runners),api('/hosts?state=live').then(d=>d.hosts),api('/domains').then(d=>d.domains),loadChecks()]);}
  catch(error){f.swap(failed('This form did not load.',error,()=>start({level,repo_id,host:hostName,checks:picked})));return;}
  if(!runners.length){f.swap(EmptyState({icon:'terminal-window',title:'A test needs a runner.',text:'The agent runs on your own computer or server.',action:{label:'Add a runner',icon:'plus',variant:'primary',onClick:()=>ctx.goTab('setup',{part:'runners',add:true})}}));return;}
  const verified=new Set(domains.filter(d=>d.verified).map(d=>d.id)),targets=hosts.filter(x=>verified.has(x.domain_id));
  const repoSel=choose('repo_id',state.repos.length?state.repos.map(r=>[r.id,r.name]):[['','Add a repository first']],repo_id||state.repos[0]?.id),hostSel=choose('host',targets.length?targets.map(x=>[x.name,x.name]):[['','No verified host that answers']],hostName||targets[0]?.name);
  const agents=[...new Map(runners.flatMap(r=>r.agents||[]).map(a=>[a.id,a.name||a.id]))];
  const agent=choose('agent',[['any','Any agent'],...agents],'any'),runner=choose('runner',[['any','Any runner'],...runners.map(r=>[r.id,r.name+(r.online?'':' (offline)')])],'any');
  const minutes=h('input',{type:'number',min:'5',max:'240',step:'5',inputmode:'numeric',prop:{value:'45'}}),budget=h('input',{type:'number',min:'0',max:'1000',step:'1',inputmode:'decimal',prop:{value:'5'}});
  const boxes=checks.map(c=>({id:c.id,box:h('input',{type:'checkbox',name:'check',value:c.id,checked:!picked||picked.includes(c.id)?'':null}),c}));
  const count=h('span',{class:'sec-cost','aria-live':'polite'}),sync=()=>{const n=boxes.filter(b=>b.box.checked).length;count.textContent=`${n} of ${boxes.length} chosen`;};
  boxes.forEach(b=>b.box.addEventListener('change',sync));sync();
  const all=value=>{boxes.forEach(b=>{b.box.checked=value;});sync();};
  const rights=h('input',{type:'checkbox',name:'confirm_rights'}),rightsRow=h('div',{class:'sec-warn sec-rights'},h('label',{class:'check ui-check'},rights,h('span',{},'This system is mine, or its owner lets me test it.')),h('p',{class:'ui-hint'},'The agent sends real requests to the host. The runner file must list it under live_tests.'));
  const repoField=field('Repository',repoSel,'The runner file must list this repository.'),hostField=field('Host',hostSel,'Hosts of a verified domain that answer now.');
  const show=()=>{repoField.hidden=level!=='code';hostField.hidden=rightsRow.hidden=level!=='live';};
  const tabs=Tabs({mode:'radio',label:'What to test',value:level,items:[{id:'code',label:'The code'},{id:'live',label:'A live host'}],onChange:id=>{level=id;show();}});show();
  const error=h('p',{class:'ui-error',role:'alert'}),submit=Button({label:'Start test',icon:'play',variant:'primary',type:'submit'});
  const form=h('form',{class:'ui-form',novalidate:true,on:{submit:async event=>{
   event.preventDefault();error.textContent='';
   const ids=boxes.filter(b=>b.box.checked).map(b=>b.id);
   if(level==='code'&&!repoSel.value){error.textContent='Add a repository first.';return;}
   if(level==='live'&&!hostSel.value){error.textContent='A live test needs a host that answers, on a verified domain.';return;}
   if(level==='live'&&!rights.checked){error.textContent='Confirm that you may test this system.';rights.focus();return;}
   if(!ids.length){error.textContent='Choose at least one check.';return;}
   const body={level,agent:agent.value,runner:runner.value,checks:ids,minutes:Math.round(Number(minutes.value)),budget_cents:Math.round(Number(budget.value)*100),...(level==='code'?{repo_id:repoSel.value}:{host:hostSel.value,confirm_rights:true})};
   try{await busy(submit,async()=>{const {test}=await api('/tests',{method:'POST',body});await f.close();await after();await open(test.id);},'Starting…');}catch(problem){error.textContent=problem.message;}
  }}},h('div',{class:'ui-field'},h('span',{class:'ui-field-label'},'What to test'),tabs),repoField,hostField,rightsRow,
   h('fieldset',{class:'sec-checks-set'},h('legend',{},'What to look for'),h('div',{class:'sec-checks-head'},count,Button({label:'All',variant:'text',onClick:()=>all(true)}),Button({label:'None',variant:'text',onClick:()=>all(false)})),h('div',{class:'sec-check-list'},...boxes.map(b=>h('label',{class:'check ui-check'},b.box,h('span',{},h('span',{class:'sec-check-name'},b.c.name),h('span',{class:'ui-hint'},b.c.asks)))))),
   h('div',{class:'ui-form-row'},field('Agent',agent),field('Runner',runner)),h('div',{class:'ui-form-row'},field('Time limit (minutes)',minutes,'5 to 240.'),field('Budget (US dollars)',budget,'The agent stops at this amount, when it can count its cost.')),error,h('div',{class:'actions'},submit,Button({label:'Cancel',variant:'text',onClick:()=>f.close()})));
  f.swap(form);
 }
 return {render,open,choose:options=>{if(options.start)queueMicrotask(()=>start(options.start));if(options.open)queueMicrotask(()=>open(options.open));},
  live:active=>!!(current&&sheet?.isOpen&&!isEnded(current))||active&&items.some(t=>!isEnded(t)),
  poll:async active=>{if(sheet?.isOpen&&currentId){if(!current||!isEnded(current))await reread();}else if(active&&host?.isConnected){const before=items.length;await read();if(!before!==!items.length)await ctx.redraw();else draw();}}};
}
