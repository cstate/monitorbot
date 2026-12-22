// Updates: which packages have a newer version, why some wait, and what cState may update by itself.
import {h,icon,Button,busy,ConfirmAction,Switch,Badge,EmptyState,Status,Disclosure,Row,toast,field} from './ui.mjs';
import {query,mono,plural,untilText,choose,slot,longDate} from './security-view.mjs';

const GROUPS=[['held','Look at these first','cState does not install them by itself.'],['ready','Ready','They can go in now.'],['running','Under way','A response works on them.'],['waiting','Waiting','New releases wait some days, so that others find a bad one first.']];
const REASON={exploited:['danger','Known exploited'],malicious:['critical','Malicious version installed'],advisory:['healthy',null],normal:null};
const LEVEL={patch:'Patch versions',minor:'Patch and minor versions',major:'All versions, major ones too'};
const DELIVER={push:'Commit to the branch after the checks pass',pr:'Open a pull request',patch:'Show the diff only'};

export function createView(ctx){
 const {api,request,state,admin}=ctx;
 let repo='',rows=[],host=null,monitors=null;
 const read=async()=>{rows=(await api('/updates'+query({repo}))).updates;};
 async function render(live){
  if(!state.repos.length)return EmptyState({icon:'package',title:'No repository yet.',text:'Add one. cState then lists the package versions that can go up.',action:admin()?{label:'Add repository',icon:'plus',variant:'primary',onClick:ctx.openRepoSheet}:undefined});
  await read();
  if(admin()&&!monitors)monitors=await request('monitors').then(d=>d.monitors||[]).catch(()=>[]);
  if(!live())return null;
  host=slot('div','sec-list-host');draw();
  const pick=choose('repo',[['','All repositories'],...state.repos.map(r=>[r.id,r.name])],repo,async value=>{repo=value;await ctx.redraw();},{'aria-label':'Repository'});
  const shown=state.repos.filter(r=>!repo||r.id===repo);
  return h('div',{class:'sec-updates'},
   state.overview?.runners?.total?null:h('p',{class:'sec-warn'},icon('info'),h('span',{},'An update needs a runner that has this repository. ',admin()?Button({label:'Add a runner',variant:'text',onClick:()=>ctx.goTab('setup',{part:'runners',add:true})}):'An admin adds one in Setup.')),
   state.repos.length>1?h('div',{class:'sec-toolbar'},pick):null,host,
   h('section',{class:'sec-group sec-auto'},h('h2',{class:'sec-group-title'},'Updates by itself'),h('p',{class:'sec-sub'},'Choose for each repository what cState may update without you.'),...shown.map(settings)));
 }
 function draw(){
  host?.draw([repo,rows],()=>{
   if(!rows.length){const scanned=state.repos.some(r=>r.last_scan?.ended_at);return EmptyState({icon:'package',title:scanned?'No update to install.':'No scan has finished yet.',text:scanned?'New versions appear here after the next check.':'A scan reads which packages the code uses.',action:{label:'View repositories',icon:'git-branch',onClick:()=>ctx.goTab('repositories')}});}
   return GROUPS.map(([id,name,text])=>{
    const items=rows.filter(u=>u.state===id).sort((a,b)=>!!b.to-!!a.to);if(!items.length)return null;
    return h('section',{class:'sec-group'},h('h2',{class:'sec-group-title',id:'sec-up-'+id},name,h('span',{class:'sec-group-count'},String(items.length))),h('p',{class:'sec-group-text'},text),h('ul',{class:'sec-list','aria-labelledby':'sec-up-'+id},...items.map(row)));
   });
  });
 }
 async function run(u,packages){
  const {response}=await api(`/repos/${u.repo_id}/updates`,{method:'POST',body:packages?{packages}:{}});
  toast({text:packages?`Updating ${packages.join(', ')}.`:'Updating what is ready.',action:{label:'Show response',onClick:()=>ctx.goTab('responses',{open:response.id})}});
  await ctx.refreshCounts();await read();draw();ctx.wake();
 }
 function row(u){
  const reason=REASON[u.reason],marks=h('span',{class:'sec-f-marks'});
  const removes=u.removes?.length||0;
  if(reason)marks.append(Badge({value:u.to?reason[0]:'warning',text:reason[1]||`${u.to?'Fixes':'Has'} ${plural(removes,'known bug')}`}));
  if(u.kind==='major')marks.append(Badge({value:'neutral',quiet:true,text:'Major version'}));
  for(const sign of (u.signs||[]).slice(0,6))marks.append(Badge({value:'warning',text:typeof sign==='string'?sign:sign.text||sign.name||''}));
  // The note repeats the badge when it only counts bugs.
  const note=u.state==='waiting'&&u.ready_at?`${u.note}. Ready ${untilText(u.ready_at)}, on ${longDate(u.ready_at)}.`:u.reason==='advisory'&&u.state==='ready'?'':u.note==='Ready'?'':u.note?u.note+'.':'';
  let act=null;
  if(admin()&&u.to){
   const go=()=>run(u,[u.package]);
   if(u.state==='ready')act=Button({label:'Update now',icon:'arrow-right',ariaLabel:`Update ${u.package} now`,onClick:(e,b)=>busy(b,()=>go().catch(error=>toast({text:error.message,tone:'error'})),'Starting…')});
   if(u.state==='waiting')act=ConfirmAction({label:'Update now',icon:'arrow-right',variant:'secondary',message:`Update ${u.package} to ${u.to} now, without the wait?`,confirmLabel:'Update now',keepLabel:'Keep waiting',onConfirm:go});
   if(u.state==='held')act=ConfirmAction({label:'Update anyway',icon:'arrow-right',variant:'secondary',message:`Update ${u.package} to ${u.to}? Read the warnings on this row first.`,confirmLabel:'Update anyway',keepLabel:'Leave it',onConfirm:go});
  }
  return Row(h('div',{class:'sec-item'},h('span',{class:'sec-f-main'},h('span',{class:'sec-f-title'},mono(u.package),' ',mono(u.from),u.to?[' → ',mono(u.to)]:''),
   h('span',{class:'sec-f-meta'},[u.repo_name||u.repo_id,u.ecosystem,u.direct?'direct':'indirect'].filter(Boolean).join(' · '),u.file?[' · ',mono(u.file)]:''),note&&h('span',{class:'sec-f-meta sec-now'},note),marks),act&&h('div',{class:'sec-item-act'},act)));
 }

 /* ----- What cState may do without a person ----- */
 function summary(a){return a?.enabled?`On · ${LEVEL[a.level]?.toLowerCase()||a.level} · after ${plural(a.wait_days,'day')}`:'Off';}
 function settings(r){
  const a={enabled:false,level:'minor',wait_days:7,deliver:'push',monitors:[],...r.autopilot},status=Status(),may=admin();
  const save=async patch=>{
   const next={...a,...patch};
   try{const {repo:saved}=await api('/repos/'+r.id,{method:'PATCH',body:{autopilot:next}});Object.assign(a,next);r.autopilot=saved?.autopilot||next;box.querySelector('.ui-disc-meta').textContent=summary(a);status.say('Saved.','ok');await read();draw();}
   catch(error){status.say(error.message,'error',true);throw error;}
  };
  const quiet=patch=>save(patch).catch(()=>{});
  const wait=h('input',{type:'number',min:'1',max:'60',step:'1',inputmode:'numeric',disabled:!may,prop:{value:String(a.wait_days)}});
  wait.addEventListener('change',()=>quiet({wait_days:Math.round(Number(wait.value))}));
  const ready=rows.filter(u=>u.repo_id===r.id&&u.state==='ready').length;
  const checks=(monitors||[]).map(m=>{const box2=h('input',{type:'checkbox',checked:a.monitors.includes(m.id)?'':null,disabled:!may});box2.addEventListener('change',()=>quiet({monitors:box2.checked?[...a.monitors,m.id]:a.monitors.filter(id=>id!==m.id)}));return h('label',{class:'check ui-check'},box2,h('span',{},m.name));});
  const box=Disclosure({title:r.name,meta:summary(a),className:'sec-auto-repo',children:[
   Switch({label:'Update by itself',hint:'cState starts an update when a version is ready. The autonomy setting decides if it asks you first.',checked:a.enabled,disabled:!may,onChange:value=>save({enabled:value})}),
   h('div',{class:'sec-grid'},field('Which versions',choose('level',Object.entries(LEVEL),a.level,value=>quiet({level:value}),{disabled:!may}),'Known bugs are fixed at every level.'),field('Wait after a release (days)',wait,'A version that fixes a known bug does not wait.'),field('Result',choose('deliver',Object.entries(DELIVER),a.deliver,value=>quiet({deliver:value}),{disabled:!may}),'The runner file must allow this too.')),
   checks.length?h('fieldset',{class:'sec-checks-set'},h('legend',{},'Monitors to watch after an update'),h('p',{class:'ui-hint'},'With none chosen, cState watches all of them.'),h('div',{class:'sec-check-grid'},...checks)):null,
   may&&ready?h('div',{class:'actions sec-block-actions'},Button({label:`Update ${plural(ready,'ready package')}`,icon:'arrow-right',onClick:(e,b)=>busy(b,()=>run({repo_id:r.id}).catch(error=>status.say(error.message,'error')),'Starting…')})):null,status].filter(Boolean)});
  return box;
 }
 return {render,choose:options=>{if('repo' in options)repo=options.repo;},live:active=>active&&rows.some(u=>u.state==='running'),
  poll:async active=>{if(active&&host?.isConnected&&state.repos.length){await read();draw();}}};
}
