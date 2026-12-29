// Servers: what each one runs, what listens, who can sign in, and what changed.
import {h,icon,Button,busy,ConfirmAction,Tabs,Badge,EmptyState,Skeleton,Status,Disclosure,Row,Sheet,toast,field,fmt,focusSoft} from './ui.mjs';
import {query,ageEl,mono,plural,total,counted,facts,section,sheetHead,failed,slot,copyBox,clock,refocus} from './security-view.mjs';

const STATE={ok:['healthy','Reporting'],silent:['danger','Silent'],new:['neutral','No report yet']};
const SOURCE={ssh:'A runner reads it over SSH',push:'The server sends its report'};
const SSH_NAME={passwordauthentication:'Sign-in with a password',permitrootlogin:'Sign-in as root',kbdinteractiveauthentication:'Keyboard-interactive sign-in',permitemptypasswords:'Empty passwords',x11forwarding:'X11 forwarding',port:'Port'};
const uptime=s=>s>=172800?plural(Math.floor(s/86400),'day'):s>=7200?plural(Math.floor(s/3600),'hour'):plural(Math.max(1,Math.floor(s/60)),'minute');
// An older cState Monitor does not send "stopped".
export const stoppedText=s=>s.stopped?.length?s.stopped.length===1?`${s.stopped[0]} is not running`:`${s.stopped.length} services are not running`:null;
const fullDate=iso=>new Date(iso).toLocaleDateString([],{year:'numeric',month:'short',day:'numeric'});

export function createView(ctx){
 const {api,state,admin}=ctx;
 let items=[],host=null,sheet=null,currentId=null,parts=null,formSheet=null,packages=null;
 const read=async()=>{items=(await api('/servers')).servers;};
 const badge=s=>s.paused?Badge({value:'neutral',text:'Paused'}):Badge({value:STATE[s.state]?.[0]||'neutral',text:STATE[s.state]?.[1]||s.state});
 async function render(live){
  await read();if(!live())return null;
  host=slot('div','sec-list-host');draw();
  return h('div',{class:'sec-servers'},items.length?h('div',{class:'sec-subhead'},h('p',{class:'sec-sub'},'cState compares the software of each server with known bugs. It also notes new users, keys and open ports, and services that do not run.'),admin()?Button({label:'Add server',icon:'plus',variant:'primary',onClick:add}):null):null,host);
 }
 function draw(){host?.draw(items,()=>items.length?h('ul',{class:'sec-list'},...items.map(row)):EmptyState({icon:'hard-drives',title:'No server yet.',text:admin()?'Add one to see its software, its open ports and what changed on it.':'An admin adds the first server.',action:admin()?{label:'Add server',icon:'plus',variant:'primary',onClick:add}:undefined}));}
 function row(s){
  const marks=h('span',{class:'sec-f-marks'},...counted(s.counts));
  if(s.software?.some(x=>x.exploited))marks.append(Badge({value:'danger',text:'Exploited software'}));
  if(stoppedText(s))marks.append(Badge({value:'danger',text:stoppedText(s)}));
  if(s.reboot_required)marks.append(Badge({value:'warning',text:'Needs a restart'}));
  if(s.firewall===null&&s.last_report_at)marks.append(Badge({value:'warning',text:'No firewall found'}));else if(/ off$/.test(s.firewall||''))marks.append(Badge({value:'warning',text:'Firewall off'}));
  if(s.auto_updates==='off')marks.append(Badge({value:'warning',text:'Automatic updates off'}));
  return Row(h('button',{type:'button',class:'sec-finding sec-response ui-reset','data-key':s.id,'aria-haspopup':'dialog',on:{click:()=>open(s.id)}},badge(s),
   h('span',{class:'sec-f-main'},h('span',{class:'sec-f-title'},s.name),h('span',{class:'sec-f-meta'},[s.os,s.address].filter(Boolean).join(' · ')||SOURCE[s.source]||''),s.error?h('span',{class:'sec-f-meta sec-now'},s.error):null,marks),h('span',{class:'sec-f-age'},s.last_report_at?ageEl(s.last_report_at):'')));
 }

 /* ----- One server ----- */
 async function open(id){
  sheet||=Sheet({className:'sec-server-sheet',onClose:()=>{const id=currentId;currentId=null;parts=null;packages=null;refocus(id);}});
  currentId=id;parts=null;packages=null;
  sheetHead(sheet,'Loading server…');sheet.foot.replaceChildren();sheet.swap(Skeleton({rows:4}));sheet.open();
  try{await reread();}catch(error){if(currentId!==id)return;sheetHead(sheet,'This server did not load.');sheet.swap(failed('This server did not load.',error,()=>open(id)));}
 }
 async function reread(){const id=currentId;if(!id)return;const {server}=await api('/servers/'+id);if(id===currentId)paint(server);}
 const lines=rows=>h('ul',{class:'sec-lines-list'},...rows.map(([name,...rest])=>h('li',{},h('span',{class:'sec-line-main'},name),h('span',{class:'sec-line-meta'},...rest))));
 const folded=(title,rows,empty)=>rows.length?Disclosure({title,meta:String(rows.length),children:[lines(rows)]}):h('p',{class:'sec-cost sec-none'},empty);
 function paint(s){
  if(!parts){
   parts=Object.fromEntries(['head','top','findings','software','network','people','rest','events','foot'].map(name=>[name,slot('div',name==='foot'?'ui-sheet-actions':'')]));
   parts.status=Status();parts.packages=h('div');
   sheet.swap(parts.top,parts.findings,parts.software,parts.network,parts.people,parts.rest,parts.events,Disclosure({title:'All system packages',meta:fmt.number(s.packages||0),children:[parts.packages],onToggle:value=>{if(value&&!packages)loadPackages(s.id);}}));
   sheet.foot.replaceChildren(parts.status,parts.foot);
  }
  parts.head.draw([s.name,s.state,s.paused],()=>{sheetHead(sheet,s.name,{lead:h('div',{class:'sec-sheet-badges'},badge(s)),meta:h('p',{class:'sec-sheet-meta'},[s.os,s.address].filter(Boolean).join(' · ')||SOURCE[s.source])});return null;});
  parts.top.draw([s.last_report_at,s.error,s.uptime_s,s.reboot_required,s.stopped,s.auto_updates,s.pending,s.firewall,s.state,s.checking],()=>!s.last_report_at?section('No report yet',h('p',{class:'sec-prose'},s.source==='push'?'The server has not sent a report. Set up the script that reads it, then wait for the first report.':'The runner has not read this server yet.'),s.error&&h('p',{class:'sec-warn'},icon('warning'),s.error)):section('State',
   s.state==='silent'&&!s.paused?h('p',{class:'sec-warn'},icon('warning'),h('span',{},'The last report came ',ageEl(s.last_report_at),'. The facts below can be old.')):null,s.error&&h('p',{class:'sec-warn'},icon('warning'),s.error),
   facts([['Last report',ageEl(s.last_report_at)],['How it reports',SOURCE[s.source]],['Kernel',s.kernel&&mono(s.kernel)],['Running for',s.uptime_s?uptime(s.uptime_s):null],['Restart',s.reboot_required?'Needed, to finish an update':'Not needed'],['Not running',s.stopped?.length?s.stopped.join(', '):null],['Automatic updates',{off:'Off',on:'On','system packages only':'On, for system packages only'}[s.auto_updates]],['Updates to install',s.pending!=null?fmt.number(s.pending):'Unknown'],['Firewall',s.firewall||'None found']])));
  const n=total(s.counts);
  parts.findings.draw([s.id,s.counts],()=>{
   if(!s.last_report_at)return null;
   const list=h('ul',{class:'sec-list'});
   if(n)api('/findings'+query({asset:'server:'+s.id,state:'open',limit:50})).then(({findings})=>{const ids=findings.map(f=>f.id);list.replaceChildren(...findings.slice(0,6).map(f=>ctx.findingRow(f,false,ids)));list.querySelectorAll('.sec-finding').forEach(b=>{b.tabIndex=0;});}).catch(error=>list.replaceChildren(h('li',{class:'ui-error',role:'alert'},error.message)));
   return section(n?plural(n,'open finding'):'Findings',n?list:h('p',{class:'sec-prose'},'No open finding in the last report.'),n>6?h('div',{class:'actions sec-block-actions'},Button({label:`Show all ${n}`,icon:'arrow-right',onClick:()=>ctx.showFindings({asset:'server:'+s.id,name:s.name})})):null);
  });
  parts.software.draw(s.software,()=>s.software?.length?section('Software',h('ul',{class:'sec-soft'},...s.software.map(software))):null);
  parts.network.draw([s.listeners,s.expected,s.allow,s.last_report_at],()=>s.last_report_at?network(s):null);
  parts.people.draw([s.users,s.keys,s.login,s.ssh],()=>s.last_report_at?section('Who can sign in',
   s.login&&h('p',{class:'sec-prose'},`In the last 24 hours: ${plural(s.login.accepted,'sign-in')} from ${plural(s.login.addresses,'address','addresses')}, and ${plural(s.login.failed,'failed try','failed tries')}.`),
   folded('Users with a shell',s.users.map(u=>[mono(u.name),`id ${u.uid}`]),'No user with a shell in the report.'),
   folded('SSH keys',s.keys.map(k=>[mono(k.fingerprint),`${k.user}${k.type?` · ${k.type}`:''}`]),'No SSH key in the report.'),
   Object.keys(s.ssh||{}).length?Disclosure({title:'SSH settings',children:[lines(Object.entries(s.ssh).map(([k,v])=>[SSH_NAME[k]||k,mono(v)]))]}):null):null);
  parts.rest.draw(s.containers,()=>s.containers?.length?section('Containers',folded('Running containers',s.containers.map(c=>[mono(c.name),mono(c.image),c.ports?` · ${c.ports}`:'']),'')):null);
  parts.events.draw(s.events,()=>s.events?.length?section('What changed',h('ol',{class:'sec-timeline'},...s.events.slice(0,30).map(e=>h('li',{},clock(e.at),h('span',{},e.text)))),s.events.length>30?h('p',{class:'sec-cost'},`The newest 30 of ${s.events.length} events.`):null):null);
  parts.foot.draw([s.paused,s.source,s.last_report_at,s.name,n,admin()],()=>admin()?[
   n?Button({label:'Start a response',icon:'play',variant:'primary',onClick:()=>ctx.start({server_id:s.id,title:`Fix the findings on ${s.name}`}).catch(error=>parts.status.say(error.message,'error'))}):null,
   s.source==='push'?Button({label:'Set up reports',icon:'terminal-window',onClick:()=>guide(s,null)}):null,
   Button({label:s.paused?'Resume':'Pause',icon:s.paused?'play':'pause',onClick:(e,b)=>busy(b,()=>change(s,{paused:!s.paused},s.paused?'Resumed.':'Paused. cState reports no silence for it.'))}),
   Button({label:'Rename',icon:'pencil-simple',onClick:()=>rename(s)}),
   ConfirmAction({label:'Remove',icon:'trash',message:`Remove ${s.name} with its findings and history? This cannot be undone.`,confirmLabel:'Remove server',onConfirm:async()=>{await api('/servers/'+s.id,{method:'DELETE'});await sheet.close();toast({text:`Removed ${s.name}.`});await refresh();}})]:null);
 }
 function software(x){
  const days=x.ends_at?(Date.parse(x.ends_at)-Date.now())/864e5:null;
  const end=days===null?null:days<0?Badge({value:'danger',text:`No support since ${fullDate(x.ends_at)}`}):days<180?Badge({value:'warning',text:`Support ends ${fullDate(x.ends_at)}`}):h('span',{class:'sec-cost'},`Support until ${fullDate(x.ends_at)}`);
  return h('li',{},h('div',{class:'sec-soft-main'},h('strong',{},x.name),' ',mono(x.version||'')),
   h('span',{class:'sec-cost'},[x.source,x.where&&x.where!=='system'?`in ${x.where}`:null,x.auto_update?'updates by itself':'does not update by itself'].filter(Boolean).join(' · ')),
   h('div',{class:'sec-f-marks'},x.exploited?Badge({value:'danger',text:'Known exploited'}):null,x.fixed_version?h('span',{class:'sec-cost'},'Fixed in ',mono(x.fixed_version)):null,x.latest&&x.latest!==x.version&&x.latest!==x.fixed_version?h('span',{class:'sec-cost'},'Newest ',mono(x.latest)):null,end));
 }
 function network(s){
  const expected=new Set(s.expected?.listeners||[]),entry=l=>`${l.address}:${l.port}`,isExpected=l=>expected.has(entry(l))||expected.has(String(l.port));
  const open$=s.listeners.filter(l=>l.public),inner=s.listeners.filter(l=>!l.public);
  const mark=async(l,on)=>{const next=on?[...expected,entry(l)]:[...expected].filter(x=>x!==entry(l)&&x!==String(l.port));await change(s,{expected:{listeners:next}},on?`Port ${l.port} is expected now.`:`Port ${l.port} is not expected any more.`);};
  return section('What listens',
   open$.length?h('ul',{class:'sec-lines-list'},...open$.map(l=>h('li',{},h('span',{class:'sec-line-main'},mono(`${l.address}:${l.port}`),l.process?` ${l.process}`:'',h('span',{class:'sec-line-meta'},` ${l.proto||''}`)),
    admin()?h('label',{class:'check sec-line-check'},(()=>{const box=h('input',{type:'checkbox',checked:isExpected(l)?'':null,'aria-label':`Port ${l.port} on ${l.address} is expected`});box.addEventListener('change',()=>{box.disabled=true;mark(l,box.checked).finally(()=>{box.disabled=false;});});return box;})(),h('span',{},'Expected')):isExpected(l)?h('span',{class:'sec-cost'},'Expected'):null))):h('p',{class:'sec-prose'},'Nothing listens on a public address.'),
   open$.length?h('p',{class:'sec-cost'},'These listen on an address that other computers can reach, unless the firewall stops them. An expected port gives no finding.'):null,
   inner.length?folded('Private and local listeners',inner.map(l=>[mono(`${l.address}:${l.port}`),[l.process,l.proto].filter(Boolean).join(' · ')]),''):null,
   s.allow?.length?folded('Firewall rules that let traffic in',s.allow.map(a=>[mono(a.to),'from ',mono(a.from)]),''):null);
 }
 async function loadPackages(id){
  parts.packages.replaceChildren(h('p',{class:'sec-cost',role:'status'},'Loading…'));
  try{
   packages=(await api(`/servers/${id}/packages`)).packages;if(!parts||currentId!==id)return;
   const search=h('input',{type:'search',placeholder:'Search packages…','aria-label':'Search packages',autocomplete:'off',spellcheck:'false'}),result=h('div');
   const show=()=>{const q=search.value.trim().toLowerCase(),hit=packages.filter(p=>!q||p.name.toLowerCase().includes(q));result.replaceChildren(hit.length?lines(hit.slice(0,100).map(p=>[mono(`${p.name} ${p.version}`),p.source||''])):h('p',{class:'sec-cost'},'No package has this name.'),hit.length>100?h('p',{class:'sec-cost'},`The first 100 of ${fmt.number(hit.length)}. Search to find another.`):'');};
   search.addEventListener('input',show);show();parts.packages.replaceChildren(h('label',{class:'sec-search'},icon('magnifying-glass'),search),result);
  }catch(error){packages=null;parts?.packages.replaceChildren(h('p',{class:'ui-error',role:'alert'},error.message));}
 }
 async function change(s,body,text){try{await api('/servers/'+s.id,{method:'PATCH',body});toast({text});await reread();await refresh();}catch(error){parts?.status.say(error.message,'error');}}
 async function refresh(){await ctx.refreshCounts();if(state.tab==='servers'){if(items.length)await read();if(host?.isConnected&&items.length)draw();else await ctx.redraw();}}

 /* ----- Add, rename, set up ----- */
 const form=()=>{formSheet||=Sheet({className:'sec-form-sheet',onClose:()=>formSheet.body.replaceChildren()});formSheet.foot.replaceChildren();return formSheet;};
 function rename(s){
  const f=form(),name=h('input',{type:'text',maxlength:'60',autocomplete:'off',prop:{value:s.name}}),error=h('p',{class:'ui-error',role:'alert'}),submit=Button({label:'Save name',icon:'check',variant:'primary',type:'submit'});
  sheetHead(f,'Rename server');
  f.swap(h('form',{class:'ui-form',novalidate:true,on:{submit:async event=>{event.preventDefault();error.textContent='';try{await busy(submit,async()=>{await api('/servers/'+s.id,{method:'PATCH',body:{name:name.value.trim()}});},'Saving…');await f.close();toast({text:'Saved the name.'});await reread();await refresh();}catch(problem){error.textContent=problem.message;}}}},field('Name',name),error,h('div',{class:'actions'},submit,Button({label:'Cancel',variant:'text',onClick:()=>f.close()}))));
  f.open();focusSoft(name);
 }
 function add(){
  const f=form(),name=h('input',{type:'text',name:'name',maxlength:'60',autocomplete:'off',spellcheck:'false',placeholder:'web-1'}),error=h('p',{class:'ui-error',role:'alert'}),submit=Button({label:'Add server',icon:'plus',variant:'primary',type:'submit'});
  let way=state.overview?.runners?.total?'ssh':'push';
  const push=h('form',{class:'ui-form',novalidate:true,on:{submit:async event=>{
   event.preventDefault();error.textContent='';
   if(!name.value.trim()){error.textContent='Name the server, for example web-1.';name.focus();return;}
   try{await busy(submit,async()=>{const {server,token}=await api('/servers',{method:'POST',body:{name:name.value.trim()}});await refresh();await guide(server,token);},'Adding…');}catch(problem){error.textContent=problem.message;}
  }}},h('p',{class:'sec-prose'},'The server sends its own report every 15 minutes. cState never signs in to it.'),field('Name',name),error,h('div',{class:'actions'},submit,Button({label:'Cancel',variant:'text',onClick:()=>f.close()})));
  const ssh=h('div',{class:'ui-form'},h('p',{class:'sec-prose'},'A runner signs in with the SSH settings of its own computer and reads the server. Add the server to the runner file. It appears here after the first report.'),
   copyBox('Lines for the runner file','servers:\n  web-1:\n    ssh: web-1',{multiline:true}),h('p',{class:'ui-hint'},'The value after ssh is a host name from your SSH settings, or user@host.'),
   state.overview?.runners?.total?null:h('div',{class:'actions'},Button({label:'Add a runner first',icon:'plus',onClick:()=>ctx.goTab('setup',{part:'runners',add:true})})));
  const show=()=>{push.hidden=way!=='push';ssh.hidden=way!=='ssh';};
  const tabs=Tabs({mode:'radio',label:'How cState reads the server',value:way,items:[{id:'ssh',label:'Through a runner'},{id:'push',label:'The server reports'}],onChange:id=>{way=id;show();}});
  show();sheetHead(f,'Add a server');f.swap(h('div',{class:'sec-stack-lg'},tabs,push,ssh));f.open();focusSoft(way==='push'?name:tabs.button(way));
 }
 // The token shows once: the server only keeps its hash.
 async function guide(s,token){
  const f=form();sheetHead(f,token?`${s.name} is added`:`Set up reports for ${s.name}`);f.swap(Skeleton({rows:3}));f.open();
  let script;try{script=(await api('/servers/collector')).script;}catch(error){f.swap(token?copyBox('Token',token):null,failed('The script did not load.',error,()=>guide(s,token)));return;}
  const send=`sh /etc/cstate/collector.sh | curl -fsS -H "Authorization: Bearer $(cat /etc/cstate/token)" -H "Content-Type: text/plain" --data-binary @- ${location.origin}/v1/security/servers/report`;
  f.swap(h('div',{class:'sec-stack-lg'},
   token?h('div',{class:'sec-once'},h('p',{},h('strong',{},'Copy the token now.'),' cState shows it only this one time.'),copyBox('Token',token)):h('p',{class:'sec-prose'},'cState showed the token once, when the server was added. If it is lost, remove the server and add it again.'),
   h('ol',{class:'sec-guide'},
    h('li',{},h('p',{},'Sign in to the server as root. Save the token in ',mono('/etc/cstate/token'),' and make it readable for root only.'),copyBox('Commands','install -d -m 700 /etc/cstate\ninstall -m 600 /dev/null /etc/cstate/token\nnano /etc/cstate/token',{multiline:true})),
    h('li',{},h('p',{},'Save this script as ',mono('/etc/cstate/collector.sh'),'. It only reads. It sends names, versions and settings, and no file contents.'),copyBox('Script',script,{multiline:true})),
    h('li',{},h('p',{},'Send the first report.'),copyBox('Command',send)),
    h('li',{},h('p',{},'Send one every 15 minutes. Save this line as ',mono('/etc/cron.d/cstate-report'),'.'),copyBox('Line for cron',`*/15 * * * * root ${send} >/dev/null`))),
   h('div',{class:'actions'},Button({label:token?'I saved the token':'Close',icon:'check',variant:'primary',onClick:()=>f.close()}))));
 }
 return {render,open,choose:options=>{if(options.open)queueMicrotask(()=>open(options.open));if(options.add)queueMicrotask(add);},live:active=>active&&items.some(s=>s.checking),
  poll:async active=>{if(sheet?.isOpen&&currentId)await reread();else if(active&&host?.isConnected){const before=items.length;await read();if(!before!==!items.length)await ctx.redraw();else draw();}}};
}
