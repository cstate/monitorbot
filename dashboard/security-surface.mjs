// Surface: what people on the internet can see of you. Domains, hosts, their findings, suppliers and news.
import {h,icon,Button,busy,ConfirmAction,Switch,Tabs,Chips,Badge,EmptyState,Skeleton,Status,Row,Sheet,toast,field,focusSoft} from './ui.mjs';
import {query,ageEl,mono,plural,counted,total,facts,section,sheetHead,failed,slot,copyBox,choose,outLink,refocus} from './security-view.mjs';

const HOST={live:['healthy','Answers'],quiet:['neutral','No answer'],dangling:['danger','Points nowhere']};
const FOUND={certificates:'certificate logs',names:'common names',monitor:'your monitors',mail:'mail records',page:'a page of yours'};
const fullDate=iso=>new Date(iso).toLocaleDateString([],{year:'numeric',month:'short',day:'numeric'});

export function createView(ctx){
 const {api,state,admin}=ctx;
 let part=null,host=null,tabs=null,data={},token=0,sheet=null,currentHost=null,formSheet=null,filters={domain:'',state:'',q:''};
 const domainsOf=async()=>{data.domains=(await api('/domains')).domains;return data.domains;};
 async function render(live){
  await domainsOf();if(!live())return null;
  part||=data.domains.length?'hosts':'domains';
  tabs=Tabs({mode:'radio',label:'Parts of the surface',idPrefix:'sec-surface',value:part,items:[{id:'domains',label:'Domains'},{id:'hosts',label:'Hosts'},{id:'findings',label:'Findings'},{id:'suppliers',label:'Suppliers'},{id:'news',label:'News'}],onChange:id=>{part=id;fill();}});
  host=h('div',{class:'sec-list-host'});
  await fill(true);
  return live()?h('div',{class:'sec-surface'},h('div',{class:'sec-toolbar'},tabs),host):null;
 }
 // Shows one part. A quiet read keeps the screen until the new data is here.
 async function fill(quiet=false){
  const mine=++token,which=part;
  if(!quiet)host.replaceChildren(Skeleton({rows:4}));
  try{const content=await PARTS[which]();if(mine===token&&content)host.replaceChildren(content);}
  catch(error){if(mine===token)host.replaceChildren(failed('This list did not load.',error,()=>fill()));}
 }
 const head=(text,label,onClick)=>h('div',{class:'sec-subhead'},h('p',{class:'sec-sub'},text),admin()&&label?Button({label,icon:'plus',variant:'primary',onClick}):null);
 const after=async()=>{await ctx.refreshCounts();if(host?.isConnected&&state.tab==='surface')await fill(true);ctx.wake();};
 const noDomain=()=>EmptyState({icon:'globe',title:'No domain yet.',text:admin()?'Add one. cState then lists its hosts, from public certificate logs and DNS.':'An admin adds the first domain.',action:admin()?{label:'Add domain',icon:'plus',variant:'primary',onClick:addDomain}:undefined});

 /* ----- Domains ----- */
 async function domainsPart(){
  await domainsOf();
  if(!data.domains.length)return noDomain();
  return h('div',{},head('cState checks each domain once a day and looks for new hosts every hour.','Add domain',addDomain),h('ul',{class:'sec-list'},...data.domains.map(domainRow)));
 }
 function domainRow(d){
  const scan=d.scanning&&typeof d.scanning==='object'?d.scanning:null,act=[];
  if(admin()){
   if(!d.verified)act.push(Button({label:'Verify',icon:'check-circle',variant:'primary',onClick:()=>verify(d)}));
   act.push(Button({label:d.scanning?'Checking…':'Check now',icon:'play',disabled:!!d.scanning,onClick:(e,b)=>busy(b,async()=>{try{await api(`/domains/${d.id}/scan`,{method:'POST',body:{}});toast({text:`Checking ${d.name}.`});await after();}catch(error){toast({text:error.message,tone:'error'});}},'Starting…')}));
   act.push(Button({label:d.active?'Pause':'Resume',icon:d.active?'pause':'play',onClick:(e,b)=>busy(b,async()=>{try{await api('/domains/'+d.id,{method:'PATCH',body:{active:!d.active}});await after();}catch(error){toast({text:error.message,tone:'error'});}})}));
   act.push(ConfirmAction({label:'Remove',icon:'trash',message:`Remove ${d.name} with its hosts and findings? This cannot be undone.`,confirmLabel:'Remove domain',onConfirm:async()=>{await api('/domains/'+d.id,{method:'DELETE'});toast({text:`Removed ${d.name}.`});await after();}}));
  }
  const badge=!d.verified?Badge({value:'warning',text:'Not verified'}):!d.active?Badge({value:'neutral',text:'Paused'}):Badge({value:'healthy',text:'Watched'});
  return Row(h('div',{class:'sec-item'},h('span',{class:'sec-f-main'},h('span',{class:'sec-item-title'},h('span',{class:'sec-f-title'},d.name),badge),
   h('span',{class:'sec-f-meta'},plural(d.hosts,'host'),` · ${plural(d.open,'open finding')}`,d.last_scan_at?[' · checked ',ageEl(d.last_scan_at)]:' · not checked yet'),
   scan?h('span',{class:'sec-f-meta sec-now',role:'status'},scan.step||'Checking',scan.total?` · ${scan.done||0} of ${scan.total}`:''):null,
   !d.verified?h('span',{class:'sec-f-meta sec-now'},'cState sends no request to the hosts until the domain is verified.'):null,d.error?h('span',{class:'sec-f-meta sec-now'},d.error):null),
   h('div',{class:'sec-item-act actions'},...act)));
 }
 const form=()=>{formSheet||=Sheet({className:'sec-form-sheet'});formSheet.foot.replaceChildren();return formSheet;};
 function addDomain(){
  const f=form(),name=h('input',{type:'text',name:'name',autocomplete:'off',autocapitalize:'off',spellcheck:'false',inputmode:'url',placeholder:'example.com'}),rights=h('input',{type:'checkbox',name:'confirm_rights'}),error=h('p',{class:'ui-error',role:'alert'}),submit=Button({label:'Add domain',icon:'plus',variant:'primary',type:'submit'});
  sheetHead(f,'Add a domain');
  f.swap(h('form',{class:'ui-form',novalidate:true,on:{submit:async event=>{
   event.preventDefault();error.textContent='';
   if(!name.value.trim()){error.textContent='Enter a domain, for example example.com.';name.focus();return;}
   if(!rights.checked){error.textContent='Confirm that you may check this domain.';rights.focus();return;}
   try{await busy(submit,async()=>{const {domain}=await api('/domains',{method:'POST',body:{name:name.value.trim(),confirm_rights:true}});part='domains';tabs?.select('domains');await after();if(domain.verified){await f.close();toast({text:`Added ${domain.name}. The first check runs now.`});}else verify(domain);},'Adding…');}
   catch(problem){error.textContent=problem.message;}
  }}},field('Domain',name,'Without www. cState finds the hosts below it.'),
   h('label',{class:'check ui-check'},rights,h('span',{},'This domain is mine, or its owner lets me check it.')),h('p',{class:'ui-hint'},'cState sends web requests to its hosts and tries a short list of ports.'),error,h('div',{class:'actions'},submit,Button({label:'Cancel',variant:'text',onClick:()=>f.close()}))));
  f.open();focusSoft(name);
 }
 function verify(d){
  const f=form(),status=Status();sheetHead(f,`Verify ${d.name}`);
  f.swap(h('div',{class:'sec-stack-lg'},h('p',{class:'sec-prose'},'Add this TXT record where you manage the DNS of the domain. It shows that the domain is yours.'),copyBox('Name of the record',d.verify?.record||''),copyBox('Value',d.verify?.value||''),h('p',{class:'ui-hint'},'DNS can take a few minutes.'),status,
   h('div',{class:'actions'},Button({label:'Check the record',icon:'check',variant:'primary',onClick:(e,b)=>busy(b,async()=>{try{await api(`/domains/${d.id}/verify`,{method:'POST',body:{}});await f.close();toast({text:`${d.name} is verified. The first check runs now.`});await after();}catch(error){status.say(error.message,'error');}},'Checking…')}),Button({label:'Later',variant:'text',onClick:()=>f.close()}))));
  f.open();
 }

 /* ----- Hosts ----- */
 async function hostsPart(){
  if(!data.domains.length)await domainsOf();
  if(!data.domains.length)return noDomain();
  const list=slot('div');
  const load=async()=>{const {hosts}=await api('/hosts'+query({...filters,q:filters.q.trim()}));data.hosts=hosts;list.draw([hosts,filters],()=>hosts.length?[h('ul',{class:'sec-list'},...hosts.slice(0,200).map(hostRow)),hosts.length>200?h('p',{class:'sec-cost'},`The first 200 of ${hosts.length} hosts. Search to find another.`):null]:filters.q||filters.state||filters.domain?EmptyState({icon:'funnel',title:'No host fits these filters.',action:{label:'Clear filters',icon:'x',onClick:()=>{filters={domain:'',state:'',q:''};fill();}}}):EmptyState({icon:'hourglass-medium',title:'No host found yet.',text:'The first check of a domain can take some minutes.',action:{label:'View domains',icon:'globe',onClick:()=>{part='domains';tabs.select('domains');fill();}}}));};
  const again=()=>load().catch(error=>list.draw(['error',error.message],()=>failed('The hosts did not load.',error,()=>fill())));
  const search=h('input',{type:'search',placeholder:'Search hosts…','aria-label':'Search hosts',autocomplete:'off',spellcheck:'false',prop:{value:filters.q}});let wait;
  search.addEventListener('input',()=>{clearTimeout(wait);wait=setTimeout(()=>{filters.q=search.value;again();},250);});
  await load();data.reload=load;
  return h('div',{},h('div',{class:'sec-toolbar'},h('label',{class:'sec-search'},icon('magnifying-glass'),search),data.domains.length>1?choose('domain',[['','All domains'],...data.domains.map(d=>[d.id,d.name])],filters.domain,value=>{filters.domain=value;again();},{'aria-label':'Domain'}):null,
   choose('state',[['','Every state'],...Object.entries(HOST).map(([id,[,name]])=>[id,name])],filters.state,value=>{filters.state=value;again();},{'aria-label':'State'})),list);
 }
 function hostRow(x){
  const marks=h('span',{class:'sec-f-marks'},...counted(x.counts));
  if(x.new)marks.append(Badge({value:'info',text:'New'}));
  if(x.ignored)marks.append(Badge({value:'neutral',quiet:true,text:'Ignored'}));
  if(x.public===true)marks.append(Badge({value:'neutral',quiet:true,text:'Meant to be public'}));
  return Row(h('button',{type:'button',class:'sec-finding sec-response ui-reset','data-key':x.name,'aria-haspopup':'dialog',on:{click:()=>open(x.name)}},Badge({value:HOST[x.state]?.[0]||'neutral',text:HOST[x.state]?.[1]||x.state}),
   h('span',{class:'sec-f-main'},h('span',{class:'sec-f-title'},x.name),h('span',{class:'sec-f-meta'},[x.product,x.http?.title,x.http?.status?`answers ${x.http.status}`:null,x.behind?`behind ${x.behind}`:null].filter(Boolean).join(' · ')||x.addresses?.join(', ')||x.cname||'No address'),marks),h('span',{class:'sec-f-age'},ageEl(x.last_seen))));
 }
 async function open(name){
  sheet||=Sheet({className:'sec-host-sheet',onClose:()=>{const name=currentHost;currentHost=null;refocus(name);}});
  currentHost=name;sheetHead(sheet,name);sheet.foot.replaceChildren();sheet.swap(Skeleton({rows:3}));sheet.open();
  try{const {host:x}=await api('/hosts/'+encodeURIComponent(name));if(currentHost===name)paint(x);}
  catch(error){if(currentHost===name)sheet.swap(failed('This host did not load.',error,()=>open(name)));}
 }
 function paint(x){
  const status=Status(),n=total(x.counts);
  sheetHead(sheet,x.name,{lead:h('div',{class:'sec-sheet-badges'},Badge({value:HOST[x.state]?.[0]||'neutral',text:HOST[x.state]?.[1]||x.state}),x.new&&Badge({value:'info',text:'New'}),x.ignored&&Badge({value:'neutral',quiet:true,text:'Ignored'})),meta:h('p',{class:'sec-sheet-meta'},'First seen ',ageEl(x.first_seen))});
  const change=async(body,text)=>{try{const {host:next}=await api('/hosts/'+encodeURIComponent(x.name),{method:'PATCH',body});if(text)toast({text});paint(next);await after();}catch(error){status.say(error.message,'error');throw error;}};
  const list=h('ul',{class:'sec-list'});
  if(n)api('/findings'+query({asset:'host:'+x.name,state:'open',limit:50})).then(({findings})=>{const ids=findings.map(f=>f.id);list.replaceChildren(...findings.slice(0,6).map(f=>ctx.findingRow(f,false,ids)));list.querySelectorAll('.sec-finding').forEach(b=>{b.tabIndex=0;});}).catch(error=>list.replaceChildren(h('li',{class:'ui-error',role:'alert'},error.message)));
  const tls=x.tls?h('span',{},x.tls.expires_at?`Ends ${fullDate(x.tls.expires_at)}`:'No end date',x.tls.issuer?`, from ${x.tls.issuer}`:'',x.tls.ok===false?'. Browsers do not accept it.':''):null;
  const http=x.http?h('span',{},`Answers ${x.http.status}`,x.http.title?`, titled “${x.http.title}”`:'',x.http.server?`, from ${x.http.server}`:''):null;
  const note=h('textarea',{rows:'2',maxlength:'500',disabled:!admin(),prop:{value:x.note||''}});note.addEventListener('change',()=>change({note:note.value},'Saved the note.').catch(()=>{}));
  const chips=Chips({label:'Is this host meant to be public?',value:x.public===true?'yes':x.public===false?'no':'open',options:[{value:'yes',label:'Yes'},{value:'no',label:'No'},{value:'open',label:'Not decided'}],onChange:value=>change({public:{yes:true,no:false,open:null}[value]},'Saved.').catch(()=>{})});
  if(!admin())chips.querySelectorAll('button').forEach(b=>{b.disabled=true;});
  sheet.swap(section(n?plural(n,'open finding'):'Findings',n?list:h('p',{class:'sec-prose'},'No open finding in the last check.'),n>6?h('div',{class:'actions sec-block-actions'},Button({label:`Show all ${n}`,icon:'arrow-right',onClick:()=>ctx.showFindings({asset:'host:'+x.name,name:x.name})})):null),
   section('What answers',facts([['Web page',http],['Goes to',x.http?.location&&mono(x.http.location)],['Product',x.product],['Sign-in',x.http?(x.sign_in?'The page has a password field':'No password field on the first page'):null],['Certificate',tls],['Open ports',x.ports?.length?mono(x.ports.map(p=>typeof p==='object'?p.port:p).join(', ')):'None of the ports that cState tries'],
    ['Address',x.addresses?.length?mono(x.addresses.join(', ')):'None'],['Alias of',x.cname&&mono(x.cname)],['Behind',x.behind],['Found in',(x.found_by||[]).map(by=>FOUND[by]||by).join(', ')],['Checked',x.checked_at&&ageEl(x.checked_at)]]),
    x.state==='live'&&x.http?h('div',{class:'sec-block-actions'},outLink(`https://${x.name}/`,'Open the page')):null),
   section('Your decision',h('div',{class:'ui-form'},h('div',{class:'ui-field'},h('span',{class:'ui-field-label'},'Is this host meant to be public?'),chips,h('span',{class:'ui-hint'},'Yes dismisses the findings about an open admin page.')),
    Switch({label:'Ignore this host',hint:'It moves to the end of the list and leaves the counts.',checked:x.ignored,disabled:!admin(),onChange:value=>change({ignored:value},value?'Ignored.':'Counted again.')}),field('Note',note))));
  const watched=x.monitor_id?h('p',{class:'sec-cost'},'A monitor watches this host.'):null;
  sheet.foot.replaceChildren(status,h('div',{class:'ui-sheet-actions'},...(admin()?[n?Button({label:'Start a response',icon:'play',variant:'primary',onClick:()=>ctx.start({host:x.name,title:`Close ${x.name}`}).catch(error=>status.say(error.message,'error'))}):null,
   !x.monitor_id&&x.state==='live'&&x.http?Button({label:'Add a monitor',icon:'heartbeat',onClick:(e,b)=>busy(b,async()=>{try{const {host:next}=await api(`/hosts/${encodeURIComponent(x.name)}/monitor`,{method:'POST',body:{}});toast({text:`A monitor now checks ${x.name}.`});paint(next);}catch(error){status.say(error.message,'error');}},'Adding…')}):null,
   x.state==='live'?Button({label:'Test this host',icon:'flask',onClick:()=>ctx.goTab('tests',{start:{level:'live',host:x.name}})}):null].filter(Boolean):[]),x.server_id?Button({label:'Open server',icon:'hard-drives',onClick:()=>ctx.goTab('servers',{open:x.server_id})}):''),watched||'');
 }

 /* ----- Findings of the hosts ----- */
 async function findingsPart(){
  const {findings}=await api('/findings'+query({kind:'surface',state:'open',limit:50}));
  if(!findings.length)return data.domains.length?EmptyState({icon:'tray',title:'No open finding on your hosts.',text:'New ones appear here after the next check.',action:{label:'View domains',icon:'globe',onClick:()=>{part='domains';tabs.select('domains');fill();}}}):noDomain();
  const ids=findings.map(f=>f.id),list=h('ul',{class:'sec-list'},...findings.map(f=>ctx.findingRow(f,false,ids)));list.querySelectorAll('.sec-finding').forEach(b=>{b.tabIndex=0;});
  return h('div',{},list,h('div',{class:'actions sec-block-actions'},Button({label:'Filter these in Findings',icon:'funnel',onClick:()=>ctx.showFindings({kind:'surface'})})));
 }

 /* ----- Suppliers ----- */
 async function suppliersPart(){
  const {suppliers}=await api('/suppliers');
  if(!suppliers.length)return EmptyState({icon:'buildings',title:'No supplier yet.',text:'cState finds some in your DNS records and packages. You can add others by name.',action:admin()?{label:'Add supplier',icon:'plus',variant:'primary',onClick:addSupplier}:undefined});
  return h('div',{},head('cState compares security news with these names. One report gives an unconfirmed finding, and a second source confirms it.','Add supplier',addSupplier),h('ul',{class:'sec-list'},...suppliers.map(s=>Row(h('div',{class:'sec-item'},h('span',{class:'sec-f-main'},h('span',{class:'sec-item-title'},h('span',{class:'sec-f-title'},s.name),s.news?Badge({value:'warning',text:plural(s.news,'report')+' in 30 days'}):null),h('span',{class:'sec-f-meta'},s.why||''),h('span',{class:'sec-f-meta'},'Looks for ',(s.words||[]).map(w=>`“${w}”`).join(', '))),
   admin()?h('div',{class:'sec-item-act'},ConfirmAction({label:'Remove',icon:'trash',message:`Remove ${s.name} with its findings? cState does not add it again by itself.`,confirmLabel:'Remove supplier',onConfirm:async()=>{await api('/suppliers/'+encodeURIComponent(s.id),{method:'DELETE'});toast({text:`Removed ${s.name}.`});await after();}})):null)))));
 }
 function addSupplier(){
  const f=form(),name=h('input',{type:'text',name:'name',maxlength:'60',autocomplete:'off',placeholder:'Stripe'}),words=h('input',{type:'text',name:'words',autocomplete:'off',placeholder:'Stripe, Stripe Payments'}),error=h('p',{class:'ui-error',role:'alert'}),submit=Button({label:'Add supplier',icon:'plus',variant:'primary',type:'submit'});
  sheetHead(f,'Add a supplier');
  f.swap(h('form',{class:'ui-form',novalidate:true,on:{submit:async event=>{
   event.preventDefault();error.textContent='';if(name.value.trim().length<2){error.textContent='Name the supplier.';name.focus();return;}
   const list=words.value.split(',').map(w=>w.trim()).filter(Boolean);
   try{await busy(submit,async()=>{await api('/suppliers',{method:'POST',body:{name:name.value.trim(),...(list.length?{words:list}:{})}});await f.close();toast({text:`Added ${name.value.trim()}.`});await after();},'Adding…');}catch(problem){error.textContent=problem.message;}
  }}},field('Name',name),field('Names that headlines use (optional)',words,'Separate them with commas. Up to 10.'),error,h('div',{class:'actions'},submit,Button({label:'Cancel',variant:'text',onClick:()=>f.close()}))));
  f.open();focusSoft(name);
 }

 /* ----- News ----- */
 async function newsPart(){
  const {news}=await api('/news?limit=50');
  if(!news.length)return EmptyState({icon:'newspaper',title:'No news about you yet.',text:'cState reads security feeds. It shows reports of breaches and attacks that name a supplier, a program or a package of yours.',action:{label:'View suppliers',icon:'buildings',onClick:()=>{part='suppliers';tabs.select('suppliers');fill();}}});
  const TYPE={supplier:'Supplier',software:'Runs on',package:'Package'};
  return h('ul',{class:'sec-list'},...news.map(n=>{
   const marks=h('span',{class:'sec-f-marks'});if(n.exploited)marks.append(Badge({value:'danger',text:'Attackers use it'}));if(n.breach)marks.append(Badge({value:'warning',text:'Reports a breach'}));
   return Row(h('div',{class:'sec-item sec-news'},h('span',{class:'sec-f-main'},outLink(n.url,n.title),h('span',{class:'sec-f-meta'},[n.source,...(n.matches||[]).map(m=>`${TYPE[m.type]||'Names'} ${m.name}${m.where?.length?` (${m.where.slice(0,4).join(', ')})`:''}`)].join(' · ')),marks),h('span',{class:'sec-f-age'},ageEl(n.at))));
  }));
 }
 const PARTS={domains:domainsPart,hosts:hostsPart,findings:findingsPart,suppliers:suppliersPart,news:newsPart};
 return {render,open,choose:options=>{if(options.part)part=options.part;if(options.open){part='hosts';queueMicrotask(()=>open(options.open));}},live:active=>active&&!!data.domains?.some(d=>d.scanning),
  // Rows with an open question or a typed search stay as they are. The next poll catches up.
  poll:async active=>{if(!active||!host?.isConnected||sheet?.isOpen||formSheet?.isOpen||host.querySelector('.ui-confirm'))return;if(part==='hosts'){await domainsOf();await data.reload?.();}else if(part==='domains')await fill(true);}};
}
