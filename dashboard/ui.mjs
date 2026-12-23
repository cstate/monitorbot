// Small UI kit for the MonitorBot console. Vanilla DOM factories: no framework, no build step.
// Rules: text always enters as a text node (never innerHTML). Motion uses the CSS tokens
// --t-press, --t-hover, --t-ui, --t-exit and --t-morph, which reduced motion sets to 1ms.
const NS='http://www.w3.org/2000/svg';
export const reduced=()=>matchMedia('(prefers-reduced-motion: reduce)').matches;
export const dur=n=>reduced()?1:n;
let lastKeyAt=0,uid=0;
document.addEventListener('keydown',()=>{lastKeyAt=performance.now();},true);
// Keyboard-driven actions skip animation: people repeat them many times a day.
export const fromKeyboard=()=>performance.now()-lastKeyAt<500;
export const nextId=prefix=>`${prefix}-${++uid}`;
// Focus a field on a fine pointer only. On a phone the keyboard would cover half of a sheet.
export const focusSoft=(el,options={preventScroll:true})=>{if(el&&matchMedia('(pointer:fine)').matches)el.focus(options);};

/* ---------- Building blocks ---------- */
export function put(el,kids){
 for(const kid of kids.flat(Infinity)){if(kid==null||kid===false)continue;el.append(kid instanceof Node?kid:document.createTextNode(String(kid)));}
 return el;
}
export function h(tag,props,...kids){
 const el=document.createElement(tag);
 for(const [key,value] of Object.entries(props||{})){
  if(value==null||value===false)continue;
  if(key==='class')el.className=value;
  else if(key==='on')for(const [name,fn] of Object.entries(value))el.addEventListener(name,fn);
  else if(key==='dataset')Object.assign(el.dataset,value);
  else if(key==='prop')Object.assign(el,value);
  else el.setAttribute(key,value===true?'':String(value));
 }
 return put(el,kids);
}
export function icon(name){
 const svg=document.createElementNS(NS,'svg'),use=document.createElementNS(NS,'use');
 svg.setAttribute('class','icon');svg.setAttribute('viewBox','0 0 256 256');svg.setAttribute('aria-hidden','true');svg.setAttribute('focusable','false');
 use.setAttribute('href','#ph-'+name);svg.append(use);return svg;
}
// Label above a control, with an optional hint under it. Uses the console's label grid.
export function field(label,control,hint){
 const wrap=h('label',{class:'ui-field'},h('span',{class:'ui-field-label'},label),control);
 if(hint){const id=nextId('hint');wrap.append(h('span',{class:'ui-hint',id},hint));control.setAttribute('aria-describedby',id);}
 return wrap;
}
export const fmt={
 money(cents){const n=(cents||0)/100;return new Intl.NumberFormat('en-US',{style:'currency',currency:'USD',minimumFractionDigits:Number.isInteger(n)?0:2,maximumFractionDigits:2}).format(n);},
 number:n=>new Intl.NumberFormat('en-US').format(n||0),
 tokens(n){n=n||0;return n>=1e6?(n/1e6).toFixed(1).replace(/\.0$/,'')+'M':n>=1e3?Math.round(n/1e3)+'K':String(n);},
 percent:n=>Math.round((n||0)*100)+'%'
};

/* ---------- Buttons ---------- */
export function Button({label,icon:name,variant='secondary',onClick,disabled,title,ariaLabel,className,type='button'}={}){
 const variants={primary:'',secondary:'secondary',text:'text-button',danger:'secondary danger'};
 const el=h('button',{type,class:['ui-btn',variants[variant],className].filter(Boolean).join(' '),disabled,title,'aria-label':ariaLabel});
 if(name)el.append(icon(name));
 if(label!=null)el.append(h('span',{class:'ui-btn-label'},label));
 if(onClick)el.addEventListener('click',event=>onClick(event,el));
 return el;
}
export const IconButton=options=>Button({variant:'text',...options,label:null,className:('ui-icon-btn '+(options.className||'')).trim()});
// Disables a control while work runs. Swaps the label when busyLabel is set. Restores it after.
export async function busy(button,work,busyLabel){
 const text=button.querySelector('.ui-btn-label'),previous=text?.textContent;
 button.disabled=true;button.setAttribute('aria-busy','true');if(text&&busyLabel)text.textContent=busyLabel;
 try{return await work();}
 finally{button.disabled=false;button.removeAttribute('aria-busy');if(text&&busyLabel)text.textContent=previous;}
}
// Confirms an action on the button itself: the icon turns into a check and the label changes for a moment.
export function flash(button,label='Copied',name='check',ms=1600){
 button.__restore?.();
 const text=button.querySelector('.ui-btn-label'),was=button.querySelector('.icon'),next=icon(name),before=text?.textContent;
 const pop=(el,from,to)=>{if(!reduced())el.animate([from,to],{duration:300,easing:'cubic-bezier(.2,0,0,1)'});};
 if(was)was.replaceWith(next);else button.prepend(next);
 if(text)text.textContent=label;
 pop(next,{opacity:0,transform:'scale(.25)',filter:'blur(4px)'},{opacity:1,transform:'none',filter:'blur(0)'});
 let timer;
 const restore=()=>{
  clearTimeout(timer);button.__restore=null;
  if(was){next.replaceWith(was);pop(was,{opacity:0,transform:'scale(.25)',filter:'blur(4px)'},{opacity:1,transform:'none',filter:'blur(0)'});}else next.remove();
  if(text)text.textContent=before;
 };
 button.__restore=restore;timer=setTimeout(restore,ms);
}
// Two-step confirmation in place. The trigger swaps to a short question with Yes and Keep.
export function ConfirmAction({label,icon:name,message,confirmLabel,keepLabel='Keep',onConfirm,variant='danger'}){
 const host=h('div',{class:'ui-confirm-host'});
 const trigger=Button({label,icon:name,variant,onClick:ask});
 host.append(trigger);
 function ask(){
  const error=h('p',{class:'ui-error',role:'alert'});
  const yes=Button({label:confirmLabel,variant:'danger',className:'ui-confirm-yes',onClick:async(_,button)=>{
   error.textContent='';
   try{await busy(button,onConfirm,'Working…');}catch(e){error.textContent=e.message;}
  }});
  const keep=Button({label:keepLabel,variant:'secondary',onClick:()=>{host.replaceChildren(trigger);trigger.focus();}});
  host.replaceChildren(h('div',{class:'ui-confirm',role:'group','aria-label':message},h('p',{class:'ui-confirm-text'},message),h('div',{class:'actions'},yes,keep),error));
  keep.focus();
 }
 return host;
}

/* ---------- Menu: a small list of actions that a button opens ---------- */
// The menu is a popover, so rows with overflow:hidden never clip it. Esc and a click outside close it.
// items: [{label, hint, icon, tone, onClick}]. anchor is what the menu lines up with. A tone of danger is for an action that ends or removes something.
export function Menu({toggle,anchor=toggle,items=[],label='More options'}){
 const menuId=nextId('menu');
 toggle.setAttribute('popovertarget',menuId);toggle.setAttribute('aria-haspopup','menu');toggle.setAttribute('aria-expanded','false');toggle.setAttribute('aria-controls',menuId);
 const buttons=items.map(item=>h('button',{type:'button',role:'menuitem',class:'ui-menu-item ui-reset',tabindex:'-1','data-tone':item.tone||null,on:{click:()=>{menu.hidePopover();item.onClick?.();}}},
  item.icon&&h('span',{class:'ui-menu-icon','aria-hidden':'true'},icon(item.icon)),
  h('span',{class:'ui-menu-text'},h('span',{class:'ui-menu-title'},item.label),item.hint&&h('span',{class:'ui-menu-hint'},item.hint))));
 const menu=h('div',{class:'ui-menu',id:menuId,role:'menu',popover:'auto','aria-label':label},...buttons);
 // Place the menu under the button, flipped above when there is no room. The origin sits on the button.
 menu.addEventListener('beforetoggle',event=>{
  if(event.newState!=='open')return;
  const r=anchor.getBoundingClientRect(),t=toggle.getBoundingClientRect(),w=Math.min(300,innerWidth-16),height=buttons.length*62+12;
  const left=Math.max(8,Math.min(r.right-w,innerWidth-w-8));
  const below=innerHeight-r.bottom>=height+12||r.top<height+12;
  menu.style.left=left+'px';menu.style.top=(below?r.bottom+6:Math.max(8,r.top-height-6))+'px';
  menu.style.transformOrigin=`${Math.round(t.left+t.width/2-left)}px ${below?'0':'100%'}`;
  menu.classList.toggle('is-instant',fromKeyboard()||reduced());
 });
 menu.addEventListener('toggle',event=>{
  const open=event.newState==='open';toggle.setAttribute('aria-expanded',String(open));
  if(open)buttons[0]?.focus({preventScroll:true});
  else if(menu.contains(document.activeElement))toggle.focus({preventScroll:true});
 });
 menu.addEventListener('focusout',event=>{if(event.relatedTarget&&!menu.contains(event.relatedTarget)&&event.relatedTarget!==toggle&&menu.matches(':popover-open'))menu.hidePopover();});
 menu.addEventListener('keydown',event=>{
  const at=buttons.indexOf(document.activeElement);
  const to={ArrowDown:at+1,ArrowUp:at-1,Home:0,End:buttons.length-1}[event.key];
  if(to==null)return;
  event.preventDefault();buttons[(to+buttons.length)%buttons.length].focus();
 });
 toggle.addEventListener('keydown',event=>{if(event.key==='ArrowDown'&&!menu.matches(':popover-open')){event.preventDefault();menu.showPopover();}});
 // A list draws its rows again and again. Then its old menus leave the page, and this listener leaves with them.
 const hide=()=>{if(!menu.isConnected){removeEventListener('resize',hide);return;}if(menu.matches(':popover-open'))menu.hidePopover();};
 addEventListener('resize',hide);
 return menu;
}
// The three dots at the end of a row.
export function MenuButton({items,ariaLabel,className=''}){
 const toggle=IconButton({icon:'dots-three',ariaLabel,className});
 return h('span',{class:'ui-menu-host'},toggle,Menu({toggle,items,label:ariaLabel}));
}
/* ---------- Split button: one main action and a small menu of other ways to do it ---------- */
export function SplitButton({label,icon:name,onClick,items=[],menuLabel='More options',variant='secondary'}){
 const main=Button({label,icon:name,variant,className:'ui-split-main',onClick});
 const toggle=Button({icon:'caret-down',variant,ariaLabel:menuLabel,className:'ui-split-toggle'});
 const host=h('div',{class:'ui-split',role:'group'},main,toggle),menu=Menu({toggle,anchor:host,items,label:menuLabel});
 host.append(menu);host.main=main;host.toggle=toggle;host.menu=menu;
 return host;
}

/* ---------- Lanes: lists side by side that a thing can move between ---------- */
// Three columns on a wide screen, and one list with a switch above it on a phone. Each row needs a data-key.
// draw([{id, title, total, rows: [<li>], foot}]) puts the rows in. A row that changed its lane travels there.
export function Lanes({label,value,onChange,limit=6}){
 const lists=new Map(),open=new Set(),host=h('div',{class:'ui-lanes-grid'});let tabs=null,places=new Map(),chosen=value;
 const root=h('div',{class:'ui-lanes','data-lane':chosen});
 const choose=id=>{chosen=id;root.dataset.lane=id;onChange?.(id);};
 function paint(lane){
  const part=lists.get(lane.id),all=open.has(lane.id)?lane.rows:lane.rows.slice(0,limit),rest=lane.total-all.length;
  part.list.replaceChildren(...all);part.count.update(lane.total);
  part.foot.replaceChildren(...[rest>0&&lane.rows.length>all.length?Button({label:`Show ${fmt.number(rest)} more`,icon:'caret-down',variant:'text',onClick:()=>{open.add(lane.id);paint(lane);part.list.children[limit]?.querySelector('button')?.focus();}}):rest>0?h('p',{class:'ui-hint'},`${fmt.number(rest)} more are not shown.`):null,!lane.rows.length&&lane.empty?h('p',{class:'ui-hint'},lane.empty):null,lane.foot].filter(Boolean));
 }
 root.draw=lanes=>{
  if(!lists.size){
   tabs=Tabs({mode:'radio',label,value:chosen,items:lanes.map(lane=>({id:lane.id,label:lane.title,count:lane.total})),onChange:choose});root.append(tabs,host);
   for(const lane of lanes){const count=Counter({value:lane.total,className:'ui-lane-count',format:n=>fmt.number(n)}),list=h('ul',{class:'ui-lane-list'}),foot=h('div',{class:'ui-lane-foot'});lists.set(lane.id,{list,count,foot});host.append(h('section',{class:'ui-lane','data-id':lane.id},h('h3',{class:'ui-lane-title'},h('span',{},lane.title),count),list,foot));}
  }
  const before=new Map([...host.querySelectorAll('[data-key]')].map(row=>[row.dataset.key,row.getBoundingClientRect()])),next=new Map(),moved=[];
  for(const lane of lanes){tabs.setCount(lane.id,lane.total);paint(lane);for(const row of lane.rows)next.set(row.dataset.key,lane.id);}
  for(const [key,lane] of next)if(places.has(key)&&places.get(key)!==lane)moved.push({key,lane});
  const rowOf=key=>host.querySelector(`[data-key="${CSS.escape(key)}"]`),lit=()=>moved.forEach(({key})=>rowOf(key)?.animate([{backgroundColor:'var(--field)'},{backgroundColor:'var(--field)',offset:.6},{backgroundColor:'transparent'}],{duration:1800,easing:'ease-out'}));
  for(const key of next.keys()){const row=rowOf(key),from=before.get(key),to=row?.getBoundingClientRect(),went=moved.some(m=>m.key===key);if(!to?.width||!places.size)continue;
   if(reduced()||!from?.width){if(went||!before.has(key))row.animate([{opacity:0},{opacity:1}],{duration:150});}
   else if(from.left!==to.left||from.top!==to.top)row.animate([{transform:`translate(${from.left-to.left}px,${from.top-to.top}px)`},{transform:'none'}],{duration:went?420:240,easing:'cubic-bezier(.77,0,.175,1)'});}
  // On a narrow page only one lane shows. The page follows the thing to its new lane.
  if(moved.length){if(tabs.offsetWidth&&moved[0].lane!==chosen)setTimeout(()=>{tabs.select(moved[0].lane);choose(moved[0].lane);lit();},450);else lit();}
  places=next;return moved;
 };
 return root;
}

/* ---------- Switch ---------- */
export function Switch({label,hint,checked=false,disabled=false,onChange}){
 const id=nextId('switch'),textId=nextId('switch-text');
 const button=h('button',{type:'button',role:'switch',id,class:'ui-switch ui-reset','aria-checked':String(!!checked),'aria-labelledby':textId,disabled},h('span',{class:'ui-switch-thumb'}));
 const row=h('label',{class:'ui-switch-row',for:id},h('span',{class:'ui-switch-text',id:textId},h('span',{class:'ui-switch-label'},label),hint&&h('span',{class:'ui-hint'},hint)),button);
 row.update=value=>button.setAttribute('aria-checked',String(!!value));
 row.value=()=>button.getAttribute('aria-checked')==='true';
 row.setDisabled=value=>{button.disabled=!!value;};
 button.addEventListener('click',async()=>{
  const next=!row.value(),previous=!next;
  row.update(next);
  try{await onChange?.(next);}catch(error){row.update(previous);toast({text:error.message||'Could not save.',tone:'error'});}
 });
 return row;
}

/* ---------- Tabs (segmented control with a sliding indicator) ---------- */
export function Tabs({items,value,onChange,label,idPrefix,mode='tabs'}){
 const tabs=mode==='tabs',prefix=idPrefix||nextId('tabs');
 const indicator=h('span',{class:'ui-tabs-indicator','aria-hidden':'true'});
 const root=h('div',{class:'ui-tabs','data-mode':mode,role:tabs?'tablist':'radiogroup','aria-label':label},indicator);
 const buttons=new Map(),counters=new Map();
 let current=value??items[0].id,placed=false;
 for(const item of items){
  const kids=[h('span',{class:'ui-tab-label'},item.label)];
  if(item.count!=null){const counter=Counter({value:item.count,className:'ui-tab-count'});counters.set(item.id,counter);kids.push(counter);}
  const button=h('button',{type:'button',class:'ui-tab ui-reset',id:`${prefix}-${item.id}`,role:tabs?'tab':'radio','aria-controls':item.panel,'data-id':item.id,on:{click:()=>select(item.id,true),keydown:onKey}},...kids);
  buttons.set(item.id,button);root.append(button);
 }
 function paint(){
  for(const [id,button] of buttons){
   const on=id===current;
   button.setAttribute(tabs?'aria-selected':'aria-checked',String(on));button.tabIndex=on?0:-1;
  }
 }
 function place(){
  const button=buttons.get(current);
  if(!button||!root.offsetWidth)return;
  root.style.setProperty('--x',button.offsetLeft+'px');root.style.setProperty('--w',button.offsetWidth+'px');
  if(!placed){placed=true;requestAnimationFrame(()=>requestAnimationFrame(()=>root.classList.add('is-placed')));}
  // Keep the chosen tab visible in a narrow, scrollable bar. Only this bar scrolls, never the page.
  const left=button.offsetLeft,right=left+button.offsetWidth;
  if(left<root.scrollLeft)root.scrollLeft=Math.max(0,left-8);
  else if(right>root.scrollLeft+root.clientWidth)root.scrollLeft=right-root.clientWidth+8;
 }
 function select(id,fire){
  if(!buttons.has(id))return;
  const changed=id!==current;current=id;paint();place();
  if(fire&&changed)onChange?.(id);
 }
 function onKey(event){
  const ids=[...buttons.keys()],at=ids.indexOf(current);
  const to={ArrowRight:ids[(at+1)%ids.length],ArrowDown:ids[(at+1)%ids.length],ArrowLeft:ids[(at-1+ids.length)%ids.length],ArrowUp:ids[(at-1+ids.length)%ids.length],Home:ids[0],End:ids.at(-1)}[event.key];
  if(!to)return;
  event.preventDefault();select(to,true);buttons.get(to).focus();
 }
 paint();
 new ResizeObserver(place).observe(root);
 root.select=id=>select(id,false);
 root.value=()=>current;
 root.place=place;
 root.setCount=(id,count)=>counters.get(id)?.update(count);
 root.button=id=>buttons.get(id);
 return root;
}
// Chips: a small single-choice group (dismiss reasons, snooze presets).
// Arrow keys move and choose, as in a native radio group. Only the chosen chip is a tab stop.
export function Chips({options,value=null,onChange,label}){
 const root=h('div',{class:'ui-chips',role:'radiogroup','aria-label':label});
 let current=value;
 const buttons=options.map(option=>{
  const button=h('button',{type:'button',role:'radio',class:'ui-chip ui-reset','aria-checked':String(option.value===current),'data-value':option.value,on:{click:()=>{choose(option.value);onChange?.(option.value);},keydown:onKey}},option.label);
  root.append(button);return button;
 });
 function paint(){const at=buttons.findIndex(b=>b.dataset.value===current);buttons.forEach((b,i)=>{b.tabIndex=i===(at<0?0:at)?0:-1;});}
 function choose(next){current=next;for(const button of buttons)button.setAttribute('aria-checked',String(button.dataset.value===next));paint();}
 function onKey(event){
  const at=buttons.indexOf(event.currentTarget),last=buttons.length-1;
  const to={ArrowRight:at+1,ArrowDown:at+1,ArrowLeft:at-1,ArrowUp:at-1,Home:0,End:last}[event.key];
  if(to==null)return;
  event.preventDefault();
  const next=buttons[(to+buttons.length)%buttons.length];next.focus();choose(next.dataset.value);onChange?.(next.dataset.value);
 }
 paint();
 root.choose=choose;root.value=()=>current;
 return root;
}
// A chip that switches one filter on or off. It shows an optional count of what it hides.
export function ToggleChip({label,icon:name,pressed=false,onChange}){
 const count=h('span',{class:'ui-chip-count'});
 const el=h('button',{type:'button',class:'ui-chip ui-toggle-chip ui-reset','aria-pressed':String(!!pressed),on:{click:()=>{const next=el.getAttribute('aria-pressed')!=='true';el.setAttribute('aria-pressed',String(next));onChange?.(next);}}},name&&icon(name),h('span',{},label),count);
 el.setCount=n=>{count.textContent=n>0?String(n):'';count.hidden=!(n>0);};
 el.setPressed=value=>el.setAttribute('aria-pressed',String(!!value));
 el.setCount(0);
 return el;
}

/* ---------- Numbers, badges, progress, meter ---------- */
// An odometer. The screen reader reads the plain text. Digits slide to the new value.
export function Counter({value=0,className='',format=n=>String(n)}={}){
 const plain=h('span',{class:'ui-sr'}),cols=h('span',{class:'ui-num-cols','aria-hidden':'true'});
 const el=h('span',{class:('ui-num '+className).trim()},plain,cols);
 let text='';
 function build(next){
  cols.replaceChildren();
  for(const ch of next){
   if(/\d/.test(ch)){
    const strip=h('span',{class:'ui-strip'},...[...'0123456789'].map(d=>h('span',{},d)));
    strip.style.setProperty('--d',ch);cols.append(h('span',{class:'ui-digit'},strip));
   }else cols.append(h('span',{class:'ui-sym'},ch));
  }
 }
 el.update=next=>{
  const str=format(next);
  if(str===text)return;
  plain.textContent=str;
  const same=text&&str.length===text.length&&[...str].every((c,i)=>/\d/.test(c)===/\d/.test(text[i]));
  if(same)[...cols.children].forEach((col,i)=>{if(str[i]!==text[i])col.firstChild.style.setProperty('--d',str[i]);});
  else{build(str);if(text){cols.classList.remove('is-new');void cols.offsetWidth;cols.classList.add('is-new');}}
  text=str;
 };
 el.update(value);
 return el;
}
const LABELS={critical:'Critical',high:'High',medium:'Medium',low:'Low',info:'Info',open:'Open',fixed:'Fixed',dismissed:'Dismissed',snoozed:'Snoozed',plausible:'Unconfirmed',confirmed:'Confirmed',used:'Used',not_used:'Not used',unknown:'Unknown',batch:'Batch',waiting:'Waiting'};
// Badge: severity, state or a plain tone (healthy, warning, danger, neutral). It settles when the value changes.
// A quiet badge is a muted label with no dot, for facts that should not compete with severity.
export function Badge({value,text,quiet=false,title}){
 const el=h('span',{class:'ui-badge','data-quiet':quiet?'true':null,title});
 el.update=(next,label)=>{
  const changed=el.dataset.tone&&el.dataset.tone!==next;
  el.dataset.tone=next;el.textContent=label??LABELS[next]??next;
  if(changed&&!reduced())el.animate([{transform:'scale(.88)',opacity:.55},{transform:'scale(1)',opacity:1}],{duration:240,easing:'cubic-bezier(.23,1,.32,1)'});
 };
 el.update(value,text);
 return el;
}
// Progress: a determinate bar eases to its value. With no total it shows a calm sliding bar.
// calm slows the slide down, for work that waits on someone else.
export function Progress({label,value=0,max=0,className='',calm=false}={}){
 const bar=h('span',{class:'ui-progress-bar'});
 const el=h('span',{class:('ui-progress '+className).trim(),role:'progressbar','aria-label':label,'aria-valuemin':'0'},bar);
 el.update=({value:v=0,max:m=0,text,calm:c=calm}={})=>{
  const wait=!(m>0);
  el.toggleAttribute('data-indeterminate',wait);el.toggleAttribute('data-calm',!!c&&wait);
  if(wait){el.removeAttribute('aria-valuenow');el.removeAttribute('aria-valuemax');if(text)el.setAttribute('aria-valuetext',text);else el.removeAttribute('aria-valuetext');bar.style.removeProperty('--p');return;}
  el.setAttribute('aria-valuenow',String(v));el.setAttribute('aria-valuemax',String(m));el.setAttribute('aria-valuetext',text||`${v} of ${m}`);
  bar.style.setProperty('--p',String(Math.min(1,Math.max(0,v/m))));
 };
 el.update({value,max});
 return el;
}
// Meter: spend against a cap. Turns warning at 80 percent and danger at the cap.
export function Meter({label,value=0,max=0,className=''}={}){
 const fill=h('span',{class:'ui-meter-fill'});
 const el=h('span',{class:('ui-meter '+className).trim(),role:'meter','aria-label':label,'aria-valuemin':'0'},fill);
 el.update=(v,m)=>{
  const ratio=m>0?v/m:0;
  el.dataset.tone=ratio>=1?'over':ratio>=.8?'near':'ok';
  el.setAttribute('aria-valuenow',String(v));el.setAttribute('aria-valuemax',String(m||0));
  fill.style.setProperty('--p',String(Math.min(1,ratio)));
 };
 el.update(value,max);
 return el;
}

/* ---------- Empty, loading, status ---------- */
// Every list gets an icon, one line and one action. Extra content (a checklist) goes under the action.
export function EmptyState({icon:name,title,text,action,children,className=''}){
 const body=h('div',{class:'ui-empty-body'},h('p',{class:'ui-empty-title'},title),text&&h('p',{class:'ui-empty-text'},text));
 if(action)body.append(Button({variant:'secondary',...action,className:'ui-empty-action'}));
 if(children)put(body,[children]);
 return h('div',{class:('ui-empty '+className).trim(),role:'group'},h('span',{class:'ui-empty-icon','aria-hidden':'true'},icon(name)),body);
}
// A block that opens and closes by height. Used for panels that appear under a control.
export function Collapse({open=false,children=[],className=''}={}){
 const inner=h('div',{class:'ui-collapse-in'},...[children].flat());
 const el=h('div',{class:('ui-collapse '+className).trim(),'data-open':String(!!open)},inner);
 el.inner=inner;el.set=value=>{el.dataset.open=String(!!value);};el.isOpen=()=>el.dataset.open==='true';
 return el;
}
// Text that changes while people watch it. The old words leave, the new ones arrive.
export function LiveText({text='',className=''}={}){
 const el=h('span',{class:('ui-live '+className).trim()},text);
 let target=text,running=false;
 const ease='cubic-bezier(.23,1,.32,1)';
 el.set=next=>{
  if(next===target)return;
  target=next;
  if(running)return;
  if(reduced()||!el.isConnected||!el.textContent){el.textContent=next;return;}
  running=true;
  const out=el.animate([{opacity:1,transform:'none'},{opacity:0,transform:'translateY(-3px)'}],{duration:110,easing:ease,fill:'forwards'});
  out.onfinish=()=>{
   el.textContent=target;out.cancel();
   const into=el.animate([{opacity:0,transform:'translateY(3px)'},{opacity:1,transform:'none'}],{duration:200,easing:ease});
   into.onfinish=()=>{running=false;if(el.textContent!==target)el.set(target);};
  };
 };
 return el;
}
// Shimmer shows only while data loads.
export function Skeleton({rows=4,className=''}={}){
 const el=h('div',{class:('ui-skeleton '+className).trim()},h('span',{class:'ui-sr',role:'status'},'Loading…'));
 for(let i=0;i<rows;i++)el.append(h('div',{class:'ui-skel-row','aria-hidden':'true'},h('span',{class:'ui-skel-bar ui-skel-badge'}),h('span',{class:'ui-skel-stack'},h('span',{class:'ui-skel-bar'}),h('span',{class:'ui-skel-bar ui-skel-short'})),h('span',{class:'ui-skel-bar ui-skel-age'})));
 return el;
}
// Inline status line next to a control. Announced politely.
export function Status(){
 const el=h('p',{class:'ui-status','aria-live':'polite'});
 let timer;
 el.say=(text,tone='neutral',keep=false)=>{
  clearTimeout(timer);el.textContent=text;el.dataset.tone=tone;el.toggleAttribute('data-on',!!text);
  if(text&&!keep&&tone!=='error')timer=setTimeout(()=>el.say(''),3500);
 };
 return el;
}
export function Disclosure({title,meta,open=false,children=[],className='',onToggle}){
 const el=h('details',{class:('ui-disclosure '+className).trim()},h('summary',{},h('span',{class:'ui-disc-title'},title),meta!=null&&h('span',{class:'ui-disc-meta'},meta)),h('div',{class:'ui-disc-body'},...children));
 el.open=open;if(onToggle)el.addEventListener('toggle',()=>onToggle(el.open));
 return el;
}

/* ---------- Code, diff, steps ---------- */
export function CodeExcerpt({file,lines=[],href,label='Code excerpt'}){
 const head=h('div',{class:'ui-code-head'},h('span',{class:'ui-code-file'},file||'Excerpt'));
 if(href)head.append(h('a',{class:'ui-code-link',href,target:'_blank',rel:'noopener noreferrer','aria-label':'Open in git host'},icon('arrow-square-out')));
 const body=h('div',{class:'ui-code-lines',tabindex:'0',role:'region','aria-label':label});
 for(const line of lines)body.append(h('div',{class:'ui-code-line','data-hit':line.hit?'true':null},h('span',{class:'ui-ln'},line.line),h('code',{},line.text===''?' ':line.text)));
 return h('figure',{class:'ui-code'},head,body);
}
// Reads a unified diff. Line numbers come from the hunk headers.
export function Diff({text='',label='Suggested patch'}){
 const body=h('div',{class:'ui-code-lines ui-diff',tabindex:'0',role:'region','aria-label':label});
 let oldN=0,newN=0,inHunk=false;
 for(const raw of text.replace(/\n$/,'').split('\n')){
  const hunk=raw.match(/^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/);
  let kind='ctx',a='',b='',content=raw;
  if(hunk){inHunk=true;oldN=+hunk[1];newN=+hunk[2];kind='hunk';}
  else if(!inHunk)kind='file';
  else if(raw.startsWith('+')){kind='add';b=newN++;content=raw.slice(1);}
  else if(raw.startsWith('-')){kind='del';a=oldN++;content=raw.slice(1);}
  else if(raw.startsWith('\\')){kind='hunk';}
  else{a=oldN++;b=newN++;content=raw.startsWith(' ')?raw.slice(1):raw;}
  body.append(h('div',{class:'ui-code-line ui-diff-line','data-kind':kind},h('span',{class:'ui-ln'},a),h('span',{class:'ui-ln'},b),h('span',{class:'ui-sign','aria-hidden':'true'},kind==='add'?'+':kind==='del'?'−':''),h('code',{},content===''?' ':content)));
 }
 return h('figure',{class:'ui-code'},body);
}
// Ordered steps with a connector. Used for the trace and the first-run checklist.
export function Stepper({steps,className=''}){
 const list=h('ol',{class:('ui-stepper '+className).trim()});
 steps.forEach((step,index)=>{
  const marker=h('span',{class:'ui-step-marker','aria-hidden':'true'},step.state==='done'?icon('check'):String(index+1));
  list.append(h('li',{class:'ui-step','data-state':step.state||'todo','aria-current':step.state==='current'?'step':null},marker,h('div',{class:'ui-step-body'},h('p',{class:'ui-step-title'+(step.mono?' is-mono':'')},step.title),step.note&&h('p',{class:'ui-step-note'},step.note),step.action)));
 });
 return list;
}

/* ---------- Rows that insert and leave with a height collapse ---------- */
export function Row(content,{entering=false}={}){
 const el=h('li',{class:'ui-row'},h('div',{class:'ui-row-in'},content));
 if(entering)el.dataset.state='entering';
 return el;
}
export function settleRows(rows){
 const waiting=rows.filter(row=>row.dataset.state==='entering');
 if(!waiting.length)return;
 void waiting[0].offsetHeight;
 requestAnimationFrame(()=>waiting.forEach(row=>delete row.dataset.state));
}
export function removeRow(row){
 return new Promise(resolve=>{
  if(reduced()||fromKeyboard()||!row.isConnected){row.remove();resolve();return;}
  let done=false;const finish=()=>{if(done)return;done=true;row.remove();resolve();};
  row.dataset.state='leaving';
  row.addEventListener('transitionend',event=>{if(event.target===row&&event.propertyName==='grid-template-rows')finish();});
  setTimeout(finish,dur(240)+80);
 });
}

/* ---------- Sheet: right drawer on desktop, bottom sheet under 700px ---------- */
export function Sheet({onClose,className=''}={}){
 const titleId=nextId('sheet-title');
 const head=h('header',{class:'ui-sheet-head'}),body=h('div',{class:'ui-sheet-body',tabindex:'-1',autofocus:true}),foot=h('footer',{class:'ui-sheet-foot'});
 const panel=h('div',{class:'ui-sheet-panel'},head,body,foot),backdrop=h('div',{class:'ui-sheet-backdrop'});
 const dialog=h('dialog',{class:('ui-sheet '+className).trim(),'aria-labelledby':titleId},backdrop,panel);
 let closing=null;
 const sheet={el:dialog,head,body,foot,titleId,
  get isOpen(){return dialog.open&&!closing;},
  open(){
   if(!dialog.isConnected)document.body.append(dialog);
   if(dialog.open){closing=null;dialog.dataset.open='true';return;}
   dialog.classList.toggle('is-instant',fromKeyboard()||reduced());
   dialog.showModal();document.documentElement.classList.add('ui-locked');
   void panel.offsetWidth;dialog.dataset.open='true';
  },
  close(){
   if(!dialog.open)return Promise.resolve();
   if(closing)return closing;
   delete dialog.dataset.open;
   closing=new Promise(resolve=>setTimeout(()=>{
    // Opened again while it was closing: it stays open. Another open sheet keeps the page locked.
    if(dialog.dataset.open==='true'){resolve();return;}
    dialog.close();if(!document.querySelector('dialog.ui-sheet[open]'))document.documentElement.classList.remove('ui-locked');closing=null;onClose?.();resolve();
   },dialog.classList.contains('is-instant')?1:dur(160)+30));
   return closing;
  },
  // Replace the body with a short fade. Keeps scroll at the top.
  swap(...nodes){body.replaceChildren(...nodes.flat().filter(n=>n!=null&&n!==false));body.scrollTop=0;if(!reduced()){body.classList.remove('is-swapped');void body.offsetWidth;body.classList.add('is-swapped');}}
 };
 dialog.addEventListener('cancel',event=>{event.preventDefault();sheet.close();});
 backdrop.addEventListener('click',()=>sheet.close());
 return sheet;
}
export function SheetTitle(sheet,text){
 return h('h2',{class:'ui-sheet-title',id:sheet.titleId},text);
}

/* ---------- Toasts ---------- */
let toaster=null;
export function toast({text,tone='neutral',action,duration=6000}){
 if(!toaster){
  toaster=h('div',{class:'ui-toasts','aria-live':'polite','aria-atomic':'false'});
  document.body.append(toaster);
 }
 while(toaster.children.length>=3)toaster.firstChild.remove();
 const el=h('div',{class:'ui-toast','data-tone':tone,role:tone==='error'?'alert':null},h('span',{class:'ui-toast-text'},text));
 let timer,left=duration,started=0;
 const leave=()=>{
  clearTimeout(timer);if(el.dataset.state==='out')return;el.dataset.state='out';
  setTimeout(()=>el.remove(),dur(160)+40);
 };
 const arm=()=>{started=Date.now();timer=setTimeout(leave,left);};
 const pause=()=>{clearTimeout(timer);left-=Date.now()-started;};
 if(action)el.append(Button({label:action.label,variant:'text',className:'ui-toast-action',onClick:async()=>{leave();await action.onClick();}}));
 el.append(IconButton({icon:'x',ariaLabel:'Dismiss notification',className:'ui-toast-close',onClick:leave}));
 el.addEventListener('pointerenter',pause);el.addEventListener('pointerleave',()=>{left=Math.max(left,1500);arm();});
 el.addEventListener('focusin',pause);el.addEventListener('focusout',()=>{left=Math.max(left,1500);arm();});
 el.dataset.state='in-start';toaster.append(el);void el.offsetWidth;el.dataset.state='in';
 if(duration>0)arm();
 return {dismiss:leave};
}
