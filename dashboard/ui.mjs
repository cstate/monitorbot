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
export function Chips({options,value=null,onChange,label}){
 const root=h('div',{class:'ui-chips',role:'radiogroup','aria-label':label});
 let current=value;
 const buttons=options.map(option=>{
  const button=h('button',{type:'button',role:'radio',class:'ui-chip ui-reset','aria-checked':String(option.value===current),'data-value':option.value,on:{click:()=>{choose(option.value);onChange?.(option.value);}}},option.label);
  root.append(button);return button;
 });
 function choose(next){current=next;for(const button of buttons)button.setAttribute('aria-checked',String(button.dataset.value===next));}
 root.choose=choose;root.value=()=>current;
 return root;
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
const LABELS={critical:'Critical',high:'High',medium:'Medium',low:'Low',info:'Info',open:'Open',fixed:'Fixed',dismissed:'Dismissed',snoozed:'Snoozed',plausible:'Unconfirmed',confirmed:'Confirmed'};
// Badge: severity, state or a plain tone (healthy, warning, danger, neutral). It settles when the value changes.
export function Badge({value,text}){
 const el=h('span',{class:'ui-badge'});
 el.update=(next,label)=>{
  const changed=el.dataset.tone&&el.dataset.tone!==next;
  el.dataset.tone=next;el.textContent=label??LABELS[next]??next;
  if(changed&&!reduced())el.animate([{transform:'scale(.88)',opacity:.55},{transform:'scale(1)',opacity:1}],{duration:240,easing:'cubic-bezier(.23,1,.32,1)'});
 };
 el.update(value,text);
 return el;
}
// Progress: a determinate bar eases to its value. With no total it shows a calm sliding bar.
export function Progress({label,value=0,max=0,className=''}={}){
 const bar=h('span',{class:'ui-progress-bar'});
 const el=h('span',{class:('ui-progress '+className).trim(),role:'progressbar','aria-label':label,'aria-valuemin':'0'},bar);
 el.update=({value:v=0,max:m=0,text}={})=>{
  const wait=!(m>0);
  el.toggleAttribute('data-indeterminate',wait);
  if(wait){el.removeAttribute('aria-valuenow');el.removeAttribute('aria-valuemax');el.removeAttribute('aria-valuetext');bar.style.removeProperty('--p');return;}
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
// Every list gets an icon, one line and one action.
export function EmptyState({icon:name,title,text,action,children}){
 const body=h('div',{class:'ui-empty-body'},h('p',{class:'ui-empty-title'},title),text&&h('p',{class:'ui-empty-text'},text),children);
 if(action)body.append(Button({variant:'secondary',...action,className:'ui-empty-action'}));
 return h('div',{class:'ui-empty',role:'group'},h('span',{class:'ui-empty-icon','aria-hidden':'true'},icon(name)),body);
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
export function Disclosure({title,meta,open=false,children=[],className=''}){
 const el=h('details',{class:('ui-disclosure '+className).trim()},h('summary',{},h('span',{class:'ui-disc-title'},title),meta!=null&&h('span',{class:'ui-disc-meta'},meta)),h('div',{class:'ui-disc-body'},...children));
 el.open=open;return el;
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
    dialog.close();document.documentElement.classList.remove('ui-locked');closing=null;onClose?.();resolve();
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
