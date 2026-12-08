export function orderRecords(records,{query='',filter='all'}={}){
 const rank=r=>r.recordType==='incident'&&r.state==='active'?0:r.state==='active'?1:2;
 const severity={down:3,disrupted:2,notice:1,none:0};
 return records.filter(r=>(!query||`${r.title} ${r.recordType} ${(r.affected||[]).join(' ')}`.toLowerCase().includes(query.toLowerCase()))&&
  (filter==='all'||filter==='active-incidents'&&r.recordType==='incident'&&r.state==='active'||filter==='active'&&r.state==='active'||filter==='completed'&&r.state==='completed'))
 .slice().sort((a,b)=>rank(a)-rank(b)||(rank(a)===0?(severity[b.severity]||0)-(severity[a.severity]||0):0)||(Date.parse(b.updatedAt)||0)-(Date.parse(a.updatedAt)||0));
}
export function metricObservation(f,previous){
 const value=f.missing.checked?null:Number(f.value.value);
 if(!f.missing.checked&&(!f.value.value.trim()||!Number.isFinite(value)))throw new Error('Enter a numeric value or select Missing observation.');
 const at=new Date(f.at.value);if(!Number.isFinite(at.getTime()))throw new Error('Choose an observation time.');
 return {...previous,id:f.id.value,title:f.title.value,unit:f.unit.value,points:[...(previous?.points||[]),{at:at.toISOString(),value}]};
}
const localTime=value=>{const d=new Date(value);return new Date(d-d.getTimezoneOffset()*60000).toISOString().slice(0,16);};
export function setupFormTools({request,node,show}){
 const $=s=>document.querySelector(s);
 for(const f of [$('#metric-point'),$('#upstream-snapshot')]){const input=f.querySelector('[type=datetime-local]');input.value=localTime(Date.now());}
 function choices(selector,entries){document.querySelectorAll(selector).forEach(select=>{const values=[...select.selectedOptions].map(o=>o.value);select.replaceChildren();for(const entry of entries){const option=node('option',entry.name,{value:entry.id});option.selected=values.includes(entry.id);select.append(option);}});}
 function listEditor(field,title,definitions,scalar=false){
  const label=field.closest('label'),advanced=node('details'),summary=node('summary','Edit JSON'),root=node('div',undefined,{class:'list-editor'}),heading=node('h3',title),rows=node('div'),add=node('button','Add '+(scalar?'date':title==='Overrides'?'override':'window'),{type:'button',class:'secondary'});
  label.before(root);root.append(heading,rows,add);label.before(advanced);advanced.append(summary,label);field.dataset.listField='true';
  let values=[];
  const write=()=>{field.value=values.length?JSON.stringify(values,null,2):'';};
  function draw(){rows.replaceChildren();values.forEach((value,index)=>{const row=node('div',undefined,{class:'list-editor-row'});
   for(const def of definitions){const label=node('label',def.label);let input;
    if(def.type==='members'){input=node('select');input.dataset.members='';input.append(node('option','Choose member',{value:''}));document.querySelectorAll('#schedule select[data-members] option').forEach(o=>{if(![...input.options].some(x=>x.value===o.value))input.append(o.cloneNode(true));});}
    else if(def.type==='days'){input=node('select',undefined,{multiple:''});for(const day of ['Mon','Tue','Wed','Thu','Fri','Sat','Sun']){const o=node('option',day,{value:day});o.selected=(value.days||[]).includes(day);input.append(o);}}
    else input=node('input',undefined,{type:def.type||'text'});
    if(def.type!=='days')input.value=scalar?value:def.type==='datetime-local'&&value[def.key]?localTime(value[def.key]):value[def.key]||'';
    input.required=def.type!=='days';input.addEventListener('change',()=>{const next=def.type==='days'?[...input.selectedOptions].map(o=>o.value):def.type==='datetime-local'&&input.value?new Date(input.value).toISOString():input.value;if(scalar)values[index]=next;else values[index][def.key]=next;write();});
    label.append(input);row.append(label);
   }
   const remove=node('button','Remove',{type:'button',class:'secondary'});remove.addEventListener('click',()=>{values.splice(index,1);write();draw();});row.append(remove);rows.append(row);
  });}
  const read=()=>{try{const parsed=field.value.trim()?JSON.parse(field.value):[];if(Array.isArray(parsed)){values=parsed;draw();}}catch{/* Keep the typed editor unchanged while an advanced document is incomplete. */}};
  add.addEventListener('click',()=>{values.push(scalar?new Date().toISOString().slice(0,10):title==='Overrides'?{start:new Date().toISOString(),end:new Date(Date.now()+3600000).toISOString(),memberId:''}:{start:'09:00',end:'17:00',days:['Mon','Tue','Wed','Thu','Fri']});write();draw();rows.lastElementChild?.querySelector('input,select')?.focus();});
  field.addEventListener('input',read);field.addEventListener('refresh-editor',read);read();
 }
 const windows=[{key:'days',label:'Days',type:'days'},{key:'start',label:'From',type:'time'},{key:'end',label:'Until',type:'time'}];
 listEditor($('#schedule').elements.restrictions,'Coverage windows',windows);
 listEditor($('#schedule').elements.exclusions,'Excluded dates',[{key:'date',label:'Date',type:'date'}],true);
 listEditor($('#schedule').elements.overrides,'Overrides',[{key:'start',label:'From (local time)',type:'datetime-local'},{key:'end',label:'Until (local time)',type:'datetime-local'},{key:'memberId',label:'On call',type:'members'}]);
 listEditor($('#route').elements.restrictions,'Routing windows',windows);
 return {monitors:entries=>choices('select[data-monitors]',entries),components:async(entries)=>{try{const systems=entries || (await request('components')).systems;choices('select[data-components]',systems.map(s=>({id:s.name,name:s.name})));}catch(error){show(error.message,true);}}};
}

// The same compact age vocabulary is used for refreshes and observations.
export function formatAge(value,now=Date.now()){
 const seconds=Math.max(0,Math.floor((now-new Date(value).getTime())/1000));
 if(!Number.isFinite(seconds))return 'Unknown';
 if(seconds<10)return 'just now';
 if(seconds<60)return seconds+'s ago';
 if(seconds<3600)return Math.floor(seconds/60)+'m ago';
 if(seconds<86400)return Math.floor(seconds/3600)+'h ago';
 return Math.floor(seconds/86400)+'d ago';
}
