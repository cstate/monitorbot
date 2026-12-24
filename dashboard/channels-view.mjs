import {ConfirmAction} from './ui.mjs';
import {formatAge} from './form-tools.mjs';
// Notification channels people add here: Slack, Discord, Teams and others. The server never sends an address or a token back.
const groupNames={checks:'Checks',incidents:'Incidents',pages:'Pages',devices:'Devices',asks:'Approvals',alerts:'Alerts',security:'Security'};
export function createChannelsView({request,node,table,action,show,can,capabilities}){
 const $=s=>document.querySelector(s),form=$('#channel-form');
 let data=null,editing=null;
 const kind=id=>data.kinds.find(k=>k.kind===id);
 function fields(){
  const info=kind(form.elements.kind.value),root=$('#channel-fields');root.replaceChildren();if(!info)return;
  root.append(node('p',info.help,{class:'required'}));
  if(info.link)root.append(node('a',`Open ${info.name}`,{href:info.link,target:'_blank',rel:'noopener noreferrer'}));
  for(const field of info.fields){
   const label=node('label',field.label),input=node('input',undefined,{name:'field-'+field.name,type:field.secret?'password':'text',autocomplete:'off',maxlength:'2000'});
   if(field.example)input.placeholder=field.example;
   // A stored secret stays when the field is left empty.
   if(editing&&field.secret)input.placeholder='Leave empty to keep the saved value';
   else if(editing)input.value=editing[field.name] || '';
   if(field.required&&!(editing&&field.secret))input.required=true;
   label.append(input);root.append(label);
  }
 }
 function reset(){editing=null;form.reset();form.elements.kind.disabled=false;$('#channel-editor summary').textContent='Add channel';$('#cancel-channel').hidden=true;
  for(const box of form.querySelectorAll('[name=events]'))box.checked=true;form.elements.severity.value='high';fields();}
 function edit(entry){reset();editing=entry;
  form.elements.kind.value=entry.kind;form.elements.kind.disabled=true;form.elements.name.value=entry.name;form.elements.severity.value=entry.severity;
  for(const box of form.querySelectorAll('[name=events]'))box.checked=entry.events.includes(box.value);
  $('#channel-editor summary').textContent='Edit '+entry.name;$('#cancel-channel').hidden=false;fields();$('#channel-editor').open=true;form.elements.name.focus();}
 function setup(){
  const select=form.elements.kind;if(!select.options.length)for(const k of data.kinds)select.append(node('option',k.name,{value:k.kind}));
  const groups=$('#channel-groups');if(!groups.querySelector('input'))for(const g of data.groups){const label=node('label',undefined,{class:'check'}),box=node('input',undefined,{type:'checkbox',name:'events',value:g});box.checked=true;label.append(box,groupNames[g] || g);groups.append(label);}
  const severity=form.elements.severity;if(!severity.options.length)for(const s of data.severities)severity.append(node('option',s[0].toUpperCase()+s.slice(1),{value:s}));
  if(!editing)fields();
 }
 async function load(){
  const section=$('#channel-section');section.hidden=!capabilities().connectors;if(section.hidden)return;
  data=await request('connectors');setup();
  $('#channel-dry').hidden=!data.dryRun;$('#channel-editor').hidden=!can('control');
  table('#channel-list',['Channel','Service','Sends','State','Last message',''],data.connectors.map(entry=>{
   const controls=node('div',undefined,{class:'actions'});
   if(can('control'))controls.append(
    action('Send test',async()=>{try{await request(`connectors/${entry.id}/test`,{method:'POST'});show('Test message sent.');}finally{await load();}}),
    action('Edit',()=>edit(entry)),
    action(entry.enabled?'Turn off':'Turn on',async()=>{await request(`connectors/${entry.id}`,{method:'PATCH',body:{enabled:!entry.enabled}});await load();}),
    ConfirmAction({label:'Delete',icon:'trash',message:`Delete ${entry.name}? Alerts stop going to it.`,confirmLabel:'Delete',onConfirm:async()=>{await request(`connectors/${entry.id}`,{method:'DELETE'});if(editing?.id===entry.id)reset();show('Channel deleted.');await load();}}));
   const last=entry.last?(entry.last.ok?`Sent ${formatAge(entry.last.at)}`:`Failed ${formatAge(entry.last.at)}${entry.last.detail?': '+entry.last.detail:''}`):'—';
   return [entry.name,[kind(entry.kind)?.name || entry.kind,entry.hint].filter(Boolean).join(' · '),entry.events.map(g=>groupNames[g] || g).join(', '),
    node('span',entry.enabled?'On':'Off',{class:'status '+(entry.enabled?'healthy':'')}),last,controls];
  }));
  $('#fixed-channels').hidden=!data.fixed.length;
  table('#fixed-channel-list',['Channel','Service'],data.fixed.map(f=>[f.id,f.name || f.kind]));
 }
 form.elements.kind.addEventListener('change',fields);
 $('#cancel-channel').addEventListener('click',()=>{reset();$('#channel-editor').open=false;});
 form.addEventListener('submit',async event=>{event.preventDefault();const f=form.elements,button=form.querySelector('button[type=submit]');
  const body={name:f.name.value.trim() || undefined,events:[...form.querySelectorAll('[name=events]:checked')].map(b=>b.value),severity:f.severity.value,test:f.test.checked};
  for(const field of kind(f.kind.value).fields){const value=f['field-'+field.name].value.trim();if(value)body[field.name]=value;}
  button.disabled=true;$('#channel-secret').hidden=true;
  try{
   const result=editing?await request(`connectors/${editing.id}`,{method:'PATCH',body}):await request('connectors',{method:'POST',body:{kind:f.kind.value,...body}});
   if(result.signingSecret){$('#channel-secret').hidden=false;$('#channel-secret pre').textContent=result.signingSecret;}
   reset();show('Channel saved.',false,form);await load();
  }catch(error){show(error.message,true,form);}finally{button.disabled=false;}
 });
 return {load};
}
