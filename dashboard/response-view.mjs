export function createResponseView({request,node,table,action,show,can}){
 const $=s=>document.querySelector(s),local=value=>{const d=new Date(value);return new Date(d-d.getTimezoneOffset()*60000).toISOString().slice(0,16);};
 const zoned=(value,zone)=>{const p=Object.fromEntries(new Intl.DateTimeFormat('en-GB',{timeZone:zone,year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',hourCycle:'h23'}).formatToParts(new Date(value)).map(p=>[p.type,p.value]));return `${p.year}-${p.month}-${p.day}T${p.hour}:${p.minute}`;};
 const selected=f=>[...f.selectedOptions].map(o=>o.value),list=v=>v.split(',').map(s=>s.trim()).filter(Boolean);
 const json=(f,fallback=[])=>f.value.trim()?JSON.parse(f.value):fallback;
 const shiftTime=value=>new Date(value).toLocaleString([],{month:'short',day:'numeric',hour:'numeric',minute:'2-digit',timeZoneName:'short'});
 const download=(name,text,type)=>{const url=URL.createObjectURL(new Blob([text],{type})),link=node('a',undefined,{href:url,download:name});link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);};
 let data=null,responseId=null,responseRecord=null,editingSchedule=null;
 function scheduleInput(f){const windows=f.windowStart.value&&f.windowEnd.value?[{start:f.windowStart.value,end:f.windowEnd.value,...(selected(f.days).length?{days:selected(f.days)}:{})}]:[];
  return{...(editingSchedule?.id===f.id.value?editingSchedule:{}),id:f.id.value,name:f.name.value,members:selected(f.members),start:editingSchedule?.id===f.id.value&&f.start.value===zoned(editingSchedule.start,f.timezone.value)?editingSchedule.start:f.start.value,timezone:f.timezone.value,
   ...(f.rotationUnit.value==='hours'?{rotationHours:Number(f.rotationHours.value)}:{rotation:{unit:f.rotationUnit.value,every:Number(f.rotationHours.value)}}),
   restrictions:[...windows,...json(f.restrictions)],exclusions:json(f.exclusions),overrides:json(f.overrides),
   escalations:[...(selected(f.escalateMembers).length?[{afterMinutes:Number(f.escalateAfter.value),members:selected(f.escalateMembers)}]:[]),...(editingSchedule?.id===f.id.value?editingSchedule.escalations?.slice(1) || []:[])],
   ...(f.repeatEvery.value?{repeat:{everyMinutes:Number(f.repeatEvery.value),count:Number(f.repeatCount.value)}}:{})};
 }
 function editSchedule(schedule){editingSchedule=schedule;const f=$('#schedule').elements;$('#schedule').closest('details').open=true;f.id.value=schedule.id;f.name.value=schedule.name;f.start.value=zoned(schedule.start,schedule.timezone || 'UTC');f.timezone.value=schedule.timezone || 'UTC';f.rotationUnit.value=schedule.rotation?.unit || 'hours';f.rotationHours.value=schedule.rotation?.every || schedule.rotationHours;
  for(const option of f.members.options)option.selected=schedule.members.includes(option.value);f.windowStart.value='';f.windowEnd.value='';for(const option of f.days.options)option.selected=false;
  f.restrictions.value=JSON.stringify(schedule.restrictions || [],null,2);f.exclusions.value=JSON.stringify(schedule.exclusions || [],null,2);f.overrides.value=JSON.stringify(schedule.overrides || [],null,2);
  f.repeatEvery.value=schedule.repeat?.everyMinutes || '';f.repeatCount.value=schedule.repeat?.count || 2;
  const step=schedule.escalations?.[0];f.escalateAfter.value=step?.afterMinutes || 5;for(const option of f.escalateMembers.options)option.selected=step?.members.includes(option.value) || false;
  f.id.focus();document.querySelectorAll('[data-list-field]').forEach(el=>el.dispatchEvent(new Event('refresh-editor')));
 }
 async function calendar(){if(!data)return;const memberId=$('#shift-filter').elements.memberId.value;
  table('#shift-list',['From','Until','Schedule','On call'],data.current.flatMap(c=>c.shifts.filter(s=>!memberId || s.memberId===memberId).map(s=>[shiftTime(s.start),shiftTime(s.end),data.schedules[c.scheduleId].name,s.memberId?data.members[s.memberId]?.name:'Coverage gap'])));
 }
 $('#shift-filter').addEventListener('submit',event=>{event.preventDefault();calendar();});
 $('#download-shifts').addEventListener('click',async()=>{try{const id=$('#shift-filter').elements.memberId.value,result=await request('oncall/calendar'+(id?'?memberId='+encodeURIComponent(id):''));download('oncall.ics',result.ics,'text/calendar');}catch(error){show(error.message,true);}});
 $('#preview-schedule').addEventListener('click',async()=>{try{const result=await request('oncall/preview',{method:'POST',body:scheduleInput($('#schedule').elements)});table('#schedule-preview',['From','Until','On call'],result.shifts.map(s=>[shiftTime(s.start),shiftTime(s.end),s.memberId?data.members[s.memberId]?.name:'Coverage gap']));}catch(error){show(error.message,true);}});
 async function render(value){data=value;
  $('#schedule-list').querySelectorAll('.schedule-row').forEach((row,index)=>{if(can('control'))row.append(action('Edit schedule',()=>editSchedule(data.schedules[data.current[index].scheduleId])));});
  document.querySelectorAll('[data-panel=oncall] .form-grid>details').forEach(d=>d.hidden=!can(['page','cover'].includes(d.querySelector('form')?.id)?'respond':'control'));
  await calendar();const [maintenance,records]=await Promise.all([request('maintenance'),request('records')]);
  const form=$('#maintenance-config');form.closest('details').hidden=!can('write');const select=form.elements.recordId;select.replaceChildren();for(const r of records.records.filter(r=>r.kind==='maintenance'&&r.scheduledStart))select.append(node('option',r.title,{value:r.id}));
  table('#maintenance-list',['Maintenance','Starts','Ends','Transitions'],maintenance.maintenance.map(m=>[records.records.find(r=>r.id===m.recordId)?.title || m.recordId,new Date(m.start).toLocaleString(),new Date(m.end).toLocaleString(),m.automatic?'Automatic':'Manual']));
 }
 $('#maintenance-config').addEventListener('submit',async e=>{e.preventDefault();try{const f=e.target.elements;await request('maintenance',{method:'POST',body:{recordId:f.recordId.value,reminders:list(f.reminders.value).map(Number),automatic:f.automatic.checked}});show('Maintenance scheduled.');await render(data);}catch(error){show(error.message,true);}});
 const options=(select,members,value,multiple=false)=>{select.replaceChildren();if(!multiple)select.append(node('option','Unassigned',{value:''}));for(const m of Object.values(members)){const option=node('option',m.name,{value:m.id});option.selected=multiple?value.includes(m.id):value===m.id;select.append(option);}};
 async function openResponse(record){responseId=record.id;responseRecord=record;const [response,oncall]=await Promise.all([request(`responses/${record.id}`),request('oncall')]);const writable=can('respond');
  $('#response-inspector').hidden=false;$('#response-title').textContent=record.title;const f=$('#response-assignment').elements;options(f.lead,oncall.members,response.lead);options(f.responders,oncall.members,response.responders,true);options($('#response-task').elements.assignee,oncall.members,'');
  for(const selector of ['#response-assignment','#response-task','#response-note'])$(selector).hidden=!writable;
  table('#response-tasks',['Action item','Assignee','Due','State',''],response.tasks.map(task=>[task.title,oncall.members[task.assignee]?.name || '—',task.due?new Date(task.due).toLocaleString():'—',task.status,writable&&task.status==='open'?action('Mark done',()=>change({task:{...task,status:'done'}})):'']));
  const timeline=$('#response-timeline');timeline.replaceChildren();for(const event of response.timeline){const li=node('li');li.append(node('time',new Date(event.at).toLocaleString()),node('span',event.text));timeline.append(li);}
  $('#response-postmortem').hidden=record.state!=='completed'&&record.status!=='resolved';$('#postmortem-preview').hidden=true;$('#response-title').scrollIntoView({block:'nearest'});
 }
 async function change(body){await request(`responses/${responseId}`,{method:'PATCH',body});await openResponse(responseRecord);show('Private response saved.');}
 for(const [selector,values] of [['#response-assignment',f=>({lead:f.lead.value,responders:selected(f.responders)})],['#response-note',f=>({note:f.note.value})],['#response-task',f=>({task:{title:f.title.value,assignee:f.assignee.value,...(f.due.value?{due:new Date(f.due.value).toISOString()}:{})}})]])$(selector).addEventListener('submit',async e=>{e.preventDefault();try{await change(values(e.target.elements));if(selector!=='#response-assignment')e.target.reset();}catch(error){show(error.message,true);}});
 $('#close-response').addEventListener('click',()=>$('#response-inspector').hidden=true);
 $('#response-postmortem').addEventListener('click',async()=>{try{const result=await request(`responses/${responseId}/postmortem`);$('#postmortem-preview').textContent=result.markdown;$('#postmortem-preview').hidden=false;download('postmortem-'+responseId+'.md',result.markdown,'text/markdown');show('Postmortem draft prepared. Review before publication.');}catch(error){show(error.message,true);}});
 return {render,scheduleInput,openResponse};
}
