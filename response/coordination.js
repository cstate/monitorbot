import {randomUUID} from 'node:crypto';
import {serviceAccess} from '../api/access.js';
import {requireValue} from '../api/errors.js';
export class Coordination{
 constructor({store,records,oncall,now=Date.now}){Object.assign(this,{store,records,oncall,now});store.data.responses ||= {};}
 context(id){const value=this.store.data.records[id] || this.oncall?.data.pages[id];requireValue(value,'Incident/page not found.',404);return value;}
 get(id){this.context(id);return this.store.data.responses[id] || {id,lead:null,responders:[],tasks:[],timeline:[]};}
 list(){return Object.values(this.store.data.responses);}
 async update(id,input,principal='operator'){
  serviceAccess(principal,'respond');this.context(id);requireValue(input&&typeof input==='object','Supply response changes.');
  return this.store.exclusive(()=>{const before=this.store.data.responses,next=structuredClone(this.get(id));
   const member=value=>requireValue(this.oncall?.data.members[value],'Choose an existing responder.');
   if(input.lead!==undefined){if(input.lead)member(input.lead);next.lead=input.lead || null;}
   if(input.responders){requireValue(Array.isArray(input.responders)&&input.responders.length<=100,'Invalid responders.');input.responders.forEach(member);next.responders=[...new Set(input.responders)];}
   if(input.task){const task=input.task;requireValue(typeof task.title==='string'&&task.title.trim()&&task.title.length<=500,'Action item needs a title (up to 500 characters).');if(task.assignee)member(task.assignee);requireValue(!task.due || Number.isFinite(Date.parse(task.due)),'Invalid action item due date.');requireValue(!task.status || ['open','done','cancelled'].includes(task.status),'Invalid action item status.');
    const old=next.tasks.find(t=>t.id===task.id);if(task.id)requireValue(old,'Action item not found.',404);requireValue(old || next.tasks.length<200,'Response action item limit reached.');
    const value={id:old?.id || randomUUID(),title:task.title,assignee:task.assignee || null,due:task.due || null,status:task.status || 'open'};if(old)Object.assign(old,value);else next.tasks.push(value);
   }
   requireValue(input.note===undefined || typeof input.note==='string'&&input.note.length<=4000,'Response note is too long.');
   requireValue(next.timeline.length<2000,'Response timeline limit reached.');next.timeline.push({id:randomUUID(),at:new Date(this.now()).toISOString(),principal:typeof principal==='string'?principal:principal.id,type:input.task?'action-item':input.note?'note':'assignment',text:input.note || input.task?.title || 'Responders updated'});
   this.store.data.responses={...before,[id]:next};try{this.store.save();}catch(error){this.store.data.responses=before;throw error;}return next;
  });
 }
 postmortem(id){const incident=this.context(id);requireValue(incident.state==='completed'||incident.status==='resolved','Resolve the incident/page before preparing its postmortem.',409);
  const timeline=[['Opened',incident.date || new Date(incident.createdAt).toISOString()],['Resolved',incident.resolvedAt?new Date(incident.resolvedAt).toISOString():'']].filter(([,at])=>at).map(([label,at])=>`- ${at}: ${label}`).join('\n');
  // Matches the cstate-cli postmortem section contract. Private notes/tasks are deliberately omitted from this public draft.
  return {incidentId:id,title:`Postmortem: ${incident.title}`,markdown:`## Summary\n\n${incident.summary || ''}\n\n## Timeline\n\n${timeline}\n\n## Root Cause\n\n## Resolution\n\n## Corrective and Preventative Measures\n`};
 }
}
