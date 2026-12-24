import {ConfirmAction} from './ui.mjs';
// Deletes people and schedules, and closes cover requests. Shown only when the server says it has these routes.
export function createOncallManage({request,node,table,action,show,can,capabilities,principal,reload}){
 const removable=()=>can('control')&&capabilities().oncallRemove;
 function people(oncall){
  const section=document.querySelector('#member-section');section.hidden=!Object.keys(oncall.members).length;
  table('#member-list',['Person','Email','Schedules',''],Object.values(oncall.members).map(m=>{
   const uses=Object.values(oncall.schedules).filter(s=>s.members.includes(m.id)||(s.escalations || []).some(e=>e.members.includes(m.id)));
   return [m.name,m.email,uses.map(s=>s.name).join(', ') || '—',removable()?ConfirmAction({label:'Delete',icon:'trash',message:`Delete ${m.name}? They leave every schedule and escalation.`,confirmLabel:'Delete',
    onConfirm:async()=>{await request(`oncall/members/${encodeURIComponent(m.id)}`,{method:'DELETE'});show(`${m.name} deleted.`);await reload();}}):''];
  }));
 }
 // Each schedule row already holds its name, who is on call and Edit schedule.
 function schedules(oncall){
  if(!removable())return;
  document.querySelectorAll('#schedule-list .schedule-row').forEach((row,index)=>{const schedule=oncall.schedules[oncall.current[index]?.scheduleId];if(!schedule)return;
   row.append(ConfirmAction({label:'Delete schedule',icon:'trash',message:`Delete ${schedule.name}? Its routes and cover requests go too.`,confirmLabel:'Delete',
    onConfirm:async()=>{await request(`oncall/schedules/${encodeURIComponent(schedule.id)}`,{method:'DELETE'});show(`${schedule.name} deleted.`);await reload();}}));});
 }
 const states={requested:'Requested',accepted:'Accepted',declined:'Declined',withdrawn:'Withdrawn'};
 function covers(oncall){
  const me=principal(),control=can('control'),closing=capabilities().coverDecline&&can('respond');
  const name=id=>oncall.members[id]?.name || id;
  table('#cover-list',['Cover','From','Until','State',''],Object.values(oncall.covers).sort((a,b)=>Date.parse(b.start)-Date.parse(a.start)).map(c=>{
   const controls=node('div',undefined,{class:'actions'}),open=c.state==='requested';
   const post=(verb,done)=>async()=>{await request(`oncall/covers/${c.id}/${verb}`,{method:'POST',body:{}});show(done);await reload();};
   if(open&&can('respond')&&(!me.memberId||me.role==='owner'||me.memberId===c.memberId))controls.append(action('Accept cover',post('accept','Cover accepted.')));
   if(open&&closing&&(control||me.memberId===c.memberId))controls.append(action('Decline',post('decline','Cover declined.')));
   if(open&&closing&&(control||me.memberId===c.requestedBy))controls.append(action('Withdraw',post('withdraw','Cover withdrawn.')));
   return [`${name(c.memberId)} for ${name(c.requestedBy)}`,new Date(c.start).toLocaleString(),new Date(c.end).toLocaleString(),states[c.state] || c.state,controls];
  }));
 }
 return {people,schedules,covers};
}
