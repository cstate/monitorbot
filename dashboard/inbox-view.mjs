import {formatAge} from './form-tools.mjs';
// Inbox: approvals that agents ask for, alerts that scripts send to people, and the last report of each device.
const kinds={battery:'Battery',heat:'Heat',storage:'Storage',network:'Network',offline:'Offline',update:'Update',other:'Other'};
const levels={quiet:'Quiet',normal:'Normal','time-sensitive':'Time-sensitive',critical:'Critical',alarm:'Alarm'};
export function createInboxView({request,node,table,action,show,can,capabilities}){
 const $=s=>document.querySelector(s);
 const when=value=>value?node('time',formatAge(value),{datetime:value,title:new Date(value).toLocaleString()}):'—';
 const ends=value=>node('time','Ends '+new Date(value).toLocaleString([],{month:'short',day:'numeric',hour:'numeric',minute:'2-digit'}),{datetime:value});
 const state=(text,tone)=>node('span',text,{class:'status '+(tone || '')});
 // Title first, then the longer text in a disclosure, so rows stay short.
 function titled(title,detail,link){
  const cell=node('div');cell.append(node('strong',title));
  if(detail){const more=node('details'),summary=node('summary','Details');more.append(summary,node('p',detail));cell.append(more);}
  if(link){const a=node('a','Open link',{href:link,target:'_blank',rel:'noopener noreferrer'});cell.append(node('br'),a);}
  return cell;
 }
 async function asks(){
  const filter=$('#ask-filter').value,{asks:rows}=await request('asks?state='+encodeURIComponent(filter));
  table('#ask-list',['Ask','From','State','Time',''],rows.map(a=>{
   const from=[a.agent,a.device].filter(Boolean).join(' on ') || '—';
   if(a.state!=='pending')return [titled(a.title,a.detail),from,state(a.state==='approved'?'Approved':a.state==='denied'?'Denied':'Expired',a.state==='approved'?'healthy':a.state==='denied'?'down':''),
    a.answeredAt?node('span',`${a.answeredBy || 'Someone'} · ${new Date(a.answeredAt).toLocaleString()}${a.note?' · '+a.note:''}`):when(a.expiresAt),''];
   const controls=node('div',undefined,{class:'actions'}),reason=node('input',undefined,{type:'text',maxlength:'1000','aria-label':'Reason',placeholder:'Reason (optional)'});
   const answer=decision=>async()=>{await request(`asks/${a.id}/answer`,{method:'POST',body:{decision,...(reason.value.trim()?{note:reason.value.trim()}:{})}});show(decision==='approve'?'Approved.':'Denied.');await asks();};
   controls.append(reason);
   if(a.canApprove)controls.append(action('Approve',answer('approve')));
   controls.append(action('Deny',answer('deny')));
   if(!a.canApprove&&a.requires)controls.append(node('span',a.requires==='admin'?'An admin approves this.':'A person who can respond approves this.'));
   return [titled(a.title,a.detail),from,state(a.kind==='question'?'Question':'Waiting'),ends(a.expiresAt),can('respond')?controls:''];
  }));
 }
 async function alerts(){
  const filter=$('#alert-filter').value,{alerts:rows}=await request('alerts?state='+encodeURIComponent(filter));
  table('#alert-list',['Alert','Level','From','State','Last sent',''],rows.map(a=>{
   const controls=node('div',undefined,{class:'actions'});
   if(a.state==='open')controls.append(action('Acknowledge',async()=>{await request(`alerts/${a.id}/acknowledge`,{method:'POST'});show('Acknowledged.');await alerts();}));
   if(a.state!=='resolved')controls.append(action('Resolve',async()=>{await request(`alerts/${a.id}/resolve`,{method:'POST'});show('Resolved.');await alerts();}));
   const current=a.state==='resolved'?state('Resolved','healthy'):a.state==='acknowledged'?state(`Acknowledged${a.acknowledgedBy?' by '+a.acknowledgedBy:''}`):state('Open','down');
   const sent=node('span');sent.append(when(a.updatedAt));if(a.count>1)sent.append(node('span',` · ${a.count} times`));
   return [titled(a.title,a.message,a.url),levels[a.level] || a.level,a.source || '—',current,sent,can('respond')?controls:''];
  }));
 }
 async function devices(){
  const {alerts:rows}=await request('devices/alerts');
  table('#device-list',['Device','Check','State','Report','Time'],rows.map(a=>[a.device || '—',kinds[a.kind] || a.kind,a.state==='ok'?state('OK','healthy'):state('Needs attention','down'),titled(a.title || '—',a.detail),when(a.at)]));
 }
 async function load(){
  const has=capabilities();$('#device-section').hidden=!has.deviceAlerts;
  await Promise.all([asks(),alerts(),...(has.deviceAlerts?[devices()]:[])]);
 }
 $('#ask-filter').addEventListener('change',()=>asks().catch(e=>show(e.message,true)));
 $('#alert-filter').addEventListener('change',()=>alerts().catch(e=>show(e.message,true)));
 return {load};
}
