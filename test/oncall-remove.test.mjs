import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {once} from 'node:events';
import {OnCall} from '../response/oncall.js';
import {StateStore} from '../api/store.js';
import {MonitorRuntime} from '../api/runtime.js';
import {RecordService} from '../api/records.js';
import {createApiServer} from '../api/server.js';
import {DeviceAlerts} from '../api/devices.js';

const token=id=>`${id}-oncall-remove-token-`.repeat(2);
async function fixture(t){
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'oncall-remove-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 const now=Date.parse('2026-12-24T00:00:00Z'),store=new StateStore(root);
 const oncall=new OnCall({store,now:()=>now,dryRun:true,deliver:async()=>{}});
 for(const id of ['alice','bob','carol'])await oncall.member({id,name:id,email:id+'@example.test',push:{channel:'ntfy',url:'https://push.example/'+id}});
 const start=new Date(now).toISOString();
 await oncall.schedule({id:'primary',name:'Primary',members:['alice','bob'],start,rotationHours:1,escalations:[{afterMinutes:5,members:['carol']},{afterMinutes:10,members:['bob','carol']}],
  overrides:[{memberId:'carol',start,end:new Date(now+3600000).toISOString()}]});
 await oncall.schedule({id:'solo',name:'Solo',members:['carol'],start,rotationHours:24});
 await oncall.routes([{scheduleId:'primary'},{scheduleId:'solo',monitors:['api']}]);
 const devices=new DeviceAlerts({store,events:{enqueue:async()=>{}},now:()=>now});
 const tokens=[{id:'owner',token:token('owner'),role:'owner'},{id:'alice',token:token('alice'),role:'responder',memberId:'alice'},
  {id:'bob',token:token('bob'),role:'responder',memberId:'bob'},{id:'viewer',token:token('viewer'),role:'viewer'},{id:'agent',token:token('agent'),role:'agent'}];
 const server=createApiServer({config:{rateLimit:1000,tokens},records:new RecordService({store,dryRun:true}),runtime:new MonitorRuntime({store,config:{},checks:{}}),store,oncall,devices});
 server.listen(0,'127.0.0.1');await once(server,'listening');t.after(async()=>{server.closeAllConnections();await new Promise(r=>server.close(r));});
 const base=`http://127.0.0.1:${server.address().port}/v1/`;
 const req=async(route,{as='owner',method='GET',body}={})=>{const r=await fetch(base+route,{method,headers:{Authorization:'Bearer '+token(as),...(body?{'Content-Type':'application/json'}:{})},...(body?{body:JSON.stringify(body)}:{})});return {status:r.status,data:await r.json()};};
 const cover=async(requestedBy,memberId)=>(await req('oncall/covers',{as:requestedBy,method:'POST',body:{scheduleId:'primary',requestedBy,memberId,start,end:new Date(now+7200000).toISOString()}})).data;
 return {oncall,store,req,cover};
}

test('status reports the on-call remove and cover decline flags',async t=>{
 const {req}=await fixture(t),{data}=await req('status');
 assert.equal(data.capabilities.oncallRemove,true);assert.equal(data.capabilities.coverDecline,true);
});

test('deleting a member clears schedules and escalations, and refuses to empty a schedule',async t=>{
 const {req,oncall,cover}=await fixture(t);
 assert.equal((await req('oncall/members/alice',{as:'alice',method:'DELETE'})).status,403);
 const blocked=await req('oncall/members/carol',{method:'DELETE'});
 assert.equal(blocked.status,409);assert.match(blocked.data.error,/Solo/);assert.ok(oncall.data.members.carol);
 const open=await cover('alice','bob');
 const removed=await req('oncall/members/bob',{method:'DELETE'});
 assert.equal(removed.status,200);assert.deepEqual(removed.data,{removed:true,id:'bob',schedules:['primary']});
 const primary=oncall.data.schedules.primary;
 assert.deepEqual(primary.members,['alice']);assert.deepEqual(primary.escalations.map(s=>s.members),[['carol'],['carol']]);
 assert.equal(oncall.data.members.bob,undefined);assert.equal(oncall.data.covers[open.id].state,'withdrawn');
 assert.equal((await req('oncall/members/bob',{method:'DELETE'})).status,404);
 // An escalation step with nobody left goes away, and the override of the removed person too.
 await req('oncall/schedules/solo',{method:'DELETE'});
 assert.equal((await req('oncall/members/carol',{method:'DELETE'})).status,200);
 // A refused change puts a copy of the state back, so read the schedule again.
 assert.deepEqual(oncall.data.schedules.primary.escalations,[]);assert.deepEqual(oncall.data.schedules.primary.overrides,[]);
 await oncall.tick();
});

test('deleting a schedule waits for open pages and removes its routes',async t=>{
 const {req,oncall,cover}=await fixture(t);
 const asked=await cover('alice','bob');
 await req('oncall/pages',{method:'POST',body:{id:'outage',title:'API down',scheduleId:'primary'}});
 assert.equal((await req('oncall/schedules/primary',{as:'alice',method:'DELETE'})).status,403);
 const busy=await req('oncall/schedules/primary',{method:'DELETE'});
 assert.equal(busy.status,409);assert.equal(busy.data.code,'schedule_in_use');
 await req('oncall/pages/outage/acknowledge',{method:'POST',body:{memberId:'alice'}});
 assert.equal((await req('oncall/schedules/primary',{method:'DELETE'})).status,409);
 await req('oncall/pages/outage/resolve',{method:'POST',body:{}});
 const done=await req('oncall/schedules/primary',{method:'DELETE'});
 assert.equal(done.status,200);assert.deepEqual(done.data,{removed:true,id:'primary'});
 assert.equal(oncall.data.schedules.primary,undefined);assert.deepEqual(oncall.data.routes.map(r=>r.scheduleId),['solo']);
 assert.equal(oncall.data.covers[asked.id],undefined);
 assert.equal((await req('oncall/schedules/primary',{method:'DELETE'})).status,404);
});

test('only the asked member declines and only the requester withdraws a cover',async t=>{
 const {req,oncall,cover}=await fixture(t);
 const first=await cover('alice','bob');
 assert.equal((await req(`oncall/covers/${first.id}/decline`,{as:'alice',method:'POST',body:{}})).status,403);
 assert.equal((await req(`oncall/covers/${first.id}/decline`,{as:'viewer',method:'POST',body:{}})).status,403);
 const declined=await req(`oncall/covers/${first.id}/decline`,{as:'bob',method:'POST',body:{}});
 assert.equal(declined.status,200);assert.equal(declined.data.state,'declined');assert.ok(declined.data.declinedAt);
 assert.equal((await req(`oncall/covers/${first.id}/decline`,{as:'bob',method:'POST',body:{}})).data.state,'declined');
 assert.equal((await req(`oncall/covers/${first.id}/accept`,{as:'bob',method:'POST',body:{}})).status,409);
 assert.equal((await req(`oncall/covers/${first.id}/withdraw`,{as:'alice',method:'POST',body:{}})).status,409);
 assert.ok(oncall.data.notifications.some(n=>n.type==='cover.declined'&&n.memberId==='alice'));
 const second=await cover('alice','bob');
 assert.equal((await req(`oncall/covers/${second.id}/withdraw`,{as:'bob',method:'POST',body:{}})).status,403);
 const withdrawn=await req(`oncall/covers/${second.id}/withdraw`,{as:'alice',method:'POST',body:{}});
 assert.equal(withdrawn.data.state,'withdrawn');
 assert.ok(oncall.data.notifications.filter(n=>n.id.startsWith(`cover:${second.id}:requested:`)).every(n=>n.status==='cancelled'));
 // Control may act for either side. An accepted cover stays accepted.
 const third=await cover('alice','bob');
 assert.equal((await req(`oncall/covers/${third.id}/accept`,{as:'bob',method:'POST',body:{}})).data.state,'accepted');
 const late=await req(`oncall/covers/${third.id}/decline`,{method:'POST',body:{}});
 assert.equal(late.status,409);assert.equal(late.data.code,'cover_closed');
 const fourth=await cover('alice','bob');
 assert.equal((await req(`oncall/covers/${fourth.id}/withdraw`,{method:'POST',body:{}})).data.state,'withdrawn');
 assert.equal((await req('oncall/covers/missing/decline',{method:'POST',body:{}})).status,404);
});

test('the device alert log returns the stored reports, newest first, to responders',async t=>{
 const {req}=await fixture(t);
 assert.equal((await req('devices/alerts',{as:'agent',method:'POST',body:{device:'Mantas iPhone',kind:'battery',title:'Battery at 8%',detail:'Not charging'}})).status,202);
 const {status,data}=await req('devices/alerts',{as:'alice'});
 assert.equal(status,200);assert.deepEqual(data.alerts,[{device:'Mantas iPhone',kind:'battery',state:'problem',title:'Battery at 8%',detail:'Not charging',at:'2026-12-24T00:00:00.000Z'}]);
 assert.equal((await req('devices/alerts',{as:'agent'})).status,403);
 assert.equal((await req('devices/alerts',{as:'viewer'})).status,403);
});
