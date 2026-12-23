import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import http from 'node:http';
import {once} from 'node:events';
import {OnCall} from '../response/oncall.js';
import {createDelivery,sendChat} from '../response/delivery.js';
import {StateStore} from '../api/store.js';
import {MonitorRuntime} from '../api/runtime.js';
import {RecordService} from '../api/records.js';
import {createApiServer} from '../api/server.js';

async function fixture(t){
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'oncall-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 let now=Date.parse('2026-10-29T00:00:00Z');const delivered=[];
 const options={store:new StateStore(root),now:()=>now,dryRun:false,deliver:async(n,m)=>delivered.push({...n,to:m.id})};
 const engine=new OnCall(options);
 for(const id of ['alice','bob'])await engine.member({id,name:id,email:id+'@example.test',push:{channel:'ntfy',url:'https://push.example/'+id},
  phone:'+15555550123',preferences:{reminders:[60,5],longRunning:[30,60,120,180,360,720],phoneCalls:true,email:false,push:false}});
 await engine.schedule({id:'primary',name:'Primary',members:['alice','bob'],start:new Date(now).toISOString(),rotationHours:1,
  escalations:[{afterMinutes:5,members:['bob']}]});
 await engine.routes([{scheduleId:'primary',monitors:['api']}]);
 return {engine,options,root,delivered,setNow:value=>{now=value;},advance:minutes=>{now+=minutes*60000;},now:()=>now};
}
test('pages require email and push, escalate, stop escalation after acknowledgment and resolve',async t=>{
 const f=await fixture(t),e=f.engine;
 const page=await e.page({id:'api-down',title:'API down',scheduleId:'primary'});
 assert.deepEqual(e.data.notifications.map(n=>n.channel),['email','push','phone']);
 await e.tick();assert.equal(f.delivered.filter(n=>n.type==='page.triggered').length,3);
 f.advance(5);await e.tick();assert.ok(f.delivered.some(n=>n.to==='bob'&&n.type==='page.triggered'));
 await e.transition(page.id,'acknowledge','bob');
 f.advance(25);await e.tick();assert.equal(e.data.pages[page.id].status,'acknowledged');
 assert.ok(f.delivered.some(n=>n.type==='page.long-running'));
 await e.transition(page.id,'resolve');f.advance(720);await e.tick();
 assert.equal(e.data.pages[page.id].status,'resolved');
 assert.ok(f.delivered.some(n=>n.type==='page.resolved'));
 await assert.rejects(e.member({id:'bad',name:'Missing push',email:'x@example.test'}),/push/);
});
test('shift changes, multiple reminders, cover requests, rotation changes and always-on gaps persist',async t=>{
 const f=await fixture(t),e=f.engine;
 await e.tick();f.advance(55);await e.tick();
 assert.ok(e.data.notifications.some(n=>n.type==='shift.reminder'&&n.title.includes('5 min')));
 f.advance(5);await e.tick();assert.equal(e.who(e.data.schedules.primary,f.now()),'bob');
 assert.ok(e.data.notifications.some(n=>n.type==='shift.started'&&n.memberId==='bob'));
 assert.ok(e.data.notifications.some(n=>n.type==='shift.ended'&&n.memberId==='alice'));
 const cover=await e.cover({scheduleId:'primary',requestedBy:'bob',memberId:'alice',start:new Date(f.now()).toISOString(),end:new Date(f.now()+3600000).toISOString()});
 await e.acceptCover(cover.id);assert.equal(e.who(e.data.schedules.primary,f.now()),'alice');
 await e.schedule({...e.data.schedules.primary,name:'Renamed'});
 assert.ok(e.data.notifications.some(n=>n.type==='rotation.changed'));
 await e.routes([]);await e.tick();assert.ok(e.data.notifications.some(n=>n.type==='schedule.gap'&&n.title.includes('No paging route')));
 const resumed=new OnCall({...f.options,store:new StateStore(f.root)});
 assert.equal(resumed.who(resumed.data.schedules.primary,f.now()),'alice');
 assert.equal(resumed.data.covers[cover.id].state,'accepted');
 const count=resumed.data.notifications.length;await resumed.tick();assert.equal(resumed.data.notifications.length,count);
});
test('failed deliveries retry after restart; acknowledged pages cancel queued calls; dry runs do not deliver',async t=>{
 const f=await fixture(t),e=f.engine;e.deliver=async()=>{throw new Error('offline');};
 await e.page({id:'outage',title:'API unavailable',scheduleId:'primary'});await e.tick();await e.flush();
 assert.ok(e.data.notifications.every(n=>n.status==='failed'));
 const resumed=new OnCall({...f.options,store:new StateStore(f.root)});f.advance(2);await resumed.tick();await resumed.flush();
 assert.ok(resumed.data.notifications.every(n=>n.status==='delivered'));
 await resumed.page({id:'short',title:'Brief outage',scheduleId:'primary'});await resumed.transition('short','acknowledge','alice');
 await resumed.tick();assert.ok(resumed.data.notifications.filter(n=>n.pageId==='short').every(n=>n.status==='cancelled'));
 resumed.dryRun=true;await resumed.page({id:'dry',title:'Dry run',scheduleId:'primary'});await resumed.tick();
 assert.ok(resumed.data.notifications.filter(n=>n.pageId==='dry').every(n=>n.status==='dry-run'));
});
test('SMTP, ntfy, phone and chat providers receive their documented delivery envelopes',async()=>{
 const sent=[],requests=[];
 const delivery=createDelivery({env:{MONITORBOT_EMAIL_FROM:'status@example.test',TWILIO_ACCOUNT_SID:'test-account',TWILIO_AUTH_TOKEN:'test-token',TWILIO_FROM:'+15555550000'},
  mailTransport:{async sendMail(mail){sent.push(mail);}},fetchImpl:async(url,options)=>{requests.push({url:String(url),...options});return {ok:true};}});
 const member={email:'alice@example.test',push:{url:'https://push.example/alice'},phone:'+15555550123'};
 for(const channel of ['email','push','phone'])await delivery({channel,type:'page.triggered',title:'API <down>',pageId:'incident'},member);
 assert.equal(sent[0].to,member.email);assert.equal(requests[0].headers.Priority,'urgent');
 assert.match(requests[1].body.get('Twiml'),/&lt;down&gt;/);
 for(const kind of ['slack','discord','teams','google-chat','webhook'])await sendChat({kind,url:'https://hooks.example/'+kind},{title:'API down',type:'incident'},async(url,options)=>{requests.push({url:String(url),...options});return{ok:true};});
 assert.equal(JSON.parse(requests.find(r=>r.url.endsWith('/discord?wait=true')).body).content,'API down');
 assert.equal(JSON.parse(requests.find(r=>r.url.endsWith('/teams')).body).attachments[0].content.type,'AdaptiveCard');
});
test('monitor failures route a single page, recovery resolves it, and HTTP control API works',async t=>{
 const f=await fixture(t),store=f.options.store,oncall=f.engine,token='x'.repeat(32);
 let healthy=false;const runtime=new MonitorRuntime({config:{monitors:[{id:'api',type:'http',name:'API',url:'https://example.test'}]},store,oncall,checks:{http:async()=>({ok:healthy})}});
 await runtime.run();await runtime.run();assert.equal(Object.keys(oncall.data.pages).length,1);
 healthy=true;await runtime.run();assert.equal(Object.values(oncall.data.pages)[0].status,'resolved');
 const server=createApiServer({config:{tokens:[{token,scopes:['read','control']}]},records:new RecordService({store,dryRun:true}),runtime,store,oncall}).listen(0,'127.0.0.1');
 await once(server,'listening');t.after(()=>server.close());
 const base=`http://127.0.0.1:${server.address().port}/v1/oncall`;
 assert.equal((await fetch(base)).status,401);
 const response=await fetch(base+'/pages',{method:'POST',headers:{Authorization:`Bearer ${token}`,'Content-Type':'application/json'},body:JSON.stringify({id:'http-page',title:'Page from curl',scheduleId:'primary'})});
 assert.equal(response.status,201);assert.equal((await response.json()).title,'Page from curl');
});

test('an ongoing gap alerts once per day and ended schedules do not keep paging',async t=>{
 const f=await fixture(t),e=f.engine;
 await e.schedule({...e.data.schedules.primary,overrides:[{start:new Date(f.now()).toISOString(),end:new Date(f.now()+3600000).toISOString()}]});
 await e.tick();const count=e.data.notifications.filter(n=>n.type==='schedule.gap').length;
 f.advance(1);await e.tick();assert.equal(e.data.notifications.filter(n=>n.type==='schedule.gap').length,count);
 await assert.rejects(e.schedule({...e.data.schedules.primary,restrictions:[{start:'25:00',end:'17:00'}]}),/Restrictions/);
 await e.schedule({...e.data.schedules.primary,end:new Date(f.now()+1000).toISOString()});
 f.advance(1);await e.tick();assert.equal(e.data.notifications.filter(n=>n.type==='schedule.gap').length,count);
});

test('each channel flushes its backlog in bounded batches and stops after the current delivery',async t=>{
 const f=await fixture(t),e=f.engine;
 for(const id of ['a','b','c','d','e','f','g'])await e.page({id,title:'Outage '+id,scheduleId:'primary'});
 await e.flush();assert.equal(e.data.notifications.filter(n=>n.status==='delivered').length,15);
 e.deliver=async()=>{e.stopping=true;};await e.flush();
 assert.equal(e.data.notifications.filter(n=>n.status==='delivered').length,16);
 assert.equal(e.data.notifications.filter(n=>n.status==='queued').length,5);
});
