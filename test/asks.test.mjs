import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import {once} from 'node:events';
import {createHmac} from 'node:crypto';
import {StateStore} from '../api/store.js';
import {Asks} from '../api/asks.js';
import {RecordService} from '../api/records.js';
import {MonitorRuntime} from '../api/runtime.js';
import {createApiServer} from '../api/server.js';
import {OnCall} from '../response/oncall.js';
import {createCloudWebhook,cloudNotifier} from '../response/delivery.js';

const token=role=>`${role}-fixture-token-`.repeat(3);
const shape=['id','title','detail','agent','device','kind','state','createdAt','expiresAt','answeredAt','answeredBy','note','requires','canApprove'];
async function fixture(t,{notify,now}={}){
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'cstate-asks-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 const store=new StateStore(root),oncall=new OnCall({store,dryRun:true,notify,...(now?{now}:{})}),asks=new Asks({store,notify,...(now?{now}:{})});
 const records=new RecordService({store,deployer:{async deploy(){}}}),runtime=new MonitorRuntime({store,config:{},checks:{}});
 const server=createApiServer({config:{rateLimit:1000,tokens:['agent','other-agent','viewer','responder','owner'].map(id=>({id,token:token(id),role:id==='other-agent'?'agent':id}))},records,runtime,store,oncall,asks});
 server.listen(0,'127.0.0.1');await once(server,'listening');t.after(async()=>{asks.stop();server.closeAllConnections();await new Promise(r=>server.close(r));});
 const base='http://127.0.0.1:'+server.address().port;
 const req=async(route,{as,method='GET',body,signal}={})=>{const r=await fetch(base+'/v1/'+route,{method,signal,headers:{'Content-Type':'application/json',...(as?{Authorization:'Bearer '+token(as)}:{})},...(body?{body:JSON.stringify(body)}:{})});return {status:r.status,data:await r.json()};};
 return {store,oncall,asks,req};
}
test('agent role creates and reads only its own asks; responders answer once; the answer is audited',async t=>{
 const f=await fixture(t);
 assert.equal((await f.req('auth/capabilities')).data.asks,true);
 const created=await f.req('asks',{as:'agent',method:'POST',body:{title:'Push to main',detail:'git push origin main',agent:'Claude Code',device:'studio'}});
 assert.equal(created.status,201);const ask=created.data.ask;assert.deepEqual(Object.keys(ask),shape);
 assert.deepEqual({...ask,id:0,createdAt:0,expiresAt:0},{id:0,title:'Push to main',detail:'git push origin main',agent:'Claude Code',device:'studio',kind:'approval',state:'pending',createdAt:0,expiresAt:0,answeredAt:null,answeredBy:null,note:null,requires:null,canApprove:false});
 assert.equal(Date.parse(ask.expiresAt)-Date.parse(ask.createdAt),3600000);
 const minimal=(await f.req('asks',{as:'agent',method:'POST',body:{title:'Which region?',kind:'question',expiresIn:60}})).data.ask;
 assert.deepEqual([minimal.detail,minimal.agent,minimal.device,minimal.kind],[null,null,null,'question']);
 for(const body of [{},{title:'x'.repeat(201)},{title:'x',detail:'x'.repeat(4001)},{title:'x',kind:'other'},{title:'x',expiresIn:86401},{title:'x',expiresIn:0}])
  assert.equal((await f.req('asks',{as:'agent',method:'POST',body})).status,400);
 // An agent reads its own asks and the status summary, nothing else.
 assert.deepEqual((await f.req('asks',{as:'agent'})).data.asks.map(a=>a.id),[minimal.id,ask.id]);
 assert.equal((await f.req('asks/'+ask.id,{as:'agent'})).data.ask.id,ask.id);
 assert.deepEqual((await f.req('asks?state=all',{as:'other-agent'})).data.asks,[]);
 assert.equal((await f.req('asks/'+ask.id,{as:'other-agent'})).status,404);
 const status=await f.req('status',{as:'agent'});assert.equal(status.status,200);assert.equal(status.data.principal.role,'agent');assert.equal(status.data.capabilities.asks,true);
 for(const [route,options] of [['records'],['monitors'],['oncall'],['auth/me'],['team'],['records',{method:'POST',body:{title:'Denied'}}],['monitors',{method:'POST',body:{}}],
  ['oncall/pages',{method:'POST',body:{title:'x',scheduleId:'primary'}}],['asks/'+ask.id+'/answer',{method:'POST',body:{decision:'approve'}}]])
  assert.equal((await f.req(route,{as:'agent',...options})).status,403,route);
 // A viewer neither asks nor reads asks.
 assert.equal((await f.req('asks',{as:'viewer'})).status,403);
 assert.equal((await f.req('asks',{as:'viewer',method:'POST',body:{title:'x'}})).status,403);
 assert.equal((await f.req('asks/'+ask.id+'/answer',{as:'viewer',method:'POST',body:{decision:'approve'}})).status,403);
 assert.equal((await f.req('asks')).status,401);
 // A responder sees all, answers once, and a second answer conflicts.
 assert.equal((await f.req('asks',{as:'responder'})).data.asks.length,2);
 assert.equal((await f.req('asks/'+ask.id+'/answer',{as:'responder',method:'POST',body:{decision:'maybe'}})).status,400);
 assert.equal((await f.req('asks/'+ask.id+'/answer',{as:'responder',method:'POST',body:{decision:'deny',note:'x'.repeat(1001)}})).status,400);
 const answered=await f.req('asks/'+ask.id+'/answer',{as:'responder',method:'POST',body:{decision:'approve',note:'ok'}});
 assert.equal(answered.status,200);assert.deepEqual([answered.data.ask.state,answered.data.ask.note,answered.data.ask.answeredBy],['approved','ok','responder']);assert.ok(Date.parse(answered.data.ask.answeredAt));
 assert.equal((await f.req('asks/'+ask.id+'/answer',{as:'owner',method:'POST',body:{decision:'deny'}})).status,409);
 assert.equal((await f.req('asks/'+minimal.id+'/answer',{as:'owner',method:'POST',body:{decision:'deny'}})).data.ask.state,'denied');
 assert.deepEqual((await f.req('asks',{as:'agent'})).data.asks,[]);
 assert.deepEqual((await f.req('asks?state=all',{as:'agent'})).data.asks.map(a=>a.state),['denied','approved']);
 assert.equal((await f.req('asks?state=closed',{as:'agent'})).status,400);
 await f.store.tail;
 assert.ok(f.store.data.audit.some(a=>a.action==='ask.answered'&&a.subject===ask.id&&a.principal==='responder'&&a.decision==='approve'));
 assert.ok(f.store.data.audit.some(a=>a.action==='ask.created'&&a.principal==='agent'));
 assert.equal(new StateStore(f.store.directory).data.asks.length,2);
 assert.doesNotMatch(JSON.stringify(f.store.data.audit),/fixture-token/);
});
test('wait holds the request until the answer, ends at the limit and releases listeners on disconnect',async t=>{
 const f=await fixture(t);
 const ask=(await f.req('asks',{as:'agent',method:'POST',body:{title:'Drop table'}})).data.ask;
 let started=Date.now();const held=f.req('asks/'+ask.id+'?wait=20',{as:'agent'});
 await new Promise(r=>setTimeout(r,150));assert.equal(f.asks.waiters.get(ask.id).size,1);
 await f.req('asks/'+ask.id+'/answer',{as:'responder',method:'POST',body:{decision:'deny',note:'not today'}});
 const result=await held;assert.deepEqual([result.status,result.data.ask.state,result.data.ask.note],[200,'denied','not today']);
 assert.ok(Date.now()-started<5000);assert.equal(f.asks.waiters.size,0);
 // An answered ask returns at once; a pending ask returns unchanged when the wait ends.
 started=Date.now();assert.equal((await f.req('asks/'+ask.id+'?wait=20',{as:'agent'})).data.ask.state,'denied');assert.ok(Date.now()-started<1000);
 const second=(await f.req('asks',{as:'agent',method:'POST',body:{title:'Deploy'}})).data.ask;
 started=Date.now();const pending=await f.req('asks/'+second.id+'?wait=1',{as:'responder'});
 assert.equal(pending.data.ask.state,'pending');assert.ok(Date.now()-started>=900);assert.equal(f.asks.waiters.size,0);
 for(const wait of ['56','-1','x'])assert.equal((await f.req('asks/'+second.id+'?wait='+wait,{as:'agent'})).status,400);
 assert.equal((await f.req('asks/'+second.id+'?wait=5',{as:'other-agent'})).status,404);
 // A client that leaves frees its listener and timer.
 const abort=new AbortController(),gone=f.req('asks/'+second.id+'?wait=30',{as:'agent',signal:abort.signal}).catch(error=>error.name);
 await new Promise(r=>setTimeout(r,150));assert.equal(f.asks.waiters.get(second.id).size,1);
 abort.abort();assert.equal(await gone,'AbortError');await new Promise(r=>setTimeout(r,150));assert.equal(f.asks.waiters.size,0);
});
test('pending asks expire on read and on the tick; expired asks cannot be answered; the store keeps the newest asks',async t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'cstate-asks-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 let now=Date.parse('2026-12-01T00:00:00Z');const asks=new Asks({store:new StateStore(root),now:()=>now,limit:3});
 const agent={id:'agent',role:'agent'},responder={id:'responder',role:'responder',name:'Riley'};
 const short=await asks.create({title:'Short',expiresIn:60},agent),long=await asks.create({title:'Long'},agent);
 assert.equal(short.expiresAt,'2026-12-01T00:01:00.000Z');assert.equal(long.expiresAt,'2026-12-01T01:00:00.000Z');
 now+=60000;
 assert.deepEqual((await asks.list({},agent)).map(a=>a.title),['Long']);
 assert.equal((await asks.get(short.id,agent)).state,'expired');
 await assert.rejects(asks.answer(short.id,{decision:'approve'},responder),e=>e.status===409);
 await assert.rejects(asks.answer(long.id,{decision:'approve'},agent),e=>e.status===403);
 await assert.rejects(asks.create({title:'Viewer'},{id:'viewer',role:'viewer'}),e=>e.status===403);
 // The tick expires an ask and wakes a held reader.
 const held=asks.get(long.id,agent,{wait:55});await new Promise(r=>setImmediate(r));
 now+=3600000;await asks.tick();assert.equal((await held).state,'expired');assert.equal(asks.waiters.size,0);
 // Closed asks leave first when the cap is reached; state survives a restart.
 const kept=[];for(const title of ['A','B','C'])kept.push(await asks.create({title},agent));
 assert.deepEqual((await asks.list({state:'all'},responder)).map(a=>a.title),['C','B','A']);
 assert.equal((await asks.answer(kept[0].id,{decision:'approve'},responder)).answeredBy,'Riley');
 await asks.create({title:'D'},agent);assert.deepEqual((await asks.list({state:'all'},responder)).map(a=>a.title),['D','C','B']);
 assert.deepEqual(new StateStore(root).data.asks.map(a=>a.title),['B','C','D']);
});
test('cloud webhook signs the exact body, retries twice and reports ask and page events',async t=>{
 const secret='cloud-fixture-secret-'.repeat(2),received=[];let fail=0;
 const sink=http.createServer((req,res)=>{const chunks=[];req.on('data',c=>chunks.push(c));req.on('end',()=>{const raw=Buffer.concat(chunks);received.push({raw,signature:req.headers['x-cstate-signature'],type:req.headers['content-type']});res.writeHead(fail-->0?500:204);res.end();});});
 sink.listen(0,'127.0.0.1');await once(sink,'listening');t.after(()=>new Promise(r=>{sink.closeAllConnections();sink.close(r);}));
 const url='http://127.0.0.1:'+sink.address().port+'/hooks/cstate',quiet={error(){}};
 const settle=async count=>{for(let i=0;i<200&&received.length<count;i++)await new Promise(r=>setTimeout(r,10));assert.equal(received.length,count);};
 const send=createCloudWebhook({url,secret,backoff:5,logger:quiet});
 // Retry: two failures, then success. Three failures drop the event.
 fail=2;assert.equal(await send({event:'ask.created',id:'1'}),true);assert.equal(received.length,3);
 fail=5;assert.equal(await send({event:'ask.created',id:'2'}),false);assert.equal(received.length,6);fail=0;received.length=0;
 assert.equal(createCloudWebhook({}),null);assert.equal(await createCloudWebhook({url,secret,dryRun:true})({event:'ask.created'}),false);
 assert.throws(()=>createCloudWebhook({url:'http://example.test/hook',secret}),/HTTPS/);assert.throws(()=>createCloudWebhook({url,secret:'short'}),/32/);
 let f;const notify=cloudNotifier({send,members:()=>f.store.data.oncall.members});f=await fixture(t,{notify});
 for(const id of ['alice','bob'])await f.oncall.member({id,name:id,email:id+'@example.test',push:{channel:'ntfy',url:'https://push.example.test/'+id}});
 await f.oncall.schedule({id:'primary',name:'Primary',members:['alice'],start:new Date(Date.now()-60000).toISOString(),rotationHours:24});
 // No route yet: the page is refused instead of going nowhere.
 assert.equal((await f.req('pages',{as:'agent',method:'POST',body:{title:'Disk full'}})).status,409);
 await f.oncall.routes([{scheduleId:'primary',monitors:['api']},{scheduleId:'primary'}]);
 const ask=(await f.req('asks',{as:'agent',method:'POST',body:{title:'Push to main',detail:'git push'}})).data.ask;await settle(1);
 await f.req('asks/'+ask.id+'/answer',{as:'responder',method:'POST',body:{decision:'approve'}});await settle(2);
 assert.equal((await f.req('pages',{as:'viewer',method:'POST',body:{title:'Disk full'}})).status,403);
 assert.equal((await f.req('pages',{as:'agent',method:'POST',body:{}})).status,400);
 const paged=await f.req('pages',{as:'agent',method:'POST',body:{title:'Disk full',detail:'/var is at 99%',agent:'Claude Code'}});await settle(3);
 assert.equal(paged.status,201);const page=paged.data.page;
 assert.deepEqual([page.title,page.detail,page.agent,page.status,page.scheduleId,page.recipients],['Disk full','/var is at 99%','Claude Code','triggered','primary',['alice']]);
 assert.ok(f.oncall.data.notifications.some(n=>n.pageId===page.id&&n.type==='page.triggered'&&n.memberId==='alice'));
 await f.req('oncall/pages/'+page.id+'/resolve',{as:'responder',method:'POST',body:{}});await settle(4);
 await f.req('oncall/pages/'+page.id+'/resolve',{as:'responder',method:'POST',body:{}});
 for(const item of received){assert.equal(item.signature,'sha256='+createHmac('sha256',secret).update(item.raw).digest('hex'));assert.match(item.type,/^application\/json/);}
 assert.deepEqual(received.map(item=>JSON.parse(item.raw)),[
  {event:'ask.created',id:ask.id,title:'Push to main',detail:'git push',hasDetail:true,target:'all',user_emails:['alice@example.test','bob@example.test']},
  {event:'ask.answered',id:ask.id,title:'Push to main',detail:'git push',hasDetail:true,target:'all',user_emails:['alice@example.test','bob@example.test']},
  {event:'page.triggered',id:page.id,title:'Disk full',detail:'/var is at 99%',target:'oncall',user_emails:['alice@example.test']},
  {event:'page.resolved',id:page.id,title:'Disk full',detail:'/var is at 99%',target:'oncall',user_emails:['alice@example.test']}]);
 await f.store.tail;assert.ok(f.store.data.audit.some(a=>a.action==='page.triggered'&&a.subject===page.id&&a.principal==='agent'));
 // A failed check pages through the same path and emits the same event.
 await f.oncall.routes([{scheduleId:'primary',monitors:['api']}]);
 await f.oncall.result({id:'api',site:{name:'API'}},{ok:false});await settle(5);assert.equal(JSON.parse(received[4].raw).event,'page.triggered');
 await f.oncall.result({id:'api',site:{name:'API'}},{ok:true});await settle(6);assert.equal(JSON.parse(received[5].raw).event,'page.resolved');
});
