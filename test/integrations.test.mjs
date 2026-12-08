import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {once} from 'node:events';
import {StateStore} from '../api/store.js';
import {RecordService} from '../api/records.js';
import {MonitorRuntime} from '../api/runtime.js';
import {createApiServer} from '../api/server.js';
import {AlertReceiver,normalizeAlerts} from '../integrations/alerts.js';
import {EventDispatcher} from '../api/events.js';

test('provider events publish and resolve a distinct incident per outage cycle through real HTTP',async t=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'alerts-'));t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const store=new StateStore(dir),writes=[],pages=[];
 const records=new RecordService({store,dryRun:false,deployer:{async deploy(content,file){writes.push({content,file});}}});
 const runtime=new MonitorRuntime({config:{},store,checks:{}}),token='a'.repeat(32);
 const server=createApiServer({config:{tokens:[{token,scopes:['read','write']}],integrations:[{id:'infra',kind:'alertmanager',component:'Public API'}]},records,runtime,store,oncall:{async result(m,r){pages.push({m,r});}}}).listen(0,'127.0.0.1');
 await once(server,'listening');t.after(()=>server.close());const url=`http://127.0.0.1:${server.address().port}/v1/integrations/infra/events`;
 const post=async payload=>{const response=await fetch(url,{method:'POST',headers:{Authorization:`Bearer ${token}`,'Content-Type':'application/json'},body:JSON.stringify(payload)});assert.equal(response.status,200);return response.json();};
 const alert={status:'firing',fingerprint:'rule1',startsAt:'2026-10-29T00:00:00Z',labels:{alertname:'APIError'},annotations:{summary:'API errors'}};
 const first=await post({alerts:[alert]});await post({alerts:[alert]});assert.equal(writes.length,1);
 await post({alerts:[{...alert,status:'resolved'}]});assert.equal(writes.length,2);assert.equal(records.list()[0].state,'completed');
 await post({alerts:[alert]});assert.equal(writes.length,2); // Late repeated firing does not reopen the old outage.
 const next=await post({alerts:[{...alert,startsAt:'2026-10-29T12:00:00Z'}]});assert.notEqual(first.results[0].id,next.results[0].id);
 assert.equal(records.list().length,2);assert.equal(pages.at(-1).m.site.name,'Public API');
 assert.equal((await fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'})).status,401);
 const resumed=new AlertReceiver({records:new RecordService({store:new StateStore(dir),dryRun:false}),bindings:[{id:'infra',kind:'alertmanager',component:'Public API'}]});
 assert.equal((await resumed.receive('infra',{alerts:[{...alert,status:'resolved'}]},'late')).results[0].ignored,true);
});
test('Grafana, PagerDuty, Datadog, Google Cloud and generic envelopes normalize explicit transitions',()=>{
 assert.equal(normalizeAlerts('grafana',{alerts:[{status:'resolved',fingerprint:'x',startsAt:'2026-10-29T00:00:00Z'}]})[0].ok,true);
 assert.equal(normalizeAlerts('pagerduty',{event:{event_type:'incident.resolved',data:{id:'abc'}}})[0].ok,true);
 assert.equal(normalizeAlerts('pagerduty',{event:{event_type:'incident.acknowledged'}}).length,0);
 assert.equal(normalizeAlerts('datadog',{transition:'Recovered',cycle:'a'})[0].ok,true);
 assert.equal(normalizeAlerts('google-cloud',{incident:{incident_id:'a',state:'open',started_at:1793232000}})[0].ok,false);
 assert.equal(normalizeAlerts('generic',{id:'unique-outage',ok:false})[0].key,'unique-outage');
});
test('native chat delivery uses the persistent outbox and retries after restart',async t=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'chat-'));t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const store=new StateStore(dir),targets=[{id:'slack',kind:'slack',url:'https://hooks.example/slack'}];
 const first=new EventDispatcher({store,targets,dryRun:false,logger:{error(){}},fetchImpl:async()=>({ok:false,status:500})});
 await first.enqueue('record.published',{id:'api-outage',recordType:'incident',kind:'incident',title:'Public API restored',state:'completed',previousState:'active',affected:['API']});store.save();await first.flush();assert.equal(store.data.events.length,1);
 const resumed=new StateStore(dir);resumed.data.events[0].nextAttempt=0;let payload;
 const second=new EventDispatcher({store:resumed,targets,dryRun:false,fetchImpl:async(url,options)=>{payload=JSON.parse(options.body);return{ok:true};}});
 await second.flush();assert.match(payload.text,/Incident resolved: Public API restored/);assert.equal(payload.blocks[0].type,'section');assert.equal(resumed.data.events.length,0);
});

test('optional X outbox uses OAuth user token and the current text-post contract without provider calls',async t=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'x-contract-'));t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));const store=new StateStore(dir),requests=[];
 const dispatcher=new EventDispatcher({store,dryRun:false,env:{TEST_X_TOKEN:'fake-user-access-token'},targets:[{id:'x',kind:'x',tokenEnv:'TEST_X_TOKEN',events:['record.published']}],fetchImpl:async(url,options)=>{requests.push({url,...options});return {ok:true,json:async()=>({data:{id:'post-fixture'}})};}});
 await dispatcher.enqueue('record.published',{title:'API recovered'});store.save();await dispatcher.flush();assert.equal(requests[0].url,'https://api.x.com/2/tweets');assert.deepEqual(JSON.parse(requests[0].body),{text:'API recovered'});assert.equal(requests[0].headers.Authorization,'Bearer fake-user-access-token');assert.equal(store.data.events.length,0);
 assert.throws(()=>new EventDispatcher({store,targets:[{id:'bad',kind:'x',tokenEnv:'TEST_X_TOKEN'}]}),/explicit/);
});
