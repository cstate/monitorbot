import test from 'node:test';import assert from 'node:assert/strict';import fs from 'node:fs';import os from 'node:os';import path from 'node:path';import http from 'node:http';import {once} from 'node:events';import {spawn} from 'node:child_process';
import {StateStore} from '../api/store.js';import {MonitorRuntime} from '../api/runtime.js';import {RecordService} from '../api/records.js';import {WorkerCoordinator} from '../workers/coordinator.js';import {createApiServer} from '../api/server.js';
import IncidentManager from '../utils/incidentManager.js';
const workers=['a','b'].map(id=>({id,location:'Local fixture '+id,token:('worker-'+id+'-token-').repeat(4)}));
async function fixture(){const root=fs.mkdtempSync(path.join(os.tmpdir(),'cstate-workers-'));let now=Date.now(),healthy=false;const store=new StateStore(root),writes=[];const target=http.createServer((req,res)=>{res.writeHead(healthy?200:503,{'Content-Type':'application/json'});res.end('{"message":"fixture"}');});target.listen(0,'127.0.0.1');await once(target,'listening');
 const config={initialDelay:2,escalationThreshold:5,checkInterval:1000,monitors:[{id:'remote',name:'Remote API',type:'http',url:'http://127.0.0.1:'+target.address().port,interval:1000,workers:['a','b']}]};
 const records=new RecordService({store,dryRun:false,deployer:{async deploy(content,filePath){writes.push({content,filePath});}}}),runtime=new MonitorRuntime({config,store,checks:{http:()=>assert.fail('Remote monitor ran locally')}});const coordinator=new WorkerCoordinator({store,runtime,records,workers,now:()=>now});
 return {root,store,runtime,records,coordinator,writes,config,advance:n=>now+=n,healthy:()=>healthy=true,close:async()=>{target.closeAllConnections();await new Promise(r=>target.close(r));fs.rmSync(root,{recursive:true,force:true});}};}
const result=(job,worker,ok,at)=>({assignmentId:job.id,monitorId:'remote',workerId:worker.id,sampledAt:new Date(at || Date.now()).toISOString(),ok,latencyMs:10,...(!ok?{reason:'Status 503'}:{})});
test('worker assignment, round-robin, bounded results, expiry, duplicate replay and restart recovery',async()=>{const f=await fixture();try{
 let a=(await f.coordinator.pull(workers[0])).assignment;assert.ok(a);assert.equal((await f.coordinator.pull(workers[1])).assignment,null);
 await assert.rejects(f.coordinator.receive(workers[1],result(a,workers[1],false)),e=>e.status===404);
 await assert.rejects(f.coordinator.receive(workers[0],{...result(a,workers[0],false),title:'arbitrary incident'}),e=>e.status===400);
 const first=result(a,workers[0],false);await f.coordinator.receive(workers[0],first);assert.equal(f.records.list().length,0);assert.equal((await f.coordinator.receive(workers[0],first)).replayed,true);
 f.advance(2100);assert.equal((await f.coordinator.pull(workers[0])).assignment,null);let b=(await f.coordinator.pull(workers[1])).assignment;assert.ok(b);
 const save=f.runtime.acceptResult.bind(f.runtime);f.runtime.acceptResult=async()=>{throw Error('fixture restart after record publication');};await assert.rejects(f.coordinator.receive(workers[1],result(b,workers[1],false)),/restart/);assert.equal(f.records.list().length,1);assert.equal(f.writes.length,1);
 const restartedStore=new StateStore(f.root),runtime=new MonitorRuntime({store:restartedStore,config:f.config,checks:{}}),records=new RecordService({store:restartedStore,dryRun:false,deployer:{async deploy(){assert.fail('Record published twice');}}});let now=Date.now()+1200;const c=new WorkerCoordinator({store:restartedStore,runtime,records,workers,now:()=>now});const resumed=(await c.pull(workers[1])).assignment;assert.equal(resumed.resume,true);await c.receive(workers[1],{assignmentId:b.id,monitorId:'remote',workerId:'b'});assert.equal(restartedStore.data.samples.remote.length,2);assert.equal(c.list().monitors[0].status,'down');
 now+=100000;assert.equal(c.list().monitors[0].status,'unknown');assert.ok(c.list().workers.every(w=>!w.online));const count=records.list().length;a=(await c.pull(workers[0])).assignment;now+=40000;await assert.rejects(c.receive(workers[0],result(a,workers[0],true,now)),e=>e.status===409);assert.equal(records.list().length,count);
 assert.deepEqual((await f.runtime.run()).skipped,['remote']);f.runtime.acceptResult=save;
 }finally{await f.close();}});
test('execution handoff cannot strand a remote or local incident and persists after completion',async()=>{const f=await fixture();try{
 f.config.initialDelay=1;f.config.clearAfter=0;f.coordinator.started=0; // Long after the start, a place that is offline does not count.
 const assignment=(await f.coordinator.pull(workers[0])).assignment;
 await f.coordinator.receive(workers[0],result(assignment,workers[0],false));
 const incident=f.records.list()[0];assert.equal(incident.state,'active');
 await assert.rejects(f.runtime.update('remote',{workers:[]}),e=>e.status===409&&/current remote incident/.test(e.message));
 assert.deepEqual(f.runtime.find('remote').site.workers,['a','b']);
 await f.records.write({state:'completed'},{id:incident.id,expectedRevision:incident.revision,requestKey:'handoff-resolve',fingerprint:'handoff-resolve'});
 await f.runtime.update('remote',{workers:[]});assert.equal(f.store.data.workerState.monitors.remote,undefined);
 const store=new StateStore(f.root),runtime=new MonitorRuntime({store,config:f.config,checks:{http:async()=>({ok:true,latencyMs:1})}});
 assert.deepEqual(runtime.find('remote').site.workers,[]);await runtime.run('remote');
 assert.equal(store.data.records[incident.id].state,'completed');assert.equal(store.data.samples.remote.at(-1).ok,true);
 const config={...f.config,incidentMessages:{initial:'{{site.name}} failed',escalated:'Still failing',resolved:'{{site.name}} recovered'}};
 const manager=new IncidentManager({config,stateDirectory:f.root,deployer:{async deploy(){}}});
 const site=runtime.find('remote').site;
 await manager.createOrUpdateIncident('http-status','Local outage','Failed','disrupted',site);
 runtime.hasOpenLocalCycle=monitor=>new IncidentManager({config,stateDirectory:f.root}).hasOpenCycle('http-status',monitor.site);
 await assert.rejects(runtime.update('remote',{workers:['a']}),e=>e.status===409&&/current local monitoring cycle/.test(e.message));
 await manager.resolveIncidentIfExisting('http-status',site);
 await runtime.update('remote',{workers:['a']});assert.deepEqual(new StateStore(f.root).data.monitorOverrides.remote.workers,['a']);
}finally{await f.close();}});
test('superseded assignments cannot report failure or recovery, including after restart',async()=>{const f=await fixture();try{
 const old=(await f.coordinator.pull(workers[0])).assignment;
 await f.runtime.update('remote',{name:'Replacement API',url:'https://replacement.example.test/'});
 const store=new StateStore(f.root),runtime=new MonitorRuntime({store,config:f.config,checks:{}}),records=new RecordService({store,dryRun:false,deployer:{async deploy(){assert.fail('Old target published');}}});
 const coordinator=new WorkerCoordinator({store,runtime,records,workers});
 for(const ok of [false,true])await assert.rejects(coordinator.receive(workers[0],result(old,workers[0],ok)),e=>e.status===409&&/definition changed/.test(e.message));
 assert.equal(records.list().length,0);assert.equal(store.data.samples.remote,undefined);
 const fresh=(await coordinator.pull(workers[0])).assignment;
 assert.notEqual(fresh.id,old.id);assert.equal(fresh.site.name,'Replacement API');assert.equal(fresh.site.url,'https://replacement.example.test/');
}finally{await f.close();}});
test('prepared publications block edits and archives until replay finishes',async()=>{const f=await fixture();try{
 f.config.initialDelay=1;f.coordinator.started=0;const assignment=(await f.coordinator.pull(workers[0])).assignment;
 const accept=f.runtime.acceptResult.bind(f.runtime);f.runtime.acceptResult=async()=>{throw Error('Interrupted after publication');};
 await assert.rejects(f.coordinator.receive(workers[0],result(assignment,workers[0],false)),/Interrupted/);
 await assert.rejects(f.runtime.update('remote',{name:'Replacement'}),e=>e.status===409&&/prepared worker result/.test(e.message));
 await assert.rejects(f.runtime.archive('remote'),e=>e.status===409);
 f.runtime.acceptResult=accept;await f.coordinator.receive(workers[0],result(assignment,workers[0],false));
 await f.runtime.update('remote',{name:'Replacement'});assert.equal(f.writes.length,1);
}finally{await f.close();}});
test('two real worker processes probe loopback, publish/recover centrally, and cannot use the record API',async()=>{const f=await fixture();let server;try{
 f.config.clearAfter=0;
 server=createApiServer({store:f.store,runtime:f.runtime,records:f.records,workers:f.coordinator,config:{workers,tokens:[{token:'operator-fixture-'.repeat(4),scopes:['read','write','control']}],rateLimit:1000}});server.listen(0,'127.0.0.1');await once(server,'listening');const base='http://127.0.0.1:'+server.address().port;
 const execute=worker=>new Promise((resolve,reject)=>{const child=spawn(process.execPath,['bin/monitorbot.mjs','worker','--once'],{cwd:new URL('../',import.meta.url),env:{...process.env,MONITORBOT_COORDINATOR_URL:base,MONITORBOT_WORKER_ID:worker.id,MONITORBOT_WORKER_TOKEN:worker.token,TESTMODE:'false'},stdio:['ignore','pipe','pipe']});let output='';child.stdout.on('data',b=>output+=b);child.stderr.on('data',b=>output+=b);child.once('error',reject);child.once('exit',code=>code===0?resolve(output):reject(Error(output)));});
 assert.equal((await fetch(base+'/v1/records',{headers:{Authorization:'Bearer '+workers[0].token}})).status,401);
 assert.match(await execute(workers[0]),/accepted/);await f.coordinator.pull(workers[1]);f.advance(2100);assert.match(await execute(workers[1]),/accepted/);assert.equal(f.records.list().length,1);assert.deepEqual(f.store.data.samples.remote.map(s=>s.workerId),['a','b']);
 f.healthy();f.advance(2100);assert.match(await execute(workers[0]),/accepted/);assert.equal(f.records.list()[0].state,'completed');assert.equal(f.writes.length,2);assert.ok(f.store.data.samples.remote.at(-1).ok);assert.equal(f.store.data.workerState.monitors.remote.recordId,null);
 }finally{if(server){server.closeAllConnections();await new Promise(r=>server.close(r));}await f.close();}});
