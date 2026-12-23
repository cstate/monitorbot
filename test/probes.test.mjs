import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import dgram from 'node:dgram';
import { once } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import apiMonitor from '../monitors/apiMonitor.js';
import udpMonitor from '../monitors/udpMonitor.js';
import portMonitor from '../monitors/portMonitor.js';
import dnsMonitor from '../monitors/dnsMonitor.js';
import pingMonitor from '../monitors/pingMonitor.js';
import { StateStore } from '../api/store.js';
import { Heartbeats } from '../monitoring/heartbeats.js';
import { MonitorMetrics } from '../monitoring/metrics.js';
import { MonitorRuntime } from '../api/runtime.js';
import { RecordService } from '../api/records.js';
import { createApiServer } from '../api/server.js';
import { validateMonitor } from '../monitoring/catalog.js';

test('real API requests preserve methods, body, query, auth and assertions', async t => {
  let received;
  const server = http.createServer(async (req,res) => {
    let body = ''; for await (const chunk of req) body += chunk;
    received = { method: req.method, path: req.url, auth: req.headers.authorization, body };
    res.writeHead(201, {'Content-Type':'application/json','X-Health':'ready'});
    res.end(JSON.stringify({data:{status:'active',items:[3]}}));
  }).listen(0, '127.0.0.1'); await once(server,'listening'); t.after(() => server.close());
  const site = validateMonitor({id:'api',type:'api',name:'Orders',url:`http://127.0.0.1:${server.address().port}/`,
    method:'POST',query:{q:'one two'},body:{message:'hello'},auth:{type:'bearer',token:'test-value'},expectStatus:'200-299',
    assertions:[{type:'json',path:'$.data.status',value:'active'},{type:'json',path:'data.items[0]',value:3},
      {type:'body',operator:'contains',value:'active'},{type:'header',name:'X-Health',value:'ready'},
      {type:'responseTime',value:1000},{type:'status',value:201}]});
  assert.equal((await apiMonitor(site,{dryRun:true})).ok,true);
  assert.deepEqual(received,{method:'POST',path:'/?q=one+two',auth:'Bearer test-value',body:'{"message":"hello"}'});
  assert.equal((await apiMonitor({...site,assertions:[{type:'json',path:'data.status',value:'wrong'}]},{dryRun:true})).ok,false);
  assert.equal((await apiMonitor({...site,expectStatus:200},{dryRun:true})).ok,false);
  const publication = new Error('publisher failed');
  await assert.rejects(apiMonitor(site,{dryRun:false,incidentManager:{async resolveIncidentIfExisting(){throw publication;}}}),error=>error===publication);
});

test('real TCP, UDP request/reply, mismatch, timeout and DNS answers', async t => {
  const tcp = net.createServer(socket=>socket.end()).listen(0,'127.0.0.1'); await once(tcp,'listening'); t.after(()=>tcp.close());
  assert.equal((await portMonitor({name:'TCP',url:'127.0.0.1',portConfig:{port:tcp.address().port}},{dryRun:true})).ok,true);
  const udp = dgram.createSocket('udp4'); udp.bind(0,'127.0.0.1'); await once(udp,'listening'); t.after(()=>udp.close());
  udp.on('message',(message,peer)=>udp.send(Buffer.from('pong:'+message),peer.port,peer.address));
  const site = {name:'UDP',url:'127.0.0.1',timeout:80,udpConfig:{port:udp.address().port,payload:'ping',expect:'pong:ping'}};
  assert.equal((await udpMonitor(site,{dryRun:true})).ok,true);
  assert.equal((await udpMonitor({...site,udpConfig:{...site.udpConfig,expect:'bad'}},{dryRun:true})).ok,false);
  udp.removeAllListeners('message');
  assert.equal((await udpMonitor(site,{dryRun:true})).ok,false);
  const dns = dgram.createSocket('udp4'); dns.bind(0,'127.0.0.1'); await once(dns,'listening'); t.after(()=>dns.close());
  dns.on('message',(query,peer)=>{
    const header = Buffer.from(query.subarray(0,12)); header.writeUInt16BE(0x8180,2); header.writeUInt16BE(1,6);
    const answer=Buffer.from([0xc0,0x0c,0,1,0,1,0,0,0,30,0,4,127,0,0,1]);
    dns.send(Buffer.concat([header,query.subarray(12),answer]),peer.port,peer.address);
  });
  assert.equal((await dnsMonitor({name:'DNS',dnsConfig:{host:'local.test',recordType:'A',expectedValue:'127.0.0.1',servers:[`127.0.0.1:${dns.address().port}`]}},{dryRun:true})).ok,true);
  assert.equal((await pingMonitor({name:'loopback',host:'127.0.0.1'},{dryRun:true})).ok,true);
});

test('heartbeat start, fail, deadline/grace, recovery and persisted restart', async t => {
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'heartbeat-')); t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
  let now=Date.parse('2026-10-29T00:00:00Z');
  const store = new StateStore(root), heartbeat = new Heartbeats({store,now:()=>now});
  const site=validateMonitor({id:'backup',name:'Backup',type:'heartbeat',period:60,grace:10,secret:'x'.repeat(32)});
  assert.equal((await heartbeat.inspect(site,{dryRun:true})).ok,true);
  now+=71000; assert.equal((await heartbeat.inspect(site,{dryRun:true})).ok,false);
  await assert.rejects(heartbeat.signal(site,'wrong','success'),e=>e.status===401);
  await heartbeat.signal(site,site.secret,'start'); now+=2000;
  await heartbeat.signal(site,site.secret,'success');
  assert.equal(store.data.heartbeats.backup.durationMs,2000);
  assert.equal((await heartbeat.inspect(site,{dryRun:true})).ok,true);
  await heartbeat.signal(site,site.secret,'fail'); assert.equal((await heartbeat.inspect(site,{dryRun:true})).ok,false);
  const restarted=new Heartbeats({store:new StateStore(root),now:()=>now});
  assert.equal((await restarted.inspect(site,{dryRun:true})).ok,false);
  await restarted.signal(site,site.secret); assert.equal((await restarted.inspect(site,{dryRun:true})).ok,true);
});

test('authenticated metrics and secret heartbeat HTTP endpoints', async t => {
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'probe-api-')); t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
  const store=new StateStore(root), secret='s'.repeat(32), token='t'.repeat(32);
  const runtime=new MonitorRuntime({config:{monitors:[{id:'job',type:'heartbeat',name:'Job',period:60,secret}]},store,checks:{}});
  const records=new RecordService({store,dryRun:true});
  const server=createApiServer({config:{tokens:[{token,scopes:['read','write','control']}]},records,runtime,store}).listen(0,'127.0.0.1');
  await once(server,'listening');t.after(()=>server.close());
  const base=`http://127.0.0.1:${server.address().port}`;
  assert.equal((await fetch(`${base}/v1/heartbeats/job/${secret}/start`)).status,200);
  assert.equal((await fetch(`${base}/v1/heartbeats/job/wrong/success`)).status,401);
  assert.equal((await fetch(`${base}/v1/monitors/job/uptime`)).status,401);
  let now=10000;const metrics=new MonitorMetrics({store,now:()=>now});metrics.append('job',{ok:true});
  now=20000;metrics.append('job',{ok:false});now=30000;metrics.append('job',{ok:true});
  assert.equal(metrics.read('job',10000,30000).availability,50);
  const response=await fetch(`${base}/v1/monitors/job/metrics?from=1970-01-01T00:00:10Z&to=1970-01-01T00:00:30Z`,{headers:{Authorization:`Bearer ${token}`}});
  assert.equal(response.status,200);assert.equal((await response.json()).availability,50);
  const list=await fetch(`${base}/v1/monitors`,{headers:{Authorization:`Bearer ${token}`}});
  assert.ok(!(await list.text()).includes(secret));
});

test('failed metric and heartbeat checkpoints keep reads at the last durable state',async t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'probe-save-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 const store=new StateStore(root),runtime=new MonitorRuntime({config:{monitors:[{id:'web',name:'Web',type:'http',url:'https://example.test'}]},store,checks:{http:async()=>({ok:true})}});
 const {save,saveSamples}=store;store.save=store.saveSamples=()=>{throw new Error('disk full');};
 assert.deepEqual((await runtime.run()).failed,['web']);assert.equal(store.data.samples.web,undefined);
 const site={id:'job',period:60,secret:'s'.repeat(32)};
 await assert.rejects(runtime.heartbeats.signal(site,site.secret),/disk full/);assert.equal(store.data.heartbeats.job,undefined);
 Object.assign(store,{save,saveSamples});await runtime.run();assert.equal(store.data.samples.web.length,1);
});
