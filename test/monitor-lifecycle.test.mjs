import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { once } from 'node:events';
import { StateStore } from '../api/store.js';
import { MonitorRuntime } from '../api/runtime.js';
import { createApiServer } from '../api/server.js';
import { MonitorMetrics } from '../monitoring/metrics.js';
import httpProbe from '../monitors/httpMonitor.js';

function registry(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'monitor-registry-')); t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const config = { monitors: [{ id: 'api', type: 'http', name: 'API', url: 'https://example.test/health', enabled: false, auth: { type: 'bearer', token: 'private-request-secret' } }] };
  const store = new StateStore(directory), runtime = new MonitorRuntime({ config, store, checks: {} });
  return { directory, config, store, runtime, restart: () => new MonitorRuntime({ config, store: new StateStore(directory), checks: {} }) };
}
test('configured and managed monitor edits, safe exports, clones and archive/restore persist without deleting history', async t => {
  const f = registry(t);
  assert.equal(f.runtime.definition('api').auth.token, '[redacted]');
  assert.doesNotMatch(JSON.stringify(f.runtime.export()), /private-request-secret/);
  assert.equal(f.runtime.export({ includeSecrets: true }).monitors[0].auth.token, 'private-request-secret');
  await f.runtime.update('api', { name: 'Public API', auth: { type: 'bearer', token: '[redacted]' }, interval: 45000 });
  assert.equal(f.runtime.definition('api', { includeSecrets: true }).auth.token, 'private-request-secret');
  assert.equal(f.restart().definition('api').name, 'Public API');
  await f.runtime.setEnabled('api', true); assert.equal(f.restart().list()[0].paused, false);
  await f.runtime.clone('api', { id: 'api-copy', name: 'Staging API' });
  assert.equal(f.runtime.find('api-copy').site.enabled, false); assert.equal(f.restart().list().length, 2);
  f.store.data.samples.api = [{ at: 0, ok: false }]; f.store.data.records.open = { id: 'open', state: 'active' }; f.store.save();
  await f.runtime.archive('api'); assert.equal(f.runtime.list().length, 1); assert.equal(f.restart().list().length, 1);
  assert.equal(f.store.data.samples.api.length, 1); assert.equal(f.store.data.records.open.state, 'active');
  assert.deepEqual((await f.runtime.addMonitors(f.config.monitors)).skipped, ['api']);
  await f.runtime.restore('api'); assert.equal(f.runtime.find('api').site.enabled, false); assert.equal(f.restart().list().length, 2);
  await f.runtime.archive('api-copy'); await f.runtime.restore('api-copy'); assert.equal(f.restart().list().length, 2);
  assert.equal(f.runtime.definition('api-copy', { includeSecrets: true }).auth.token, 'private-request-secret');
  await f.runtime.addMonitors([{ id: 'job', name: 'Job', type: 'heartbeat', period: 60, secret: 'heartbeat-secret'.repeat(3) }]);
  await f.runtime.clone('job', { id: 'job-copy' }); assert.notEqual(f.runtime.find('job').site.secret, f.runtime.find('job-copy').site.secret);
  assert.doesNotMatch(JSON.stringify(f.runtime.export()), /heartbeat-secret|private-request-secret/);
});
test('monitor mutation rollback, busy edits and immutable identifiers protect the actual running definition', async t => {
  const f = registry(t), save = f.store.save.bind(f.store);
  await assert.rejects(f.runtime.update('api', { id: 'renamed' }), /cannot change/);
  await assert.rejects(f.runtime.update('api', { type: 'tcp' }), /cannot change/);
  f.runtime.running = true; await assert.rejects(f.runtime.archive('api'), e => e.status === 409); f.runtime.running = false;
  f.store.save = () => { throw new Error('disk full'); };
  await assert.rejects(f.runtime.update('api', { name: 'Unsaved' }), /disk full/); assert.equal(f.runtime.find('api').site.name, 'API');
  await assert.rejects(f.runtime.archive('api'), /disk full/); assert.equal(f.runtime.list().length, 1); assert.equal(f.store.data.monitorArchives, undefined);
  f.store.save = save; await f.runtime.archive('api'); f.store.save = () => { throw new Error('disk full'); };
  await assert.rejects(f.runtime.restore('api'), /disk full/); assert.equal(f.runtime.list().length, 0); assert.ok(f.store.data.monitorArchives.api);
});
test('actual HTTP diagnostics retain failure/status and only selected redacted, bounded response data', async t => {
  const server = http.createServer((req,res) => { res.writeHead(503, { 'Content-Type':'application/json', 'Set-Cookie':'session=private-cookie', 'X-Response':'private-request-secret' }); res.end(JSON.stringify({ token:'response-private-token', explanation:'private-request-secret', details:'x'.repeat(3000) })); });
  server.listen(0,'127.0.0.1'); await once(server,'listening'); t.after(() => server.close());
  const site = { id:'api', name:'API', url:`http://127.0.0.1:${server.address().port}/`, auth:{type:'bearer',token:'private-request-secret'} };
  const basic = await httpProbe(site,{dryRun:true}); assert.equal(basic.ok,false); assert.equal(basic.reason,'Status 503'); assert.equal(basic.diagnostics.statusCode,503); assert.equal(basic.diagnostics.body,undefined);
  const detailed = await httpProbe({...site,diagnostics:{body:true,headers:['content-type','set-cookie','x-response'],maxBodyLength:200}},{dryRun:true});
  assert.equal(detailed.diagnostics.body.length,200); assert.equal(detailed.diagnostics.headers['set-cookie'],'[redacted]');
  assert.doesNotMatch(JSON.stringify(detailed),/private-cookie|response-private-token|private-request-secret/);
  const directory=fs.mkdtempSync(path.join(os.tmpdir(),'diagnostic-retention-')); t.after(()=>fs.rmSync(directory,{recursive:true,force:true})); let now=0;
  const store=new StateStore(directory),metrics=new MonitorMetrics({store,now:()=>now}); metrics.append('api',detailed,{retentionDays:1}); now=2*86400000; metrics.append('api',{ok:true,latencyMs:0},{retentionDays:1});
  assert.equal(store.data.samples.api[0].diagnostics,undefined); assert.equal(store.data.samples.api[0].reason,'Status 503'); assert.equal(store.data.samples.api[1].latencyMs,0);
  for(let i=0;i<5;i++){now++;metrics.append('bounded',detailed,{maxSamples:2});}
  assert.equal(store.data.samples.bounded.filter(s=>s.diagnostics).length,2);assert.equal(store.data.samples.bounded.length,5);
});
test('lifecycle HTTP routes enforce control scope and soft delete restores paused',async t=>{
 const f=registry(t),controller='registry-control-token'.repeat(3),reader='registry-read-token'.repeat(3);
 const server=createApiServer({config:{tokens:[{token:controller,scopes:['control']},{token:reader,scopes:['read']}]},store:f.store,runtime:f.runtime}).listen(0,'127.0.0.1');await once(server,'listening');t.after(()=>{server.closeAllConnections();server.close();});
 const base=`http://127.0.0.1:${server.address().port}`,request=(route,method='GET',body,token=controller)=>fetch(base+'/v1/'+route,{method,headers:{Authorization:`Bearer ${token}`,'Content-Type':'application/json'},body:body?JSON.stringify(body):undefined});
 assert.equal((await request('monitors/api','GET',undefined,reader)).status,403);
 assert.equal((await request('monitors/api')).status,200);
 assert.equal((await request('monitors/api','PATCH',{name:'Edited'})).status,200);
 assert.equal((await request('monitors/export')).status,200);
 assert.equal((await request('monitors/api/clone','POST',{id:'api-copy'})).status,200);
 assert.equal((await request('monitors/api','DELETE')).status,200);
 assert.equal((await request('monitors/api/restore','POST',{})).status,200);
 assert.equal((await(await request('monitors/api')).json()).monitor.enabled,false);
});
