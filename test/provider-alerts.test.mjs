import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {once} from 'node:events';
import {StateStore} from '../api/store.js';
import {RecordService} from '../api/records.js';
import {AlertReceiver} from '../integrations/alerts.js';
import {providerAlerts,providerKinds} from '../integrations/providers.js';
import {createApiServer} from '../api/server.js';
for(const kind of providerKinds)test(`${kind}: documented raw/template failure, duplicate, update, recovery and restart`,async t=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'provider-alerts-'));t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const fixture=JSON.parse(fs.readFileSync(new URL(`./fixtures/integrations/${kind}.json`,import.meta.url))),store=new StateStore(dir),writes=[];
 const records=new RecordService({store,dryRun:false,deployer:{async deploy(content,file){writes.push({content,file});}}}),bindings=[{id:'source',kind,component:'API'}],receiver=new AlertReceiver({records,bindings});
 const first=await receiver.receive('source',fixture.failure,'down');await receiver.receive('source',fixture.failure,'down');assert.equal(writes.length,1);assert.equal(records.list()[0].state,'active');
 const update=structuredClone(fixture.failure);if(kind==='updown')update[0].check.alias='API still failing';else if(kind==='better-stack')update.data.attributes.name='API still failing';else if(kind==='uptimerobot')update.monitorFriendlyName='API still failing';else if(kind==='hetrixtools')update.monitor_name='API still failing';else if(kind==='pingdom')update.check_name='API still failing';else if(kind==='dynatrace')update.ProblemTitle='API still failing';else update.title='API still failing';
 await receiver.receive('source',update,'update');assert.equal(writes.length,2);assert.match(records.list()[0].title,/still failing/);
 const resumed=new AlertReceiver({records:new RecordService({store:new StateStore(dir),dryRun:false,deployer:{async deploy(content,file){writes.push({content,file});}}}),bindings});await resumed.receive('source',fixture.recovery,'up');await resumed.receive('source',fixture.recovery,'up');assert.equal(writes.length,3);assert.equal(resumed.records.list()[0].state,'completed');
 assert.doesNotMatch(writes.map(w=>w.content).join(''),/privateSource|latestAt|provider-key|monitor_errors/);
 const late=await resumed.receive('source',fixture.failure,'late');assert.ok(late.results[0].ignored);assert.equal(writes.length,3);assert.ok(first.results[0].id);
});
test('state-change cycles reject stale recovery and allocate separate recurring outages',async t=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'cycle-alerts-'));t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));const records=new RecordService({store:new StateStore(dir),dryRun:false,deployer:{async deploy(){}}}),r=new AlertReceiver({records,bindings:[{id:'infra',kind:'hetrixtools',component:'API'}]});
 const event=(monitor_status,timestamp)=>({monitor_id:'api',monitor_name:'API',monitor_status,timestamp});
 await r.receive('infra',event('offline',1000000000),'first');await r.receive('infra',event('online',1000000100),'recover');await r.receive('infra',event('offline',1000000200),'second');await r.receive('infra',event('online',1000000100),'stale');assert.equal(records.list().filter(r=>r.state==='active').length,1);assert.equal(records.list().length,2);
 await assert.rejects(r.receive('infra',{monitor_status:'offline',timestamp:1000000300},'bad'),/id/);
 assert.equal(providerAlerts('checkly',{alertType:'ALERT_FAILURE',isReminder:'true'}).length,0);assert.equal(providerAlerts('pingdom',{description:'test'}).length,0);
});
test('raw Updown arrays work through the authenticated HTTP route without enabling arrays for record authoring',async t=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'updown-http-'));t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));const store=new StateStore(dir),token='p'.repeat(32),records=new RecordService({store,dryRun:true});
 const server=createApiServer({store,records,runtime:{},config:{tokens:[{token,scopes:['write']}],integrations:[{id:'updown',kind:'updown',component:'API'}]}}).listen(0,'127.0.0.1');await once(server,'listening');t.after(()=>server.close());const url=`http://127.0.0.1:${server.address().port}/v1/`,headers={'Content-Type':'application/json',Authorization:'Bearer '+token},fixture=JSON.parse(fs.readFileSync(new URL('./fixtures/integrations/updown.json',import.meta.url)));
 assert.equal((await fetch(url+'integrations/updown/events',{method:'POST',headers,body:JSON.stringify(fixture.failure)})).status,200);
 assert.equal((await fetch(url+'records',{method:'POST',headers,body:'[]'})).status,400);
});

test('copyable provider templates render documented variables into valid failure/recovery contracts',()=>{
 const cases={
  checkly:{variables:{CHECK_ID:'check-123',ALERT_TYPE:'ALERT_FAILURE',STARTED_AT:'2026-10-29T00:00Z',IS_REMINDER:'false'},replace:(s,v)=>s.replace(/{{(\w+)}}/g,(_,k)=>v[k])},
  uptimerobot:{variables:{monitorID:'123',alertType:'1',incidentStartTime:'1793232000'},replace:(s,v)=>s.replace(/\*(\w+)\*/g,(_,k)=>v[k])},
  'new-relic':{variables:{issueId:'issue-123',state:'ACTIVATED',issueCreatedAtUtc:'2026-10-29T00:00Z',issueTitle:'API "quoted" title'},replace:(s,v)=>s.replace(/{{json (\w+)}}/g,(_,k)=>JSON.stringify(v[k]))},
  site24x7:{variables:{MONITOR_DASHBOARD_LINK:'https://www.site24x7.com/app/monitor/123',STATUS:'DOWN',OUTAGE_TIME_UNIX_FORMAT:'1793232000'},replace:(s,v)=>s.replace(/\$(\w+)/g,(_,k)=>v[k])},
  dynatrace:{variables:{PID:'123',State:'OPEN'},replace:(s,v)=>s.replace(/{(\w+)}/g,(_,k)=>v[k])}
 };
 for(const [kind,{variables,replace}]of Object.entries(cases)){const template=fs.readFileSync(new URL(`../examples/integrations/${kind}.json`,import.meta.url),'utf8'),output=JSON.parse(replace(template,variables));assert.equal(providerAlerts(kind,output)[0].ok,false);}
 const jira=fs.readFileSync(new URL('../examples/integrations/jira-create.json',import.meta.url),'utf8').replace('{{issue.summary.asJsonString}}',JSON.stringify('API "quote"')).replaceAll('{{issue.id}}','123').replaceAll('{{issue.key}}','OPS-1');assert.equal(providerAlerts('jira',JSON.parse(jira))[0].key,'123');
});
