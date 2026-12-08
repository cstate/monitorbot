import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import http from 'node:http';
import {once} from 'node:events';
import {StateStore} from '../api/store.js';
import {RecordService} from '../api/records.js';
import {MonitorRuntime} from '../api/runtime.js';
import {Subscribers} from '../response/subscribers.js';
import {EventDispatcher} from '../api/events.js';
import {MigrationService} from '../migrations/service.js';
import {exportSite} from '../migrations/site.js';
import {Upstreams,parseUpstream} from '../monitoring/upstreams.js';
import {createApiServer} from '../api/server.js';
function fixture(t){const root=fs.mkdtempSync(path.join(os.tmpdir(),'migration-v7-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));const store=new StateStore(path.join(root,'private')),writes=[];
 const subscribers=new Subscribers({store,dryRun:false,config:{enabled:true,siteURL:'http://localhost/',email:true}}),events=new EventDispatcher({store,dryRun:false,subscribers}),records=new RecordService({store,dryRun:false,events,deployer:{async deploy(content,file){const target=path.join(root,'site',file);fs.mkdirSync(path.dirname(target),{recursive:true});fs.writeFileSync(target,content);writes.push({content,file});}}}),runtime=new MonitorRuntime({store,config:{},checks:{}});return {root,store,writes,records,runtime,subscribers,migrations:new MigrationService({store,records,runtime,subscribers})};}
const document={schemaVersion:1,kind:'cstate-export',records:[{id:'new-year-old',recordType:'incident',title:'New year outage',date:'2023-12-31T23:30:00-05:00',state:'completed',severity:'disrupted',resolvedAt:'2024-01-01T01:00:00-05:00',affected:['API, North'],body:'Original history'},{id:'older',recordType:'incident',title:'Older history',date:'2022-01-01T00:00:00+03:00',state:'completed',severity:'down',affected:['API, North'],body:'No original resolution time'}],monitors:[{id:'api',name:'API, North',type:'http',url:'http://localhost/',enabled:true}],samples:[{monitorId:'api',at:'2023-12-31T23:30:00-05:00',ok:false,latencyMs:0},{monitorId:'api',at:'2024-01-01T01:00:00-05:00',ok:true,latencyMs:null}],subscribers:[{email:'opted-out@example.test',status:'unsubscribed',preferences:{components:['API, North']}},{email:'active@example.test',status:'active'}]};
test('multi-year migration previews, applies paused/no notifications, preserves unknown resolution and round-trips a real cState site',async t=>{
 const f=fixture(t),preview=f.migrations.preview(document);assert.equal(f.writes.length,0);assert.equal(preview.canApply,true);assert.equal(preview.counts.records,2);assert.equal(preview.monitors[0].enabled,false);
 await assert.rejects(f.migrations.apply(document,{expectedHash:'wrong'}),/Preview/);const result=await f.migrations.apply(document,{expectedHash:preview.hash});assert.equal(result.notifications,0);assert.equal(f.store.data.subscriberMessages.length,0);assert.equal(f.store.data.events.length,0);assert.equal(f.runtime.list()[0].paused,true);assert.equal(f.records.get('older').resolvedAt,null);assert.doesNotMatch(f.writes[1].content,/resolvedWhen/);
 assert.equal(f.records.get('new-year-old').resolvedAt,'2024-01-01T01:00:00-05:00');assert.equal(f.store.data.samples.api[0].latencyMs,0);assert.equal(f.store.data.samples.api[1].latencyMs,null);assert.equal(f.subscribers.list().find(s=>s.email==='opted-out@example.test').status,'unsubscribed');assert.equal(f.subscribers.list().find(s=>s.email==='active@example.test').status,'pending');
 const exported=f.migrations.export(),site=exportSite(path.join(f.root,'site'));assert.equal(site.records.length,2);const original=site.records.find(r=>r.id==='new-year-old');assert.equal(Date.parse(original.resolvedAt),Date.parse(document.records[0].resolvedAt));assert.deepEqual(original.affected,['API, North']);
 const again=fixture(t);await again.migrations.apply(exported,{expectedHash:again.migrations.preview(exported).hash});assert.equal(again.records.get('older').resolvedAt,null);assert.deepEqual(again.store.data.samples.api,f.store.data.samples.api);await again.migrations.apply(exported,{expectedHash:again.migrations.preview(exported).hash});assert.equal(again.writes.length,2);assert.equal(again.store.data.samples.api.length,2);again.runtime.metrics.append('api',{ok:true,latencyMs:2});assert.equal(again.store.data.samples.api.length,3);
 const conflict=structuredClone(document);conflict.records[0].title='Different';assert.equal(f.migrations.preview(conflict).canApply,false);await assert.rejects(f.migrations.apply(conflict,{expectedHash:f.migrations.preview(conflict).hash}),/conflicts/);
});
test('documented Statuspage history mapping retains dates/components and previews unsupported fields',t=>{
 const f=fixture(t),input={format:'statuspage-incidents',incidents:[{id:'example',name:'API failed',created_at:'2024-01-01T00:00Z',resolved_at:'2024-01-01T01:00Z',impact:'major',components:[{id:'component-1'}],incident_updates:[{created_at:'2024-01-01T00:30Z',body:'Working'}]}],componentNames:{'component-1':'Public API'}};
 const preview=f.migrations.preview(input);assert.deepEqual(preview.records[0].affected,['Public API']);assert.equal(preview.records[0].resolvedAt,'2024-01-01T01:00Z');assert.match(preview.records[0].body,/00:30Z/);assert.equal(preview.records[0].severity,'down');
 const unknown=structuredClone(document);unknown.records[0].customFlag='needs manual migration';assert.ok(f.migrations.preview(unknown).warnings.some(w=>w.includes('customFlag')));
 assert.throws(()=>f.migrations.preview({...document,records:[{title:'no id'}]}),/explicit/);
});
test('upstream cState/Statuspage/Atom/RSS use actual loopback requests and publish only selected safe snapshots',async t=>{
 const f=fixture(t),now=Date.parse('2026-10-29T00:00Z'),bodies={
  '/cstate':JSON.stringify({apiVersion:'2.1',summaryStatus:'down',systems:[{name:'API',status:'down'}],privateToken:'must-not-export'}),
  '/statuspage':JSON.stringify({components:[{id:'provider-api',name:'API',status:'major_outage'}]}),
  '/rss':'<?xml version="1.0"?><rss version="2.0"><channel><title>Provider</title><item><title>API failed</title><pubDate>Thu, 29 Oct 2026 00:00:00 GMT</pubDate><category>firing</category></item></channel></rss>',
  '/atom':'<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><title>Provider</title><updated>2026-10-29T00:00:00Z</updated><entry><title>Provider update</title><updated>2026-10-29T00:00:00Z</updated></entry></feed>'};
 const server=http.createServer((req,res)=>res.end(bodies[req.url] || '')).listen(0,'127.0.0.1');await once(server,'listening');t.after(()=>server.close());const base=`http://127.0.0.1:${server.address().port}`,sources=['cstate','statuspage','rss','atom'].map(kind=>({id:kind,name:'Provider '+kind,kind,url:base+'/'+kind,publicURL:'https://provider.example.test/',public:kind!=='atom',component:'API',componentId:'provider-api',...(kind==='rss'?{statusMap:{firing:'down',resolved:'ok'}}:{})}));
 const upstreams=new Upstreams({store:f.store,sources,now:()=>now,dryRun:false,deployer:{async deploy(content,file){f.writes.push({content,file});}}});await upstreams.collect();assert.equal(upstreams.list().length,4);assert.equal(upstreams.list().find(s=>s.id==='rss').status,'down');assert.equal(upstreams.list().find(s=>s.id==='atom').status,'unknown');
 await upstreams.publish();assert.equal(f.writes.at(-1).file,'data/monitorbot/upstreams.json');assert.equal(JSON.parse(f.writes.at(-1).content).components.length,3);assert.doesNotMatch(f.writes.at(-1).content,/privateToken|must-not-export/);assert.equal(f.records.list().length,0);assert.equal(f.store.data.subscriberMessages.length,0);
 assert.throws(()=>parseUpstream({...sources[2],kind:'rss'},'<invalid'),/XML/);const before=upstreams.list();upstreams.fetchImpl=async()=>({ok:false});await assert.rejects(upstreams.collect(),/failed/);assert.deepEqual(upstreams.list(),before);
});
test('migration and upstream control routes enforce scope before private export/apply',async t=>{
 const f=fixture(t),token='v'.repeat(32),server=createApiServer({...f,config:{tokens:[{token,scopes:['read']}]}}).listen(0,'127.0.0.1');await once(server,'listening');t.after(()=>server.close());const root=`http://127.0.0.1:${server.address().port}/v1/`,headers={Authorization:'Bearer '+token};
 for(const route of ['migrations/export','upstreams'])assert.equal((await fetch(root+route,{headers})).status,403);
});

test('canonical incident/sample/subscriber CSV preserves quoted fields, zero, gaps and explicit suppression',async t=>{
 const f=fixture(t),csv={schemaVersion:1,kind:'cstate-export',monitors:document.monitors,
 incidentCSV:'id,title,date,state,resolvedAt,severity,affected,body\r\nquoted,"API, \"\"quoted\"\"",2023-01-01T00:00:00Z,completed,2023-01-01T01:00:00Z,down,"[\"\"API, North\"\"]",History\r\n',
 sampleCSV:'monitorId,at,ok,latencyMs\r\napi,2023-01-01T00:00:00Z,false,0\r\napi,2023-01-01T01:00:00Z,true,\r\n',subscriberCSV:'email,status\r\noptout@example.test,unsubscribed\r\n'};
 const preview=f.migrations.preview(csv);assert.equal(preview.records[0].title,'API, "quoted"');await f.migrations.apply(csv,{expectedHash:preview.hash});assert.equal(f.store.data.samples.api[0].latencyMs,0);assert.equal(f.store.data.samples.api[1].latencyMs,null);assert.equal(f.subscribers.list()[0].status,'unsubscribed');
});

test('imported state survives a complete service restart and another apply stays quiet',async t=>{
 const f=fixture(t),preview=f.migrations.preview(document);await f.migrations.apply(document,{expectedHash:preview.hash});
 const store=new StateStore(path.join(f.root,'private')),subscribers=new Subscribers({store,dryRun:false,config:{enabled:true,email:true,siteURL:'http://localhost/'}}),records=new RecordService({store,dryRun:false,deployer:{async deploy(){throw new Error('Should not republish matching history');}}}),runtime=new MonitorRuntime({store,config:{},checks:{}}),migrations=new MigrationService({store,records,runtime,subscribers});
 assert.equal(runtime.list()[0].paused,true);assert.equal(store.data.samples.api.length,2);assert.equal(records.get('older').resolvedAt,null);assert.equal(subscribers.list().find(s=>s.email==='opted-out@example.test').status,'unsubscribed');
 await migrations.apply(document,{expectedHash:migrations.preview(document).hash});assert.equal(store.data.subscriberMessages.length,0);assert.equal(store.data.events.length,0);
});
