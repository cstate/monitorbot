import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {once} from 'node:events';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {previewImport,providers,suggestServiceURL} from '../imports/providers.js';
import {fetchProvider} from '../imports/fetch.js';
import {StateStore} from '../api/store.js';
import {MonitorRuntime} from '../api/runtime.js';

const fixtures={
 pingdom:{checks:[{id:1,name:'API',hostname:'example.test',resolution:1,type:{http:{encryption:true,url:'/health',shouldcontain:'ready'}}}]},
 uptimerobot:{monitors:[{id:2,friendly_name:'API',url:'https://example.test',type:2,keyword_type:2,keyword_value:'ready',interval:300,http_method:2}]},
 'better-stack':{data:[{id:'3',attributes:{pronounceable_name:'API',url:'https://example.test',monitor_type:'keyword',required_keyword:'ready',check_frequency:30}}]},
 'uptime-kuma':{monitorList:{4:{id:4,name:'TCP',type:'port',hostname:'example.test',port:443,interval:60},5:{id:5,name:'Job',type:'push',interval:300}}},
 hetrixtools:{monitors:[{id:'5',name:'API',type:'website',target:'https://example.test',frequency:1}]},
 sentry:[{id:'6',name:'Backup',slug:'backup',config:{schedule_type:'crontab',schedule:'0 2 * * *',timezone:'Europe/Vilnius',checkin_margin:5,max_runtime:10}}],
 'oh-dear':{data:[{id:7,type:'http',url:'https://example.test',uptime_check_settings:{http_verb:'post',look_for_string:'ready'}}]},
};
test('all seven documented provider envelopes convert to reviewed runnable definitions',()=>{
 assert.equal(providers.length,7);
 for(const {id} of providers){
  const preview=previewImport(id,fixtures[id]);
  assert.equal(preview.skipped.length,0,JSON.stringify(preview));
  assert.ok(preview.monitors.length>0);assert.ok(preview.monitors.every(m=>m.enabled===false));
  assert.deepEqual(preview.monitors.map(m=>m.id),previewImport(id,fixtures[id]).monitors.map(m=>m.id));
 }
 assert.equal(previewImport('sentry',fixtures.sentry).monitors[0].schedule,'0 2 * * *');
 assert.ok(previewImport('uptime-kuma',fixtures['uptime-kuma']).warnings.some(w=>w.message.includes('ping URL')));
 assert.match(suggestServiceURL,/github.com\/cstate\/monitorbot\/issues\/new/);
 const invalid=previewImport('uptime-kuma',{monitorList:[{id:9,type:'docker',name:'Docker'}]});
 assert.equal(invalid.monitors.length,0);assert.match(invalid.skipped[0].reason,/Unsupported/);
 assert.throws(()=>previewImport('unknown',[]),/Unknown/);
});
test('provider pagination, Pingdom detail fetch, authentication and provider errors use HTTP contracts',async t=>{
 const calls=[];
 const server=http.createServer(async(req,res)=>{
  let body='';for await(const chunk of req)body+=chunk;
  calls.push({url:req.url,method:req.method,authorization:req.headers.authorization,body});
  res.setHeader('Content-Type','application/json');
  const base=`http://127.0.0.1:${server.address().port}`;
  if(req.url.startsWith('/better/monitors'))res.end(JSON.stringify({data:[{id:1}],pagination:{next:base+'/better/page2'}}));
  else if(req.url==='/better/page2')res.end(JSON.stringify({data:[{id:2}],pagination:{next:null}}));
  else if(req.url.startsWith('/ping/checks?'))res.end(JSON.stringify({checks:[{id:3}]}));
  else if(req.url==='/ping/checks/3')res.end(JSON.stringify({check:{id:3,name:'full detail'}}));
  else if(req.url==='/robot/getMonitors'){
   const offset=Number(new URLSearchParams(body).get('offset'));res.end(JSON.stringify({stat:'ok',monitors:[{id:offset}],pagination:{total:2}}));
  }else if(req.url==='/sentry/organizations/acme/monitors/'){
   res.setHeader('Link',`<${base}/sentry/page2>; rel="next"; results="true"`);res.end('[{"id":4}]');
  }else if(req.url==='/sentry/page2')res.end('[{"id":5}]');
  else if(req.url.startsWith('/hetrix/uptime-monitors')){const page=Number(new URL(req.url,base).searchParams.get('page'));res.end(JSON.stringify({data:[{id:page}],meta:{pagination:{current:page,last:2}}}));}
  else if(req.url==='/oh/monitors')res.end(JSON.stringify({data:[{id:7}],links:{next:base+'/oh/page2'}}));
  else if(req.url==='/oh/page2')res.end(JSON.stringify({data:[{id:8}],links:{next:null}}));
  else {res.statusCode=401;res.end('{}');}
 }).listen(0,'127.0.0.1');await once(server,'listening');t.after(()=>server.close());
 const base=`http://127.0.0.1:${server.address().port}`;
 assert.deepEqual((await fetchProvider('better-stack',{baseURL:base+'/better/',token:'test'})).map(m=>m.id),[1,2]);
 assert.equal((await fetchProvider('pingdom',{baseURL:base+'/ping/',token:'test'}))[0].name,'full detail');
 assert.equal((await fetchProvider('uptimerobot',{baseURL:base+'/robot/',token:'test'})).length,2);
 assert.equal((await fetchProvider('sentry',{baseURL:base+'/sentry/',token:'test',organization:'acme'})).length,2);
 assert.equal((await fetchProvider('hetrixtools',{baseURL:base+'/hetrix/',token:'test'})).length,2);
 assert.equal((await fetchProvider('oh-dear',{baseURL:base+'/oh/',token:'test'})).length,2);
 assert.ok(calls.find(c=>c.body.includes('api_key=test')));
 assert.ok(calls.filter(c=>c.url.startsWith('/better/')).every(c=>c.authorization==='Bearer test'));
 await assert.rejects(fetchProvider('oh-dear',{baseURL:base+'/missing/',token:'test'}),/401/);
 await assert.rejects(fetchProvider('uptime-kuma',{token:'test'}),/monitorList/);
});
test('imported monitors persist, duplicate imports do not overwrite, and enabling is explicit',async t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'imports-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 const store=new StateStore(root),runtime=new MonitorRuntime({config:{},store,checks:{}});
 const input=previewImport('pingdom',fixtures.pingdom).monitors;
 assert.deepEqual((await runtime.addMonitors(input)).added,['pingdom-1']);
 assert.deepEqual((await runtime.addMonitors(input)).skipped,['pingdom-1']);
 assert.equal(runtime.list()[0].paused,true);
 await runtime.setEnabled('pingdom-1',true);
 const restarted=new MonitorRuntime({config:{},store:new StateStore(root),checks:{}});
 assert.equal(restarted.list()[0].paused,false);
 assert.equal(restarted.monitors[0].site.assertions[0].value,'ready');
});
