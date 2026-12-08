import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {createHmac} from 'node:crypto';
import {once} from 'node:events';
import {StateStore} from '../api/store.js';
import {RecordService} from '../api/records.js';
import {SlackApp} from '../integrations/slack.js';
import {MailIntake} from '../integrations/mail.js';
import {OnCall} from '../response/oncall.js';
import {Coordination} from '../response/coordination.js';
import {Maintenance} from '../response/maintenance.js';
import {createApiServer} from '../api/server.js';
async function fixture(t){
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'slack-mail-'));t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));const store=new StateStore(dir),writes=[],replies=[];let now=Date.parse('2026-10-29T00:00Z');
 const records=new RecordService({store,dryRun:false,deployer:{async deploy(content,file){writes.push({content,file});}}}),oncall=new OnCall({store,now:()=>now,dryRun:true});
 await oncall.member({id:'alice',name:'Alice',email:'alice@example.test',push:{channel:'ntfy',url:'https://push.example/alice'}});await oncall.schedule({id:'primary',name:'Primary',members:['alice'],start:new Date(now).toISOString(),rotationHours:24});
 const coordination=new Coordination({store,records,oncall}),maintenance=new Maintenance({store,records}),config={enabled:true,teamId:'T123',appId:'A123',signingSecret:'fake-slack-secret-for-local-tests',users:{U123:{scopes:['read','write','control'],memberId:'alice'},UREAD:{scopes:['read']}}};
 const options={store,records,oncall,coordination,maintenance,config,now:()=>now,fetchImpl:async(url,init)=>{replies.push({url,body:JSON.parse(init.body)});return {ok:true};}},slack=new SlackApp(options);
 const signed=(text,extra={})=>{const raw=Buffer.from(new URLSearchParams({command:'/cstate',text,team_id:'T123',user_id:'U123',api_app_id:'A123',response_url:'https://hooks.slack.com/commands/local-fixture',...extra}).toString()),timestamp=String(now/1000);return {raw,headers:{'x-slack-request-timestamp':timestamp,'x-slack-signature':'v0='+createHmac('sha256',config.signingSecret).update(`v0:${timestamp}:`).update(raw).digest('hex')}};};
 return {store,records,oncall,coordination,maintenance,config,options,slack,signed,writes,replies,advance:ms=>now+=ms};
}
test('Slack signature/workspace/user/scopes gate actual HTTP commands and ack is persisted before slow publication',async t=>{
 const f=await fixture(t),server=createApiServer({...f,runtime:{},config:{tokens:[{token:'b'.repeat(32),scopes:['read']}]}}).listen(0,'127.0.0.1');await once(server,'listening');t.after(()=>server.close());const url=`http://127.0.0.1:${server.address().port}/v1/slack/commands`;
 const event=f.signed('create {"id":"api-down","title":"API outage","severity":"down"}');const result=await fetch(url,{method:'POST',headers:{...event.headers,'Content-Type':'application/x-www-form-urlencoded'},body:event.raw});assert.equal(result.status,200);assert.match((await result.json()).text,/Queued/);assert.equal(f.writes.length,0);assert.equal(Object.values(f.store.data.slackJobs)[0].status,'queued');
 await f.slack.flush();assert.equal(f.writes.length,1);assert.match(f.replies[0].body.text,/Published/);assert.equal(f.replies[0].body.blocks.at(-1).elements[0].action_id,'cstate.resolve');await f.slack.receive(event.raw,event.headers);await f.slack.flush();assert.equal(f.writes.length,1);
 const bad=f.signed('list',{team_id:'OTHER'});await assert.rejects(f.slack.receive(bad.raw,bad.headers),/workspace/);const viewer=f.signed('resolve api-down',{user_id:'UREAD'});await assert.rejects(f.slack.receive(viewer.raw,viewer.headers),/cannot/);
 await assert.rejects(f.slack.receive(event.raw,{...event.headers,'x-slack-signature':'v0=bad'}),/signature/);f.advance(301000);await assert.rejects(f.slack.receive(event.raw,event.headers),/stale/);
});
test('Slack update/resolve, private response, maintenance, interactive page acknowledgement and reply retry use real services',async t=>{
 const f=await fixture(t),command=async text=>{const event=f.signed(text);await f.slack.receive(event.raw,event.headers);await f.slack.flush();};
 await command('create {"id":"api-down","title":"API outage","severity":"down"}');await command('update api-down {"body":"Investigating"}');assert.equal(f.records.get('api-down').body,'Investigating');
 await command('lead api-down U123');await command('responders api-down U123');await command('task api-down {"title":"Repair","assignee":"U123"}');await command('note api-down Private staff note');assert.equal(f.coordination.get('api-down').lead,'alice');assert.equal(f.coordination.get('api-down').tasks[0].assignee,'alice');assert.doesNotMatch(f.writes.map(w=>w.content).join(''),/Private staff note/);
 await f.oncall.page({id:'page-1',title:'API failed',scheduleId:'primary'});await command('list');assert.equal(f.replies.at(-1).body.blocks.at(-1).accessory.action_id,'cstate.ack');
 const payload={type:'block_actions',team:{id:'T123'},user:{id:'U123'},api_app_id:'A123',response_url:'https://hooks.slack.com/actions/local',actions:[{action_id:'cstate.ack',value:'page-1'}]},interactive=f.signed('',{payload:JSON.stringify(payload)});await f.slack.receive(interactive.raw,interactive.headers);await f.slack.flush();assert.equal(f.oncall.data.pages['page-1'].status,'acknowledged');
 await command('maintenance {"id":"upgrade","title":"DB upgrade","scheduledStart":"2026-11-01T01:00Z","scheduledEnd":"2026-11-01T02:00Z","automatic":true}');assert.equal(f.maintenance.list()[0].recordId,'upgrade');
 await command('resolve api-down');assert.equal(f.records.get('api-down').state,'completed');
 const event=f.signed('update api-down {"body":"Final note"}');await f.slack.receive(event.raw,event.headers);f.slack.fetchImpl=async()=>{throw new Error('offline');};await f.slack.flush();const writes=f.writes.length;f.advance(10000);await new SlackApp(f.options).flush();assert.equal(f.writes.length,writes);assert.equal(Object.values(f.store.data.slackJobs).at(-1).status,'sent');
});
const email=(id,{reply,subject='API alert',action='update',body='Public outage notice',from='untrusted@example.test'}={})=>Buffer.from(`From: ${from}\r\nTo: intake@example.test\r\nMessage-ID: <${id}@example.test>\r\nDate: Thu, 29 Oct 2026 00:00:00 +0000\r\nSubject: ${subject}\r\n${reply?`References: <${reply}@example.test>\r\nIn-Reply-To: <${reply}@example.test>\r\n`:''}X-CState-Action: ${action}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n${body}`);
test('trusted mail intake previews by default, threads MIME/Message-ID updates and resolves without authorizing From headers',async t=>{
 const f=await fixture(t);const preview=new MailIntake({records:f.records,sources:[{id:'mail',component:'API'}]});assert.equal((await preview.receive('mail',email('one'))).preview,true);assert.equal(f.writes.length,0);
 const source={id:'mail',component:'API',publish:true,allowResolve:true},intake=new MailIntake({records:f.records,sources:[source]});const first=await intake.receive('mail',email('one'));await intake.receive('mail',email('one'));assert.equal(f.writes.length,1);assert.deepEqual(first.record.affected,['API']);
 await intake.receive('mail',email('two',{reply:'one',body:'Working on recovery'}));assert.match(f.records.list()[0].body,/Public outage notice[\s\S]*Working on recovery/);
 const resumed=new MailIntake({records:new RecordService({store:new StateStore(f.store.directory),dryRun:false,deployer:{async deploy(content,file){f.writes.push({content,file});}}}),sources:[source]});await resumed.receive('mail',email('three',{reply:'two',action:'resolve',body:'Recovered'}));assert.equal(resumed.records.list()[0].state,'completed');assert.equal(f.writes.length,3);assert.doesNotMatch(f.writes.map(w=>w.content).join(''),/untrusted@example.test|privateSource|messageIds/);
 await assert.rejects(intake.receive('unknown',email('four',{from:'trusted@example.test'})),/not found/);
 await assert.rejects(intake.receive('mail',email('orphan',{action:'resolve'})),/known incident/);
});
test('mail pipe HTTP endpoint rejects anonymous raw mail and ignores HTML/attachment execution',async t=>{
 const f=await fixture(t),token='m'.repeat(32),server=createApiServer({...f,runtime:{},config:{tokens:[{token,scopes:['write']}],mailSources:[{id:'local',component:'API',publish:true}]}}).listen(0,'127.0.0.1');await once(server,'listening');t.after(()=>server.close());const url=`http://127.0.0.1:${server.address().port}/v1/mail/local`,raw=email('http');assert.equal((await fetch(url,{method:'POST',headers:{'Content-Type':'message/rfc822'},body:raw})).status,401);
 assert.equal((await fetch(url,{method:'POST',headers:{Authorization:'Bearer '+token,'Content-Type':'message/rfc822'},body:raw})).status,200);
 const html=email('html').toString().replace('Content-Type: text/plain; charset=utf-8','Content-Type: text/html; charset=utf-8');assert.equal((await fetch(url,{method:'POST',headers:{Authorization:'Bearer '+token,'Content-Type':'message/rfc822'},body:html})).status,400);assert.equal(f.writes.length,1);
});
