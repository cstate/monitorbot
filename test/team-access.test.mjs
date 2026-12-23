import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';import os from 'node:os';import path from 'node:path';import {once} from 'node:events';import {execFileSync} from 'node:child_process';
import {StateStore} from '../api/store.js';import {TeamAccess} from '../api/team.js';import {RecordService} from '../api/records.js';import {MonitorRuntime} from '../api/runtime.js';import {createApiServer} from '../api/server.js';import {Coordination} from '../response/coordination.js';
const password='Fixture-only-2026!';
const owner={id:'fixture-owner',role:'owner'},viewer={id:'fixture-viewer',role:'viewer'};
function fixture(){const root=fs.mkdtempSync(path.join(os.tmpdir(),'cstate-team-')),store=new StateStore(root);let now=Date.now();const team=new TeamAccess({store,config:{enabled:true,secureCookie:false},now:()=>now});return {root,store,team,advance:n=>now+=n,close:()=>fs.rmSync(root,{recursive:true,force:true})};}
test('local sessions use sealed HttpOnly cookies, revoke on account change and survive restart',async()=>{const f=fixture();try{
 const u=await f.team.user({username:'owner',name:'Owner',role:'owner',password},{bootstrap:true});assert.equal(u.password,undefined);assert.notEqual(Object.values(f.store.data.users)[0].password.hash,password);
 await assert.rejects(f.team.login({username:'owner',password:'wrong'}),e=>e.status===401);
 const login=await f.team.login({username:'owner',password});assert.match(login.cookie,/HttpOnly; SameSite=Strict/);assert.doesNotMatch(login.cookie,/Secure/);const req={headers:{cookie:login.cookie.split(';')[0]}};
 assert.equal((await f.team.principal(req)).id,u.id);const restart=new TeamAccess({store:new StateStore(f.root),config:{enabled:true}});assert.equal((await restart.principal(req)).role,'owner');assert.match(restart.cookie('x'),/; Secure/);
 await f.team.user({username:'viewer',name:'Viewer',role:'viewer',password},{principal:owner});const v=await f.team.login({username:'viewer',password});const vr={headers:{cookie:v.cookie.split(';')[0]}};
 await f.team.user({username:'viewer',name:'Viewer',role:'responder'},{principal:owner});assert.equal(await f.team.principal(vr),null);
 await assert.rejects(f.team.user({username:'owner',name:'Owner',role:'viewer'},{principal:owner}),e=>e.status===409);
 const v2=await f.team.login({username:'viewer',password});const v2req={headers:{cookie:v2.cookie.split(';')[0]}};await f.team.logout(await f.team.principal(v2req));assert.equal(await f.team.principal(v2req),null);
 const v3=await f.team.login({username:'viewer',password});f.advance(9*3600000);assert.equal(await f.team.principal({headers:{cookie:v3.cookie.split(';')[0]}}),null);
 assert.doesNotMatch(JSON.stringify(f.team.list())+JSON.stringify(f.store.data.audit),/scrypt|Fixture-only|Fe26|sessionKey/);
 }finally{f.close();}});
test('team HTTP roles, bearer compatibility, request replay and service permissions are enforced',async()=>{const f=fixture();let server;try{
 for(const role of ['owner','editor','responder','viewer'])await f.team.user({username:role,name:role,role,password},{bootstrap:true});
 const records=new RecordService({store:f.store,deployer:{async deploy(){}}});const runtime=new MonitorRuntime({store:f.store,config:{},checks:{}});
 server=createApiServer({config:{dashboard:true,team:{enabled:true},rateLimit:1000,tokens:[{id:'agent',token:'agent-fixture-token-'.repeat(3),role:'editor'}]},records,runtime,store:f.store,team:f.team});server.listen(0,'127.0.0.1');await once(server,'listening');const base='http://127.0.0.1:'+server.address().port;
 const req=async(route,{method='GET',body,cookie,token,origin,key='fixture',revision}={})=>{const r=await fetch(base+'/v1/'+route,{method,headers:{'Content-Type':'application/json',...(cookie?{Cookie:cookie}:{}),...(token?{Authorization:'Bearer '+token}:{}),...(origin?{Origin:origin}:{}),'Idempotency-Key':key,...(revision?{'If-Match':String(revision)}:{})},...(body?{body:JSON.stringify(body)}:{})});return {status:r.status,data:await r.json(),headers:r.headers};};
 assert.equal((await req('auth/capabilities')).data.localSignIn,true);assert.equal((await req('status')).status,401);
 for(const role of ['owner','editor','responder','viewer']){const l=await req('auth/login',{method:'POST',body:{username:role,password}});assert.equal(l.status,200);const cookie=l.headers.get('set-cookie').split(';')[0];assert.equal((await req('status',{cookie})).data.principal.role,role);
 const write=await req('records',{method:'POST',body:{id:role,title:role},cookie,key:role});assert.equal(write.status,['owner','editor'].includes(role)?201:403);
 const team=await req('team',{cookie});assert.equal(team.status,role==='owner'?200:403);
 if(role==='editor'){assert.equal((await req('records',{method:'POST',body:{id:role,title:role},cookie,key:role})).data.replayed,true);assert.equal((await req('monitors',{method:'POST',body:{id:'by-editor',type:'http',name:'By editor',url:'https://example.test',enabled:false},cookie})).status,201);assert.equal((await req('monitors/export',{cookie})).status,403);}else if(role!=='owner')assert.equal((await req('monitors',{method:'POST',body:{},cookie})).status,403);
 assert.equal((await req('auth/logout',{method:'POST',body:{},cookie,origin:'https://other.invalid'})).status,403);
 assert.equal((await req('auth/logout',{method:'POST',body:{},cookie})).status,200);assert.equal((await req('status',{cookie})).status,401);
 }
 assert.equal((await req('records',{method:'POST',body:{id:'agent',title:'Agent'},token:'agent-fixture-token-'.repeat(3)})).status,201);
 await assert.rejects(records.write({title:'Denied'},{principal:viewer}),e=>e.status===403);
 const coordination=new Coordination({store:f.store,records});await assert.rejects(coordination.update('owner',{note:'Denied'},viewer),e=>e.status===403);
 await f.store.tail;assert.ok(f.store.data.audit.some(a=>a.principal==='agent'));assert.doesNotMatch(JSON.stringify(f.store.data.audit),/Fixture-only|agent-fixture-token/);
 }finally{if(server){server.closeAllConnections();await new Promise(r=>server.close(r));}f.close();}});
test('identity proxy requires the fixed trusted peer, secret and explicitly mapped identity',()=>{const f=fixture();try{f.team.config.proxy={enabled:true,secret:'proxy-fixture-key-'.repeat(3),users:{alice:{name:'Alice',role:'responder',memberId:'alice'}}};const req={socket:{remoteAddress:'127.0.0.1'},headers:{'x-auth-request-user':'alice','x-cstate-proxy-key':f.team.config.proxy.secret}};assert.equal(f.team.proxy(req).memberId,'alice');assert.equal(f.team.proxy({...req,socket:{remoteAddress:'192.0.2.1'}}),null);assert.equal(f.team.proxy({...req,headers:{...req.headers,'x-cstate-proxy-key':'wrong'}}),null);assert.equal(f.team.proxy({...req,headers:{...req.headers,'x-auth-request-user':'unknown'}}),null);}finally{f.close();}});
test('offline provisioning creates hashed accounts without exposing passwords',()=>{const f=fixture();try{const output=execFileSync(process.execPath,['bin/monitorbot.mjs','user','set','local','--name','Local owner','--role','owner','--directory',f.root,'--password-stdin'],{cwd:new URL('../',import.meta.url),input:password+'\n',encoding:'utf8',env:{...process.env,MONITORBOT_STATE_DIR:path.join(f.root,'private')}});assert.equal(JSON.parse(output).role,'owner');assert.doesNotMatch(output,/Fixture-only|scrypt/);assert.equal(new StateStore(path.join(f.root,'private')).data.users[JSON.parse(output).id].password.algorithm,'scrypt-v1');}finally{f.close();}});
