import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {once} from 'node:events';
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {StateStore} from '../api/store.js';
import {RecordService} from '../api/records.js';
import {MonitorRuntime} from '../api/runtime.js';
import {createApiServer} from '../api/server.js';
import {Skills,skillChecksum,parseFrontmatter} from '../api/skills.js';

const token=role=>`${role}-fixture-token-`.repeat(3);
const summaryKeys=['id','slug','name','description','category','version','checksum','size','files_count','min_role','workspace_id','environment','systems','source','author','updated_at'];
const runbook='---\nname: restart-api\ndescription: Restart the API safely. Use when the API monitor fails.\nmetadata:\n  cstate-category: incident\n  cstate-systems: api, checkout-web\n---\n\n# Restart the API\n\nRead notes/checks.md first.\n';
const files=[{path:'SKILL.md',content:runbook},{path:'notes/checks.md',content:'Check the queue depth. Ąžuolas ✓\n'}];
async function fixture(t,{enabled=true,environment='staging'}={}){
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'cstate-skills-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 const store=new StateStore(path.join(root,'state')),directory=path.join(root,'skills'),logs=[];
 const skills=new Skills({directory,enabled,environment,logger:{error:line=>logs.push(line)}});
 const records=new RecordService({store,deployer:{async deploy(){}}}),runtime=new MonitorRuntime({store,config:{},checks:{}});
 const tokens=[...['owner','editor','responder','viewer','agent'].map(id=>({id,token:token(id),role:id})),{id:'legacy',token:token('legacy'),scopes:['read','write','control']}];
 const server=createApiServer({config:{rateLimit:1000,tokens},records,runtime,store,skills});
 server.listen(0,'127.0.0.1');await once(server,'listening');t.after(async()=>{server.closeAllConnections();await new Promise(r=>server.close(r));});
 const base='http://127.0.0.1:'+server.address().port;
 const req=async(route,{as,method='GET',body}={})=>{const r=await fetch(base+'/v1/'+route,{method,headers:{'Content-Type':'application/json',...(as?{Authorization:'Bearer '+token(as)}:{})},...(body?{body:JSON.stringify(body)}:{})});const text=await r.text();return {status:r.status,text,data:text?JSON.parse(text):null};};
 return {root,store,directory,skills,logs,base,req};
}
test('checksum is sha256 over path NUL content NUL in byte order of the paths',()=>{
 assert.equal(skillChecksum([{path:'notes/x.md',content:'b'},{path:'SKILL.md',content:'a'}]),'7ea4923650854dec8faec4e4a5fcffc587a1c194cf39237cd23436d9f4760f2e');
 // Byte order, not locale order: "Z" sorts before "a".
 assert.equal(skillChecksum([{path:'a.md',content:'1'},{path:'Z.md',content:'2'}]),skillChecksum([{path:'Z.md',content:'2'},{path:'a.md',content:'1'}]));
 assert.notEqual(skillChecksum([{path:'a',content:'bc'}]),skillChecksum([{path:'ab',content:'c'}]));
 assert.deepEqual(parseFrontmatter('---\nname: x\ndescription: "Use: now"\nmetadata:\n  cstate-category: deploy\n---\n'),{name:'x',description:'Use: now',metadata:{'cstate-category':'deploy'}});
 assert.deepEqual(parseFrontmatter('---\nname: x\ndescription: a: [b\nmetadata:\n  cstate-systems: api\n---\n'),{name:'x',description:'a: [b',metadata:{'cstate-systems':'api'}});
 assert.deepEqual(parseFrontmatter('no frontmatter'),{});
});
test('owner writes, every role reads, and the shapes are exact',async t=>{
 const f=await fixture(t);
 assert.deepEqual((await f.req('skills',{as:'viewer'})).data,{enabled:true,environment:'staging',can_manage:false,skills:[]});
 const put=await f.req('skills/restart-api',{as:'owner',method:'PUT',body:{files:[...files].reverse()}});
 assert.equal(put.status,200,put.text);const summary=put.data.skill;assert.deepEqual(Object.keys(summary),summaryKeys);
 const size=Buffer.byteLength(files[0].content)+Buffer.byteLength(files[1].content);
 assert.deepEqual({...summary,updated_at:0},{id:0,slug:'restart-api',name:'restart-api',description:'Restart the API safely. Use when the API monitor fails.',category:'incident',version:1,
  checksum:skillChecksum(files),size,files_count:2,min_role:'viewer',workspace_id:null,environment:'staging',systems:['api','checkout-web'],source:'server',author:null,updated_at:0});
 assert.equal(summary.updated_at,new Date(Math.max(...files.map(file=>fs.statSync(path.join(f.directory,'restart-api',file.path)).mtimeMs))).toISOString());
 for(const file of files)assert.deepEqual(fs.readFileSync(path.join(f.directory,'restart-api',file.path)),Buffer.from(file.content));
 assert.deepEqual(fs.readdirSync(f.directory),['restart-api']);
 // Every signed-in principal reads; can_manage is true only for the role that edits monitors.
 for(const [as,manage] of [['owner',true],['legacy',true],['editor',false],['responder',false],['viewer',false],['agent',false]]){
  const list=await f.req('skills',{as});assert.equal(list.status,200,as);assert.deepEqual(Object.keys(list.data),['enabled','environment','can_manage','skills']);
  assert.equal(list.data.can_manage,manage,as);assert.deepEqual(list.data.skills,[summary]);
  const detail=await f.req('skills/restart-api',{as});assert.equal(detail.status,200,as);
  assert.deepEqual(Object.keys(detail.data.skill),[...summaryKeys,'files']);assert.deepEqual(detail.data.skill,{...summary,files});
 }
 assert.equal((await f.req('skills')).status,401);assert.equal((await f.req('skills/restart-api')).status,401);
 assert.equal((await f.req('skills/missing',{as:'viewer'})).status,404);assert.equal((await f.req('skills/Not_A_Slug',{as:'viewer'})).status,404);
 // The agent role still reads nothing else.
 assert.equal((await f.req('monitors',{as:'agent'})).status,403);
 // Role check: only the owner role (or a control-scope token) writes or deletes.
 for(const as of ['editor','responder','viewer','agent']){
  assert.equal((await f.req('skills/other',{as,method:'PUT',body:{files}})).status,403,as);
  assert.equal((await f.req('skills/restart-api',{as,method:'DELETE'})).status,403,as);
 }
 assert.equal((await f.req('skills/other',{method:'PUT',body:{files}})).status,401);
 assert.deepEqual(fs.readdirSync(f.directory),['restart-api']);
 // A second write replaces the whole folder; defaults apply without frontmatter.
 const replaced=await f.req('skills/restart-api',{as:'legacy',method:'PUT',body:{files:[{path:'SKILL.md',content:'a'}]}});
 assert.deepEqual([replaced.data.skill.name,replaced.data.skill.description,replaced.data.skill.category,replaced.data.skill.systems,replaced.data.skill.files_count,replaced.data.skill.size],['restart-api','','general',[],1,1]);
 assert.deepEqual(fs.readdirSync(path.join(f.directory,'restart-api')),['SKILL.md']);
 const removed=await f.req('skills/restart-api',{as:'owner',method:'DELETE'});assert.deepEqual([removed.status,removed.text],[204,'']);
 assert.equal((await f.req('skills/restart-api',{as:'owner',method:'DELETE'})).status,404);
 assert.deepEqual(fs.readdirSync(f.directory),[]);assert.equal((await f.req('skills/restart-api',{as:'viewer'})).status,404);
 assert.equal((await f.req('skills',{as:'owner',method:'POST',body:{files}})).status,405);
 await f.store.tail;assert.ok(f.store.data.audit.some(a=>a.principal==='owner'&&a.action==='PUT /v1/skills/restart-api'&&a.status===200));
});
test('PUT refuses path traversal and every other broken file rule with 422 and writes nothing',async t=>{
 const f=await fixture(t),skill={path:'SKILL.md',content:'a'},outside=path.join(f.root,'escape.md');
 const cases=[
  [{path:'../escape.md',content:'x'}],[{path:'notes/../../escape.md',content:'x'}],[{path:outside,content:'x'}],[{path:'/etc/escape.md',content:'x'}],
  [{path:'notes\\..\\escape.md',content:'x'}],[{path:'%2e%2e/escape.md',content:'x'}],[{path:'.hidden',content:'x'}],[{path:'notes/.git/config',content:'x'}],
  [{path:'a//b.md',content:'x'}],[{path:'notes/',content:'x'}],[{path:'a b.md',content:'x'}],[{path:'a/b/c/d/e.md',content:'x'}],
  [{path:'notes',content:'x'},{path:'notes/x.md',content:'x'}],[{path:'skill.md',content:'x'}],[{path:'x.md',content:'nul\0byte'}],[{path:'x.md',content:'\ud800'}],
  [{path:'x.md',content:'x'.repeat(256*1024+1)}],[{path:'x.md'}],[{path:'x.md',content:5}],
 ].map(extra=>[skill,...extra]);
 cases.push([{path:'notes/x.md',content:'no root skill file'}],[],Array.from({length:41},(_,i)=>i?{path:`f${i}.md`,content:'x'}:skill),
  [skill,...Array.from({length:5},(_,i)=>({path:`big${i}.md`,content:'x'.repeat(250*1024)}))]);
 for(const list of cases){
  const result=await f.req('skills/bad',{as:'owner',method:'PUT',body:{files:list}});
  assert.equal(result.status,422,JSON.stringify(list).slice(0,120));assert.equal(typeof result.data.error,'string');
 }
 assert.equal((await f.req('skills/bad',{as:'owner',method:'PUT',body:{}})).status,422);
 for(const slug of ['Bad','-bad','a_b','a.b','.hidden','x'.repeat(65)])assert.equal((await f.req('skills/'+slug,{as:'owner',method:'PUT',body:{files:[skill]}})).status,422,slug);
 // The URL parser folds ".." and "%2e%2e" away before routing, so they never reach the skills folder.
 for(const slug of ['a/b','..','%2e%2e','..%2fescape'])assert.notEqual((await f.req('skills/'+slug,{as:'owner',method:'PUT',body:{files:[skill]}})).status,200,slug);
 assert.equal(fs.existsSync(outside),false);assert.equal(fs.existsSync(f.directory)?fs.readdirSync(f.directory).length:0,0);
 // Limits are inclusive: 40 files, a 256 KB file, 4 levels and a 64-character slug pass.
 const full=[skill,{path:'a/b/c/d.md',content:'x'.repeat(256*1024)},...Array.from({length:38},(_,i)=>({path:`f${i}.md`,content:'x'}))];
 const ok=await f.req('skills/'+'x'.repeat(64),{as:'owner',method:'PUT',body:{files:full}});assert.equal(ok.status,200,ok.text);assert.equal(ok.data.skill.files_count,40);
});
test('a skill on disk that breaks a file rule is skipped with one log line; hidden files are ignored; nothing outside the folder is served',async t=>{
 const f=await fixture(t),secret=path.join(f.root,'secret.txt');fs.writeFileSync(secret,'outside the skills folder');
 const write=(slug,name,content)=>{const file=path.join(f.directory,slug,name);fs.mkdirSync(path.dirname(file),{recursive:true});fs.writeFileSync(file,content);};
 write('good','SKILL.md',runbook);write('linked','SKILL.md','a');fs.symlinkSync(secret,path.join(f.directory,'linked','leak.md'));
 fs.symlinkSync(path.join(f.directory,'good'),path.join(f.directory,'alias'));fs.symlinkSync(f.root,path.join(f.directory,'outside'));
 write('hidden','SKILL.md','a');write('hidden','.env','TOKEN=x');write('hidden','.DS_Store',Buffer.from([0xff,0xfe]));write('hidden','.git/config','x'.repeat(300*1024));fs.symlinkSync(secret,path.join(f.directory,'hidden','.link'));write('binary','SKILL.md',Buffer.from([0x53,0xff,0xfe]));write('no-skill','README.md','a');
 write('deep','SKILL.md','a');write('deep','a/b/c/d/e.md','x');write('large','SKILL.md','x'.repeat(256*1024+1));write('Not-A-Slug','SKILL.md','a');
 fs.writeFileSync(path.join(f.directory,'stray'),'a file, not a folder');
 const list=await f.req('skills',{as:'agent'});assert.deepEqual(list.data.skills.map(s=>s.slug),['good','hidden']);
 // Hidden files are ignored on read: never served, never counted in size, files_count or checksum.
 const hidden=(await f.req('skills/hidden',{as:'agent'})).data.skill;
 assert.deepEqual([hidden.files,hidden.files_count,hidden.size,hidden.checksum],[[{path:'SKILL.md',content:'a'}],1,1,skillChecksum([{path:'SKILL.md',content:'a'}])]);
 const {files:served,...hiddenSummary}=hidden;assert.deepEqual(list.data.skills[1],hiddenSummary);assert.doesNotMatch(JSON.stringify(hidden),/TOKEN=x|outside the skills folder/);
 for(const slug of ['linked','alias','outside','binary','no-skill','deep','large','stray','Not-A-Slug','..','%2e%2e'])assert.equal((await f.req('skills/'+slug,{as:'owner'})).status,404,slug);
 assert.doesNotMatch(JSON.stringify((await f.req('skills/good',{as:'owner'})).data),/outside the skills folder/);
 await f.req('skills',{as:'viewer'});
 assert.deepEqual(f.logs.filter(line=>line.startsWith('Skill "linked"')),['Skill "linked" is skipped: "leak.md" is a symlink.']);
 assert.equal(f.logs.length,8,f.logs.join('\n'));
 // An unfinished write from a stopped process is cleared; a replaced folder with no successor is put back.
 const restarted=new Skills({directory:f.directory,logger:{error(){}}});
 fs.mkdirSync(path.join(f.directory,'.tmp-good-0123456789abcdef'));fs.renameSync(path.join(f.directory,'good'),path.join(f.directory,'.old-good-0123456789abcdef'));
 assert.deepEqual(restarted.list().map(s=>s.slug),['good','hidden']);assert.equal(fs.readdirSync(f.directory).some(name=>name.startsWith('.')),false);
});
test('MONITORBOT_SKILLS=off turns the endpoints off; the default is on beside the state file',async t=>{
 const f=await fixture(t,{enabled:false,environment:null});
 fs.mkdirSync(path.join(f.directory,'good'),{recursive:true});fs.writeFileSync(path.join(f.directory,'good','SKILL.md'),runbook);
 assert.deepEqual((await f.req('skills',{as:'owner'})).data,{enabled:false,environment:null,can_manage:false,skills:[]});
 assert.equal((await f.req('skills/good',{as:'owner'})).status,404);
 assert.equal((await f.req('skills/good',{as:'owner',method:'PUT',body:{files}})).status,404);
 assert.equal((await f.req('skills/good',{as:'owner',method:'DELETE'})).status,404);
 assert.equal((await f.req('skills/good',{as:'agent',method:'PUT',body:{files}})).status,403);
 assert.equal((await f.req('auth/capabilities')).data.skills,false);assert.equal(fs.readFileSync(path.join(f.directory,'good','SKILL.md'),'utf8'),runbook);
 const load=async env=>{const saved={...process.env};Object.assign(process.env,{MONITORBOT_STATE_DIR:path.join(f.root,'state'),MONITORBOT_SKILLS:'',MONITORBOT_SKILLS_DIR:'',MONITORBOT_ENVIRONMENT:'',...env});
  try{return (await import('../config/api.js?'+encodeURIComponent(JSON.stringify(env)))).default.skills;}finally{for(const key of Object.keys(process.env))if(!(key in saved))delete process.env[key];Object.assign(process.env,saved);}};
 assert.deepEqual(await load({}),{enabled:true,directory:path.join(f.root,'state','skills'),environment:null});
 for(const value of ['off','false','0','OFF'])assert.equal((await load({MONITORBOT_SKILLS:value})).enabled,false,value);
 assert.deepEqual(await load({MONITORBOT_SKILLS:'on',MONITORBOT_SKILLS_DIR:'/srv/skills',MONITORBOT_ENVIRONMENT:' production '}),{enabled:true,directory:'/srv/skills',environment:'production'});
});
test('end to end on loopback: the CLI pushes a folder, lists it and pulls the same bytes',async t=>{
 const cli=fileURLToPath(new URL('../../cstate-cli/bin/cstate.js',import.meta.url));
 if(!fs.existsSync(cli))return t.skip('The cstate-cli checkout is not beside this one.');
 const f=await fixture(t,{environment:'production'}),source=path.join(f.root,'source','restart-api'),target=path.join(f.root,'pulled');
 for(const file of files){fs.mkdirSync(path.dirname(path.join(source,file.path)),{recursive:true});fs.writeFileSync(path.join(source,file.path),file.content);}
 const run=(args,as='owner')=>new Promise(resolve=>{const child=spawn(process.execPath,[cli,...args],{env:{...process.env,CSTATE_URL:f.base,CSTATE_TOKEN:token(as),HOME:path.join(f.root,'home')}});
  let stdout='',stderr='';child.stdout.on('data',c=>{stdout+=c;});child.stderr.on('data',c=>{stderr+=c;});child.on('close',status=>resolve({status,stdout,stderr}));});
 const denied=await run(['skills','push',source],'agent');assert.equal(denied.status,1);assert.match(denied.stderr,/cannot perform this action/);
 const pushed=await run(['skills','push',source]);assert.equal(pushed.status,0,pushed.stderr);
 const checksum=skillChecksum(files);assert.match(pushed.stdout,new RegExp('restart-api.*2 files.*'+checksum.slice(0,12)));
 const listed=await run(['skills','--json'],'agent');assert.equal(listed.status,0,listed.stderr);
 const list=JSON.parse(listed.stdout);assert.deepEqual([list.enabled,list.environment,list.can_manage],[true,'production',false]);
 assert.deepEqual(list.skills.map(s=>[s.slug,s.category,s.systems,s.checksum]),[['restart-api','incident',['api','checkout-web'],checksum]]);
 assert.match((await run(['skills'],'viewer')).stdout,new RegExp('restart-api {2}restart-api {2}incident {2}api,checkout-web {2}'+checksum.slice(0,12)));
 assert.equal((await run(['skills','show','restart-api'],'agent')).stdout,runbook);
 const pulled=await run(['skills','pull','restart-api','--to',target],'agent');assert.equal(pulled.status,0,pulled.stderr);
 for(const file of files)assert.deepEqual(fs.readFileSync(path.join(target,'restart-api',file.path)),fs.readFileSync(path.join(source,file.path)));
 assert.deepEqual(fs.readdirSync(path.join(target,'restart-api')).sort(),['SKILL.md','notes']);
 // The default target is the Claude Code skills folder of the user.
 assert.equal((await run(['skills','pull','--all'],'viewer')).status,0);
 assert.equal(fs.readFileSync(path.join(f.root,'home','.claude','skills','restart-api','SKILL.md'),'utf8'),runbook);
 assert.equal((await run(['skills','rm','restart-api'])).status,0);assert.deepEqual(fs.readdirSync(f.directory),[]);
});
