import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import net from 'node:net';
import http from 'node:http';
import {once} from 'node:events';
import {spawn,spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {initialize} from '../bin/monitorbot.mjs';
import {serviceDefinition,writeService} from '../setup/service.js';

const cli=fileURLToPath(new URL('../bin/monitorbot.mjs',import.meta.url));
test('setup preserves existing files, generates private config, and doctor checks it',t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'monitorbot-setup-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 const result=initialize(path.join(root,'site with spaces'));
 assert.deepEqual(JSON.parse(fs.readFileSync(result.configuration)).monitors,[]);
 const env=fs.readFileSync(result.environment,'utf8');assert.match(env,/TESTMODE=true/);assert.match(env,/MONITORBOT_API_TOKEN=[a-f0-9]{64}/);
 if(process.platform!=='win32')assert.equal(fs.statSync(result.environment).mode&0o777,0o600);
 assert.throws(()=>initialize(result.directory),/kept/);assert.equal(fs.readFileSync(result.environment,'utf8'),env);
 const doctor=spawnSync(process.execPath,[cli,'doctor','--directory',result.directory],{encoding:'utf8'});
 assert.equal(doctor.status,0,doctor.stderr);assert.ok(Object.values(JSON.parse(doctor.stdout).checks).every(Boolean));
});
test('native service definitions quote paths and generate Windows UTF-16 XML',t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'monitorbot-service-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 const directory=path.join(root,'path with spaces');fs.mkdirSync(directory);
 const mac=serviceDefinition({platform:'darwin',directory});assert.match(mac.content,/<key>ProgramArguments<\/key>/);assert.match(mac.content,/path with spaces/);
 const linux=serviceDefinition({platform:'linux',directory});assert.match(linux.content,/ExecStart=".*" ".*" "start" "--directory" ".*path with spaces"/);
 const windows=writeService({platform:'win32',directory});const bytes=fs.readFileSync(windows.path);
 assert.equal(bytes.readUInt16LE(0),0xfeff);assert.match(bytes.toString('utf16le'),/<LogonTrigger>/);
 const plist=writeService({platform:'darwin',directory});
 if(process.platform==='darwin')assert.equal(spawnSync('plutil',['-lint',plist.path],{encoding:'utf8'}).status,0);
});
test('initialized directory starts the actual daemon and serves the dashboard without example probes',async t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'monitorbot-start-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 initialize(root);
 const allocation=net.createServer().listen(0,'127.0.0.1');await once(allocation,'listening');const port=allocation.address().port;await new Promise(r=>allocation.close(r));
 const child=spawn(process.execPath,[cli,'start','--directory',root],{env:{...process.env,MONITORBOT_API_PORT:String(port)},stdio:['ignore','pipe','pipe']});
 let output='';child.stdout.on('data',chunk=>output+=chunk);child.stderr.on('data',chunk=>output+=chunk);
 t.after(()=>child.kill('SIGTERM'));
 const started=Date.now();let response;
 while(Date.now()-started<5000){try{response=await fetch(`http://127.0.0.1:${port}/dashboard`);if(response.status===200)break;}catch{}await new Promise(r=>setTimeout(r,50));}
 assert.equal(response?.status,200,output);assert.match(await response.text(),/MonitorBot/);
 const token=fs.readFileSync(path.join(root,'.env'),'utf8').match(/MONITORBOT_API_TOKEN=([^\n]+)/)[1];
 const list=await fetch(`http://127.0.0.1:${port}/v1/monitors`,{headers:{Authorization:`Bearer ${token}`}});
 assert.deepEqual((await list.json()).monitors,[]);
 child.kill('SIGTERM');await once(child,'exit');
});

test('daemon honors a short monitor interval even when the default interval is longer',async t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'monitorbot-interval-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));initialize(root);
 const hits={fast:0,slow:0};
 const probe=http.createServer((req,res)=>{hits[req.url.slice(1)]++;res.end('ok');}).listen(0,'127.0.0.1');await once(probe,'listening');t.after(()=>probe.close());
 const allocation=net.createServer().listen(0,'127.0.0.1');await once(allocation,'listening');const port=allocation.address().port;await new Promise(r=>allocation.close(r));
 fs.writeFileSync(path.join(root,'monitorbot.json'),JSON.stringify({runningMethod:'cron',checkInterval:30000,monitors:['fast','slow'].map(id=>({id,name:id,type:'http',url:`http://127.0.0.1:${probe.address().port}/${id}`,interval:id==='fast'?1000:30000}))}));
 const child=spawn(process.execPath,[cli,'start','--directory',root],{env:{...process.env,MONITORBOT_API_PORT:String(port)},stdio:['ignore','pipe','pipe']});t.after(()=>child.kill('SIGTERM'));
 let output='';child.stdout.on('data',s=>output+=s);child.stderr.on('data',s=>output+=s);
 const deadline=Date.now()+5000;while(Date.now()<deadline&&hits.fast<3)await new Promise(r=>setTimeout(r,100));
 assert.ok(hits.fast>=3,output);assert.equal(hits.slow,1);child.kill('SIGTERM');await once(child,'exit');
});
