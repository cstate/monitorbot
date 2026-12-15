// Verify the actual npm tarball, not the working-tree import graph. No publication.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {pathToFileURL} from 'node:url';
const root=path.resolve(process.argv[2] || process.cwd()),temp=fs.mkdtempSync(path.join(os.tmpdir(),'cstate-package-'));
const run=(command,args,options={})=>execFileSync(command,args,{encoding:'utf8',timeout:180000,stdio:['ignore','pipe','pipe'],...options});
const npm=process.platform==='win32'?'npm.cmd':'npm';
const env=Object.fromEntries(['PATH','HOME','USERPROFILE','SystemRoot','TEMP','TMP','TMPDIR'].filter(k=>process.env[k]).map(k=>[k,process.env[k]]));
try{
 const [packed]=JSON.parse(run(npm,['pack','--json','--ignore-scripts','--pack-destination',temp],{cwd:root}));
 const names=packed.files.map(f=>f.path);assert.ok(!names.some(n=>n.split('/').some(p=>['.git','node_modules','.monitorbot'].includes(p))||/(^|\/)\.env$/.test(n)),'Private/runtime files entered package');
 run('tar',['-xzf',path.join(temp,packed.filename),'-C',temp]);const directory=path.join(temp,'package'),manifest=JSON.parse(fs.readFileSync(path.join(directory,'package.json')));
 // npm intentionally omits package-lock.json from published tarballs. Exercise the install consumers actually run.
 if(manifest.dependencies)run(npm,['install','--omit=dev','--ignore-scripts','--no-audit','--no-fund'],{cwd:directory});
 if(manifest.name==='cstate-monitorbot'){
  for(const file of ['workers/client.js','workers/coordinator.js','security/service.js','security/rules/cstate.yaml','migrations/service.js','mail.js','migrate.js','worker.js','setup/users.js','setup/demo.js','dashboard/sw.js','api/openapi.json'])assert.ok(names.includes(file),'Missing runtime file '+file);
  const configuration=path.join(temp,'empty.json');fs.writeFileSync(configuration,JSON.stringify({runningMethod:'single',monitors:[]}));
  run(process.execPath,['index.js'],{cwd:directory,env:{...env,MONITORBOT_CONFIG:configuration,MONITORBOT_STATE_DIR:path.join(temp,'private'),RUNNING_METHOD:'single',TESTMODE:'true',DEPLOYMENT_METHOD:'local',LOCAL_CSTATE_PATH:path.join(temp,'site')}});
  run(process.execPath,['bin/monitorbot.mjs','init',path.join(temp,'operator')],{cwd:directory,env});
  for(const platform of ['darwin','win32','linux'])run(process.execPath,['bin/monitorbot.mjs','service','--directory',path.join(temp,'operator'),'--platform',platform],{cwd:directory,env});
  // Reproduce the explicit Docker COPY context; imports must not reach omitted files.
  const context=path.join(temp,'container-context');fs.mkdirSync(context);
  for(const line of fs.readFileSync(path.join(root,'Dockerfile'),'utf8').split('\n')){
   if(!line.startsWith('COPY '))continue;
   const parts=line.split(/\s+/).slice(1).filter(p=>!p.startsWith('--')),destination=parts.pop();
   for(const source of parts){const from=source==='package-lock.json'?path.join(root,source):path.join(directory,source);assert.ok(fs.existsSync(from),'Docker references unpackaged file '+source);const to=path.join(context,destination==='./'?source:destination);fs.cpSync(from,to,{recursive:true});}
  }
  fs.symlinkSync(path.join(directory,'node_modules'),path.join(context,'node_modules'),process.platform==='win32'?'junction':'dir');
  run(process.execPath,['index.js'],{cwd:context,env:{...env,MONITORBOT_CONFIG:configuration,MONITORBOT_STATE_DIR:path.join(temp,'container-private'),RUNNING_METHOD:'single',TESTMODE:'true',DEPLOYMENT_METHOD:'local'}});
 }else if(manifest.name==='cstate-cli'){
  run(process.execPath,['bin/cstate.js','--help'],{cwd:directory,env});
  const draftSite=path.join(temp,'untouched');fs.mkdirSync(draftSite);fs.writeFileSync(path.join(draftSite,'config.yml'),'params:\n  systems: []\n');
  const input=path.join(temp,'record.json');fs.writeFileSync(input,JSON.stringify({recordType:'agent-run',title:'Clean package draft'}));
  const output=run(process.execPath,['bin/cstate.js','validate','--input',input,'--site',path.join(temp,'untouched')],{cwd:directory,env});assert.match(output,/agent-run/);assert.ok(!fs.existsSync(path.join(draftSite,'content')));
 }else if(manifest.name==='@cstate/support-integrations'){
  const {createBridge}=await import(pathToFileURL(path.join(directory,'server.mjs')));const server=createBridge({statusURL:'https://example.invalid/index.json',fetchImpl:async()=>({ok:true,json:async()=>({summaryStatus:'ok',systems:[]})})});
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));try{assert.equal((await fetch('http://127.0.0.1:'+server.address().port+'/status')).status,200);}finally{server.closeAllConnections();await new Promise(resolve=>server.close(resolve));}
 }else if(manifest.name==='cstate-html-embed'){
  const contract=await import(pathToFileURL(path.join(directory,'status-contract.mjs')));assert.ok(Object.keys(contract).length);assert.ok(names.includes('cstate-widget.mjs'));
 }
 console.log(JSON.stringify({package:manifest.name,version:manifest.version,files:names.length,bytes:packed.size,cleanInstall:true,runtime:true,container:manifest.name==='cstate-monitorbot'?'COPY graph only; daemon required for actual image':undefined}));
}finally{fs.rmSync(temp,{recursive:true,force:true});}
