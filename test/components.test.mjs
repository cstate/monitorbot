import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {StateStore} from '../api/store.js';
import {ComponentService,componentsPath} from '../api/components.js';
import {validateContentPath} from '../integrations/repository.js';

test('component sync publishes only the generated inventory, respects dry runs, and is consumed by Hugo',async t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'component-sync-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 const store=new StateStore(path.join(root,'state')),runtime={monitors:[{site:{name:'Imported API',category:'Services'}}]};
 const writes=[],deployer={async deploy(content,file){writes.push({content,file});}};
 const dry=new ComponentService({store,runtime,deployer});await dry.sync();assert.equal(writes.length,0);assert.equal(store.data.components,undefined);
 const service=new ComponentService({store,runtime,deployer,dryRun:false});await service.sync();
 assert.equal(writes[0].file,componentsPath);assert.deepEqual(service.list(),[{name:'Imported API',category:'Services'}]);
 assert.equal(validateContentPath(componentsPath),componentsPath);assert.throws(()=>validateContentPath('data/monitorbot/../secret.json'));
 await assert.rejects(service.sync([{name:'Duplicate'},{name:'Duplicate'}]),/unique/);
 const hugo=spawnSync('hugo',['version'],{encoding:'utf8'});
 if(hugo.status!==0){if(process.env.CSTATE_REQUIRE_HUGO==='1')assert.fail('Hugo is required.');t.diagnostic('Hugo unavailable: real build skipped.');return;}
 const theme=process.env.CSTATE_THEME_DIR || fileURLToPath(new URL('../../cstate-pages',import.meta.url));
 const site=path.join(root,'site');fs.cpSync(path.join(theme,'exampleSite'),site,{recursive:true,filter:s=>!['public','themes','.hugo_build.lock'].includes(path.basename(s))});
 fs.mkdirSync(path.join(site,'data/monitorbot'),{recursive:true});fs.writeFileSync(path.join(site,componentsPath),writes[0].content);
 const destination=path.join(root,'public'),config=path.join(site,'config.yml'),override=path.join(site,'override.yml');
 const build=enable=>{
  fs.writeFileSync(override,`params:\n  monitorBotComponents: ${enable}\n`);
  const result=spawnSync('hugo',['--source',site,'--theme',path.basename(theme),'--themesDir',path.dirname(theme),'--config',config+','+override,'--destination',destination,'--cleanDestinationDir'],{encoding:'utf8'});
  assert.equal(result.status,0,result.stdout+result.stderr);return JSON.parse(fs.readFileSync(path.join(destination,'index.json')));
 };
 const before=build(false);assert.ok(!before.systems.some(s=>s.name==='Imported API'));
 const after=build(true);assert.ok(after.systems.some(s=>s.name==='Imported API'));assert.equal(after.summaryStatus,before.summaryStatus);
 const html=fs.readFileSync(path.join(destination,'index.html'),'utf8');assert.match(html,/Imported API/);
 assert.doesNotMatch(html,/<a[^>]*href="[^"]*affected\/imported-api\//);
 assert.doesNotMatch(html,/id="histogram-imported-api"/);
});
