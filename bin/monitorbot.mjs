#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {randomBytes} from 'node:crypto';
import {spawn} from 'node:child_process';
import {parseArgs} from 'node:util';
import dotenv from 'dotenv';
import {writeService} from '../setup/service.js';

const root=fileURLToPath(new URL('../',import.meta.url));
export function initialize(directory){
 directory=path.resolve(directory);fs.mkdirSync(directory,{recursive:true});
 const envPath=path.join(directory,'.env'),configPath=path.join(directory,'monitorbot.json');
 if(fs.existsSync(envPath)||fs.existsSync(configPath))throw new Error('This directory already has MonitorBot configuration; existing files were kept.');
 fs.writeFileSync(configPath,JSON.stringify({runningMethod:'cron',checkInterval:30000,monitors:[]},null,2)+'\n',{flag:'wx',mode:0o600});
 fs.writeFileSync(envPath,[`MONITORBOT_CONFIG=${JSON.stringify(configPath.replaceAll('\\','/'))}`,`MONITORBOT_STATE_DIR=${JSON.stringify(path.join(directory,'.monitorbot').replaceAll('\\','/'))}`,
  'MONITORBOT_API_ENABLED=true','MONITORBOT_DASHBOARD=true',`MONITORBOT_API_TOKEN=${randomBytes(32).toString('hex')}`,
  'MONITORBOT_API_HOST=127.0.0.1','MONITORBOT_API_PORT=8081','TESTMODE=true','DEPLOYMENT_METHOD=local',
  '# Set LOCAL_CSTATE_PATH and TESTMODE=false when ready to publish.',''].join('\n'),{flag:'wx',mode:0o600});
 return {directory,configuration:configPath,environment:envPath,dashboard:'http://localhost:8081/dashboard'};
}
async function chatTargets(){
 const {default:api}=await import('../config/api.js'),{isChat,targetProblem}=await import('../integrations/chat-alerts.js');
 if(!Array.isArray(api.outbound))throw new Error('MONITORBOT_OUTBOUND_HOOKS must be a list.');
 return {chat:api.outbound.filter(isChat),problem:target=>targetProblem(target)};
}
export async function main(args=process.argv.slice(2)){
 const [command,...rest]=args;
 if(command==='user'){const {manageUsers}=await import('../setup/users.js');return manageUsers(rest);}
 if(command==='demo'){const {demo}=await import('../setup/demo.js');return demo();}
 if(command==='vapid-keys'){const {default:webpush}=await import('web-push');console.log(JSON.stringify(webpush.generateVAPIDKeys(),null,2));return;}
 if(command==='migrate'){const child=spawn(process.execPath,[path.join(root,'migrate.js'),...rest],{cwd:process.cwd(),env:process.env,stdio:'inherit'});await new Promise((resolve,reject)=>{child.once('error',reject);child.once('exit',code=>{process.exitCode=code ?? 1;resolve();});});return;}
 if(command==='worker'){const child=spawn(process.execPath,[path.join(root,'worker.js'),...rest],{cwd:process.cwd(),env:process.env,stdio:'inherit'});for(const signal of ['SIGTERM','SIGINT'])process.once(signal,()=>child.kill(signal));await new Promise((resolve,reject)=>{child.once('error',reject);child.once('exit',code=>{process.exitCode=code ?? 1;resolve();});});return;}
 if(command==='mail'){const child=spawn(process.execPath,[path.join(root,'mail.js'),...rest],{cwd:process.cwd(),env:process.env,stdio:'inherit'});await new Promise((resolve,reject)=>{child.once('error',reject);child.once('exit',code=>{process.exitCode=code ?? 1;resolve();});});return;}
 if(command==='import'){
  dotenv.config({path:path.join(process.cwd(),'.env'),quiet:true});const {main}=await import('../import.js');return main(rest);
 }
 const {values,positionals}=parseArgs({args:rest,allowPositionals:true,options:{directory:{type:'string'},platform:{type:'string'},json:{type:'boolean'},help:{type:'boolean'}}});
 const directory=path.resolve(values.directory || positionals[0] || process.cwd());
 if(!command||values.help||command==='help'){
  console.log('cState MonitorBot\n\nmonitorbot demo\nmonitorbot sample --directory <directory>\nmonitorbot vapid-keys\nmonitorbot user set USER --directory <directory> --role owner\nmonitorbot worker [--once]\nmonitorbot migrate [arguments]\nmonitorbot mail [arguments]\nmonitorbot init [directory]\nmonitorbot start --directory <directory>\nmonitorbot import <provider> --file export.json [--apply]\nmonitorbot service --directory <directory> [--platform darwin|win32|linux]\nmonitorbot doctor --directory <directory>\nmonitorbot alerts-test --directory <directory>\n\nService prints installation commands; it does not register a daemon for you.');return;
 }
 if(command==='init'){const result=initialize(directory);console.log(values.json?JSON.stringify(result):`Created ${result.configuration}\nStart: monitorbot start --directory "${directory}"\nOpen ${result.dashboard}\nThe API token is in ${result.environment}.`);return;}
 dotenv.config({path:path.join(directory,'.env'),quiet:true});
 if(command==='sample'){const {sample}=await import('../setup/sample.js');return sample({directory});}
 if(command==='doctor'){
  // Load the configuration the way `start` does, so dryRun is the value the server would use.
  let config=null;
  try{process.chdir(directory);({default:config}=await import('../config/config.js'));}catch{/* The server could not start either. */}
  const dryRun=config?!!config.testMode:null;
  const checks={node:Number(process.versions.node.split('.')[0])>=20,configuration:!!config&&fs.existsSync(process.env.MONITORBOT_CONFIG || path.join(directory,'monitorbot.json')),
   environment:fs.existsSync(path.join(directory,'.env')),apiToken:(process.env.MONITORBOT_API_TOKEN || '').length>=32,
   publishing:dryRun===true||process.env.DEPLOYMENT_METHOD!=='local'||!!process.env.LOCAL_CSTATE_PATH};
  try{const {chat,problem}=await chatTargets();if(chat.length)checks.alerts=chat.every(target=>!problem(target));}catch{checks.alerts=false;}
  console.log(JSON.stringify({checks,dryRun},null,2));if(Object.values(checks).some(v=>!v))process.exitCode=1;return;
 }
 if(command==='alerts-test'||command==='slack-test'){
  // Posts one test message to each configured chat channel. Addresses and tokens are never printed.
  const tools=await import('../integrations/chat-alerts.js'),{chat,problem}=await chatTargets();
  const targets=command==='slack-test'?chat.filter(target=>target.kind==='slack'):chat;
  if(!targets.length)throw new Error(command==='slack-test'?'Set MONITORBOT_SLACK_WEBHOOK_URL in .env first.':'No chat channel is set. Add one to .env, for example MONITORBOT_DISCORD_WEBHOOK_URL. The README section "Chat alerts" lists all of them.');
  for(const target of targets){
   const name=tools.providerName(target),reason=problem(target);
   try{
    if(reason)throw new Error(reason);
    await tools.sendChatMessage(target,tools.chatTestMessage(target,{at:Date.now(),siteURL:process.env.MONITORBOT_PUBLIC_SITE_URL}));
    console.log(`${target.id}: ${name} accepted the test message.`);
   }catch(error){console.error(`${target.id}: ${name} did not get the test message (${error.message}). Check ${tools.providerFix(target)}.`);process.exitCode=1;}
  }
  return;
 }
 if(command==='service'){
  const service=writeService({directory,platform:values.platform || process.platform});
  let instructions;
  if((values.platform || process.platform)==='darwin')instructions=`Copy ${service.path} to ${service.destination}\nlaunchctl bootstrap gui/$(id -u) "${service.destination}"`;
  else if((values.platform || process.platform)==='win32')instructions=`schtasks /Create /TN cStateMonitorBot /XML "${service.path}"\nschtasks /Run /TN cStateMonitorBot`;
  else instructions=`Copy ${service.path} to ${service.destination}\nsystemctl --user daemon-reload\nsystemctl --user enable --now monitorbot`;
  console.log(values.json?JSON.stringify(service):`${service.path}\n${instructions}`);return;
 }
 if(command==='start'){
  if(!fs.existsSync(path.join(directory,'.env')))throw new Error('Run monitorbot init first, or start node index.js with your own environment.');
  const child=spawn(process.execPath,[path.join(root,'index.js')],{cwd:directory,env:process.env,stdio:'inherit'});
  for(const signal of ['SIGTERM','SIGINT'])process.once(signal,()=>child.kill(signal));
  await new Promise((resolve,reject)=>{child.once('error',reject);child.once('exit',code=>{process.exitCode=code ?? 1;resolve();});});return;
 }
 throw new Error('Unknown command. Run monitorbot help.');
}
if(process.argv[1]&&fileURLToPath(import.meta.url)===fs.realpathSync(process.argv[1]))main().catch(error=>{console.error(error.message);process.exitCode=1;});
