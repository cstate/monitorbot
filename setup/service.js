import path from 'node:path';
import os from 'node:os';
import fs from 'node:fs';
import {fileURLToPath} from 'node:url';

const xml=v=>String(v).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&apos;'}[c]));
const systemd=v=>'"'+String(v).replaceAll('\\','\\\\').replaceAll('"','\\"').replaceAll('%','%%')+'"';
export function serviceDefinition({platform=process.platform,directory,node=process.execPath,cli=fileURLToPath(new URL('../bin/monitorbot.mjs',import.meta.url))}){
 const args=[node,cli,'start','--directory',path.resolve(directory)];
 if(platform==='darwin')return {name:'com.cstate.monitorbot.plist',destination:path.join(os.homedir(),'Library/LaunchAgents/com.cstate.monitorbot.plist'),content:`<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict><key>Label</key><string>com.cstate.monitorbot</string><key>ProgramArguments</key><array>${args.map(a=>'<string>'+xml(a)+'</string>').join('')}</array><key>RunAtLoad</key><true/><key>KeepAlive</key><true/><key>StandardOutPath</key><string>${xml(path.join(directory,'monitorbot.log'))}</string><key>StandardErrorPath</key><string>${xml(path.join(directory,'monitorbot-error.log'))}</string></dict></plist>\n`};
 if(platform==='win32')return {name:'monitorbot-task.xml',content:`<?xml version="1.0" encoding="UTF-16"?>\n<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers><Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><RestartOnFailure><Interval>PT1M</Interval><Count>3</Count></RestartOnFailure></Settings><Principals><Principal id="Author"><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals><Actions Context="Author"><Exec><Command>${xml(node)}</Command><Arguments>${xml(args.slice(1).map(a=>'"'+a.replaceAll('"','\\"')+'"').join(' '))}</Arguments><WorkingDirectory>${xml(directory)}</WorkingDirectory></Exec></Actions></Task>\n`};
 if(platform==='linux')return {name:'monitorbot.service',destination:path.join(os.homedir(),'.config/systemd/user/monitorbot.service'),content:`[Unit]\nDescription=cState MonitorBot\nAfter=network-online.target\n\n[Service]\nType=simple\nExecStart=${args.map(systemd).join(' ')}\nRestart=on-failure\nRestartSec=10\n\n[Install]\nWantedBy=default.target\n`};
 throw new Error('Supported services: macOS launchd, Windows Task Scheduler, Linux systemd.');
}
export function writeService(options){
 const definition=serviceDefinition(options),target=path.join(options.directory,definition.name);
 fs.writeFileSync(target,(options.platform==='win32'?'\uFEFF':'')+definition.content,{mode:0o600,encoding:options.platform==='win32'?'utf16le':'utf8'});
 return {...definition,path:target};
}
