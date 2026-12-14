import path from 'node:path';
import {parseArgs} from 'node:util';
import dotenv from 'dotenv';
import passwordPrompt from '@inquirer/password';
import {StateStore} from '../api/store.js';
import {lockState} from '../api/lock.js';
import {TeamAccess} from '../api/team.js';
export async function manageUsers(args){
 const {values,positionals}=parseArgs({args,allowPositionals:true,options:{directory:{type:'string'},role:{type:'string'},name:{type:'string'},'password-stdin':{type:'boolean'},disabled:{type:'boolean'},member:{type:'string'}}});
 const [command,username]=positionals,directory=path.resolve(values.directory || process.cwd());dotenv.config({path:path.join(directory,'.env'),quiet:true});
 const store=new StateStore(process.env.MONITORBOT_STATE_DIR || path.join(directory,'.monitorbot')),unlock=lockState(store.directory);try{
  const team=new TeamAccess({store});if(command==='list'){console.log(JSON.stringify(team.list(),null,2));return;}
  if(!['set','disable'].includes(command)||!username)throw new Error('Use monitorbot user set USER --name NAME --role owner|editor|responder|viewer|agent [--password-stdin] or user disable USER. Stop the daemon before local account maintenance.');
  const previous=team.list().find(u=>u.username===username);let password;
  if(command==='set'){
   if(values['password-stdin']){const chunks=[];let size=0;for await(const chunk of process.stdin){size+=chunk.length;if(size>2048)throw new Error('Password input is too long.');chunks.push(chunk);}password=Buffer.concat(chunks).toString().replace(/\r?\n$/,'');}
   else{if(!process.stdin.isTTY)throw new Error('Use --password-stdin for automation.');password=await passwordPrompt({message:'Password (12+ characters):'});}
  }
  const result=await team.user({username,name:values.name || previous?.name || username,role:values.role || previous?.role || 'viewer',memberId:values.member || previous?.memberId,disabled:command==='disable'||values.disabled,...(password!==undefined?{password}:{})},{bootstrap:true});console.log(JSON.stringify(result,null,2));
 }finally{unlock();}
}
