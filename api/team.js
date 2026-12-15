import Iron from '@hapi/iron';
import {scrypt,randomBytes,randomUUID,timingSafeEqual,createHash} from 'node:crypto';
import {promisify} from 'node:util';
import {requireValue} from './errors.js';
import {roles,authorize,capabilities} from './access.js';
const derive=promisify(scrypt),digest=v=>createHash('sha256').update(v).digest('hex');
const options={N:32768,r:8,p:1,maxmem:64*1024*1024},cookieName='cstate_session';
const publicUser=u=>({id:u.id,username:u.username,name:u.name,role:u.role,disabled:!!u.disabled,memberId:u.memberId || null,security:!!u.security || u.role==='owner',scopes:capabilities({role:u.role,security:u.security})});
export class TeamAccess{
 constructor({store,config={},now=Date.now}){Object.assign(this,{store,config,now});store.data.users ||= {};store.data.sessions ||= {};store.data.audit ||= [];this.attempts=new Map();if(config.proxy?.enabled)requireValue(typeof config.proxy.secret==='string'&&config.proxy.secret.length>=32&&config.proxy.users&&Object.values(config.proxy.users).every(u=>roles[u.role]),'Identity proxy needs a 32-character shared secret and explicit role mappings.');}
 async change(action){return this.store.exclusive(async()=>{const before=this.store.data;this.store.data={...before,users:structuredClone(before.users),sessions:structuredClone(before.sessions),audit:[...before.audit]};try{const result=await action();this.store.save();return result;}catch(error){this.store.data=before;throw error;}});}
 list(){return Object.values(this.store.data.users).map(publicUser);}
 async user(input,{principal,bootstrap=false}={}){
  if(!bootstrap)authorize(principal,'admin');requireValue(/^[a-z0-9][a-z0-9._-]{0,79}$/.test(input.username || ''),'Username must be a lowercase identifier.');requireValue(Object.hasOwn(roles,input.role),'Choose owner, editor, responder, viewer or agent.');requireValue(typeof input.name==='string'&&input.name.trim()&&input.name.length<=200,'User needs a name.');
  const old=Object.values(this.store.data.users).find(u=>u.username===input.username);if(!old)requireValue(input.password,'New users need a password.');let password;
  if(input.password!==undefined){requireValue(typeof input.password==='string'&&input.password.length>=12&&Buffer.byteLength(input.password)<=1024,'Use a password of 12–1024 bytes.');const salt=randomBytes(16);password={salt:salt.toString('base64'),hash:(await derive(input.password,salt,32,options)).toString('base64'),algorithm:'scrypt-v1'};}
  return this.change(()=>{
   const current=Object.values(this.store.data.users).find(u=>u.username===input.username);const user={...current,id:current?.id || randomUUID(),username:input.username,name:input.name.trim(),role:input.role,disabled:input.disabled===undefined?!!current?.disabled:input.disabled===true,memberId:input.memberId===undefined?current?.memberId || null:input.memberId || null,security:input.security===undefined?!!current?.security:input.security===true,password:password || current?.password,version:(current?.version || 0)+1};
   if(current?.role==='owner'&&(user.role!=='owner'||user.disabled))requireValue(Object.values(this.store.data.users).some(u=>u.id!==user.id&&u.role==='owner'&&!u.disabled),'Keep an active owner; provision a recovery owner locally first.',409);
   this.store.data.users[user.id]=user;for(const [id,session] of Object.entries(this.store.data.sessions))if(session.userId===user.id)delete this.store.data.sessions[id];
   this.store.data.audit.push({at:new Date(this.now()).toISOString(),principal:principal?.id || 'local-setup',action:'user.updated',subject:user.id});this.store.data.audit=this.store.data.audit.slice(-2000);return publicUser(user);
  });
 }
 cookie(value,age=8*3600){return `${cookieName}=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${age}${this.config.secureCookie!==false?'; Secure':''}`;}
 async login(input,{client='local'}={}){
  requireValue(this.config.enabled,'Local sign-in is disabled.',404);requireValue(typeof input.username==='string'&&typeof input.password==='string'&&input.username.length<=80&&Buffer.byteLength(input.password)<=1024,'Invalid sign-in.',401);
  const key=client+':'+input.username,now=this.now();for(const [id,a] of this.attempts)if(a.until<=now)this.attempts.delete(id);requireValue(this.attempts.size<10000||this.attempts.has(key),'Sign-in temporarily unavailable.',429);
  const attempts=this.attempts.get(key) || {count:0,until:now+60000};this.attempts.set(key,attempts);requireValue(++attempts.count<=5,'Too many sign-in attempts; wait a minute.',429);
  const user=Object.values(this.store.data.users).find(u=>u.username===input.username),salt=user?.password?.salt?Buffer.from(user.password.salt,'base64'):Buffer.alloc(16),computed=await derive(input.password,salt,32,options),expected=user?.password?.hash?Buffer.from(user.password.hash,'base64'):Buffer.alloc(32);
  requireValue(user&&!user.disabled&&expected.length===computed.length&&timingSafeEqual(computed,expected),'Invalid sign-in.',401);
  const session=await this.change(()=>{
   this.store.data.sessionKey ||= randomBytes(48).toString('base64url');
   for(const [id,s] of Object.entries(this.store.data.sessions))if(s.expires<=this.now())delete this.store.data.sessions[id];requireValue(Object.keys(this.store.data.sessions).length<1000,'Session capacity reached.',503);
   const id=randomBytes(32).toString('base64url'),value={userId:user.id,version:user.version,expires:this.now()+8*3600000};this.store.data.sessions[digest(id)]=value;return {id,...value};
  });
  const sealed=await Iron.seal({id:session.id},this.store.data.sessionKey,{...Iron.defaults,ttl:8*3600000,timestampSkewSec:0});return {user:publicUser(user),cookie:this.cookie(sealed)};
 }
 async principal(req){
  if(!this.config.enabled)return null;const cookie=(req.headers.cookie || '').split(/;\s*/).find(v=>v.startsWith(cookieName+'='))?.slice(cookieName.length+1);if(!cookie || !this.store.data.sessionKey)return null;
  let value;try{value=await Iron.unseal(cookie,this.store.data.sessionKey,{...Iron.defaults,ttl:8*3600000,timestampSkewSec:0});}catch{return null;}
  const session=this.store.data.sessions[digest(value.id || '')],user=session&&this.store.data.users[session.userId];if(!session||session.expires<=this.now()||!user||user.disabled||user.version!==session.version)return null;
  return {...publicUser(user),sessionId:digest(value.id)};
 }
 async logout(principal){return this.change(()=>{if(principal.sessionId)delete this.store.data.sessions[principal.sessionId];return {cookie:this.cookie('',0)};});}
 proxy(req){
  const config=this.config.proxy;if(!config?.enabled)return null;const address=req.socket.remoteAddress?.replace(/^::ffff:/,'');if(!(config.trustedAddresses || ['127.0.0.1','::1']).includes(address))return null;
  const secret=req.headers['x-cstate-proxy-key'];if(!config.secret || !secret || !timingSafeEqual(Buffer.from(digest(secret)),Buffer.from(digest(config.secret))))return null;
  const identity=req.headers['x-auth-request-user'],binding=config.users?.[identity];if(!binding||!roles[binding.role])return null;return {id:`proxy:${identity}`,name:binding.name || identity,role:binding.role,memberId:binding.memberId || null,scopes:roles[binding.role]};
 }
 async audit(entry){return this.change(()=>{this.store.data.audit.push({at:new Date(this.now()).toISOString(),...entry});this.store.data.audit=this.store.data.audit.slice(-2000);});}
}
