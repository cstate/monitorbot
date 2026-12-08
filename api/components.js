import {requireValue} from './errors.js';

export const componentsPath='data/monitorbot/components.json';
export class ComponentService{
 constructor({store,runtime,deployer,dryRun=true}){Object.assign(this,{store,runtime,deployer,dryRun});}
 list(){
  return this.store.data.components || [...new Map(this.runtime.monitors.map(m=>[m.site.name,{name:m.site.name,category:m.site.category || 'Systems'}])).values()];
 }
 async sync(input){
  const systems=input || this.list();
  requireValue(Array.isArray(systems)&&systems.length<=1000,'Supply up to 1000 components.');
  const names=new Set();
  const normalized=systems.map(s=>{
   requireValue(typeof s.name==='string'&&s.name.trim()&&s.name.length<=200&&!names.has(s.name),'Component names must be nonempty and unique.');names.add(s.name);
   const category=s.category || 'Systems';requireValue(typeof category==='string'&&category.length<=200,'Invalid category.');
   let link;if(s.link){try{link=new URL(s.link); }catch{}requireValue(link&&['https:','http:'].includes(link.protocol),'Use an HTTP(S) component link.');}
   return {name:s.name,category,...(link?{link:link.href}:{})};
  });
  const payload={systems:normalized};
  if(!this.dryRun)await this.store.exclusive(async()=>{
   await this.deployer.deploy(JSON.stringify(payload,null,2)+'\n',componentsPath);
   const previous=this.store.data.components;this.store.data.components=normalized;
   try{this.store.save();}catch(error){this.store.data.components=previous;throw error;}
  });
  return {dryRun:this.dryRun,filePath:componentsPath,...payload};
 }
}
