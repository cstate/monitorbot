import {XMLParser,XMLValidator} from 'fast-xml-parser';
import {requireValue} from '../api/errors.js';
const statuses=['ok','notice','disrupted','down','unknown'],slug=/^[a-z0-9][a-z0-9-]{0,79}$/;
const array=v=>Array.isArray(v)?v:v?[v]:[];
export function normalizeUpstream(input){
 requireValue(input&&slug.test(input.id)&&typeof input.name==='string'&&input.name.trim()&&input.name.length<=200,'Upstream needs an id and name.');
 const url=new URL(input.url);requireValue(['https:','http:'].includes(url.protocol)&&!url.username&&!url.password,'Upstream link needs a public HTTP(S) URL without credentials.');
 const observedAt=Date.parse(input.observedAt);requireValue(Number.isFinite(observedAt),'Upstream needs an observation timestamp.');
 requireValue(statuses.includes(input.status),'Unknown upstream status.');const maxAgeSeconds=input.maxAgeSeconds ?? 900;requireValue(Number.isFinite(maxAgeSeconds)&&maxAgeSeconds>=60,'Upstream freshness must be at least 60 seconds.');
 return {id:input.id,name:input.name.trim(),url:url.href,source:String(input.source || 'manual').slice(0,100),status:input.status,observedAt:new Date(observedAt).toISOString(),maxAgeSeconds,public:input.public===true,...(typeof input.title==='string'?{title:input.title.slice(0,300)}:{})};
}
export function parseUpstream(source,body,{now=Date.now()}={}){
 const base={id:source.id,name:source.name,url:source.publicURL || source.url,source:source.label || source.kind,maxAgeSeconds:source.maxAgeSeconds,public:source.public===true,observedAt:new Date(now).toISOString()};
 if(source.kind==='cstate'){
  const data=typeof body==='string'?JSON.parse(body):body;requireValue(data.apiVersion&&Array.isArray(data.systems),'Expected public cState JSON.');
  const selected=source.component?data.systems.find(s=>s.name===source.component):null;requireValue(!source.component || selected,'Upstream cState component not found.');return normalizeUpstream({...base,status:selected?.status || data.summaryStatus});
 }
 if(source.kind==='statuspage'&&source.whole){const data=typeof body==='string'?JSON.parse(body):body;return normalizeUpstream({...base,status:{none:'ok',minor:'disrupted',major:'down',critical:'down',maintenance:'notice'}[data.status?.indicator] || 'unknown'});}
 if(source.kind==='statuspage'){
  const data=typeof body==='string'?JSON.parse(body):body,component=data.components?.find(c=>source.componentId&&c.id===source.componentId || source.component&&c.name===source.component);requireValue(component,'Choose a Statuspage component.');
  const mapped={operational:'ok',degraded_performance:'disrupted',partial_outage:'disrupted',major_outage:'down',under_maintenance:'notice'};return normalizeUpstream({...base,status:mapped[component.status] || 'unknown'});
 }
 requireValue(['rss','atom'].includes(source.kind),'Use cstate, statuspage, rss or atom.');requireValue(typeof body==='string'&&XMLValidator.validate(body)===true,'Invalid upstream XML.');
 const document=new XMLParser({ignoreAttributes:false,removeNSPrefix:true,processEntities:false}).parse(body),feed=source.kind==='rss'?document.rss?.channel:document.feed;requireValue(feed,'Wrong upstream feed format.');
 const items=array(source.kind==='rss'?feed.item:feed.entry).sort((a,b)=>Date.parse(b.updated || b.pubDate || b.published || 0)-Date.parse(a.updated || a.pubDate || a.published || 0)),item=items[0];
 const categories=array(item?.category).map(c=>typeof c==='object'?c['@_term'] || c['#text']:String(c));let status='unknown';
 for(const category of categories)if(statuses.includes(source.statusMap?.[category])){status=source.statusMap[category];break;}
 const timestamp=item?.updated || item?.pubDate || item?.published || feed.updated || feed.lastBuildDate;
 return normalizeUpstream({...base,status,title:typeof item?.title==='string'?item.title:undefined,observedAt:timestamp?new Date(Date.parse(timestamp)).toISOString():base.observedAt});
}
export class Upstreams{
 constructor({store,deployer,dryRun=true,sources=[],fetchImpl=fetch,pollSeconds=0,autoPublish=false,now=Date.now}){Object.assign(this,{store,deployer,dryRun,sources,fetchImpl,pollSeconds,autoPublish,now});store.data.upstreams ||= {};this.running=false;this.nextAt=0;requireValue(Array.isArray(sources)&&sources.length<=100&&new Set(sources.map(s=>s.id)).size===sources.length,'Upstream sources need unique ids.');requireValue(Number.isFinite(pollSeconds)&&(pollSeconds===0||pollSeconds>=60),'Upstream polling is disabled or at least 60 seconds.');}
 list(){return Object.values(this.store.data.upstreams);}
 // Our own check next to the word of the vendor, while the outage lasts.
 document(){return {schemaVersion:1,components:this.list().filter(s=>s.public).map(s=>{const {seenAt,postedAt}=(this.store.data.vendorOutages || []).find(o=>o.vendor===s.id&&!o.endedAt) || {};return {...s,...(seenAt?{seenAt}:{}),...(postedAt?{postedAt}:{})};})};}
 async ingest(input){const values=input.components || [input];requireValue(Array.isArray(values)&&values.length<=100,'Import up to 100 upstream components.');const normalized=values.map(normalizeUpstream);return this.store.exclusive(()=>{const previous=this.store.data.upstreams,next={...previous,...Object.fromEntries(normalized.map(s=>[s.id,s]))};requireValue(Object.keys(next).length<=100,'Upstream capacity reached.');this.store.data.upstreams=next;try{this.store.save();}catch(error){this.store.data.upstreams=previous;throw error;}return {components:normalized};});}
 async collect(id){const selected=id?this.sources.filter(s=>s.id===id):this.sources;requireValue(selected.length,'Upstream source not found.',404);const components=[];
  for(const source of selected)components.push(parseUpstream(source,await this.readSource(source),{now:this.now()}));
  return this.ingest({components});
 }
 async readSource(source){const url=new URL(source.url);requireValue(url.protocol==='https:'||url.protocol==='http:'&&['localhost','127.0.0.1','[::1]'].includes(url.hostname),'Use HTTPS upstreams or a loopback fixture.');requireValue(!url.username&&!url.password,'Do not use account credentials in upstream URLs.');
   const response=await this.fetchImpl(url,{headers:{Accept:['rss','atom'].includes(source.kind)?'application/xml':'application/json'},redirect:'error',signal:AbortSignal.timeout(10000)});requireValue(response.ok,'Upstream request failed.',502);
   const text=await response.text();requireValue(Buffer.byteLength(text)<=1024*1024,'Upstream response exceeds 1 MiB.',502);return text;
 }
 async publish(){const document=this.document();if(!this.dryRun)await this.deployer.deploy(JSON.stringify(document,null,2)+'\n','data/monitorbot/upstreams.json');return {document,dryRun:this.dryRun};}
 async tick(){if(this.running||!this.pollSeconds||this.now()<this.nextAt)return;this.running=true;try{await this.collect();if(this.autoPublish)await this.publish();}finally{this.nextAt=this.now()+this.pollSeconds*1000;this.running=false;}}
}
