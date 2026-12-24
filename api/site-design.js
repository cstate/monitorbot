import {requireValue} from './errors.js';

// Hugo merges a configuration directory over the site's own config.yml, key by key.
// So the design set here wins, and every key left out keeps the value in config.yml.
export const siteDesignPath='config/_default/hugo.json';

const text=max=>({kind:'text',max});
const choice=(...values)=>({kind:'choice',values});
const flag={kind:'flag'};
const color={kind:'color'};
const address={kind:'address'};
const count=(min,max)=>({kind:'count',min,max});
const links={kind:'links'};

// Top-level Hugo keys. Everything else is under params, as in the cState wiki.
const rootFields={title:text(200),locale:{kind:'locale'}};
const paramFields={
 description:text(1000),
 useLogo:flag,logo:address,favicon:address,
 skin:choice('modern','classic'),useLargeHeaderDesign:flag,headerTextColor:choice('white','black'),
 brand:color,ok:color,disrupted:color,down:color,notice:color,alwaysKeepBrandColor:flag,disableDarkMode:flag,
 customTabs:links,footerLinks:links,
 dateFormat:text(100),shortDateFormat:text(100),useRelativeTime:flag,skipSeconds:flag,enableLastMod:flag,
 enableUptimeHistogram:flag,hideComponentUptimePercent:flag,disableComplexCalculations:flag,
 incidentPostsPerPage:count(1,100),incidentHistoryFormat:choice('yearly','monthly'),disableIncidentHistory:flag,
 incidentMaxAgeYears:count(1,100),homepageHistoryMode:choice('combined','separate'),
 googleAnalytics:text(100),
};
export const siteDesignFields=[...Object.keys(rootFields),...Object.keys(paramFields)];

// A logo, a favicon or a link: an HTTP(S) address, or a path on the status page itself. Never a file upload.
function cleanAddress(value,name){
 requireValue(typeof value==='string'&&value.length<=2048&&!/[\s<>"']/.test(value),`${name} must be an address without spaces.`);
 if(value.startsWith('/')){requireValue(!value.startsWith('//')&&!value.split('/').includes('..'),`${name} must stay on the status page.`);return value;}
 let url;try{url=new URL(value);}catch{}
 requireValue(url&&['https:','http:'].includes(url.protocol)&&!url.username&&!url.password,`${name} must start with https:// or /.`);
 return url.href;
}

function clean(name,field,value){
 switch(field.kind){
  case 'text':requireValue(typeof value==='string'&&value.length<=field.max&&!/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(value),`${name} is text of up to ${field.max} characters.`);return value.trim();
  case 'choice':requireValue(field.values.includes(value),`${name} is one of: ${field.values.join(', ')}.`);return value;
  case 'flag':requireValue(typeof value==='boolean',`${name} is true or false.`);return value;
  case 'color':requireValue(typeof value==='string'&&/^#(?:[0-9a-f]{3}|[0-9a-f]{6})$/i.test(value),`${name} is a colour such as #F36B32.`);return value.toUpperCase();
  case 'count':requireValue(Number.isInteger(value)&&value>=field.min&&value<=field.max,`${name} is a whole number from ${field.min} to ${field.max}.`);return value;
  case 'locale':requireValue(typeof value==='string'&&/^[a-z]{2,3}(?:-[A-Za-z0-9]{2,8})*$/.test(value),`${name} is a language tag such as en or lt.`);return value;
  case 'address':return cleanAddress(value,name);
  case 'links':
   requireValue(Array.isArray(value)&&value.length<=20,`${name} holds up to 20 links.`);
   return value.map((entry,index)=>{
    requireValue(entry&&typeof entry==='object'&&typeof entry.name==='string'&&entry.name.trim()&&entry.name.length<=80,`${name} ${index+1} needs a name of up to 80 characters.`);
    return {name:entry.name.trim(),link:cleanAddress(entry.link,`${name} ${index+1}`)};
   });
 }
}

/** Checks a design. A key that is missing, null or empty text is left out, so config.yml decides it. */
export function normalizeSiteDesign(input){
 requireValue(input&&typeof input==='object'&&!Array.isArray(input),'Expected a design object.');
 const unknown=Object.keys(input).filter(key=>!siteDesignFields.includes(key));
 requireValue(!unknown.length,`Unknown design settings: ${unknown.join(', ')}.`);
 const design={};
 for(const [name,field] of Object.entries({...rootFields,...paramFields})){
  const value=input[name];
  if(value===undefined||value===null||(typeof value==='string'&&!value.trim()))continue;
  design[name]=clean(name,field,value);
 }
 return design;
}

/** The Hugo configuration file for a design. */
export function siteDesignConfig(design){
 const root={},params={};
 for(const [name,value] of Object.entries(design))(name in rootFields?root:params)[name]=value;
 return {...root,params};
}

export class SiteDesignService{
 constructor({store,deployer,dryRun=true}){Object.assign(this,{store,deployer,dryRun});}
 get(){
  const saved=this.store.data.siteDesign || {};
  return {design:saved.design || {},publishedAt:saved.publishedAt || null,filePath:siteDesignPath,dryRun:this.dryRun};
 }
 /** Replaces the whole design and publishes it to the status page. */
 async update(input){
  const design=normalizeSiteDesign(input);
  return this.store.exclusive(async()=>{
   if(!this.dryRun)await this.deployer.deploy(JSON.stringify(siteDesignConfig(design),null,2)+'\n',siteDesignPath);
   const previous=this.store.data.siteDesign;
   this.store.data.siteDesign={design,publishedAt:this.dryRun?(previous?.publishedAt || null):new Date().toISOString()};
   try{this.store.save();}catch(error){this.store.data.siteDesign=previous;throw error;}
   return this.get();
  });
 }
}
