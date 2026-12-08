import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import YAML from 'yaml';
import {recordSections} from '../api/records.js';
const iso=value=>{const time=Date.parse(value);if(!Number.isFinite(time))throw new Error('A record date is missing or invalid.');return new Date(time).toISOString();};
export function exportSite(directory){
 const records=[],warnings=[];
 for(const [recordType,section]of Object.entries(recordSections)){
  const root=path.resolve(directory,'content',section);if(!fs.existsSync(root))continue;
  const visit=folder=>{for(const entry of fs.readdirSync(folder,{withFileTypes:true})){
   const file=path.join(folder,entry.name);if(entry.isDirectory())visit(file);else if(entry.isFile()&&entry.name.endsWith('.md')&&!entry.name.startsWith('_index')){
    const raw=fs.readFileSync(file,'utf8'),match=raw.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n?([\s\S]*)$/);if(!match){warnings.push(`${path.relative(directory,file)}: unsupported frontmatter; skipped.`);continue;}
    const data=YAML.parse(match[1]),legacyID=String(data.id || ''),id=/^[a-z0-9][a-z0-9-]{0,79}$/.test(legacyID)?legacyID:'site-'+createHash('sha256').update(path.relative(root,file)).update(recordType).digest('hex').slice(0,32);
    const known=['id','title','date','affected','severity','pin','summary','recordType','recordKind','state','section','resolved','resolvedWhen','informational','automated','lastmod','scheduledStart','scheduledEnd'];const extra=Object.keys(data).filter(k=>!known.includes(k));if(extra.length)warnings.push(`${path.relative(directory,file)}: unsupported fields ${extra.join(', ')}.`);
    if(data.recordType&&data.recordType!==recordType){warnings.push(`${path.relative(directory,file)}: section/type mismatch; skipped.`);continue;}
    records.push({id,recordType,kind:data.recordKind || (recordType==='incident'&&data.informational?'announcement':recordType),title:data.title,date:iso(data.date),state:recordType==='incident'?(data.resolved===true?'completed':'active'):data.state || (['experiment','roadmap'].includes(recordType)?'active':'completed'),severity:data.severity || (recordType==='incident'?'notice':'none'),pin:data.pin===true,affected:data.affected || [],summary:data.summary || '',body:match[2].replace(/^\r?\n/,'').replace(/\r?\n$/,''),...(data.resolvedWhen?{resolvedAt:iso(data.resolvedWhen)}:{}),...(data.scheduledStart?{scheduledStart:iso(data.scheduledStart),scheduledEnd:iso(data.scheduledEnd)}:{})});
   }
  }};visit(root);
 }
 return {schemaVersion:1,kind:'cstate-export',records,warnings};
}
