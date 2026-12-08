import {simpleParser} from 'mailparser';
import {createHash} from 'node:crypto';
import {requireValue} from '../api/errors.js';
import {normalizeRecord,recordMarkdown,contentPath} from '../api/records.js';
const hash=value=>createHash('sha256').update(value).digest('hex');
export class MailIntake{
 constructor({records,sources=[],oncall}){Object.assign(this,{records,sources,oncall});for(const source of sources)requireValue(/^[a-z0-9-]{1,35}$/.test(source.id)&&typeof source.component==='string'&&source.component.trim(),'Mail sources need a fixed id and public component.');}
 async receive(id,raw){
  const source=this.sources.find(s=>s.id===id);requireValue(source,'Mail source not found.',404);requireValue(raw.length<=2*1024*1024,'Mail exceeds 2 MiB.',413);
  const parsed=await simpleParser(raw,{skipHtmlToText:true,skipTextToHtml:true,skipImageLinks:true,maxHtmlLengthToParse:1024});
  requireValue(parsed.messageId&&parsed.messageId.length<=500,'Mail requires a Message-ID.');
  const references=[...(Array.isArray(parsed.references)?parsed.references:parsed.references?[parsed.references]:[]),...(parsed.inReplyTo?[parsed.inReplyTo]:[])];
  const previous=this.records.list().find(r=>r.privateSource?.binding===`mail:${id}`&&references.some(ref=>r.privateSource.messageIds?.includes(ref)));
  const action=String(parsed.headers.get('x-cstate-action') || 'update').toLowerCase();requireValue(['update','resolve'].includes(action),'Mail action must be update or resolve.');
  requireValue(action!=='resolve'||source.allowResolve===true&&previous,'Resolving by mail requires a permitted source and known incident thread.');
  const text=String(parsed.text || '').trim();requireValue(text&&text.length<=90000,'Mail needs a plain-text body (up to 90000 characters). Attachments/HTML are not published.');
  const date=parsed.date&&Number.isFinite(parsed.date.getTime())?parsed.date.toISOString():new Date().toISOString();
  const recordId=previous?.id || `mail-${id}-${hash(parsed.messageId).slice(0,32)}`;
  const input={...(!previous?{id:recordId,recordType:'incident',date,affected:[source.component],severity:source.severity || 'notice'}:{}),title:previous?.title || String(parsed.subject || 'Incident from mail').slice(0,300),state:action==='resolve'?'completed':previous?.state || 'active',body:previous?`${previous.body}\n\n---\n\n${text}`:text};
  if(source.publish!==true){const record=normalizeRecord(input,previous);return {preview:true,record,markdown:recordMarkdown(record),filePath:contentPath(record)};}
  const messageIds=[...new Set([...(previous?.privateSource?.messageIds || []),parsed.messageId])];requireValue(messageIds.length<=1000,'Mail thread message limit reached.');
  const result=await this.records.write(input,{id:previous?.id,expectedRevision:previous?.revision,requestKey:`mail:${id}:${hash(parsed.messageId)}`,fingerprint:hash(raw),privateSource:{binding:`mail:${id}`,messageIds}});
  if(!result.dryRun)await this.oncall?.result({id:result.record.id,site:{name:source.component}},{ok:result.record.state!=='active',publications:[result.record]});return result;
 }
}
