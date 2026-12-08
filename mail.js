#!/usr/bin/env node
import fs from 'node:fs';
import {parseArgs} from 'node:util';
import dotenv from 'dotenv';
dotenv.config({quiet:true});
const {values}=parseArgs({options:{source:{type:'string'},file:{type:'string'}}});
if(!/^[a-z0-9-]{1,35}$/.test(values.source || ''))throw new Error('Use --source CONFIGURED_ID [--file message.eml]; otherwise reads stdin.');
const url=new URL(process.env.MONITORBOT_API_URL || 'http://127.0.0.1:8081/');
if(!['http:','https:'].includes(url.protocol)||url.username||url.password||url.search||url.hash||url.protocol==='http:'&&!['localhost','127.0.0.1','[::1]'].includes(url.hostname))throw new Error('Use HTTPS remotely or HTTP on loopback.');
if(!process.env.MONITORBOT_API_TOKEN)throw new Error('Set a private write-scoped MONITORBOT_API_TOKEN for the trusted local mail pipe.');
const chunks=[];let size=0;for await(const chunk of fs.createReadStream(values.file || '',values.file?{}:{fd:0,autoClose:false})){size+=chunk.length;if(size>2*1024*1024)throw new Error('Mail exceeds 2 MiB.');chunks.push(chunk);}
const response=await fetch(new URL('v1/mail/'+values.source,url.href.replace(/\/?$/,'/')),{method:'POST',redirect:'error',signal:AbortSignal.timeout(60000),headers:{Authorization:'Bearer '+process.env.MONITORBOT_API_TOKEN,'Content-Type':'message/rfc822'},body:Buffer.concat(chunks)});
console.log(JSON.stringify(await response.json(),null,2));if(!response.ok)process.exitCode=1;
