#!/usr/bin/env node
import fs from 'node:fs';
import {fileURLToPath} from 'node:url';
import { parseArgs } from 'node:util';
import { previewImport, providers, suggestServiceURL } from './imports/providers.js';
import { fetchProvider } from './imports/fetch.js';
import { MonitorBotClient } from './client.js';

export async function main(args=process.argv.slice(2)) {
  const {values,positionals}=parseArgs({args,allowPositionals:true,options:{file:{type:'string'},out:{type:'string'},
    apply:{type:'boolean'},organization:{type:'string'},'base-url':{type:'string'},help:{type:'boolean'}}});
  const source=positionals[0];
  if (!source || values.help) {
    console.log(`Import monitors from ${providers.map(p=>p.name).join(', ')}.\n\nnode import.js <provider> --file export.json [--out preview.json] [--apply]\nnode import.js <provider> [--organization sentry-org]\n\nLive imports read MONITORBOT_IMPORT_TOKEN. Apply uses MONITORBOT_API_URL/TOKEN.\nImported checks are paused until explicitly enabled.\nSuggest a service: ${suggestServiceURL}`);return;
  }
  const input=values.file ? JSON.parse(fs.readFileSync(values.file==='-'?0:values.file,'utf8'))
    : await fetchProvider(source,{token:process.env.MONITORBOT_IMPORT_TOKEN,organization:values.organization,baseURL:values['base-url']});
  const preview=previewImport(source,input);
  if (values.out) fs.writeFileSync(values.out,JSON.stringify(preview,null,2)+'\n',{flag:'wx',mode:0o600});
  console.log(JSON.stringify({source,count:preview.monitors.length,monitors:preview.monitors.map(({id,name,type})=>({id,name,type})),
    warnings:preview.warnings,skipped:preview.skipped,suggestServiceURL},null,2));
  if (values.apply) {
    if (!preview.monitors.length) throw new Error('No compatible monitors to import.');
    const client=new MonitorBotClient({url:process.env.MONITORBOT_API_URL,token:process.env.MONITORBOT_API_TOKEN});
    console.log(JSON.stringify(await client.request('monitors',{method:'POST',body:{monitors:preview.monitors}}),null,2));
  }
}
if (process.argv[1] && fileURLToPath(import.meta.url)===fs.realpathSync(process.argv[1])) {
  main().catch(error=>{console.error(error.message);process.exitCode=1;});
}
