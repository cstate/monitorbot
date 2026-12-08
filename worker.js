import {parseArgs} from 'node:util';import dotenv from 'dotenv';import {workOnce} from './workers/client.js';
dotenv.config({quiet:true});const {values}=parseArgs({options:{once:{type:'boolean'}}});
const config={baseURL:process.env.MONITORBOT_COORDINATOR_URL,token:process.env.MONITORBOT_WORKER_TOKEN,id:process.env.MONITORBOT_WORKER_ID};
if(!config.baseURL||!config.token||!config.id)throw new Error('Set MONITORBOT_COORDINATOR_URL, MONITORBOT_WORKER_ID and MONITORBOT_WORKER_TOKEN in the worker environment.');
let stopping=false;for(const signal of ['SIGINT','SIGTERM'])process.once(signal,()=>stopping=true);
do{let delay=1000;try{const result=await workOnce(config);delay=result.pollAfterMs || delay;console.log(JSON.stringify(result));}catch(error){console.error(error.message);if(values.once)process.exitCode=1;}if(!values.once&&!stopping)await new Promise(r=>setTimeout(r,delay));}while(!values.once&&!stopping);
