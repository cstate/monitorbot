// A local dry-run measurement; no configured resources or publishers are contacted.
import http from 'node:http';
import {once} from 'node:events';
import httpMonitor from '../monitors/httpMonitor.js';
const count=Number(process.argv[2] || 20),delay=Number(process.argv[3] || 25);
if(!Number.isInteger(count)||count<1||count>1000||!Number.isFinite(delay)||delay<0||delay>5000)throw new Error('Use count 1–1000 and delay 0–5000 ms.');
const server=http.createServer((req,res)=>setTimeout(()=>res.end('ready'),delay)).listen(0,'127.0.0.1');await once(server,'listening');
const start=performance.now(),cpu=process.cpuUsage();
const log=console.log;console.log=()=>{};
try{
 for(let i=0;i<count;i++)await httpMonitor({id:'benchmark',name:'Loopback',url:`http://127.0.0.1:${server.address().port}/`},{dryRun:true});
 const used=process.cpuUsage(cpu),wall=performance.now()-start;
 log(JSON.stringify({node:process.version,platform:process.platform,arch:process.arch,count,simulatedNetworkDelayMs:delay,
  wallMs:Math.round(wall),cpuMs:Math.round((used.user+used.system)/1000),expectedWaitMs:count*delay,rssMiB:Math.round(process.memoryUsage().rss/1048576)},null,2));
}finally{console.log=log;server.close();}
