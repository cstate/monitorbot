import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { fileURLToPath } from 'node:url';
import { once } from 'node:events';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import {StateStore} from '../api/store.js';
import {TeamAccess} from '../api/team.js';
import { smtpCapture } from './smtp-capture.js';

export async function demo() {
  const root = fileURLToPath(new URL('../', import.meta.url));
  const theme = path.resolve(process.env.MONITORBOT_THEME_ROOT || path.join(root, '../cstate-pages'));
  if (!fs.existsSync(path.join(theme, 'exampleSite/config.yml'))) throw new Error('Keep the cstate theme checkout beside monitorbot, or set MONITORBOT_THEME_ROOT.');
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'cstate-demo-')), site = path.join(directory, 'site');
  fs.cpSync(path.join(theme, 'exampleSite'), site, { recursive: true });
  const port = Number(process.env.MONITORBOT_DEMO_PORT || 8135), sitePort = port + 1, fixturePort = port + 2;
  const siteURL = `http://localhost:${sitePort}/`, token = randomBytes(32).toString('hex');
  const smtp = await smtpCapture(); let healthy = true;
  const fixture = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://localhost');
    if (url.pathname === '/mail') {
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' }); return res.end(smtp.messages.join('\n\n--- captured message ---\n\n') || 'No messages captured.');
    }
    if (url.pathname === '/target' && req.method === 'POST') healthy = url.searchParams.get('healthy') !== 'false';
    res.writeHead(healthy ? 200 : 503, { 'Content-Type': 'application/json' }); res.end(JSON.stringify({ healthy }));
  });
  const children = []; let timer, stopping = false;
  const stop = async () => {
    if (stopping) return; stopping = true;
    for (const child of children) child.kill('SIGTERM');
    fixture.closeAllConnections(); await new Promise(resolve => fixture.close(resolve)); await smtp.close();
    timer = setTimeout(() => { for (const child of children) if (child.exitCode === null) child.kill('SIGKILL'); }, 5000); timer.unref();
    console.log(`Demo stopped. Temporary evidence remains at ${directory}`);
  };
  process.once('SIGINT', stop); process.once('SIGTERM', stop);
  try {
    fixture.listen(fixturePort, '127.0.0.1'); await once(fixture, 'listening');
    const configuration = path.join(directory, 'monitorbot.json');
    fs.writeFileSync(configuration, JSON.stringify({ runningMethod: 'server', checkInterval: 30000,
      monitors: [{ id: 'demo-api', type: 'http', name: 'Public API', url: `http://127.0.0.1:${fixturePort}/health`, enabled: false, interval: 30000 }] }, null, 2), { mode: 0o600 });
    const demoConfig = path.join(directory, 'demo.yml');
    fs.writeFileSync(demoConfig, `params:\n  upstreamComponents: true\n  publicMetrics: true\n  subscriptions:\n    backend: http://localhost:${port}\n`);
    fs.mkdirSync(path.join(site, 'data'), { recursive: true });
    const stamp = Date.now();
    fs.writeFileSync(path.join(site, 'data/metrics.json'), JSON.stringify({ schemaVersion: 1, series: [{ id: 'demo-latency', title: 'Local demo latency', unit: 'ms', public: true, source: 'demo fixture', intervalSeconds: 60,
      points: [25, 32, null, 28, 30].map((value, index) => ({ at: new Date(stamp - (4 - index) * 60000).toISOString(), value })) }] }, null, 2));
    const signIn=process.env.MONITORBOT_DEMO_SIGNIN==='true',remote=process.env.MONITORBOT_DEMO_WORKERS==='true';
    const demoWorkers=remote?['local-a','local-b'].map(id=>({id,location:'Local demo '+id,token:randomBytes(32).toString('hex')})):[];
    if(remote){const doc=JSON.parse(fs.readFileSync(configuration));doc.monitors[0].workers=demoWorkers.map(w=>w.id);fs.writeFileSync(configuration,JSON.stringify(doc,null,2));}
    const demoPassword='Local-demo-only-2026!';
    if(signIn){const team=new TeamAccess({store:new StateStore(path.join(directory,'private'))});for(const role of ['owner','editor','responder','viewer'])await team.user({username:role,name:'Demo '+role,role,password:demoPassword},{bootstrap:true});}
    fs.writeFileSync(path.join(site,'data/upstreams.json'),JSON.stringify({schemaVersion:1,components:[{id:'demo-provider',name:'Provider API',source:'Local fixture',url:'https://provider.example.invalid/',status:'down',observedAt:new Date().toISOString(),maxAgeSeconds:3600,public:true}]}));
    fs.writeFileSync(path.join(site,'content/issues/demo-maintenance.md'),'---\n'+JSON.stringify({id:'demo-maintenance',title:'Local maintenance fixture',date:new Date().toISOString(),section:'issue',recordKind:'maintenance',informational:true,resolved:true,severity:'notice',affected:['Website'],scheduledStart:new Date(Date.now()-60000).toISOString(),scheduledEnd:new Date(Date.now()+3600000).toISOString()})+'\n---\n\nLocal demonstration only.\n');
    const metadata = { ...(remote?{workers:demoWorkers}:{}),...(signIn?{signIn:{users:['owner','editor','responder','viewer'],password:demoPassword}}:{}),directory, dashboard: `http://localhost:${port}/dashboard`, site: siteURL, mail: `http://localhost:${fixturePort}/mail`, token, target: `http://127.0.0.1:${fixturePort}/target` };
    fs.writeFileSync(path.join(directory, 'demo.json'), JSON.stringify(metadata, null, 2), { mode: 0o600 });
    const backend = spawn(process.execPath, [path.join(root, 'index.js')], { cwd: directory, stdio: 'inherit', env: { ...process.env,
      MONITORBOT_CONFIG: configuration, MONITORBOT_STATE_DIR: path.join(directory, 'private'), MONITORBOT_API_ENABLED: 'true', MONITORBOT_DASHBOARD: 'true',
      MONITORBOT_API_HOST: '127.0.0.1', MONITORBOT_API_PORT: String(port), MONITORBOT_API_TOKENS: JSON.stringify([{ token, scopes: ['read','write','control'] }]),
      MONITORBOT_WORKERS:JSON.stringify(demoWorkers),MONITORBOT_LOCAL_SIGNIN:String(signIn),MONITORBOT_SESSION_SECURE:'false',MONITORBOT_IDENTITY_PROXY_ENABLED:'false',MONITORBOT_INBOUND_HOOKS: '[]', MONITORBOT_OUTBOUND_HOOKS: '[]', MONITORBOT_ALERT_SOURCES: '[]', RUNNING_METHOD: 'server', TESTMODE: 'false',
      DEPLOYMENT_METHOD: 'local', LOCAL_CSTATE_PATH: site, MONITORBOT_SUBSCRIPTIONS_ENABLED: 'true', MONITORBOT_SMTP_URL: smtp.url,
      MONITORBOT_EMAIL_FROM: 'demo@localhost.test', MONITORBOT_PUBLIC_SITE_URL: siteURL, MONITORBOT_PUBLIC_ORIGINS: JSON.stringify([new URL(siteURL).origin]),
      MONITORBOT_VAPID_PUBLIC_KEY: '', MONITORBOT_VAPID_PRIVATE_KEY: '', MONITORBOT_METRIC_SOURCES:'[]', MONITORBOT_METRIC_POLL_SECONDS:'0', MONITORBOT_METRIC_AUTO_PUBLISH:'false', MONITORBOT_UPSTREAM_SOURCES:'[]',MONITORBOT_UPSTREAM_POLL_SECONDS:'0',MONITORBOT_UPSTREAM_AUTO_PUBLISH:'false',MONITORBOT_SLACK_ENABLED:'false', MONITORBOT_MAIL_SOURCES:'[]' } }); children.push(backend);
    const hugo = spawn('hugo', ['server', '--source', site, '--config', `${path.join(site, 'config.yml')},${demoConfig}`, '--themesDir', path.dirname(theme), '--theme', path.basename(theme),
      '--bind', '127.0.0.1', '--port', String(sitePort), '--baseURL', siteURL, '--appendPort=false', '--disableFastRender'], { stdio: 'inherit' }); children.push(hugo);
    for (const child of children) { child.once('error', error => { console.error(error.message); process.exitCode = 1; stop(); }); child.once('exit', code => { if (!stopping) { process.exitCode = code || 1; stop(); } }); }
    console.log(JSON.stringify(metadata, null, 2));
    console.log('Local demo only. All writes stay in its temporary site; SMTP captures mail without relaying. The example monitor starts paused.');
  } catch (error) { await stop(); throw error; }
}
