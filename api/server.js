import http from 'node:http';
import fs from 'node:fs';
const apiSchema = JSON.parse(fs.readFileSync(new URL('./openapi.json', import.meta.url), 'utf8'));
import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { ApiError, requireValue } from './errors.js';
import { fingerprint, normalizeRecord, recordMarkdown, contentPath, recordSections } from './records.js';
import { sign } from './events.js';
import {validateSchedule,shifts} from '../response/schedule.js';
import {TeamAccess} from './team.js';
import {Asks} from './asks.js';
import {Alerts} from './alerts.js';
import {Skills} from './skills.js';
import path from 'node:path';
import {roles,allowed,authorize} from './access.js';
import {personFrom,asPerson} from './person.js';
import {MigrationService} from '../migrations/service.js';
import {MailIntake} from '../integrations/mail.js';
import { AlertReceiver } from '../integrations/alerts.js';
import { providers, previewImport, suggestServiceURL } from '../imports/providers.js';
import { routeMachine, routeSecurity } from '../security/routes.js';
import { signatureV2Matches } from '../security/github.js';
import { PlanLimits } from './limits.js';
import { clientAddress, clientGroup, trustedProxies } from './clients.js';

function equal(a, b) {
  return timingSafeEqual(createHash('sha256').update(String(a)).digest(), createHash('sha256').update(String(b)).digest());
}
function send(res, status, value, headers = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff', ...headers }); res.end(JSON.stringify(value));
}
function parseJson(raw) {
  let parsed;
  try { parsed = JSON.parse(raw); } catch { throw new ApiError(400, 'Invalid JSON.'); }
  requireValue(parsed && typeof parsed === 'object' && !Array.isArray(parsed), 'Expected a JSON object.');
  return parsed;
}
// Bodies read before routing, to check the signature of cState Cloud.
const early = new WeakMap();
async function rawBody(req, max) {
  if (early.has(req)) { requireValue(early.get(req).length <= max, 'Request too large.', 413); return early.get(req); }
  const chunks = []; let size = 0;
  for await (const chunk of req) { size += chunk.length; requireValue(size <= max, 'Request too large.', 413); chunks.push(chunk); }
  return Buffer.concat(chunks);
}
async function body(req, max, parse = true, contentType = /^application\/json(?:;|$)/i) {
  requireValue(contentType.test(req.headers['content-type'] || ''), 'Unsupported content type.', 415);
  requireValue(!req.headers['content-encoding'], 'Content encoding is not supported.', 415);
  requireValue(!req.headers['content-length'] || Number(req.headers['content-length']) <= max, 'Request too large.', 413);
  const raw = await rawBody(req, max);
  return { raw, parsed: parse ? parseJson(raw) : null };
}
// The path and the query as MonitorBot routes them. Version 2 of the Cloud signature covers them.
const routed = req => req.url.startsWith('/') ? req.url : (url => url.pathname + url.search)(new URL(req.url, 'http://localhost'));
const cloudSigned = (secret, req, raw) => signatureV2Matches(secret, req.headers, req.method, routed(req), raw);
export function createApiServer({ config, records, runtime, store, oncall, components, siteDesign, subscribers, publicMetrics, coordination, maintenance, slack, upstreams, vendors, team, workers, asks, skills, security, devices, connectors, limits, alerts }) {
  requireValue(Array.isArray(config.tokens || []),'API tokens must be an array.');
  const tokens = (config.tokens || []).map((t,i)=>({...t,id:t.id || `token-${i+1}`,scopes:t.role?roles[t.role]:t.scopes}));
  requireValue((tokens.length || config.team?.enabled || config.team?.proxy?.enabled) && tokens.every(t => typeof t.token === 'string' && t.token.length >= 32 &&
    Array.isArray(t.scopes) && t.scopes.every(s => ['read', 'write', 'monitors', 'control','respond','admin','agent','security','ci'].includes(s))), 'API tokens require at least 32 characters and explicit read/write/control scopes.');
  team ||= new TeamAccess({store,config:config.team});
  asks ||= new Asks({store});
  alerts ||= new Alerts({store});
  // Plan limits sent by cState Cloud. With none stored, the workspace has no limits.
  limits ||= new PlanLimits({directory:store.directory});
  if(security&&!security.plan)security.plan=limits;
  const monitorRoom=(count)=>{const cap=limits.cap('monitors');requireValue(cap===null||runtime.monitors.length+count<=cap,`Your plan includes ${cap} monitors. Archive one, or change the plan in cState Cloud.`,409,'limit_monitors');};
  const cloudSecret=()=>typeof config.cloudWebhookSecret==='string'&&config.cloudWebhookSecret.length>=32?config.cloudWebhookSecret:'';
  skills ||= new Skills({...config.skills,directory:config.skills?.directory || path.join(store.directory,'skills')});
  const hooks = config.hooks || [];
  requireValue(Array.isArray(hooks) && new Set(hooks.map(h => h.id)).size === hooks.length, 'Hooks need unique ids.');
  for (const hook of hooks) {
    requireValue(/^[a-z0-9-]+$/.test(hook.id) && typeof hook.secret === 'string' && hook.secret.length >= 32, 'Hooks need an id and a secret of at least 32 characters.');
    requireValue(['generic', 'github', 'gitlab'].includes(hook.kind), 'Unknown hook kind.');
    if (hook.kind !== 'generic') requireValue(hook.repository && hook.ref && Array.isArray(hook.monitors), 'Git hooks need repository, ref, and fixed monitor ids.');
  }
  const alertReceiver=new AlertReceiver({records,oncall,bindings:config.integrations || []});
  const mailIntake=new MailIntake({records,oncall,sources:config.mailSources || []});
  const migrations=new MigrationService({store,records,runtime,subscribers});
  const clients = new Map(), trustedProxy = trustedProxies(config.trustedProxies);
  const rate = config.rateLimit || 120;
  const server = http.createServer({ maxHeaderSize: 16384 }, async (req, res) => {
    try {
      const pathname = new URL(req.url, 'http://localhost').pathname;
      let actor;res.once('finish',()=>{if(actor&&['POST','PATCH','DELETE','PUT'].includes(req.method))team.audit({principal:actor.id,...(actor.viaCloud?{name:actor.name}:{}),action:req.method+' '+pathname,status:res.statusCode}).catch(()=>console.error('Private audit checkpoint failed.'));});
      const ip = clientAddress(req, trustedProxy);
      const workerClient=pathname.startsWith('/v1/workers/')&&workers?.authenticate(req.headers.authorization);
      // A runner or a server that sends reports has its own token and its own rate limit.
      const machine=security&&/^\/v1\/security\/(?:runner(?:\/|$)|servers\/report$)/.test(pathname),machineClient=machine&&(security.runners.authenticate(req.headers.authorization)||security.servers.authenticate(req.headers.authorization));
      // Who calls comes first, so requests without a valid token can never use up the limit of a person, a token or a job.
      const authorization = req.headers.authorization || '';
      const holder = authorization?tokens.find(t => equal(authorization, `Bearer ${t.token}`)):await team.principal(req) || team.proxy(req);
      // A person pass counts only on a request that cState Cloud signed with version 2, so it cannot go with another request.
      let person=null;
      if(authorization&&holder&&typeof req.headers['x-cstate-person']==='string'&&cloudSecret()){
        early.set(req,await rawBody(req,Math.max(config.maxImportBytes || 10*1024*1024,config.maxSkillBytes || 3*1024*1024,config.maxBodyBytes || 131072)));
        if(cloudSigned(cloudSecret(),req,early.get(req)))person=personFrom(req,cloudSecret());
      }
      const principal = authorization&&holder?asPerson(holder,person,oncall?.data?.members):holder;
      const heartbeat = pathname.match(/^\/v1\/heartbeats\/([a-z0-9-]+)\/([^/]+)(?:\/(start|success|fail))?$/), beat = heartbeat && runtime.monitors.find(m => m.id === heartbeat[1] && m.type === 'heartbeat');
      const signed = pathname.match(/^\/v1\/(?:hooks\/[a-z0-9-]+|slack\/commands|auth\/login)$/);
      const known=machineClient?'machine:'+machineClient.id:workerClient?'worker:'+workerClient.id+':'+ip:principal?'principal:'+principal.id:beat&&equal(beat.site.secret,heartbeat[2])?'heartbeat:'+beat.id:null;
      const clientKey=known || (signed?signed[0]+' ':'')+clientGroup(ip);
      const now = Date.now();
      for (const [key, value] of clients) if (value.until <= now) clients.delete(key);
      requireValue(known || clients.has(clientKey) || clients.size < 10000, 'Too many clients.', 429);
      const client = clients.get(clientKey) || { count: 0, until: now + 60000 }; clients.set(clientKey, client);
      requireValue(++client.count <= rate, 'Rate limit exceeded.', 429);
      const origin=req.headers.origin;
      let originURL;try{if(origin)originURL=new URL(origin);}catch{}
      const publicSubscription = /^\/v1\/(?:public\/capabilities|subscriptions(?:\/manage|\/push)?)$/.test(pathname);
      const sameOrigin=originURL && (config.dashboard || publicSubscription) && ['http:','https:'].includes(originURL.protocol) && originURL.host===req.headers.host;
      const allowedPublicOrigin = publicSubscription && origin && (config.subscriptions?.publicOrigins || []).includes(origin);
      if (allowedPublicOrigin) { res.setHeader('Access-Control-Allow-Origin', origin); res.setHeader('Vary', 'Origin'); }
      requireValue(!origin || sameOrigin || allowedPublicOrigin, 'Browser-origin requests are not enabled.', 403);
      if (req.method === 'OPTIONS' && publicSubscription && (sameOrigin || allowedPublicOrigin)) {
        res.writeHead(204, { 'Access-Control-Allow-Methods': 'GET, POST, OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type', 'Access-Control-Max-Age': '600' }); return res.end();
      }
      // A stopped workspace (set by cState Cloud) answers reads only. Sign-in, sign-out, the limits update and the GitHub relay still work.
      // Reports about work that is already under way count too: the beat of a job, and the result or the undo of a runner.
      const report = known?.startsWith('heartbeat:') || machineClient && /^\/v1\/security\/runner\/(?:undone|jobs\/[^/]+)$/.test(pathname);
      if (limits.state() === 'stopped' && !report && !['GET', 'HEAD', 'OPTIONS'].includes(req.method) && !['/api/limits', '/v1/auth/login', '/v1/auth/logout', '/v1/security/github/events'].includes(pathname))
        requireValue(false, 'This workspace is stopped. Renew the plan in cState Cloud to use it again.', 403, 'limit_stopped');
      if (req.method === 'GET' && pathname === '/v1/public/capabilities') return send(res, 200, { subscriptions: subscribers?.capabilities() || { enabled: false } });
      if (publicSubscription) {
        requireValue(subscribers, 'Subscriptions are not enabled.', 404); requireValue(req.method === 'POST', 'Method not allowed.', 405);
        const { parsed } = await body(req, config.maxBodyBytes || 131072);
        return send(res, 200, await subscribers[pathname.endsWith('/manage') ? 'manage' : pathname.endsWith('/push') ? 'push' : 'signup'](parsed));
      }
      if(config.dashboard&&req.method==='GET'&&pathname==='/dashboard'){res.writeHead(302,{Location:'/dashboard/','Cache-Control':'no-store'});res.end();return;}
      const dashboardAssets={'/dashboard':['index.html','text/html; charset=utf-8'],
        '/dashboard/':['index.html','text/html; charset=utf-8'],'/dashboard/app.mjs':['app.mjs','text/javascript; charset=utf-8'],
        '/dashboard/operations.mjs':['operations.mjs','text/javascript; charset=utf-8'],
        '/dashboard/form-tools.mjs':['form-tools.mjs','text/javascript; charset=utf-8'],
        '/dashboard/monitor-form.mjs':['monitor-form.mjs','text/javascript; charset=utf-8'],
        '/dashboard/response-view.mjs':['response-view.mjs','text/javascript; charset=utf-8'],
        '/dashboard/team-view.mjs':['team-view.mjs','text/javascript; charset=utf-8'],
        '/dashboard/inbox-view.mjs':['inbox-view.mjs','text/javascript; charset=utf-8'],
        '/dashboard/channels-view.mjs':['channels-view.mjs','text/javascript; charset=utf-8'],
        '/dashboard/skills-view.mjs':['skills-view.mjs','text/javascript; charset=utf-8'],
        '/dashboard/oncall-manage.mjs':['oncall-manage.mjs','text/javascript; charset=utf-8'],
        '/dashboard/ui.mjs':['ui.mjs','text/javascript; charset=utf-8'],
        '/dashboard/security-view.mjs':['security-view.mjs','text/javascript; charset=utf-8'],
        '/dashboard/security-responses.mjs':['security-responses.mjs','text/javascript; charset=utf-8'],
        '/dashboard/security-updates.mjs':['security-updates.mjs','text/javascript; charset=utf-8'],
        '/dashboard/security-servers.mjs':['security-servers.mjs','text/javascript; charset=utf-8'],
        '/dashboard/security-surface.mjs':['security-surface.mjs','text/javascript; charset=utf-8'],
        '/dashboard/security-tests.mjs':['security-tests.mjs','text/javascript; charset=utf-8'],
        '/dashboard/security-threats.mjs':['security-threats.mjs','text/javascript; charset=utf-8'],
        '/dashboard/security-setup.mjs':['security-setup.mjs','text/javascript; charset=utf-8'],
        '/dashboard/sw.js':['sw.js','text/javascript; charset=utf-8'],
        '/dashboard/manifest.webmanifest':['manifest.webmanifest','application/manifest+json'],
        '/dashboard/icon.svg':['icon.svg','image/svg+xml'],
        '/dashboard/style.css':['style.css','text/css; charset=utf-8']};
      if(['GET','HEAD'].includes(req.method) && config.dashboard && Object.hasOwn(dashboardAssets,pathname)){
        const [file,type]=dashboardAssets[pathname];res.writeHead(200,{'Content-Type':type,'Cache-Control':'no-store'});
        res.end(fs.readFileSync(new URL('../dashboard/'+file,import.meta.url)));return;
      }
      if (heartbeat && ['GET','HEAD','POST'].includes(req.method)) {
        requireValue(beat, 'Heartbeat not found.', 404);
        return send(res, 200, await runtime.heartbeats.signal(beat.site, heartbeat[2], heartbeat[3]));
      }
      // A decoy (security/guide.js) answers like any wrong address, so nobody learns that it is one.
      const decoy = pathname.match(/^\/d\/([A-Za-z0-9_-]{24})$/);
      if (decoy) { security?.guide.opened(decoy[1], { ip: req.socket.remoteAddress, forwarded: req.headers['x-forwarded-for'], agent: req.headers['user-agent'] }); return send(res, 404, { error: 'Not found' }); }
      const hook = hooks.find(h => pathname === `/v1/hooks/${h.id}`);
      if (hook && req.method === 'POST') {
        // Authentication precedes JSON parsing. HMAC uses the exact transmitted bytes.
        if (hook.kind === 'gitlab') requireValue(equal(req.headers['x-gitlab-token'] || '', hook.secret), 'Invalid webhook authentication.', 401);
        else requireValue(typeof req.headers[hook.kind === 'github' ? 'x-hub-signature-256' : 'x-cstate-signature'] === 'string', 'Missing webhook signature.', 401);
        const { raw } = await body(req, config.maxBodyBytes || 131072, false);
        let parsed, delivery;
        if (hook.kind === 'generic') {
          const stamp = req.headers['x-cstate-timestamp']; delivery = req.headers['x-cstate-delivery'];
          requireValue(typeof stamp === 'string' && /^\d{10}$/.test(stamp) && Math.abs(now / 1000 - Number(stamp)) < 300 &&
            typeof delivery === 'string' && /^[\w-]{1,100}$/.test(delivery), 'Missing or expired webhook timestamp/delivery.', 401);
          requireValue(equal(req.headers['x-cstate-signature'], sign(hook.secret, stamp, delivery, raw)), 'Invalid webhook signature.', 401);
        } else {
          if (hook.kind === 'github') requireValue(equal(req.headers['x-hub-signature-256'], 'sha256=' + createHmac('sha256', hook.secret).update(raw).digest('hex')), 'Invalid webhook signature.', 401);
          delivery = createHash('sha256').update(raw).digest('hex');
          parsed = parseJson(raw);
          requireValue(hook.kind === 'github' ? req.headers['x-github-event'] === 'push' : req.headers['x-gitlab-event'] === 'Push Hook', 'Only push events are accepted.');
          requireValue((parsed.repository?.full_name || parsed.project?.path_with_namespace) === hook.repository && parsed.ref === hook.ref, 'Repository/ref is not allowed.', 403);
        }
        parsed ||= parseJson(raw);
        const key = `hook:${hook.id}:${delivery}`;
        const digest = fingerprint(req.method, pathname, raw);
        const previous = store.data.deliveries[key];
        if (previous && previous.expires >= now) {
          requireValue(previous.fingerprint === digest, 'Delivery was reused with different content.', 409);
          if (!previous.progress || previous.progress.finished) return send(res, 200, { ...previous.result, replayed: true });
        }
        let result;
        if (hook.kind === 'generic') {
          requireValue((hook.actions || []).includes(parsed.action), 'Webhook action is not allowed.', 403);
          if (parsed.action === 'record.create') {
            requireValue((hook.recordTypes || []).includes(parsed.record?.recordType), 'Webhook record type is not allowed.', 403);
            if (hook.affected) requireValue((parsed.record?.affected || []).every(name => hook.affected.includes(name)), 'Webhook system is not allowed.', 403);
            result = await records.write(parsed.record, { requestKey: key, fingerprint: digest });
          } else {
            requireValue(parsed.action === 'monitor.run' && (hook.monitors || []).includes(parsed.monitor), 'Webhook monitor is not allowed.', 403);
            result = await runHook(key, digest, [parsed.monitor]);
          }
        } else result = await runHook(key, digest, hook.monitors);
        return send(res, 200, result);
      }
      if(req.method==='POST'&&pathname==='/v1/slack/commands'){
        requireValue(slack,'Slack is not enabled.',404);const {raw}=await body(req,config.maxBodyBytes || 131072,false,/^application\/x-www-form-urlencoded(?:;|$)/i);return send(res,200,await slack.receive(raw,req.headers));
      }
      if(pathname==='/v1/auth/capabilities'&&req.method==='GET')return send(res,200,{localSignIn:!!team.config.enabled,identityProxy:!!team.config.proxy?.enabled,asks:true,alerts:true,skills:skills.enabled,security:!!security});
      if(pathname==='/v1/auth/login'&&req.method==='POST'){
        const {parsed}=await body(req,8192);const result=await team.login(parsed,{client:ip});actor=result.user;return send(res,200,{user:result.user},{'Set-Cookie':result.cookie});
      }
      if(['/v1/workers/pull','/v1/workers/results'].includes(pathname)){requireValue(workers,'Workers are disabled.',404);const worker=workers.authenticate(req.headers.authorization);requireValue(worker,'Worker authentication required.',401);if(pathname.endsWith('/pull')&&req.method==='GET')return send(res,200,await workers.pull(worker));if(pathname.endsWith('/results')&&req.method==='POST'){const {parsed}=await body(req,32768);return send(res,200,await workers.receive(worker,parsed));}throw new ApiError(405,'Method not allowed.');}
      if(machine){
        requireValue(machineClient,'This route needs the token of a runner or a server.',401);
        const url=new URL(req.url,'http://localhost'),held=new AbortController(),left=()=>held.abort();res.once('close',left);req.socket.setTimeout(75000);
        const read=async(kind,max)=>{const {raw,parsed}=await body(req,max,kind==='json',kind==='json'?undefined:/^text\/plain(?:;|$)/i);return kind==='json'?parsed:raw.toString('utf8');};
        try{
          const result=await routeMachine(security,{method:req.method,segments:pathname.split('/').slice(3).filter(Boolean).map(part=>decodeURIComponent(part)),query:url.searchParams,read,authorization:req.headers.authorization,signal:held.signal});
          if(!held.signal.aborted)send(res,result.status,result.body);return;
        }finally{res.off('close',left);if(!req.socket.destroyed)req.socket.setTimeout(server.timeout);}
      }
      actor=principal;
      requireValue(principal, 'Bearer authentication required.', 401);
      // Plan limits. Cloud sends them signed with version 2 (security/github.js). Every signed-in token can read them.
      if (pathname === '/api/limits') {
        requireValue(req.method === 'PUT', 'Method not allowed.', 405);
        authorize(principal, 'admin');
        requireValue(cloudSecret(), 'Plan limits need MONITORBOT_CLOUD_WEBHOOK_SECRET with 32 or more characters.', 404);
        const { raw } = await body(req, 8192, false);
        requireValue(cloudSigned(cloudSecret(), req, raw), 'Invalid or expired limits signature (X-CState-Signature-V2).', 401);
        return send(res, 200, { limits: limits.put(parseJson(raw)) });
      }
      if (req.method === 'GET' && pathname === '/v1/limits') return send(res, 200, { limits: limits.get(), usage: { monitors: runtime.monitors.length, security_repos: security ? security.repoCount() : 0 } });
      // Security routes check their own scopes: reading needs "security", changes also need "admin".
      const scope = /^\/v1\/security(?:\/|$)/.test(pathname)?null:pathname==='/v1/auth/logout'?'read':/^\/v1\/skills(?:\/[^/]+)?$/.test(pathname)?(req.method==='GET'?null:'control'):/^\/v1\/(?:asks|pages|devices|alerts)(?:\/|$)/.test(pathname)?(/\/(?:answer|acknowledge)$/.test(pathname)?'respond':'agent'):pathname==='/v1/status'&&req.method==='GET'&&!allowed(principal,'read')?'agent':/^\/v1\/(?:responses|oncall\/(?:pages|covers))(?:\/|$)/.test(pathname)&&req.method!=='GET'?'respond':/^\/v1\/(?:monitors|imports)(?:\/|$)/.test(pathname) && pathname!=='/v1/monitors/export' && (req.method!=='GET' || /^\/v1\/monitors\/[a-z0-9-]+(?:\/heartbeat)?$/.test(pathname)) ? 'monitors' : /^\/v1\/(?:subscribers|migrations|upstreams|vendors)(?:\/|$)/.test(pathname) || /^\/v1\/connectors\//.test(pathname) || pathname==='/v1/connectors'&&req.method!=='GET' || /^\/v1\/monitors\/(?:export|[a-z0-9-]+)$/.test(pathname) || pathname.endsWith('/heartbeat') ? 'control' : req.method === 'GET' ? 'read' : /^\/v1\/(monitors|imports|oncall|metrics)/.test(pathname) ? 'control' : 'write';
      if(scope)authorize(principal,scope);
      if(/^\/v1\/security(?:\/|$)/.test(pathname)){
        // An admin can still learn why the Security view is empty.
        if(!security&&req.method==='GET'&&pathname==='/v1/security'&&allowed(principal,'admin'))return send(res,200,{enabled:false,repos:0,message:'Security scanning is off. Set MONITORBOT_SECURITY_ENABLED=true and restart MonitorBot.'});
        requireValue(security,'Security scanning is off. Set MONITORBOT_SECURITY_ENABLED=true.',404);
        const segments=pathname.split('/').slice(3).filter(Boolean).map(part=>decodeURIComponent(part)),query=new URL(req.url,'http://localhost').searchParams;
        // Events that cState Cloud relays from the GitHub App. They need an admin token and Cloud's signature, version 2 (security/github.js).
        if(segments[0]==='github'&&segments[1]==='events'&&segments.length===2){
          requireValue(req.method==='POST','Method not allowed.',405);authorize(principal,'admin');
          requireValue(cloudSecret(),'The GitHub relay needs MONITORBOT_CLOUD_WEBHOOK_SECRET with 32 or more characters.',404);
          const {raw}=await body(req,config.maxBodyBytes || 131072,false);
          requireValue(cloudSigned(cloudSecret(),req,raw),'Invalid or expired signature (X-CState-Signature-V2).',401);
          return send(res,202,await security.githubEvent(parseJson(raw),req.headers['x-github-delivery']));
        }
        let parsed={};
        if(['POST','PATCH','PUT'].includes(req.method)&&(req.headers['content-length']!=='0'||req.headers['content-type']))
          ({parsed}=await body(req,segments[2]==='sarif'?config.maxImportBytes || 10*1024*1024:config.maxBodyBytes || 131072));
        const result=await routeSecurity(security,{method:req.method,segments,query,body:parsed,principal,console:req.headers['x-forwarded-host'] || req.headers.host});
        return send(res,result.status,result.body);
      }
      if(req.method==='GET'&&pathname==='/v1/auth/me')return send(res,200,{user:{id:principal.id,name:principal.name || principal.id,role:principal.role || null,memberId:principal.memberId || null,scopes:principal.scopes}});
      if(req.method==='POST'&&pathname==='/v1/auth/logout'){const result=await team.logout(principal);return send(res,200,{signedOut:true},{'Set-Cookie':result.cookie});}
      if(pathname==='/v1/team'||pathname==='/v1/team/audit'){
        authorize(principal,'admin');if(req.method==='GET')return send(res,200,pathname.endsWith('/audit')?{audit:store.data.audit}:{users:team.list()});
        requireValue(req.method==='POST'&&pathname==='/v1/team','Method not allowed.',405);const {parsed}=await body(req,8192);return send(res,200,{user:await team.user(parsed,{principal})});
      }
      if (/^\/v1\/metrics(?:\/|$)/.test(pathname)) {
        requireValue(publicMetrics, 'Public metric management is unavailable.', 503);
        if (req.method === 'GET' && pathname === '/v1/metrics') return send(res, 200, { series: publicMetrics.list(), collection: publicMetrics.lastCollection,
          collectors: publicMetrics.sources.map(source=>({id:source.id,title:source.title,kind:source.kind})) });
        requireValue(principal.scopes.includes('control'), 'Metric changes require control scope.', 403);
        requireValue(req.method === 'POST', 'Method not allowed.', 405);
        const { parsed } = await body(req, config.maxImportBytes || 10 * 1024 * 1024);
        if (pathname === '/v1/metrics') return send(res, 200, await publicMetrics.ingest(parsed));
        if (pathname === '/v1/metrics/publish') return send(res, 200, await publicMetrics.publish());
        if (pathname === '/v1/metrics/from-monitors') return send(res, 200, await publicMetrics.fromMonitors(parsed));
        if (pathname === '/v1/metrics/collect') return send(res, 200, await publicMetrics.collect(parsed.id, { ...(parsed.from ? {from: Date.parse(parsed.from)} : {}), ...(parsed.to ? {to: Date.parse(parsed.to)} : {}) }));
        requireValue(false, 'Endpoint not found.', 404);
      }
      if (/^\/v1\/subscribers(?:\/|$)/.test(pathname)) {
        requireValue(subscribers, 'Subscriptions are not enabled.', 404); subscribers.assertEnabled();
        const query = new URL(req.url, 'http://localhost').searchParams;
        if (req.method === 'GET' && pathname === '/v1/subscribers') return send(res, 200, { subscribers: subscribers.list({ q: query.get('q') || '', status: query.get('status') }) });
        if(req.method==='GET'&&pathname==='/v1/subscribers/deliveries')return send(res,200,{deliveries:store.data.subscriberMessages.map(m=>({id:m.id,subscriberId:m.subscriberId,title:m.title,type:m.type,status:m.status,attempts:m.attempts,nextAttempt:m.nextAttempt,createdAt:m.createdAt}))});
        if (req.method === 'GET' && pathname === '/v1/subscribers/export') return send(res, 200, { csv: subscribers.exportCSV() });
        const { parsed } = await body(req, pathname.endsWith('/import') ? config.maxImportBytes || 10 * 1024 * 1024 : config.maxBodyBytes || 131072);
        if (req.method === 'POST' && pathname === '/v1/subscribers/import') return send(res, 200, await subscribers.import(parsed));
        if (req.method === 'POST' && pathname === '/v1/subscribers') return send(res, 201, await subscribers.managed(parsed));
        const edit = pathname.match(/^\/v1\/subscribers\/([\w-]+)$/);
        requireValue(edit && req.method === 'PATCH', 'Endpoint not found.', 404); return send(res, 200, await subscribers.update(edit[1], parsed));
      }
      const vendorPath=pathname.match(/^\/v1\/vendors(?:\/([a-z0-9-]+)(?:\/(draft))?)?$/);
      if(vendorPath){
        requireValue(vendors,'Vendors are unavailable.',503);const [,id,draft]=vendorPath;
        if(req.method==='GET'&&!id)return send(res,200,vendors.list());
        if(req.method==='GET'&&draft)return send(res,200,{draft:vendors.draft(id)});
        if(req.method==='GET'&&id==='outages')return send(res,200,vendors.outages(new URL(req.url,'http://localhost').searchParams.get('month') || ''));
        if(req.method==='POST'&&!id){monitorRoom(1);const {parsed}=await body(req,config.maxBodyBytes || 131072);return send(res,201,{vendor:await vendors.add(parsed,principal)});}
        requireValue(req.method==='DELETE'&&id&&!draft,'Method not allowed.',405);return send(res,200,await vendors.remove(id));
      }
      if(pathname==='/v1/upstreams'||pathname.startsWith('/v1/upstreams/')){
        requireValue(upstreams,'Upstream collection is unavailable.',503);
        if(req.method==='GET'&&pathname==='/v1/upstreams')return send(res,200,{components:upstreams.list(),sources:upstreams.sources.map(s=>({id:s.id,name:s.name,kind:s.kind}))});
        requireValue(req.method==='POST','Method not allowed.',405);const {parsed}=await body(req,config.maxBodyBytes || 131072);
        if(pathname==='/v1/upstreams')return send(res,200,await upstreams.ingest(parsed));
        if(pathname==='/v1/upstreams/collect')return send(res,200,await upstreams.collect(parsed.id));
        if(pathname==='/v1/upstreams/publish')return send(res,200,await upstreams.publish());
        throw new ApiError(404,'Endpoint not found.');
      }
      if(pathname.startsWith('/v1/migrations/')){
        if(req.method==='GET'&&pathname==='/v1/migrations/export')return send(res,200,migrations.export({includeSecrets:new URL(req.url,'http://localhost').searchParams.get('includeSecrets')==='true'}));
        requireValue(req.method==='POST','Method not allowed.',405);const {parsed}=await body(req,config.maxImportBytes || 10*1024*1024);
        if(pathname==='/v1/migrations/preview')return send(res,200,migrations.preview(parsed.document));
        if(pathname==='/v1/migrations/apply')return send(res,200,await migrations.apply(parsed.document,{expectedHash:parsed.expectedHash,principal}));
        throw new ApiError(404,'Endpoint not found.');
      }
      const mailSource=pathname.match(/^\/v1\/mail\/([a-z0-9-]+)$/);
      if(req.method==='POST'&&mailSource){const {raw}=await body(req,2*1024*1024,false,/^message\/rfc822(?:;|$)/i);return send(res,200,await mailIntake.receive(mailSource[1],raw));}
      const integration=pathname.match(/^\/v1\/integrations\/([a-z0-9-]+)\/events$/);
      if(req.method==='POST'&&integration){const {raw}=await body(req,config.maxBodyBytes || 131072,false);let parsed;try{parsed=JSON.parse(raw);}catch{throw new ApiError(400,'Invalid JSON.');}return send(res,200,await alertReceiver.receive(integration[1],parsed,createHash('sha256').update(raw).digest('hex')));}
      if (req.method === 'GET' && pathname === '/v1/openapi.json') return send(res, 200, apiSchema);
      if (req.method === 'GET' && pathname === '/v1/status') return send(res, 200, { apiVersion: '1.1', dryRun: records.dryRun, running: runtime.running, lastRun: runtime.lastRun,
        scopes: principal.scopes, principal:{id:principal.id,name:principal.name || principal.id,role:principal.role || null,memberId:principal.memberId || null}, recordTypes: Object.keys(recordSections), capabilities: { subscriptions: !!subscribers?.config.enabled, metrics: !!publicMetrics,team:!!team.config.enabled,asks:true,alerts:true,skills:skills.enabled,security:!!security,deviceAlerts:!!devices,connectors:!!connectors,personPass:!!cloudSecret(),oncallRemove:!!oncall,coverDecline:!!oncall,publish:true,quiet:true,vendors:!!vendors } });
      if(req.method==='GET'&&pathname==='/v1/components'){
        requireValue(components,'Component synchronization is unavailable.',503);return send(res,200,{systems:components.list()});
      }
      // How the public status page looks and links. Readers see it; write scope publishes it.
      if(pathname==='/v1/site'){
        requireValue(siteDesign,'Status page design is unavailable.',503);
        if(req.method==='GET')return send(res,200,siteDesign.get());
        requireValue(req.method==='PUT','Method not allowed.',405);
        const {parsed}=await body(req,config.maxBodyBytes || 131072);return send(res,200,await siteDesign.update(parsed.design ?? parsed));
      }
      if(req.method==='POST'&&pathname==='/v1/components/sync'){
        requireValue(components,'Component synchronization is unavailable.',503);
        const {parsed}=await body(req,config.maxBodyBytes || 131072);return send(res,200,await components.sync(parsed.systems));
      }
      const responsePath=pathname.match(/^\/v1\/responses\/([a-z0-9-]+)(?:\/(postmortem))?$/);
      if(responsePath){
        requireValue(coordination,'Coordination is unavailable.',503);
        if(req.method==='GET')return send(res,200,responsePath[2]?coordination.postmortem(responsePath[1]):coordination.get(responsePath[1]));
        requireValue(req.method==='PATCH'&&!responsePath[2],'Method not allowed.',405);
        const {parsed}=await body(req,config.maxBodyBytes || 131072);return send(res,200,await coordination.update(responsePath[1],parsed,principal));
      }
      const quietPath=pathname.match(/^\/v1\/quiet(?:\/([a-z0-9-]+))?$/);
      if(quietPath){
        if(req.method==='GET'&&!quietPath[1])return send(res,200,{quiet:(store.data.quiet || []).filter(one=>one.until>Date.now())});
        if(req.method==='DELETE'&&quietPath[1])return send(res,200,await runtime.endQuiet(quietPath[1]));
        requireValue(req.method==='POST'&&!quietPath[1],'Method not allowed.',405);
        const {parsed}=await body(req,config.maxBodyBytes || 131072);return send(res,201,{quiet:await runtime.beQuiet(parsed,principal)});
      }
      if(pathname==='/v1/maintenance' || pathname==='/v1/maintenance/calendar'){
        requireValue(maintenance,'Maintenance is unavailable.',503);
        if(req.method==='GET')return send(res,200,pathname.endsWith('/calendar')?maintenance.calendar():{maintenance:maintenance.list()});
        requireValue(req.method==='POST'&&pathname==='/v1/maintenance','Method not allowed.',405);
        const {parsed}=await body(req,config.maxBodyBytes || 131072);return send(res,201,await maintenance.configure(parsed));
      }
      // Agent paging: an agent asks, a responder answers. An agent reads only its own asks.
      const askPath=pathname.match(/^\/v1\/asks(?:\/([a-z0-9-]+)(?:\/(answer))?)?$/);
      if(askPath){
        const [,askId,answer]=askPath,query=new URL(req.url,'http://localhost').searchParams;
        if(req.method==='GET'&&!answer){
          if(!askId)return send(res,200,{asks:await asks.list({state:query.get('state') || 'pending'},principal)});
          const wait=query.has('wait')?Number(query.get('wait')):0;requireValue(Number.isFinite(wait)&&wait>=0&&wait<=55,'wait is 0 to 55 seconds.');
          if(!wait)return send(res,200,{ask:await asks.get(askId,principal)});
          // Hold the request past the normal idle limit; release the listener when the client leaves.
          const held=new AbortController(),left=()=>held.abort();res.once('close',left);req.socket.setTimeout((wait+10)*1000);
          try{const ask=await asks.get(askId,principal,{wait,signal:held.signal});if(!held.signal.aborted)return send(res,200,{ask});return;}
          finally{res.off('close',left);if(!req.socket.destroyed)req.socket.setTimeout(server.timeout);}
        }
        requireValue(req.method==='POST'&&(!askId||answer),'Method not allowed.',405);
        const {parsed}=await body(req,config.maxBodyBytes || 131072);
        if(answer)return send(res,200,{ask:await asks.answer(askId,parsed,principal)});
        return send(res,201,{ask:await asks.create(parsed,principal)});
      }
      if(pathname==='/v1/pages'){
        requireValue(oncall,'On-call service is unavailable.',503);requireValue(req.method==='POST','Method not allowed.',405);
        const {parsed}=await body(req,config.maxBodyBytes || 131072);
        const page=await oncall.pageOnCall(parsed,principal);
        await team.audit({principal:principal.id,action:'page.triggered',subject:page.id});return send(res,201,{page});
      }
      // Alerts for people: a script or an agent sends one, and it lands in their cState inbox.
      const alertPath=pathname.match(/^\/v1\/alerts(?:\/([a-z0-9-]+)(?:\/(acknowledge|resolve))?)?$/);
      if(alertPath){
        const [,alertId,action]=alertPath,byKey=alertId==='resolve'&&!action;
        if(req.method==='GET'&&!action&&!byKey){
          if(alertId)return send(res,200,{alert:alerts.get(alertId,principal)});
          return send(res,200,{alerts:alerts.list({state:new URL(req.url,'http://localhost').searchParams.get('state') || 'open'},principal)});
        }
        requireValue(req.method==='POST'&&(!alertId||action||byKey),'Method not allowed.',405);
        if(action==='resolve')return send(res,200,{alert:await alerts.resolve(alertId,principal)});
        if(action){
          const parsed=Number(req.headers['content-length'])||req.headers['transfer-encoding']?(await body(req,config.maxBodyBytes || 131072)).parsed:{};
          return send(res,200,{alert:await alerts.acknowledge(alertId,parsed,principal)});
        }
        const {parsed}=await body(req,config.maxBodyBytes || 131072);
        if(byKey)return send(res,200,{alert:await alerts.resolveKey(parsed.key,principal)});
        const {created,...result}=await alerts.send(parsed,principal);return send(res,created?201:200,result);
      }
      if(pathname==='/v1/devices/alerts'){
        requireValue(devices,'Device alerts are unavailable.',503);
        if(req.method==='GET')return send(res,200,devices.list(principal));
        requireValue(req.method==='POST','Method not allowed.',405);
        const {parsed}=await body(req,config.maxBodyBytes || 131072);return send(res,202,await devices.report(parsed,principal));
      }
      // Notification channels. A reader sees which ones exist; only control scope adds, tests, changes or removes them.
      const connectorPath=pathname.match(/^\/v1\/connectors(?:\/([a-z0-9-]+)(?:\/(test))?)?$/);
      if(connectorPath){
        requireValue(connectors,'Notification channels are unavailable.',503);
        const [,connectorId,test]=connectorPath;
        if(req.method==='GET'&&!connectorId)return send(res,200,connectors.list());
        if(req.method==='DELETE'&&connectorId&&!test)return send(res,200,await connectors.remove(connectorId,principal));
        requireValue(req.method==='POST'&&(!connectorId||test)||req.method==='PATCH'&&connectorId&&!test,'Method not allowed.',405);
        if(test)return send(res,200,await connectors.test(connectorId,principal));
        const {parsed}=await body(req,16384);
        return connectorId?send(res,200,await connectors.update(connectorId,parsed,principal)):send(res,201,await connectors.create(parsed,principal));
      }
      // Agent skills: every signed-in principal reads them. Only control scope (the owner role) writes.
      const skillPath=pathname.match(/^\/v1\/skills(?:\/([^/]+))?$/);
      if(skillPath){
        const slug=skillPath[1];
        if(req.method==='GET')return send(res,200,slug?{skill:skills.get(slug)}:{enabled:skills.enabled,environment:skills.environment,can_manage:skills.enabled&&allowed(principal,'control'),skills:skills.list()});
        requireValue(slug&&['PUT','DELETE'].includes(req.method),'Method not allowed.',405);
        if(req.method==='DELETE'){skills.remove(slug);res.writeHead(204,{'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'});return res.end();}
        const {parsed}=await body(req,config.maxSkillBytes || 3*1024*1024);return send(res,200,{skill:skills.put(slug,parsed)});
      }
      if (pathname.startsWith('/v1/oncall')) {
        requireValue(oncall,'On-call service is unavailable.',503);
        if(req.method==='GET'&&pathname==='/v1/oncall')return send(res,200,oncall.list());
        if(req.method==='GET'&&pathname==='/v1/oncall/calendar'){const url=new URL(req.url,'http://localhost');return send(res,200,oncall.calendar({memberId:url.searchParams.get('memberId') || undefined,scheduleId:url.searchParams.get('scheduleId') || undefined,...(url.searchParams.get('from')?{from:Date.parse(url.searchParams.get('from'))}:{}),...(url.searchParams.get('to')?{to:Date.parse(url.searchParams.get('to'))}:{})}));}
        const removal=pathname.match(/^\/v1\/oncall\/(members|schedules)\/([a-z0-9-]+)$/);
        if(req.method==='DELETE'&&removal)return send(res,200,await oncall[removal[1]==='members'?'removeMember':'removeSchedule'](removal[2],principal));
        requireValue(req.method==='POST','Method not allowed.',405);
        const {parsed}=await body(req,config.maxBodyBytes || 131072);
        const action=pathname.match(/^\/v1\/oncall\/(pages|covers)\/([a-z0-9-]+)\/(acknowledge|resolve|accept|decline|withdraw)$/);
        if(action){
          if(action[1]==='pages'&&['acknowledge','resolve'].includes(action[3]))return send(res,200,await oncall.transition(action[2],action[3],parsed.memberId || principal.memberId,principal));
          if(action[1]==='covers'&&action[3]==='accept')return send(res,200,await oncall.acceptCover(action[2],principal));
          if(action[1]==='covers'&&action[3]==='decline')return send(res,200,await oncall.declineCover(action[2],principal));
          if(action[1]==='covers'&&action[3]==='withdraw')return send(res,200,await oncall.withdrawCover(action[2],principal));
        }
        const route=pathname.slice('/v1/oncall/'.length);
        if(pathname==='/v1/oncall/preview'){const schedule=validateSchedule(parsed);requireValue(parsed.members?.length&&parsed.members.every(id=>oncall.data.members[id]),'Choose existing members.');return send(res,200,{shifts:shifts({...schedule,overrides:parsed.overrides || []},Date.now(),Date.now()+7*86400000)});}
        const methods={members:'member',schedules:'schedule',routes:'routes',pages:'page',covers:'cover'};
        requireValue(Object.hasOwn(methods,route),'Endpoint not found.',404);
        return send(res,201,await oncall[methods[route]](route==='routes'?parsed.routes:parsed,principal));
      }
      if(req.method==='GET'&&pathname==='/v1/workers')return send(res,200,workers?.list() || {workers:[],monitors:[]});
      if (req.method === 'GET' && pathname === '/v1/monitors') return send(res, 200, { monitors: runtime.list() });
      if (req.method === 'GET' && pathname === '/v1/monitors/export') {
        requireValue(principal.scopes.includes('control'), 'Monitor export requires control scope.', 403);
        return send(res, 200, runtime.export({ includeSecrets: new URL(req.url, 'http://localhost').searchParams.get('includeSecrets') === 'true' }));
      }
      const monitorDefinition = pathname.match(/^\/v1\/monitors\/([a-z0-9-]+)$/);
      if (monitorDefinition && ['GET', 'PATCH', 'DELETE'].includes(req.method)) {
        authorize(principal, 'monitors');
        if (req.method === 'GET') return send(res, 200, { monitor: runtime.definition(monitorDefinition[1]) });
        if (req.method === 'DELETE') return send(res, 200, await runtime.archive(monitorDefinition[1]));
        const { parsed } = await body(req, config.maxBodyBytes || 131072); return send(res, 200, await runtime.update(monitorDefinition[1], parsed, principal));
      }
      const monitorLifecycle = pathname.match(/^\/v1\/monitors\/([a-z0-9-]+)\/(clone|archive|restore)$/);
      if (monitorLifecycle && req.method === 'POST') {
        const { parsed } = await body(req, config.maxBodyBytes || 131072);
        if (['clone', 'restore'].includes(monitorLifecycle[2])) monitorRoom(1);
        return send(res, 200, await runtime[monitorLifecycle[2]](monitorLifecycle[1], parsed));
      }
      const heartbeatDetails=pathname.match(/^\/v1\/monitors\/([a-z0-9-]+)\/heartbeat$/);
      if(req.method==='GET'&&heartbeatDetails){
        const monitor=runtime.monitors.find(m=>m.id===heartbeatDetails[1]&&m.type==='heartbeat');
        requireValue(monitor,'Heartbeat not found.',404);
        return send(res,200,{id:monitor.id,path:`/v1/heartbeats/${monitor.id}/${monitor.site.secret}`,
          url:`${sameOrigin?new URL(origin).origin:'http://'+req.headers.host}/v1/heartbeats/${monitor.id}/${monitor.site.secret}`});
      }
      if (req.method === 'GET' && pathname === '/v1/imports') return send(res,200,{providers,suggestServiceURL});
      if (req.method === 'POST' && pathname === '/v1/imports/preview') {
        const {parsed}=await body(req,config.maxImportBytes || 10*1024*1024);
        let preview;try {preview=previewImport(parsed.source,parsed.export);}catch(error){throw new ApiError(400,error.message);}
        return send(res,200,preview);
      }
      if (req.method === 'POST' && pathname === '/v1/monitors') {
        const {parsed}=await body(req,config.maxImportBytes || 10*1024*1024);
        const incoming=Array.isArray(parsed.monitors)?parsed.monitors:[parsed];
        monitorRoom(incoming.filter(m=>!(m&&runtime.monitors.some(x=>x.id===m.id)||m&&store.data.monitorArchives?.[m.id])).length);
        return send(res,201,await runtime.addMonitors(parsed.monitors || [parsed],principal));
      }
      const metric = pathname.match(/^\/v1\/monitors\/([a-z0-9-]+)\/(uptime|metrics)$/);
      if (req.method === 'GET' && metric) {
        requireValue(runtime.monitors.some(m => m.id === metric[1]), 'Monitor not found.', 404);
        const query = new URL(req.url, 'http://localhost').searchParams;
        const from = query.has('from') ? Date.parse(query.get('from')) : Date.now() - 86400000;
        const to = query.has('to') ? Date.parse(query.get('to')) : Date.now();
        requireValue(Number.isFinite(from) && Number.isFinite(to) && from < to, 'Use ISO from/to timestamps.');
        return send(res, 200, runtime.metrics.read(metric[1], from, to));
      }
      const monitor = pathname.match(/^\/v1\/monitors\/([a-z0-9-]+)\/(run|pause|resume|enable|disable)$/);
      if (req.method === 'POST' && monitor) {
        const result = monitor[2] === 'run' ? await runtime.run(monitor[1]) : ['enable','disable'].includes(monitor[2])
          ? await runtime.setEnabled(monitor[1],monitor[2]==='enable') : await runtime.pause(monitor[1], monitor[2] === 'pause');
        return send(res, 200, result);
      }
      if (req.method === 'POST' && pathname === '/v1/records/preview') {
        const { parsed } = await body(req, config.maxBodyBytes || 131072);
        const record = normalizeRecord(parsed.record, parsed.id ? records.get(parsed.id) : undefined);
        return send(res, 200, { record, markdown: recordMarkdown(record), filePath: contentPath(record), preview: true });
      }
      const match = pathname.match(/^\/v1\/(records|incidents)(?:\/([a-z0-9-]+))?(?:\/(resolve))?$/);
      requireValue(match, 'Endpoint not found.', 404);
      const [, collection, id, resolve] = match;
      if (req.method === 'GET' && !resolve) {
        if (!id) return send(res, 200, { records: records.list().filter(r => collection !== 'incidents' || r.recordType === 'incident') });
        const record = records.get(id);
        requireValue(collection !== 'incidents' || record.recordType === 'incident', 'Incident not found.', 404);
        return send(res, 200, { record }, { ETag: `"${record.revision}"` });
      }
      requireValue((req.method === 'POST' && (!id || resolve)) || (req.method === 'PATCH' && id && !resolve), 'Method not allowed.', 405);
      const { raw, parsed } = await body(req, config.maxBodyBytes || 131072);
      const delivery = req.headers['idempotency-key'];
      requireValue(typeof delivery === 'string' && /^[\w-]{1,100}$/.test(delivery), 'Supply an Idempotency-Key of 1–100 letters, digits, underscores or hyphens.');
      if (id) requireValue(collection !== 'incidents' || records.get(id).recordType === 'incident', 'Incident not found.', 404);
      if (resolve) { requireValue(records.get(id).recordType === 'incident', 'Only incidents use resolve.'); parsed.state = 'completed'; }
      const result = await records.write(parsed, { id, forcedType: collection === 'incidents' ? 'incident' : undefined,
        expectedRevision: Number((req.headers['if-match'] || '').replace(/^"|"$/g, '')),
        requestKey: 'api:' + createHash('sha256').update(principal.token || 'principal:'+principal.id).digest('hex').slice(0, 16) + ':' + delivery,
        fingerprint: fingerprint(req.method, pathname, raw),principal });
      return send(res, id || result.replayed ? 200 : 201, result, { ETag: `"${result.record.revision}"` });
    } catch (error) {
      if (!res.headersSent) send(res, error.status || 500, { error: error.status ? error.message : 'Operation failed. Check the private service logs and retry with the same idempotency key.', ...(error.status && error.code ? { code: error.code } : {}) });
      else res.destroy();
    }
  });
  async function runHook(key, digest, ids) {
    ids = [...new Set(ids)];
    const saved = store.data.deliveries[key];
    const existing = saved?.expires >= Date.now() ? saved : null;
    // Started checks are never repeated after a crash. Unstarted members of a
    // multi-monitor delivery remain resumable; completed results are retained.
    requireValue(!existing?.progress?.ids || JSON.stringify(existing.progress.ids) === JSON.stringify(ids), 'Webhook monitor configuration changed during a reserved delivery; inspect it before requesting another run.', 409);
    const started = existing?.progress?.started || [];
    const remaining = ids.filter(id => !started.includes(id));
    let delivery;
    const saveDelivery = next => {
      const previous = store.data.deliveries[key];
      store.data.deliveries[key] = next;
      try { store.save(); }
      catch (error) {
        if (previous) store.data.deliveries[key] = previous;
        else delete store.data.deliveries[key];
        throw error;
      }
      // Keep memory at the same dispatch/acknowledgement boundary as disk.
      delivery = next;
    };
    await runtime.run(remaining, {
      beforeStart: () => store.exclusive(() => {
        store.pruneDeliveries();
        const previous = store.data.deliveries[key];
        requireValue(!previous || previous.fingerprint === digest, 'Delivery was reused with different content.', 409);
        if (previous) delivery = previous;
        else {
          store.makeDeliveryRoom();
          saveDelivery({ fingerprint: digest, result: { accepted: true, runs: [] },
            progress: { ids, started: [], finished: false }, expires: Date.now() + 86400000 });
        }
      }),
      beforeEach: id => store.exclusive(() => {
        // The boundary after which an interrupted check is not repeated. A
        // failed save must not mark an unstarted check as dispatched in memory.
        saveDelivery({ ...delivery, progress: { ...delivery.progress,
          started: [...delivery.progress.started, id] } });
      }),
      afterEach: entry => store.exclusive(() => {
        saveDelivery({ ...delivery, result: { ...delivery.result,
          runs: [...delivery.result.runs, entry] } });
      }),
    });
    await store.exclusive(() => {
      const completed = delivery.result.runs.map(run => run.id);
      const interrupted = delivery.progress.started.filter(id => !completed.includes(id));
      saveDelivery({ ...delivery, progress: { ...delivery.progress, finished: true },
        result: { ...delivery.result, ...(interrupted.length ? { interrupted } : {}) } });
    });
    return delivery.result;
  }

  server.requestTimeout = 15000; server.headersTimeout = 10000; server.timeout = 15000;
  server.maxRequestsPerSocket = 100;
  return server;
}
