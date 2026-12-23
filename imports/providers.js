import { createHash, randomBytes } from 'node:crypto';
import { validateMonitor } from '../monitoring/catalog.js';

export const suggestServiceURL = 'https://github.com/cstate/monitorbot/issues/new?title=Monitor%20import%3A%20&body=Service%20name%3A%0AOfficial%20API%20or%20export%20documentation%3A%0AMonitor%20types%20needed%3A';
export const providers = [
  {id:'pingdom',name:'Pingdom',docs:'https://docs.pingdom.com/'},
  {id:'uptimerobot',name:'UptimeRobot',docs:'https://uptimerobot.com/api/legacy/'},
  {id:'better-stack',name:'Better Stack',docs:'https://betterstack.com/docs/uptime/api/list-all-existing-monitors/'},
  {id:'uptime-kuma',name:'Uptime Kuma',docs:'https://github.com/louislam/uptime-kuma/wiki/Internal-API'},
  {id:'hetrixtools',name:'HetrixTools',docs:'https://docs.hetrixtools.com/api/v3/'},
  {id:'sentry',name:'Sentry',docs:'https://docs.sentry.io/api/crons/retrieve-monitors-for-an-organization/'},
  {id:'oh-dear',name:'Oh Dear',docs:'https://ohdear.app/docs/api/monitors'},
];
const host = value => /^https?:/.test(value || '') ? new URL(value).hostname : String(value || '');
const seconds = (value, fallback=60) => Number.isFinite(Number(value)) && Number(value)>0 ? Number(value) : fallback;
function rows(source, data) {
  if (Array.isArray(data)) return data;
  const value = source==='pingdom' ? data.checks : source==='uptime-kuma' ? data.monitorList
    : data.monitors || data.data || data.sites;
  if (!value || typeof value !== 'object') throw new Error('Export does not contain a monitor list.');
  return Array.isArray(value) ? value : Object.values(value);
}
function http(site, options={}) { return {...site,type:'http',url:options.url || site.url,expectStatus:options.status || '200-299',...options}; }
function headers(value){
  if(!value)return undefined;
  if(typeof value==='string')value=JSON.parse(value);
  return Array.isArray(value)?Object.fromEntries(value.map(h=>typeof h==='string'?[h.slice(0,h.indexOf(':')).trim(),h.slice(h.indexOf(':')+1).trim()]:[h.name,h.value])):value;
}
function heartbeat(site, period, grace, notes) {
  notes.push('Replace the old job ping URL with this MonitorBot heartbeat URL.');
  return {...site,type:'heartbeat',period:seconds(period),grace:Number(grace)||0,secret:randomBytes(24).toString('hex')};
}
function convert(source, row, notes) {
  const r = row.attributes ? {...row.attributes,id:row.id} : row;
  const sourceId=String(r.id ?? r.ID ?? r.slug ?? createHash('sha256').update(JSON.stringify(r)).digest('hex').slice(0,12));
  const suffix=sourceId.toLowerCase().replace(/[^a-z0-9-]+/g,'-').replace(/^-+|-+$/g,'');
  const site={id:`${source}-${suffix}`.slice(0,80),name:String(r.name || r.friendly_name || r.pronounceable_name || r.Name || r.label || sourceId),
    enabled:false,interval:60000,source:{provider:source,id:sourceId}};
  if (source==='pingdom') {
    const type=typeof r.type==='object' ? Object.keys(r.type)[0] : r.type;
    const o=typeof r.type==='object' ? r.type[type] : r;
    const hostname=r.hostname || r.host;
    site.interval=seconds(r.resolution,1)*60000;
    if (type==='http' || type==='httpcustom') {
      const url=new URL(o.url?.startsWith('http') ? o.url : `${o.encryption ? 'https':'http'}://${hostname}${o.url || '/'}`);
      if (o.port) url.port=o.port;
      const assertions=[];
      if (o.shouldcontain) assertions.push({type:'body',operator:'contains',value:o.shouldcontain});
      if (o.shouldnotcontain) assertions.push({type:'body',operator:'notContains',value:o.shouldnotcontain});
      if (o.username || o.password || o.requestheaders?.length) notes.push('Review request authentication and headers before enabling.');
      return http(site,{url:url.href,assertions,headers:headers(o.requestheaders),
        ...(o.username?{auth:{type:'basic',username:o.username,password:o.password || ''}}:{}),followRedirect:true});
    }
    if (type==='ping') return {...site,type:'ping',url:hostname};
    if (type==='tcp') return {...site,type:'tcp',url:hostname,portConfig:{port:Number(o.port)}};
    if (type==='udp') return {...site,type:'udp',url:hostname,udpConfig:{port:Number(o.port),payload:o.stringtosend || '',expect:o.stringtoexpect}};
    if (type==='dns') return {...site,type:'dns',dnsConfig:{host:o.domain || hostname,recordType:o.recordtype || 'A',expectedValue:o.expectedip,servers:[hostname]}};
  } else if (source==='uptimerobot') {
    site.interval=seconds(r.interval)*1000;
    if ([1,2].includes(Number(r.type))) {
      const assertions=Number(r.type)===2 ? [{type:'body',operator:Number(r.keyword_type)===1?'notContains':'contains',value:r.keyword_value,caseSensitive:Number(r.keyword_case_type)!==1}] : [];
      if (r.http_username || r.http_password || r.custom_http_headers) notes.push('Review request authentication and headers before enabling.');
      return http(site,{url:r.url,method:({1:'HEAD',2:'GET',3:'POST',4:'PUT',5:'PATCH',6:'DELETE',7:'OPTIONS'})[r.http_method] || 'GET',
        body:r.post_value || undefined,headers:headers(r.custom_http_headers),
        ...(r.http_username?{auth:{type:'basic',username:r.http_username,password:r.http_password || ''}}:{}),
        ...(r.custom_http_statuses?{expectStatus:String(r.custom_http_statuses).split('_').filter(s=>s.endsWith(':1')).map(s=>Number(s.split(':')[0]))}:{}),
        assertions,followRedirect:true});
    }
    if (Number(r.type)===3) return {...site,type:'ping',url:host(r.url)};
    if (Number(r.type)===4) return {...site,type:'tcp',url:host(r.url),portConfig:{port:Number(r.port || ({1:80,2:443,3:21,4:25,5:110,6:143})[r.sub_type])}};
    if (Number(r.type)===5) return heartbeat(site,r.interval,0,notes);
  } else if (source==='better-stack') {
    const type=r.monitor_type;
    site.interval=seconds(r.check_frequency)*1000;
    if (['status','expected_status_code','keyword','keyword_absence'].includes(type)) {
      const assertions=type.startsWith('keyword') ? [{type:'body',operator:type==='keyword'?'contains':'notContains',value:r.required_keyword}] : [];
      if (r.request_headers?.length || r.auth_username) notes.push('Review request authentication and headers before enabling.');
      return http(site,{url:r.url,method:r.http_method || 'GET',body:r.request_body || undefined,headers:headers(r.request_headers),
        ...(r.auth_username?{auth:{type:'basic',username:r.auth_username,password:r.auth_password || ''}}:{}),
        expectStatus:r.expected_status_codes?.length?r.expected_status_codes:'200-299',assertions,
        timeout:seconds(r.request_timeout,30)*1000,followRedirect:!!r.follow_redirects});
    }
    if (type==='ping') return {...site,type:'ping',url:host(r.url)};
    if (type==='tcp') return {...site,type:'tcp',url:host(r.url),portConfig:{port:Number(r.port)}};
    if (type==='udp') return {...site,type:'udp',url:host(r.url),udpConfig:{port:Number(r.port),payload:r.request_body || '',expect:r.required_keyword}};
    if (type==='dns') return {...site,type:'dns',dnsConfig:{host:r.request_body,recordType:'A',servers:[host(r.url)]}};
    if (type==='heartbeat' || r.period) return heartbeat(site,r.period,r.grace,notes);
  } else if (source==='uptime-kuma') {
    site.interval=seconds(r.interval)*1000;
    if (['http','keyword','json-query'].includes(r.type)) {
      const assertions=r.type==='keyword' ? [{type:'body',operator:r.invertKeyword?'notContains':'contains',value:r.keyword}] : [];
      if (r.type==='json-query') {
        if (!/^(?:\$\.)?[\w.\[\]\d]+$/.test(r.jsonPath || '')) throw new Error('JSONata expressions need a manual assertion mapping.');
        // Uptime Kuma compares the answer as text: 200 and "200", true and "true" are the same to it.
        const operator={'==':'equals','!=':'notEquals','>':'greaterThan','<':'lessThan',contains:'contains'}[r.jsonPathOperator || '=='];
        if (!operator) throw new Error('This comparison requires a manual assertion mapping.');
        assertions.push({type:'json',path:r.jsonPath,...(operator==='equals'?{}:{operator}),value:r.expectedValue,...(['equals','notEquals'].includes(operator)?{asText:true}:{})});
      }
      if (r.headers || r.authMethod && r.authMethod!=='none') notes.push('Review request authentication and headers before enabling.');
      if(r.authMethod && !['none','basic'].includes(r.authMethod))throw new Error('This authentication method requires a manual mapping.');
      return http(site,{url:r.url,method:r.method || 'GET',body:r.body || undefined,headers:headers(r.headers),
        ...(r.authMethod==='basic'?{auth:{type:'basic',username:r.basic_auth_user,password:r.basic_auth_pass || ''}}:{}),
        expectStatus:r.accepted_statuscodes || '200-299',assertions,followRedirect:Number(r.maxredirects)>0,maxRedirects:Number(r.maxredirects)||5});
    }
    if (r.type==='ping') return {...site,type:'ping',url:r.hostname};
    if (r.type==='port') return {...site,type:'tcp',url:r.hostname,portConfig:{port:Number(r.port)}};
    if (r.type==='dns') return {...site,type:'dns',dnsConfig:{host:r.hostname,recordType:r.dns_resolve_type || 'A',...(r.dns_resolve_server?{servers:[r.dns_resolve_server+(r.dns_resolve_port?':'+r.dns_resolve_port:'')]}:{})}};
    if (r.type==='push') return heartbeat(site,r.interval,r.retryInterval,notes);
  } else if (source==='hetrixtools') {
    const type=String(r.type || r.Type).toLowerCase();
    const target=r.target || r.Target;
    site.interval=seconds(r.check_frequency || r.frequency || r.Frequency,1)*60000;
    if(r.timeout)site.timeout=Number(r.timeout)*1000;
    if (['website','http','https'].includes(type)) return http(site,{url:/^https?:\/\//i.test(target)?target:'https://'+target,followRedirect:true,assertions:r.keyword?[{type:'body',operator:'contains',value:r.keyword}]:[]});
    if (type==='ping') return {...site,type:'ping',url:host(target)};
    if (type==='service') return {...site,type:'tcp',url:host(target),portConfig:{port:Number(r.port || r.Port)}};
    if (type==='heartbeat') {
      const monitor=heartbeat(site,r.timeout || site.interval/1000,r.grace,notes);
      if(r.cron_expression){monitor.schedule=r.cron_expression;monitor.timezone=r.cron_timezone || 'UTC';}
      return monitor;
    }
  } else if (source==='sentry') {
    const config=r.config || {};
    const units={minute:60,hour:3600,day:86400,week:604800};
    const monitor=heartbeat(site,Array.isArray(config.schedule)?config.schedule[0]*units[config.schedule[1]]:60,
      seconds(config.checkin_margin,1)*60,notes);
    if (config.schedule_type==='crontab') {monitor.schedule=String(config.schedule); monitor.timezone=config.timezone || 'UTC';}
    if (config.max_runtime) monitor.maxRuntime=config.max_runtime*60;
    notes.push('Imports Sentry Cron definitions, not error tracking alerts or issue history.');
    return monitor;
  } else if (source==='oh-dear') {
    const o=r.uptime_check_settings || {};
    if (!r.type || r.type==='http') {
      if (o.headers?.length || o.auth_username) notes.push('Review request authentication and headers before enabling.');
      return http(site,{url:r.url,method:(o.http_verb || 'GET').toUpperCase(),body:o.payload || undefined,headers:headers(o.headers),
        ...(o.auth_username?{auth:{type:'basic',username:o.auth_username,password:o.auth_password || ''}}:{}),
        assertions:o.look_for_string ? [{type:'body',operator:'contains',value:o.look_for_string}]:[],followRedirect:true});
    }
    if (r.type==='ping') return {...site,type:'ping',url:host(r.url)};
    if (r.type==='tcp') {
      const url=new URL('tcp://'+r.url);return {...site,type:'tcp',url:url.hostname,portConfig:{port:Number(url.port)}};
    }
  }
  throw new Error(`Unsupported provider monitor type: ${r.type || r.monitor_type || r.Type || 'unknown'}`);
}
export function previewImport(source, data) {
  if (!providers.some(p=>p.id===source)) throw new Error('Unknown import provider.');
  const monitors=[],warnings=[],skipped=[],ids=new Set();
  for (const row of rows(source,data)) {
    const notes=[];
    try {
      const monitor=validateMonitor(convert(source,row,notes));
      if (ids.has(monitor.id)) throw new Error('Duplicate provider id in export.');
      ids.add(monitor.id);monitors.push(monitor);
      for (const message of notes) warnings.push({id:monitor.id,message});
    } catch (error) {skipped.push({id:String(row.id || row.ID || row.slug || ''),name:row.name || row.Name || row.friendly_name || '',reason:error.message});}
  }
  return {source,monitors,warnings,skipped,suggestServiceURL};
}
