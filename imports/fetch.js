// Read-only imports. Tokens are supplied by the operator, never stored in imported monitors.
export async function fetchProvider(source, { token, organization, baseURL, fetchImpl = fetch } = {}) {
  if (source === 'uptime-kuma') throw new Error('Use a monitorList JSON export from Kuma; it has no supported public REST monitor-list API.');
  if (!token) throw new Error('Set MONITORBOT_IMPORT_TOKEN or supply a JSON export.');
  const roots = {pingdom:'https://api.pingdom.com/api/3.1/',uptimerobot:'https://api.uptimerobot.com/v2/',
    'better-stack':'https://incidents.betterstack.com/api/v2/',hetrixtools:'https://api.hetrixtools.com/v3/',
    sentry:'https://sentry.io/api/0/','oh-dear':'https://ohdear.app/api/'};
  const root = new URL(baseURL || roots[source] || '');
  if (!['https:','http:'].includes(root.protocol) || root.protocol==='http:' && !['localhost','127.0.0.1','[::1]'].includes(root.hostname)) throw new Error('Use HTTPS, or loopback HTTP for tests.');
  let next = source==='pingdom' ? 'checks?limit=100&offset=0' : source==='uptimerobot' ? 'getMonitors'
    : source==='sentry' ? `organizations/${encodeURIComponent(organization || '')}/monitors/`
    : source==='hetrixtools' ? 'uptime-monitors?page=1&per_page=100' : 'monitors';
  if (source==='sentry' && !organization) throw new Error('Supply the Sentry organization slug.');
  const result=[];
  async function request(url, options={}) {
    const response=await fetchImpl(url,{headers:{Authorization:`Bearer ${token}`,Accept:'application/json',...options.headers},
      redirect:'error',signal:AbortSignal.timeout(30000),...options});
    if (!response.ok) throw new Error(`Import request failed (HTTP ${response.status}); check provider access and quota.`);
    const data=await response.json();
    if (data.stat==='fail' || data.status==='ERROR' || data.error) throw new Error('Provider rejected the import request.');
    return {response,data};
  }
  for (let page=0; next; page++) {
    if (page>=1000) throw new Error('Import pagination exceeded 1000 pages. Export a filtered set.');
    const url=new URL(next,root);
    if (url.origin!==root.origin) throw new Error('Provider pagination changed origin.');
    const options=source==='uptimerobot' ? {method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},
      body:new URLSearchParams({api_key:token,format:'json',offset:String(result.length),limit:'50',http_request_details:'true',custom_http_headers:'1'})} : {};
    const {response,data}=await request(url,options);
    const rows=Array.isArray(data)?data:data.checks || data.monitors || data.data || data.sites;
    if (!Array.isArray(rows)) throw new Error('Provider returned an unexpected monitor list.');
    if (source==='pingdom') {
      for (const item of rows) {const {data:detail}=await request(new URL(`checks/${encodeURIComponent(item.id)}`,root));result.push(detail.check || item);}
    } else result.push(...rows);
    const links=data.links;
    if (source==='uptimerobot') next=result.length < Number(data.pagination?.total) ? 'getMonitors' : null;
    else if (source==='pingdom') next=rows.length===100 ? `checks?limit=100&offset=${result.length}` : null;
    else if (source==='sentry') {
      next=null;
      for (const link of (response.headers.get('link') || '').split(',')) if (link.includes('rel="next"') && link.includes('results="true"')) next=link.match(/<([^>]+)>/)?.[1];
    } else if (source==='hetrixtools') {
      const pagination=data.meta?.pagination || data.pagination;
      next=pagination && pagination.current < pagination.last ? `uptime-monitors?page=${Number(pagination.current)+1}&per_page=100` : null;
    } else next=data.pagination?.next || (typeof links?.next==='string'?links.next:links?.next?.href) || null;
    if (next && !rows.length) throw new Error('Provider returned an empty page with a next-page link.');
  }
  return result;
}
