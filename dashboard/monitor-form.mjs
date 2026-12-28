const json = (value, fallback) => value.trim() ? JSON.parse(value) : fallback;
export function monitorValues(fields, previous = {}) {
  const type = fields.type.value, options = json(fields.options.value, {});
  const monitor = { id: fields.id.value, name: fields.name.value, type, interval: Number(fields.interval.value) * 1000,
    timeout: Number(fields.timeout.value) * 1000,...(fields.workers?.value.trim()?{workers:fields.workers.value.split(',').map(s=>s.trim()).filter(Boolean)}:{workers:[]}), enabled: previous.enabled ?? false, ...options };
  if (type !== 'heartbeat') { monitor.url = fields.url.value; if (previous.host !== undefined) monitor.host = fields.url.value; }
  if (['http', 'api'].includes(type)) {
    monitor.method = fields.httpMethod.value; monitor.expectStatus = fields.expectStatus.value.includes(',') ? fields.expectStatus.value.split(',').map(s => s.trim()) : fields.expectStatus.value;
    if (fields.body.value) { try { monitor.body = JSON.parse(fields.body.value); } catch { monitor.body = fields.body.value; } } else monitor.body = null;
    monitor.assertions = json(fields.assertions.value, []);
    monitor.diagnostics = { ...previous.diagnostics, ...options.diagnostics, body: fields.captureBody.checked, headers: fields.captureHeaders.value.split(',').map(s => s.trim()).filter(Boolean), retentionDays: Number(fields.diagnosticDays.value) };
  }
  if (['http', 'api', 'mcp'].includes(type)) {
    monitor.headers = json(fields.headers.value, {});
    const authType = fields.authType.value;
    monitor.auth = authType === 'none' ? null : { ...(previous.auth?.type === authType ? previous.auth : {}), type: authType };
    if (monitor.auth) {
      const reference = fields.authReference.value.trim(), literal = fields.authValue.value;
      if (authType === 'basic') { monitor.auth.username = fields.authUsername.value; if (reference) { monitor.auth.passwordEnv = reference; delete monitor.auth.password; } else { delete monitor.auth.passwordEnv; monitor.auth.password = literal; } }
      else { if (reference) { monitor.auth.tokenEnv = reference; delete monitor.auth.token; } else { delete monitor.auth.tokenEnv; monitor.auth.token = literal; } if (authType === 'apiKey') monitor.auth.name = fields.authHeader.value || 'X-API-Key'; }
    }
  }
  if (type === 'tcp') monitor.portConfig = { ...previous.portConfig, ...options.portConfig, port: Number(fields.port.value) };
  if (type === 'udp') monitor.udpConfig = { ...previous.udpConfig, ...options.udpConfig, port: Number(fields.port.value), payload: fields.udpPayload.value, ...(fields.udpExpected.value ? { expect: fields.udpExpected.value } : {}) };
  if (type === 'dns') monitor.dnsConfig = { ...previous.dnsConfig, ...options.dnsConfig, host: fields.url.value, recordType: fields.dnsType.value,
    ...(fields.dnsExpected.value ? { expectedValue: fields.dnsExpected.value.startsWith('[') ? JSON.parse(fields.dnsExpected.value) : fields.dnsExpected.value } : { expectedValue: undefined }) };
  if (type === 'heartbeat') {
    monitor.period = Number(fields.period.value); monitor.grace = Number(fields.grace.value); monitor.maxRuntime = Number(fields.maxRuntime.value) || monitor.period;
    monitor.secret = previous.secret || [...crypto.getRandomValues(new Uint8Array(24))].map(n => n.toString(16).padStart(2,'0')).join('');
    if (fields.schedule.value) { monitor.schedule = fields.schedule.value; monitor.timezone = fields.timezone.value || 'UTC'; }
    else { monitor.schedule = null; monitor.timezone = fields.timezone.value || 'UTC'; }
  }
  if (type === 'ssl') monitor.expirationThresholdDays = Number(fields.sslDays.value);
  return { ...monitor, ...options, id: monitor.id, name: monitor.name, type: monitor.type, enabled: monitor.enabled };
}
export function monitorFields(form) {
  const type = form.elements.type.value;
  form.querySelectorAll('[data-types]').forEach(label => { label.hidden = !label.dataset.types.split(' ').includes(type); });
  form.querySelectorAll('.row').forEach(row => { row.hidden = [...row.children].every(child => child.hidden); });
  const auth = form.elements.authType.value;
  form.querySelectorAll('[data-auth]').forEach(label => { label.hidden = !['http','api','mcp'].includes(type) || !label.dataset.auth.split(' ').includes(auth); });
}
export function populateMonitor(form, site) {
  form.reset(); const fields = form.elements;
  for (const key of ['id','name','type']) fields[key].value = site[key];
  fields.url.value = site.host || site.url || site.dnsConfig?.host || '';
  if(fields.workers)fields.workers.value=(site.workers || []).join(', ');
  fields.interval.value = (site.interval || 30000) / 1000; fields.timeout.value = (site.timeout || 15000) / 1000;
  fields.httpMethod.value = site.method || 'GET'; fields.expectStatus.value = site.expectStatus || '200-299';
  fields.headers.value = Object.keys(site.headers || {}).length ? JSON.stringify(site.headers,null,2) : '';
  fields.body.value = site.body === undefined || site.body === null ? '' : typeof site.body === 'string' ? site.body : JSON.stringify(site.body,null,2);
  fields.assertions.value = site.assertions?.length ? JSON.stringify(site.assertions,null,2) : '';
  fields.authType.value = site.auth?.type || 'none'; fields.authUsername.value = site.auth?.username || '';
  fields.authHeader.value = site.auth?.name || 'X-API-Key'; fields.authReference.value = site.auth?.tokenEnv || site.auth?.passwordEnv || '';
  fields.authValue.value = site.auth?.token || site.auth?.password || '';
  fields.port.value = site.portConfig?.port || site.udpConfig?.port || '';
  fields.udpPayload.value = site.udpConfig?.payload || ''; fields.udpExpected.value = site.udpConfig?.expect || '';
  fields.dnsType.value = site.dnsConfig?.recordType || 'A'; fields.dnsExpected.value = Array.isArray(site.dnsConfig?.expectedValue) ? JSON.stringify(site.dnsConfig.expectedValue) : site.dnsConfig?.expectedValue || '';
  fields.period.value = site.period || 300; fields.grace.value = site.grace ?? 60; fields.maxRuntime.value = site.maxRuntime || '';
  fields.schedule.value = site.schedule || ''; fields.timezone.value = site.timezone || 'UTC'; fields.sslDays.value = site.expirationThresholdDays ?? 14;
  fields.captureBody.checked = site.diagnostics?.body === true; fields.captureHeaders.value = (site.diagnostics?.headers || ['content-type']).join(', '); fields.diagnosticDays.value = site.diagnostics?.retentionDays || 7;
  const known = new Set(['id','name','type','url','host','enabled','interval','timeout','method','expectStatus','headers','body','assertions','auth','portConfig','udpConfig','dnsConfig','period','grace','maxRuntime','secret','schedule','timezone','expirationThresholdDays','diagnostics','workers']);
  const extra = Object.fromEntries(Object.entries(site).filter(([key]) => !known.has(key))); fields.options.value = Object.keys(extra).length ? JSON.stringify(extra,null,2) : '';
  monitorFields(form);
}
