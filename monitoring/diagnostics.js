export const sensitive = /authorization|cookie|password|passwd|secret|token|api[-_]?key/i;
export function requestSecrets(site, env = process.env) {
  const values = [];
  const walk = value => { if (!value || typeof value !== 'object') return;
    for (const [key, child] of Object.entries(value)) {
      if (/Env$/.test(key)) { if (typeof child === 'string' && env[child]) values.push(env[child]); }
      else if (sensitive.test(key) && typeof child === 'string' && child) values.push(child);
      if (child && typeof child === 'object') walk(child);
    }
  }; walk(site); return [...new Set(values)];
}
export function redactText(value, secrets = []) {
  let text = String(value);
  for (const secret of secrets.filter(s => typeof s === 'string' && s.length >= 3).sort((a,b) => b.length-a.length)) text = text.split(secret).join('[redacted]');
  return text;
}
export function redactDefinition(site) {
  const secrets = requestSecrets(site);
  const walk = (value, key = '') => {
    if (/Env$/.test(key)) return value;
    if (sensitive.test(key)) return '[redacted]';
    if (Array.isArray(value)) return value.map(v => walk(v));
    if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([k,v]) => [k, walk(v,k)]));
    if (typeof value === 'string') {
      if (secrets.some(s => s.length >= 3 && value.includes(s))) return '[redacted]';
      if (/^https?:/.test(value) && URL.canParse(value)) { const url = new URL(value); if ([...url.searchParams.keys()].some(k => sensitive.test(k))) return '[redacted]'; }
    }
    return value;
  }; return walk(site);
}
export function preserveRedactions(input, previous) {
  if (input === '[redacted]') return previous;
  if (Array.isArray(input)) return input.map((value,index) => preserveRedactions(value,previous?.[index]));
  if (input && typeof input === 'object') return Object.fromEntries(Object.entries(input).map(([key,value]) => [key,preserveRedactions(value,previous?.[key])]));
  return input;
}
// Leaves out the stored secrets that a request did not give anew: a literal value, or an environment name other than the stored one.
// "[redacted]" does not count, and neither does the stored name, which every reader sees. Returns the paths that were left out.
export function dropSecrets(site, given, previous) {
  const dropped = [], object = value => value && typeof value === 'object' ? value : undefined;
  const walk = (value, input, stored, at) => {
    for (const [key, child] of Object.entries(value)) {
      const path = at ? `${at}.${key}` : key, next = input?.[key], env = /Env$/.test(key);
      if (typeof child === 'string' && (env || sensitive.test(key))) {
        if (typeof next !== 'string' || next === '[redacted]' || env && next === stored?.[key]) { delete value[key]; dropped.push(path); }
      } else if (object(child)) walk(child, object(next), object(stored?.[key]), path);
    }
  };
  walk(site, object(given), object(previous), ''); return dropped;
}
export function captureResponse(site, response) {
  const policy = site.diagnostics || {}, secrets = requestSecrets(site), headers = {};
  for (const name of policy.headers || ['content-type']) {
    const value = response.headers?.[name.toLowerCase()];
    if (value !== undefined) headers[name.toLowerCase()] = sensitive.test(name) ? '[redacted]' : redactText(value, secrets).slice(0,1000);
  }
  const result = { statusCode: response.status, headers };
  if (policy.body === true) {
    const scrub = value => Array.isArray(value) ? value.map(scrub) : value && typeof value === 'object'
      ? Object.fromEntries(Object.entries(value).map(([key, child]) => [key,sensitive.test(key) ? '[redacted]' : scrub(child)])) : value;
    let body = response.data;
    if (typeof body === 'string') { try { body = JSON.parse(body); } catch { /* Plain bodies remain explicitly opt-in. */ } }
    result.body = redactText(typeof body === 'string' ? body : JSON.stringify(scrub(body)), secrets).slice(0, policy.maxBodyLength || 4096);
  }
  return result;
}
