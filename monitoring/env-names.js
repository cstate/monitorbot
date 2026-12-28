import { ApiError } from '../api/errors.js';
import { allowed } from '../api/access.js';

// A check or a push topic can name an environment variable (tokenEnv, passwordEnv) and MonitorBot sends its value.
// The environment also holds MonitorBot's own secrets, so a definition from the API may not name every variable.
// Allowed: an admin's choice, a name that starts with CHECK_, a name in MONITORBOT_CHECK_ENV,
// and a variable that MonitorBot sends to the same address already.
const always = ['CHECK_*'];
const matches = (pattern, name) => pattern === name ||
  // A wildcard never covers MonitorBot's own settings. Name those one by one.
  pattern.endsWith('*') && !name.startsWith('MONITORBOT_') && name.startsWith(pattern.slice(0, -1));

export function envNames(definition) {
  const names = new Set();
  const walk = value => { if (!value || typeof value !== 'object') return;
    for (const [key, child] of Object.entries(value)) {
      if (/Env$/.test(key) && typeof child === 'string' && child) names.add(child);
      else walk(child);
    }
  };
  walk(definition); return [...names];
}
// The names that a monitor from a principal without admin adds (api/runtime.js). Each one must be allowed, goes out with GET or HEAD only,
// and may not be one that another check sends already: that value belongs to the person who set up that check.
export function assertMonitorEnv(names, { method = 'GET', list = [], inUse = new Set() } = {}) {
  for (const name of names) {
    const shown = name.slice(0, 80), refuse = text => { throw new ApiError(403, text, 'env_not_allowed'); };
    if (!['GET', 'HEAD'].includes(method)) refuse(`Only an owner account can send the environment variable ${shown} with ${method}.`);
    if (inUse.has(name)) refuse(`Another check sends the environment variable ${shown} already. Only an owner account can use it again.`);
    if (![...always, ...list].some(pattern => matches(pattern, name))) refuse(`This access may not send the environment variable ${shown}. Add the name to MONITORBOT_CHECK_ENV, use a name that starts with CHECK_, or save it with an owner account.`);
  }
}
const origin = url => { try { return new URL(url).origin; } catch { return null; } };
// inUse: the definitions that MonitorBot has now, as [definition, url].
export function assertEnvNames(definition, url, { principal, inUse = [], list = [] } = {}) {
  if (!principal || typeof principal !== 'object' || allowed(principal, 'admin')) return;
  const target = origin(url);
  for (const name of envNames(definition)) {
    if ([...always, ...list].some(pattern => matches(pattern, name))) continue;
    if (target && inUse.some(([known, address]) => origin(address) === target && envNames(known).includes(name))) continue;
    throw new ApiError(403, `This access may not send the environment variable ${name.slice(0, 80)} to ${target || 'this address'}. Add the name to MONITORBOT_CHECK_ENV, use a name that starts with CHECK_, or save it with an owner account.`, 'env_not_allowed');
  }
}
