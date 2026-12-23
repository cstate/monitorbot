// What a chat alert says, and which events a target gets. No provider details here: see chat-alerts.js.

// A target lists group names, single event names, or "all" in `events`. A minus sign leaves one out: "-asks".
export const alertGroups = Object.freeze({
  checks: ['monitor.state.changed'],
  incidents: ['record.published'],
  pages: ['page.triggered', 'page.acknowledged', 'page.resolved'],
  devices: ['device.alert'],
  asks: ['ask.created', 'ask.answered'],
  alerts: ['alert.created', 'alert.acknowledged', 'alert.resolved'],
  security: ['security.finding', 'security.response', 'security.scan', 'security.digest', 'security.fix_pr.opened'],
});
// A channel without a choice gets every group. Messages never hold the detail of an ask, a page or a finding.
export const defaultGroups = Object.freeze(['all']);
// Findings below this severity stay in cState unless the target sets its own `severity`.
export const severities = Object.freeze(['critical', 'high', 'medium', 'low', 'info']);
export const defaultSeverity = 'high';
const eventNames = new Set([...Object.values(alertGroups).flat(), 'monitor.run.completed']);
export const securityAgent = 'cState Security';

const plain = value => typeof value === 'string' ? value.trim() : '';
const capital = value => value ? value[0].toUpperCase() + value.slice(1) : value;
const severity = value => plain(value) ? [['Severity', capital(plain(value))]] : [];

// Turns a list of group and event names into event names, and reports names that do not exist.
export function expandEvents(list) {
  const events = new Set(), unknown = [], all = Object.values(alertGroups).flat();
  const members = name => name === 'all' ? all : Object.hasOwn(alertGroups, name) ? alertGroups[name] : eventNames.has(name) ? [name] : null;
  const names = [...list].map(String), without = names.filter(name => name.startsWith('-')), wanted = names.filter(name => !name.startsWith('-'));
  // A list that only leaves things out starts from everything.
  if (without.length && !wanted.length) wanted.push('all');
  for (const name of wanted) { const found = members(name); if (found) found.forEach(event => events.add(event)); else unknown.push(name); }
  for (const name of without) { const found = members(name.slice(1)); if (found) found.forEach(event => events.delete(event)); else unknown.push(name); }
  return { events, unknown };
}
// The groups that a set of event names covers, for the test message.
export const groupsOf = events => Object.keys(alertGroups).filter(group => alertGroups[group].some(event => events.has(event)));

// One failure must not say the same thing twice, and a page or an ask must not carry a security finding
// into a channel that did not ask for security.
export function chatWants(events, type, data = {}, lowest = defaultSeverity) {
  if (!events.has(type)) return false;
  if (type === 'security.finding' && severities.includes(data.severity)) return severities.indexOf(data.severity) <= severities.indexOf(lowest);
  if (!/^(page|ask)\./.test(type)) return true;
  if (data.agent === securityAgent) return events.has('security.finding') && !(type === 'page.triggered' && !data.escalated);
  if (type.startsWith('page.') && data.monitorId && events.has('monitor.state.changed')) return type === 'page.acknowledged' || !!data.escalated && type === 'page.triggered';
  return true;
}

function describeRecord(data) {
  if (data.recordType !== 'incident' || typeof data.title !== 'string' || data.state === 'archived') return null;
  const service = Array.isArray(data.affected) && data.affected.length ? data.affected.join(', ') : '—';
  const alert = (icon, level, headline, state) => ({ icon, level, headline, fields: [['Service', service], ['State', state], ...severity(data.severity)], summary: data.summary, link: 'record' });
  if (data.kind === 'maintenance') {
    if (data.maintenancePhase) {
      // response/maintenance.js prefixes the title with the phase.
      const name = data.title.replace(/^(Starting|Completed|Reminder): /, '');
      if (data.maintenancePhase === 'start') return alert('🛠️', 'info', `Maintenance started: ${name}`, 'In progress');
      if (data.maintenancePhase === 'end') return alert('✅', 'good', `Maintenance completed: ${name}`, 'Completed');
      return alert('🛠️', 'info', `Maintenance reminder: ${name}`, 'Scheduled');
    }
    const done = data.state !== 'active';
    return alert('🛠️', done ? 'good' : 'info', `Maintenance ${done ? 'completed' : data.revision === 1 ? 'scheduled' : 'updated'}: ${data.title}`, done ? 'Completed' : 'Scheduled');
  }
  // previousState null means a new record; undefined means it is not known.
  const before = 'previousState' in data ? data.previousState : data.revision === 1 ? null : undefined;
  if (data.state === 'active') {
    if (before === null) return alert('🟠', 'warn', `Incident opened: ${data.title}`, 'Open');
    if (before === 'completed' || before === 'archived') return alert('🟠', 'warn', `Incident reopened: ${data.title}`, 'Open');
    return alert('🔵', 'info', `Incident updated: ${data.title}`, 'Open');
  }
  if (before === 'completed') return alert('🔵', 'info', `Incident updated: ${data.title}`, 'Resolved');
  return alert('✅', 'good', `Incident resolved: ${data.title}`, 'Resolved');
}

function describePage(type, data) {
  const people = Array.isArray(data.people) ? data.people.filter(plain).join(', ') : '', from = plain(data.agent) ? [['From', plain(data.agent)]] : [];
  if (type === 'page.resolved') return { icon: '✅', level: 'good', headline: `Page resolved: ${data.title}`, fields: [['State', 'Resolved'], ...from], link: 'dashboard' };
  if (type === 'page.acknowledged') return { icon: '👀', level: 'info', headline: `Page acknowledged: ${data.title}`, fields: [['State', 'Acknowledged'], ...(plain(data.by) ? [['By', plain(data.by)]] : [])], link: 'dashboard' };
  return { icon: '📟', level: 'bad', urgent: true, headline: `${data.escalated ? 'Page escalated' : 'On-call page'}: ${data.title}`,
    fields: [['Paged', people || 'Nobody is on call'], ['State', 'Not acknowledged'], ...from], link: 'dashboard' };
}

function describeAsk(type, data) {
  const agent = plain(data.agent) || 'An agent', device = plain(data.device) ? [['Device', plain(data.device)]] : [], question = data.kind === 'question';
  if (type === 'ask.created') return { icon: '🤖', level: 'warn', headline: `${question ? 'Question' : 'Approval needed'}: ${data.title}`, fields: [['Agent', agent], ['State', 'Waiting for an answer'], ...device],
    summary: `${data.hasDetail ? 'The full request is not shown here. ' : ''}Read and answer it in cState.`, link: 'dashboard' };
  const approved = data.state === 'approved';
  return { icon: approved ? '✅' : '⛔', level: approved ? 'good' : 'info', headline: `${approved ? 'Approved' : 'Denied'}: ${data.title}`,
    fields: [['Agent', agent], ['State', approved ? 'Approved' : 'Denied'], ...(plain(data.by) ? [['By', plain(data.by)]] : []), ...device], link: 'dashboard' };
}

const responseState = { done: 'Done', failed: 'Failed', blocked: 'Blocked', stopped: 'Stopped', asking: 'Waiting for an answer', running: 'Running', watching: 'Checking the result' };
function describeSecurity(type, data) {
  const where = plain(data.repo) ? [['Where', plain(data.repo)]] : [], title = data.title;
  if (type === 'security.finding') {
    const bad = ['critical', 'high'].includes(data.severity);
    return { icon: bad ? '🚨' : '🛡️', level: bad ? 'bad' : 'info', headline: `Security: ${title}`, fields: [...where, ...severity(data.severity), ...(data.count > 1 ? [['Findings', String(data.count)]] : [])], link: 'dashboard' };
  }
  if (type === 'security.response') {
    const trouble = ['failed', 'blocked'].includes(data.state) || ['critical', 'high'].includes(data.severity);
    return { icon: data.state === 'done' ? '✅' : trouble ? '🚨' : '🛡️', level: data.state === 'done' ? 'good' : trouble ? 'bad' : 'info', headline: `Security response: ${title}`,
      fields: [...(responseState[data.state] ? [['State', responseState[data.state]]] : []), ...(data.severity === 'info' ? [] : severity(data.severity))], link: 'dashboard' };
  }
  if (type === 'security.scan') return { icon: '⚠️', level: 'warn', headline: title, fields: [...where, ['State', data.state === 'failed' ? 'Failed' : 'Stopped early']], link: 'dashboard' };
  if (type === 'security.fix_pr.opened') return { icon: '🔧', level: 'info', headline: title, fields: [...where, ...severity(data.severity)], summary: 'A person must review it. Nothing is merged.', link: { url: data.url, label: 'Open pull request' } };
  return { icon: '🛡️', level: 'info', headline: `Security digest: ${title}`, fields: [], link: 'dashboard' };
}

export const deviceKinds = Object.freeze({ battery: ['🪫', 'Battery'], heat: ['🌡️', 'Heat'], storage: ['💾', 'Storage'], network: ['📡', 'Network'], offline: ['🔌', 'Offline'], update: ['⬆️', 'Update'], other: ['💻', 'Device'] });
function describeDevice(data) {
  const [icon, label] = deviceKinds[data.kind] || deviceKinds.other, ok = data.state === 'ok';
  return { icon: ok ? '🟢' : icon, level: ok ? 'good' : 'warn', headline: data.title, fields: [['Device', plain(data.device) || '—'], ['State', ok ? 'OK' : 'Needs attention'], ['Check', label]], summary: data.detail, link: 'dashboard' };
}

// Text that a script or an agent sent to people with POST /v1/alerts. Unlike an ask, its message is written to be read.
function describeSent(type, data) {
  const source = plain(data.source) ? [['From', plain(data.source)]] : [], summary = plain(data.message).slice(0, 1000), link = data.url ? { url: data.url, label: 'Open link' } : 'dashboard';
  if (type === 'alert.resolved') return { icon: '✅', level: 'good', headline: `Alert resolved: ${data.title}`, fields: [['State', 'Resolved'], ...source], link };
  if (type === 'alert.acknowledged') return { icon: '👀', level: 'info', headline: `Alert acknowledged: ${data.title}`, fields: [['State', 'Acknowledged'], ...(plain(data.by) ? [['By', plain(data.by)]] : [])], link };
  const urgent = ['critical', 'alarm'].includes(data.level);
  return { icon: urgent ? '🚨' : '🔔', level: urgent ? 'bad' : data.level === 'time-sensitive' ? 'warn' : 'info', ...(urgent ? { urgent } : {}), headline: data.title, fields: source, ...(summary ? { summary } : {}), link };
}

// Maps an outbox event to a provider-neutral alert, or null when chat has nothing to say about it.
export function describeEvent(type, data = {}) {
  if (type === 'monitor.state.changed') {
    if (typeof data.ok !== 'boolean') return null;
    const service = String(data.name || data.id || 'Monitor');
    return data.ok ? { icon: '🟢', level: 'good', headline: `Check recovered: ${service}`, fields: [['Service', service], ['State', 'Up']], link: 'status' }
      : { icon: '🔴', level: 'bad', headline: `Check failed: ${service}`, fields: [['Service', service], ['State', 'Down']], link: 'status' };
  }
  if (type === 'record.published') return describeRecord(data);
  if (!plain(data.title)) return null;
  if (alertGroups.pages.includes(type)) return describePage(type, data);
  if (alertGroups.asks.includes(type)) return describeAsk(type, data);
  if (alertGroups.alerts.includes(type)) return describeSent(type, data);
  if (alertGroups.security.includes(type)) return describeSecurity(type, data);
  if (type === 'device.alert') return describeDevice(data);
  return null;
}
