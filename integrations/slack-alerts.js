// Slack incoming-webhook alerts: Block Kit messages with a plain-text fallback.
// Delivery runs from the durable outbox (api/events.js), never inside a check.
// The webhook URL is a secret: it never enters logs or error messages.

export const slackEvents = ['monitor.state.changed', 'record.published'];
export const slackMaxAttempts = 8;

const loopback = ['localhost', '127.0.0.1', '[::1]'];
const escape = value => String(value ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const clip = (value, max) => value.length > max ? value.slice(0, max - 1) + '…' : value;
const capital = value => value ? value[0].toUpperCase() + value.slice(1) : value;

export class SlackDeliveryError extends Error {
  constructor(detail, { permanent = false, retryAfter } = {}) {
    super(detail);
    Object.assign(this, { permanent, retryAfter });
  }
}

// Returns a reason string when the target cannot be used, otherwise null.
export function slackTargetProblem(target) {
  if (!/^[a-z0-9-]{1,80}$/.test(target?.id || '')) return 'the id must use a-z, 0-9 and -';
  let url;
  try { url = new URL(target.url); } catch { return 'the webhook URL is not a valid URL'; }
  if (url.username || url.password || url.hash) return 'the webhook URL must not contain credentials or a #fragment';
  // Plain HTTP is accepted only for a local mock server on this machine.
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback.includes(url.hostname))) return 'the webhook URL must use HTTPS';
  if (target.events !== undefined && (!Array.isArray(target.events) || !target.events.length)) return 'events must be a non-empty list';
  return null;
}

function siteLink(siteURL, filePath) {
  if (!siteURL) return null;
  let base;
  try { base = new URL(siteURL); } catch { return null; }
  if (!['http:', 'https:'].includes(base.protocol) || base.username || base.password) return null;
  base.hash = ''; base.search = '';
  if (!base.pathname.endsWith('/')) base.pathname += '/';
  if (!filePath) return base.href;
  // Hugo publishes content/<section>/<name>.md at <section>/<name>/.
  const match = /^content\/([a-z0-9-]+)\/([a-z0-9][a-z0-9-]*)\.md$/.exec(filePath);
  return match ? new URL(`${match[1]}/${match[2]}/`, base).href : base.href;
}

function timeParts(at) {
  const date = new Date(Number.isFinite(at) ? at : Date.now());
  const fallback = date.toISOString().slice(0, 16).replace('T', ' ') + ' UTC';
  return { fallback, slack: `<!date^${Math.floor(date.getTime() / 1000)}^{date_short_pretty} at {time}|${fallback}>` };
}

// Maps an outbox event to what the Slack message says, or null when the event
// is not one that Slack alerts post.
export function describeSlackEvent(type, data = {}) {
  if (type === 'monitor.state.changed') {
    if (typeof data.ok !== 'boolean') return null;
    const service = String(data.name || data.id || 'Monitor');
    return data.ok
      ? { icon: '🟢', headline: `Check recovered: ${service}`, service, state: 'Up', link: 'status' }
      : { icon: '🔴', headline: `Check failed: ${service}`, service, state: 'Down', link: 'status' };
  }
  if (type !== 'record.published' || data.recordType !== 'incident' || typeof data.title !== 'string') return null;
  const service = Array.isArray(data.affected) && data.affected.length ? data.affected.join(', ') : '—';
  const base = { service, severity: capital(data.severity), summary: data.summary, link: 'record' };
  if (data.kind === 'maintenance') {
    if (data.maintenancePhase) {
      // response/maintenance.js prefixes the title with the phase.
      const name = data.title.replace(/^(Starting|Completed|Reminder): /, '');
      if (data.maintenancePhase === 'start') return { ...base, icon: '🛠️', headline: `Maintenance started: ${name}`, state: 'In progress' };
      if (data.maintenancePhase === 'end') return { ...base, icon: '✅', headline: `Maintenance completed: ${name}`, state: 'Completed' };
      return { ...base, icon: '🛠️', headline: `Maintenance reminder: ${name}`, state: 'Scheduled' };
    }
    if (data.state === 'archived') return null;
    const done = data.state !== 'active';
    return { ...base, icon: '🛠️', headline: `Maintenance ${done ? 'completed' : data.revision === 1 ? 'scheduled' : 'updated'}: ${data.title}`,
      state: done ? 'Completed' : 'Scheduled' };
  }
  if (data.state === 'archived') return null;
  // previousState null means a new record; undefined means it is not known.
  const before = 'previousState' in data ? data.previousState : data.revision === 1 ? null : undefined;
  if (data.state === 'active') {
    if (before === null) return { ...base, icon: '🟠', headline: `Incident opened: ${data.title}`, state: 'Open' };
    if (before === 'completed' || before === 'archived') return { ...base, icon: '🟠', headline: `Incident reopened: ${data.title}`, state: 'Open' };
    return { ...base, icon: '🔵', headline: `Incident updated: ${data.title}`, state: 'Open' };
  }
  if (before === 'completed') return { ...base, icon: '🔵', headline: `Incident updated: ${data.title}`, state: 'Resolved' };
  return { ...base, icon: '✅', headline: `Incident resolved: ${data.title}`, state: 'Resolved' };
}

export function slackMessage(type, data = {}, { at, siteURL } = {}) {
  const event = describeSlackEvent(type, data);
  if (!event) return null;
  // Record events from maintenance reminders carry no filePath; incident
  // records always publish at content/issues/monitorbot-<id>.md.
  const filePath = event.link !== 'record' ? null
    : data.filePath || (/^[a-z0-9][a-z0-9-]{0,79}$/.test(data.id || '') ? `content/issues/monitorbot-${data.id}.md` : null);
  const url = siteLink(siteURL, filePath);
  const label = filePath && url ? (data.kind === 'maintenance' ? 'View maintenance' : 'View incident') : 'Open status page';
  return renderSlack(event, { at, url, label });
}

// The message `monitorbot slack-test` posts to confirm the webhook URL.
export function slackTestMessage({ at, siteURL } = {}) {
  return renderSlack({ icon: '👋', headline: 'Test message from cState Monitor', service: 'Slack alerts', state: 'Connected',
    summary: 'Check failures, recoveries and incident changes will post to this channel.' }, { at, url: siteLink(siteURL), label: 'Open status page' });
}

function renderSlack(event, { at, url, label }) {
  const time = timeParts(at);
  const headline = clip(event.headline, 300);
  const fields = [['Service', event.service], ['State', event.state], ['Time', null], ...(event.severity ? [['Severity', event.severity]] : [])]
    .map(([name, value]) => ({ type: 'mrkdwn', text: `*${name}*\n${value === null ? time.slack : clip(escape(value), 1900)}` }));
  const blocks = [
    { type: 'section', text: { type: 'mrkdwn', text: `${event.icon} *${escape(headline)}*` } },
    { type: 'section', fields },
  ];
  if (typeof event.summary === 'string' && event.summary.trim()) blocks.push({ type: 'section', text: { type: 'mrkdwn', text: clip(escape(event.summary.trim()), 3000) } });
  const safeURL = url && url.replace(/\|/g, '%7C').replace(/>/g, '%3E').replace(/</g, '%3C');
  blocks.push({ type: 'context', elements: [{ type: 'mrkdwn', text: safeURL ? `<${safeURL}|${label}> · cState Monitor` : 'cState Monitor' }] });
  const text = [`${event.icon} ${escape(headline)}`, escape(event.state), `Service: ${clip(escape(event.service), 300)}`, time.fallback, ...(safeURL ? [safeURL] : [])].join(' · ');
  return { text, blocks };
}

function networkReason(error) {
  // Node puts errno strings (ECONNREFUSED) on cause.code; a timeout is a DOMException named TimeoutError.
  const code = [error?.cause?.code, error?.code, error?.name].find(value => typeof value === 'string' && value) || 'error';
  return String(code).replace(/[^\w-]/g, '').slice(0, 40) || 'error';
}

// Posts one message. Throws SlackDeliveryError with a log-safe detail.
export async function sendSlack(target, message, fetchImpl = fetch, timeoutMs = 10000) {
  let response;
  try {
    response = await fetchImpl(target.url, { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(timeoutMs),
      headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(message) });
  } catch (error) { throw new SlackDeliveryError(`network error (${networkReason(error)})`); }
  if (response.ok) { await response.body?.cancel?.(); return; }
  let code = '';
  try { code = typeof response.text === 'function' ? (await response.text()).trim().slice(0, 80).replace(/[^\w.-]/g, '') : ''; }
  catch { /* The status code alone is enough. */ }
  const status = Number(response.status) || 0, detail = `HTTP ${status || 'error'}${code ? ' ' + code : ''}`;
  if (status === 429) {
    const seconds = Number(response.headers?.get?.('retry-after'));
    throw new SlackDeliveryError(detail, { retryAfter: Number.isFinite(seconds) && seconds > 0 ? Math.min(seconds, 3600) * 1000 : undefined });
  }
  // Slack 4xx answers (no_service, channel_is_archived, invalid_payload, ...)
  // do not succeed on retry; only a configuration change fixes them.
  throw new SlackDeliveryError(detail, { permanent: status >= 400 && status < 500 });
}
