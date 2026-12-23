// Chat alerts: one renderer and one sender for each provider. What an alert says is in chat-events.js.
// Delivery runs from the durable outbox (api/events.js), never inside a check.
// Webhook URLs and tokens are secrets: they never enter logs or error messages.
import { defaultGroups, describeEvent, expandEvents, groupsOf } from './chat-events.js';

export const chatMaxAttempts = 8;
const loopback = ['localhost', '127.0.0.1', '[::1]'];
const colors = { bad: '#E5484D', warn: '#F36B32', good: '#30A46C', info: '#6E7781' };
const clip = (value, max) => value.length > max ? value.slice(0, max - 1) + '…' : value;
const html = value => String(value ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
// Backslash escapes for Discord and Mattermost. Addresses stay as they are, so they still open.
const markdown = value => String(value ?? '').split(/(https?:\/\/[^\s<>()[\]]+)/).map((part, index) => index % 2 ? part : part.replace(/([\\*_~`|<>[\]#])/g, '\\$1')).join('');
// Clip after the escape, and never leave half an escape at the end.
const clipMarkdown = (value, max) => clip(markdown(value), max).replace(/(^|[^\\])((?:\\\\)*)\\…$/, '$1$2…');
// Teams and Mattermost: no hidden links, and no channel-wide mentions.
const noLinks = value => String(value ?? '').replace(/\]\(/g, '] (');
const noMentions = value => value.replace(/@/g, '@\u200b');

export class ChatDeliveryError extends Error {
  constructor(detail, { permanent = false, retryAfter } = {}) {
    super(detail);
    Object.assign(this, { permanent, retryAfter });
  }
}

function webhookProblem(target) {
  let url;
  try { url = new URL(target.url); } catch { return 'the webhook URL is not a valid URL'; }
  if (url.username || url.password || url.hash) return 'the webhook URL must not contain credentials or a #fragment';
  return secure(url) ? null : 'the webhook URL must use HTTPS';
}
// Plain HTTP is accepted only for a local mock server on this machine.
const secure = url => url.protocol === 'https:' || url.protocol === 'http:' && loopback.includes(url.hostname);
const token = (target, env) => (env[target.tokenEnv] || '').trim();
const envName = value => typeof value === 'string' && /^[A-Z_][A-Z0-9_]*$/.test(value);

// ---------- providers ----------
// problem: why the target cannot work. message: the body for an alert. text: the body for one plain line.
const webhook = { problem: webhookProblem, request: (target, body) => ({ url: target.url, body }) };
const lines = alert => alert.fields.map(([name, value]) => `${name}: ${value}`);

const slack = { ...webhook, name: 'Slack', fix: 'the Slack webhook URL', text: text => ({ text }),
  message(alert, { time, link }) {
    const headline = clip(alert.headline, 300), field = (name, text) => ({ type: 'mrkdwn', text: `*${name}*\n${text}` });
    const fields = alert.fields.map(([name, value]) => field(name, clip(html(value), 1900)));
    fields.splice(2, 0, field('Time', `<!date^${time.unix}^{date_short_pretty} at {time}|${time.text}>`));
    const blocks = [{ type: 'section', text: { type: 'mrkdwn', text: `${alert.icon} *${html(headline)}*` } }, { type: 'section', fields }];
    if (alert.summary) blocks.push({ type: 'section', text: { type: 'mrkdwn', text: clip(html(alert.summary), 3000) } });
    const url = link && link.url.replace(/\|/g, '%7C').replace(/>/g, '%3E').replace(/</g, '%3C');
    blocks.push({ type: 'context', elements: [{ type: 'mrkdwn', text: url ? `<${url}|${link.label}> · cState Monitor` : 'cState Monitor' }] });
    const text = [`${alert.icon} ${html(headline)}`, ...lines(alert).slice(0, 2).map(line => clip(html(line), 300)), time.text, ...(url ? [url] : [])].join(' · ');
    return { text, blocks };
  } };

const discord = { ...webhook, name: 'Discord', fix: 'the Discord webhook URL', text: text => ({ content: clip(text, 2000), allowed_mentions: { parse: [] } }),
  // Without wait=true, Discord answers 204 even when it does not save the message.
  request(target, body) { const url = new URL(target.url); url.searchParams.set('wait', 'true'); return { url: url.href, body }; },
  message(alert, { time, link }) {
    // The link sits in the text: Discord refuses the whole message when it dislikes the address of an embed.
    const description = [alert.summary && clipMarkdown(alert.summary, 2000), link && `[${link.label}](${link.url.replace(/\(/g, '%28').replace(/\)/g, '%29')})`].filter(Boolean).join('\n\n');
    return { allowed_mentions: { parse: [] }, embeds: [{ title: clipMarkdown(`${alert.icon} ${alert.headline}`, 256), color: parseInt(colors[alert.level].slice(1), 16), ...(description ? { description } : {}),
      fields: alert.fields.map(([name, value]) => ({ name, value: clipMarkdown(value, 500), inline: true })), timestamp: time.iso, footer: { text: 'cState Monitor' } }] };
  } };

const telegram = { name: 'Telegram', fix: 'the Telegram bot token and chat id',
  problem(target, env) {
    if (!envName(target.tokenEnv)) return 'tokenEnv must name the environment variable that holds the bot token';
    if (!token(target, env)) return `${target.tokenEnv} is not set`;
    if (!/^\d{3,20}:[\w-]{20,100}$/.test(token(target, env))) return 'the bot token does not look like a token from @BotFather';
    if (!/^(-?\d{1,20}|@[A-Za-z]\w{3,31})$/.test(String(target.chat ?? ''))) return 'the chat must be a number or a public @name';
    if (target.thread !== undefined && !/^\d{1,15}$/.test(String(target.thread))) return 'the thread must be a number';
    if (target.api !== undefined) { try { const url = new URL(target.api); if (!secure(url) || url.username || url.password) return 'the API address must use HTTPS and no credentials'; } catch { return 'the API address is not a valid URL'; } }
    return null;
  },
  request(target, body, env) {
    return { url: `${(target.api || 'https://api.telegram.org').replace(/\/+$/, '')}/bot${token(target, env)}/sendMessage`,
      body: { chat_id: String(target.chat), ...(target.thread !== undefined ? { message_thread_id: Number(target.thread) } : {}), link_preview_options: { is_disabled: true }, ...body } };
  },
  text: text => ({ text: clip(text, 4000) }),
  message(alert, { time, link }) {
    const text = [`${alert.icon} <b>${html(clip(alert.headline, 300))}</b>`, ...alert.fields.map(([name, value]) => `${html(name)}: ${html(clip(value, 400))}`), `Time: ${time.text}`].join('\n');
    return { parse_mode: 'HTML', text: [text, alert.summary && html(clip(alert.summary, 1500)), link && `<a href="${html(link.url).replace(/"/g, '&quot;')}">${link.label}</a>`].filter(Boolean).join('\n\n') };
  } };

const teamsCard = (body, actions) => ({ type: 'message', attachments: [{ contentType: 'application/vnd.microsoft.card.adaptive',
  content: { $schema: 'http://adaptivecards.io/schemas/adaptive-card.json', type: 'AdaptiveCard', version: '1.4', body, ...(actions ? { actions } : {}) } }] });
const teams = { ...webhook, name: 'Teams', fix: 'the Teams workflow URL', text: text => teamsCard([{ type: 'TextBlock', text, wrap: true }]),
  message(alert, { time, link }) {
    const stamp = time.iso.replace(/\.\d+Z$/, 'Z');
    return teamsCard([
      { type: 'TextBlock', text: noLinks(`${alert.icon} ${clip(alert.headline, 300)}`), weight: 'Bolder', size: 'Medium', color: { bad: 'Attention', warn: 'Warning', good: 'Good', info: 'Default' }[alert.level], wrap: true },
      ...(alert.fields.length ? [{ type: 'FactSet', facts: alert.fields.map(([title, value]) => ({ title, value: noLinks(clip(value, 400)) })) }] : []),
      ...(alert.summary ? [{ type: 'TextBlock', text: noLinks(clip(alert.summary, 2000)), wrap: true }] : []),
      { type: 'TextBlock', text: `{{DATE(${stamp}, SHORT)}} {{TIME(${stamp})}} · cState Monitor`, isSubtle: true, size: 'Small', wrap: true },
    ], link && [{ type: 'Action.OpenUrl', title: link.label, url: link.url }]);
  } };

const googleChat = { ...webhook, name: 'Google Chat', fix: 'the Google Chat webhook URL', text: text => ({ text }),
  message(alert, { time, link }) {
    const widgets = [...alert.fields, ['Time', time.text]].map(([topLabel, value]) => ({ decoratedText: { topLabel, text: html(clip(value, 400)), wrapText: true } }));
    if (alert.summary) widgets.push({ textParagraph: { text: html(clip(alert.summary, 2000)) } });
    if (link) widgets.push({ buttonList: { buttons: [{ text: link.label, onClick: { openLink: { url: link.url } } }] } });
    const title = `${alert.icon} ${clip(alert.headline, 300)}`;
    return { fallbackText: [title, ...lines(alert).slice(0, 2)].join(' · '), cardsV2: [{ cardId: 'cstate-alert', card: { header: { title, subtitle: 'cState Monitor' }, sections: [{ widgets }] } }] };
  } };

const mattermost = { ...webhook, name: 'Mattermost', fix: 'the Mattermost webhook URL', text: text => ({ text: noMentions(text) }),
  message(alert, { time, link }) {
    const safe = (value, max) => noMentions(clipMarkdown(value, max)), title = `${alert.icon} ${alert.headline}`;
    const text = [alert.summary && safe(alert.summary, 2000), link && `[${link.label}](${link.url.replace(/\(/g, '%28').replace(/\)/g, '%29')})`].filter(Boolean).join('\n\n');
    return { attachments: [{ fallback: noMentions(clip([title, ...lines(alert).slice(0, 2)].join(' · '), 600)), color: colors[alert.level], title: safe(title, 300), ...(text ? { text } : {}),
      fields: [...alert.fields, ['Time', time.text]].map(([title, value]) => ({ short: true, title, value: safe(value, 400) })), footer: 'cState Monitor' }] };
  } };

const ntfyTopic = target => { const url = new URL(target.url), parts = url.pathname.split('/').filter(Boolean); return { root: url.origin + '/', topic: parts.length === 1 ? parts[0] : '' }; };
const ntfy = { name: 'ntfy', fix: 'the ntfy topic address and token',
  problem(target, env) {
    const problem = webhookProblem(target); if (problem) return problem.replace('webhook URL', 'topic address');
    if (!/^[\w-]{1,64}$/.test(ntfyTopic(target).topic)) return 'the topic address must look like https://ntfy.sh/my-topic';
    if (target.tokenEnv !== undefined && !envName(target.tokenEnv)) return 'tokenEnv must name the environment variable that holds the access token';
    return target.tokenEnv && !token(target, env) ? `${target.tokenEnv} is not set` : null;
  },
  request(target, body, env) {
    const { root, topic } = ntfyTopic(target);
    return { url: root, body: { topic, ...body }, headers: target.tokenEnv ? { Authorization: 'Bearer ' + token(target, env) } : {} };
  },
  text: text => ({ message: clip(text, 1200) }),
  // ntfy turns a message over 4,096 bytes into a file, so the parts stay short.
  message: (alert, { time, link }) => ({ title: `${alert.icon} ${clip(alert.headline, 200)}`, priority: alert.urgent ? 5 : alert.level === 'bad' ? 4 : 3, ...(link ? { click: link.url } : {}),
    message: [[...alert.fields.map(([name, value]) => `${name}: ${clip(value, 150)}`), `Time: ${time.text}`].join('\n'), alert.summary && clip(alert.summary, 600)].filter(Boolean).join('\n\n') }) };

const providers = { slack, discord, telegram, teams, 'google-chat': googleChat, mattermost, ntfy };
export const chatKinds = Object.freeze(Object.keys(providers));
export const isChat = target => Object.hasOwn(providers, target?.kind ?? '');
export const providerName = target => providers[target.kind].name;
export const providerFix = target => providers[target.kind].fix;

// Returns a reason string when the target cannot be used, otherwise null. The reason holds no secret.
export function targetProblem(target, env = process.env) {
  if (!/^[a-z0-9-]{1,80}$/.test(target?.id || '')) return 'the id must use a-z, 0-9 and -';
  if (!isChat(target)) return 'the kind is not known';
  if (target.events !== undefined && (!Array.isArray(target.events) || !target.events.length)) return 'events must be a non-empty list';
  return providers[target.kind].problem(target, env);
}

// ---------- links and time ----------
// Only an address that other people can open. A loopback address helps nobody, and Discord and Telegram refuse it.
function publicURL(value) {
  let url;
  try { url = new URL(value); } catch { return null; }
  return ['http:', 'https:'].includes(url.protocol) && !url.username && !url.password && !loopback.includes(url.hostname) ? url : null;
}
function siteLink(siteURL, filePath) {
  const base = publicURL(siteURL);
  if (!base) return null;
  base.hash = ''; base.search = '';
  if (!base.pathname.endsWith('/')) base.pathname += '/';
  // Hugo publishes content/<section>/<name>.md at <section>/<name>/.
  const match = /^content\/([a-z0-9-]+)\/([a-z0-9][a-z0-9-]*)\.md$/.exec(filePath || '');
  return match ? new URL(`${match[1]}/${match[2]}/`, base).href : base.href;
}
function linkFor(link, data, { siteURL, dashboardURL }) {
  if (typeof link === 'object' && link) { const url = publicURL(link.url); return url && { url: url.href, label: link.label }; }
  if (link === 'dashboard') { const url = publicURL(dashboardURL); return url && { url: url.href, label: 'Open cState Monitor' }; }
  // Record events from maintenance reminders carry no filePath; incident
  // records always publish at content/issues/monitorbot-<id>.md.
  const filePath = link !== 'record' ? null : data.filePath || (/^[a-z0-9][a-z0-9-]{0,79}$/.test(data.id || '') ? `content/issues/monitorbot-${data.id}.md` : null);
  const url = siteLink(siteURL, filePath);
  return url && { url, label: filePath ? (data.kind === 'maintenance' ? 'View maintenance' : 'View incident') : 'Open status page' };
}
function timeOf(at) {
  const date = new Date(Number.isFinite(at) ? at : Date.now()), iso = date.toISOString();
  return { iso, unix: Math.floor(date.getTime() / 1000), text: iso.slice(0, 16).replace('T', ' ') + ' UTC' };
}

// ---------- messages ----------
const render = (target, alert, data, context) => providers[target.kind].message({ ...alert, summary: typeof alert.summary === 'string' ? alert.summary.trim() : '' }, { time: timeOf(context.at), link: linkFor(alert.link, data, context) });
// The message for one outbox event, or null when chat has nothing to say about it.
export function chatMessage(target, type, data = {}, context = {}) {
  const alert = describeEvent(type, data);
  return alert && render(target, alert, data, context);
}
// The message of `monitorbot alerts-test`. It also says what this target will get.
export function chatTestMessage(target, context = {}) {
  const groups = groupsOf(expandEvents(target.events || defaultGroups).events);
  return render(target, { icon: '👋', level: 'info', headline: 'Test message from cState Monitor', fields: [['Channel', `${providerName(target)} alerts`], ['State', 'Connected']],
    summary: `You get these alerts here: ${groups.join(', ') || 'none'}.`, link: 'status' }, {}, context);
}
// One plain line, for managed subscribers.
export const chatText = (target, text) => providers[target.kind].text(text);

// ---------- sending ----------
function networkReason(error) {
  // Node puts errno strings (ECONNREFUSED) on cause.code; a timeout is a DOMException named TimeoutError.
  const code = [error?.cause?.code, error?.code, error?.name].find(value => typeof value === 'string' && value) || 'error';
  return String(code).replace(/[^\w-]/g, '').slice(0, 40) || 'error';
}
// The provider's own words, cleaned for a log line. An answer that repeats a secret is not used.
async function answerOf(response, secrets) {
  let text = '', body = null;
  try { text = typeof response.text === 'function' ? (await response.text()).slice(0, 4000).trim() : ''; } catch { return {}; /* The status code alone is enough. */ }
  try { body = JSON.parse(text); } catch { /* Slack answers in plain text. */ }
  const said = body && typeof body === 'object' ? [body.description, body.message, body.error?.message, body.error].find(value => typeof value === 'string') || '' : text.startsWith('<') ? '' : text;
  return { body, detail: secrets.some(secret => said.includes(secret)) ? '' : said.replace(/[^\w .,:()'-]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 120) };
}

// Posts one message. Throws ChatDeliveryError with a log-safe detail.
export async function sendChatMessage(target, message, { fetchImpl = fetch, env = process.env, timeoutMs = 10000 } = {}) {
  const { url, body, headers } = providers[target.kind].request(target, message, env);
  let response;
  try {
    response = await fetchImpl(url, { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(timeoutMs), headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(body) });
  } catch (error) { throw new ChatDeliveryError(`network error (${networkReason(error)})`); }
  if (response.ok) { await response.body?.cancel?.(); return; }
  const secrets = [token(target, env), ...String(target.url || '').split(/[/?=&]/)].filter(part => part.length >= 12);
  const answer = await answerOf(response, secrets), status = Number(response.status) || 0, detail = `HTTP ${status || 'error'}${answer.detail ? ' ' + answer.detail : ''}`;
  if (status === 429) {
    const seconds = [response.headers?.get?.('retry-after'), answer.body?.parameters?.retry_after, answer.body?.retry_after].map(Number).find(value => Number.isFinite(value) && value > 0);
    throw new ChatDeliveryError(detail, { retryAfter: seconds ? Math.min(seconds, 3600) * 1000 : undefined });
  }
  // Other 4xx answers (a deleted webhook, a bot outside the chat, a refused message)
  // do not succeed on retry; only a configuration change fixes them.
  throw new ChatDeliveryError(detail, { permanent: status >= 400 && status < 500 && status !== 408 });
}
