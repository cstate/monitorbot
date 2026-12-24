import path from 'node:path';

function json(name, fallback) {
  try { return process.env[name] ? JSON.parse(process.env[name]) : fallback; }
  catch { throw new Error(`${name} must contain valid JSON.`); }
}
const setting = name => (process.env[name] || '').trim();
// The short form of a chat target: one address for each provider, as "<kind>-alerts".
// MONITORBOT_ALERT_EVENTS chooses what they post, for example "checks,incidents" or "-asks".
// MONITORBOT_ALERT_SEVERITY is the lowest severity of a security finding that they post.
function withChatAlerts(targets) {
  if (!Array.isArray(targets)) return targets;
  const events = setting('MONITORBOT_ALERT_EVENTS').split(',').map(name => name.trim()).filter(Boolean), short = [];
  for (const [kind, name] of [['slack', 'MONITORBOT_SLACK_WEBHOOK_URL'], ['discord', 'MONITORBOT_DISCORD_WEBHOOK_URL'], ['teams', 'MONITORBOT_TEAMS_WEBHOOK_URL'],
    ['google-chat', 'MONITORBOT_GOOGLE_CHAT_WEBHOOK_URL'], ['mattermost', 'MONITORBOT_MATTERMOST_WEBHOOK_URL'], ['ntfy', 'MONITORBOT_NTFY_URL']]) if (setting(name)) short.push({ kind, url: setting(name) });
  if (setting('MONITORBOT_NTFY_URL') && setting('MONITORBOT_NTFY_TOKEN')) short.find(target => target.kind === 'ntfy').tokenEnv = 'MONITORBOT_NTFY_TOKEN';
  if (setting('MONITORBOT_TELEGRAM_BOT_TOKEN') || setting('MONITORBOT_TELEGRAM_CHAT_ID')) short.push({ kind: 'telegram', tokenEnv: 'MONITORBOT_TELEGRAM_BOT_TOKEN', chat: setting('MONITORBOT_TELEGRAM_CHAT_ID'),
    ...(setting('MONITORBOT_TELEGRAM_THREAD_ID') ? { thread: setting('MONITORBOT_TELEGRAM_THREAD_ID') } : {}) });
  return [...targets, ...short.map(target => ({ id: `${target.kind}-alerts`, ...target, ...(events.length ? { events } : {}), ...(setting('MONITORBOT_ALERT_SEVERITY') ? { severity: setting('MONITORBOT_ALERT_SEVERITY').toLowerCase() } : {}) })).filter(target => !targets.some(other => other?.id === target.id))];
}
export default {
  enabled: process.env.MONITORBOT_API_ENABLED === 'true',
  dashboard: process.env.MONITORBOT_DASHBOARD === 'true',
  host: process.env.MONITORBOT_API_HOST || '127.0.0.1',
  port: Number(process.env.MONITORBOT_API_PORT || 8081),
  stateDirectory: process.env.MONITORBOT_STATE_DIR || path.resolve('.monitorbot'),
  tokens: json('MONITORBOT_API_TOKENS', process.env.MONITORBOT_API_TOKEN ? [
    { token: process.env.MONITORBOT_API_TOKEN, scopes: ['read', 'write', 'control'] },
  ] : []),
  // Environment variables that checks and push topics from the API may name. See monitoring/env-names.js.
  checkEnv: setting('MONITORBOT_CHECK_ENV').split(',').map(name => name.trim()).filter(Boolean),
  // Reverse proxies whose X-Forwarded-For is believed, besides this computer. See api/clients.js.
  trustedProxies: setting('MONITORBOT_TRUSTED_PROXIES').split(',').map(name => name.trim()).filter(Boolean),
  workers:json('MONITORBOT_WORKERS',[]),
  team: {enabled:process.env.MONITORBOT_LOCAL_SIGNIN==='true',secureCookie:process.env.MONITORBOT_SESSION_SECURE!=='false',proxy:{enabled:process.env.MONITORBOT_IDENTITY_PROXY_ENABLED==='true',secret:process.env.MONITORBOT_IDENTITY_PROXY_SECRET,users:json('MONITORBOT_IDENTITY_PROXY_USERS',{}),trustedAddresses:json('MONITORBOT_IDENTITY_PROXY_ADDRESSES',['127.0.0.1','::1'])}},
  hooks: json('MONITORBOT_INBOUND_HOOKS', []),
  slack: {enabled:process.env.MONITORBOT_SLACK_ENABLED==='true',signingSecret:process.env.MONITORBOT_SLACK_SIGNING_SECRET,teamId:process.env.MONITORBOT_SLACK_TEAM_ID,appId:process.env.MONITORBOT_SLACK_APP_ID,users:json('MONITORBOT_SLACK_USERS', {})},
  mailSources: json('MONITORBOT_MAIL_SOURCES', []),
  integrations: json('MONITORBOT_ALERT_SOURCES', []),
  outbound: withChatAlerts(json('MONITORBOT_OUTBOUND_HOOKS', [])),
  // The address of the console, for the link in alerts about pages, asks, security and devices.
  dashboardURL: setting('MONITORBOT_DASHBOARD_URL') || undefined,
  cloudWebhookUrl: (process.env.MONITORBOT_CLOUD_WEBHOOK_URL || '').trim(),
  cloudWebhookSecret: process.env.MONITORBOT_CLOUD_WEBHOOK_SECRET || '',
  // Agent skills are on by default. MONITORBOT_SKILLS=off (or false, 0) is the opt-out.
  skills: { enabled: !['off', 'false', '0'].includes((process.env.MONITORBOT_SKILLS || '').trim().toLowerCase()),
    directory: process.env.MONITORBOT_SKILLS_DIR || path.join(process.env.MONITORBOT_STATE_DIR || path.resolve('.monitorbot'), 'skills'),
    environment: (process.env.MONITORBOT_ENVIRONMENT || '').trim() || null },
  security: { enabled: process.env.MONITORBOT_SECURITY_ENABLED === 'true' },
  // The Mac app sets these. See setup/site.js and response/this-computer.js.
  site: { adopt: process.env.MONITORBOT_SITE_ADOPT === 'true' && !!process.env.LOCAL_CSTATE_PATH, pull: process.env.MONITORBOT_SITE_PULL === 'true' },
  engineFile: setting('MONITORBOT_ENGINE_FILE') || null,
  upstreamSources: json('MONITORBOT_UPSTREAM_SOURCES', []),
  upstreamPollSeconds: Number(process.env.MONITORBOT_UPSTREAM_POLL_SECONDS || 0),
  upstreamAutoPublish:process.env.MONITORBOT_UPSTREAM_AUTO_PUBLISH==='true',
  metricSources: json('MONITORBOT_METRIC_SOURCES', []),
  metricPollSeconds: Number(process.env.MONITORBOT_METRIC_POLL_SECONDS || 0),
  metricAutoPublish: process.env.MONITORBOT_METRIC_AUTO_PUBLISH === 'true',
  subscriptions: {
    enabled: process.env.MONITORBOT_SUBSCRIPTIONS_ENABLED === 'true',
    email: !!process.env.MONITORBOT_SMTP_URL && !!process.env.MONITORBOT_EMAIL_FROM,
    siteURL: process.env.MONITORBOT_PUBLIC_SITE_URL,
    publicOrigins: json('MONITORBOT_PUBLIC_ORIGINS', []),
    vapidPublicKey: process.env.MONITORBOT_VAPID_PUBLIC_KEY,
    pushHosts: json('MONITORBOT_PUSH_HOSTS', ['fcm.googleapis.com', 'updates.push.services.mozilla.com', 'push.apple.com', 'notify.windows.com']),
    targets: json('MONITORBOT_OUTBOUND_HOOKS', []),
    batch: Number(process.env.MONITORBOT_SUBSCRIBER_BATCH || 10), // messages to subscribers each second
  },
  maxBodyBytes: 131072,
  maxImportBytes: 10 * 1024 * 1024,
  rateLimit: Number(process.env.MONITORBOT_API_RATE_LIMIT || 120),
};
