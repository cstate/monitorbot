import path from 'node:path';

function json(name, fallback) {
  try { return process.env[name] ? JSON.parse(process.env[name]) : fallback; }
  catch { throw new Error(`${name} must contain valid JSON.`); }
}
// MONITORBOT_SLACK_WEBHOOK_URL is the short form of a Slack outbound target:
// check failures/recoveries and incident changes post to that channel.
function withSlackWebhook(targets) {
  const url = (process.env.MONITORBOT_SLACK_WEBHOOK_URL || '').trim();
  if (!url || !Array.isArray(targets) || targets.some(target => target?.id === 'slack-alerts')) return targets;
  return [...targets, { id: 'slack-alerts', kind: 'slack', url }];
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
  workers:json('MONITORBOT_WORKERS',[]),
  team: {enabled:process.env.MONITORBOT_LOCAL_SIGNIN==='true',secureCookie:process.env.MONITORBOT_SESSION_SECURE!=='false',proxy:{enabled:process.env.MONITORBOT_IDENTITY_PROXY_ENABLED==='true',secret:process.env.MONITORBOT_IDENTITY_PROXY_SECRET,users:json('MONITORBOT_IDENTITY_PROXY_USERS',{}),trustedAddresses:json('MONITORBOT_IDENTITY_PROXY_ADDRESSES',['127.0.0.1','::1'])}},
  hooks: json('MONITORBOT_INBOUND_HOOKS', []),
  slack: {enabled:process.env.MONITORBOT_SLACK_ENABLED==='true',signingSecret:process.env.MONITORBOT_SLACK_SIGNING_SECRET,teamId:process.env.MONITORBOT_SLACK_TEAM_ID,appId:process.env.MONITORBOT_SLACK_APP_ID,users:json('MONITORBOT_SLACK_USERS', {})},
  mailSources: json('MONITORBOT_MAIL_SOURCES', []),
  integrations: json('MONITORBOT_ALERT_SOURCES', []),
  outbound: withSlackWebhook(json('MONITORBOT_OUTBOUND_HOOKS', [])),
  cloudWebhookUrl: (process.env.MONITORBOT_CLOUD_WEBHOOK_URL || '').trim(),
  cloudWebhookSecret: process.env.MONITORBOT_CLOUD_WEBHOOK_SECRET || '',
  // Agent skills are on by default. MONITORBOT_SKILLS=off (or false, 0) is the opt-out.
  skills: { enabled: !['off', 'false', '0'].includes((process.env.MONITORBOT_SKILLS || '').trim().toLowerCase()),
    directory: process.env.MONITORBOT_SKILLS_DIR || path.join(process.env.MONITORBOT_STATE_DIR || path.resolve('.monitorbot'), 'skills'),
    environment: (process.env.MONITORBOT_ENVIRONMENT || '').trim() || null },
  security: { enabled: process.env.MONITORBOT_SECURITY_ENABLED === 'true' },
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
  },
  maxBodyBytes: 131072,
  maxImportBytes: 10 * 1024 * 1024,
  rateLimit: Number(process.env.MONITORBOT_API_RATE_LIMIT || 120),
};
