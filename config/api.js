import path from 'node:path';

function json(name, fallback) {
  try { return process.env[name] ? JSON.parse(process.env[name]) : fallback; }
  catch { throw new Error(`${name} must contain valid JSON.`); }
}
export default {
  enabled: process.env.MONITORBOT_API_ENABLED === 'true',
  host: process.env.MONITORBOT_API_HOST || '127.0.0.1',
  port: Number(process.env.MONITORBOT_API_PORT || 8081),
  stateDirectory: process.env.MONITORBOT_STATE_DIR || path.resolve('.monitorbot'),
  tokens: json('MONITORBOT_API_TOKENS', process.env.MONITORBOT_API_TOKEN ? [
    { token: process.env.MONITORBOT_API_TOKEN, scopes: ['read', 'write', 'control'] },
  ] : []),
  hooks: json('MONITORBOT_INBOUND_HOOKS', []),
  outbound: json('MONITORBOT_OUTBOUND_HOOKS', []),
  maxBodyBytes: 131072,
  rateLimit: 120,
};
