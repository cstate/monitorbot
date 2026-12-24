#!/usr/bin/env node
// Monitor on the Mac of one person. The cState app writes desk.json and starts this file with launchd. The API answers this Mac only.
//   { "kind": "security", "port": 49201, "token": "<64 hex>" }                       checks code, servers and domains
//   { "kind": "page", ..., "folder": "/path/to/site", "branch": "main", "pull": true }   posts to the git repository of a status page
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const file = path.resolve(process.argv[2] || 'desk.json'), home = path.dirname(file), desk = JSON.parse(fs.readFileSync(file, 'utf8'));
if (!Number.isInteger(desk.port) || !/^[0-9a-f]{64}$/.test(desk.token) || !['security', 'page'].includes(desk.kind)) { console.error('desk.json is not complete.'); process.exit(78); }
const config = path.join(home, 'monitorbot.json');
if (!fs.existsSync(config)) fs.writeFileSync(config, JSON.stringify({ runningMethod: 'server', monitors: [] }) + '\n', { mode: 0o600 });
process.chdir(home); process.umask(0o077);
Object.assign(process.env, { MONITORBOT_CONFIG: config, MONITORBOT_STATE_DIR: path.join(home, 'state'), RUNNING_METHOD: 'server', TESTMODE: 'false', MONITORBOT_SKILLS: 'off', MONITORBOT_API_RATE_LIMIT: '1200',
  MONITORBOT_API_ENABLED: 'true', MONITORBOT_API_HOST: '127.0.0.1', MONITORBOT_API_PORT: String(desk.port),
  MONITORBOT_API_TOKENS: JSON.stringify([{ token: desk.token, scopes: ['read', 'write', 'control', 'respond', 'admin', 'security', 'monitors'] }]), ...(desk.engine ? { MONITORBOT_ENGINE_FILE: desk.engine } : {}) });
if (desk.kind === 'security') Object.assign(process.env, { MONITORBOT_SECURITY_ENABLED: 'true', DEPLOYMENT_METHOD: 'local' });
else Object.assign(process.env, { DEPLOYMENT_METHOD: 'git', LOCAL_CSTATE_PATH: desk.folder, GIT_REMOTE: 'origin', GIT_BRANCH: desk.branch || 'main', GIT_TERMINAL_PROMPT: '0', GIT_SSH_COMMAND: process.env.GIT_SSH_COMMAND || 'ssh -o BatchMode=yes', MONITORBOT_SITE_ADOPT: 'true', MONITORBOT_SITE_PULL: String(!!desk.pull) });
await import(new URL('../index.js', import.meta.url));
