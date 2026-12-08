#!/usr/bin/env node
import fs from 'node:fs';

const [command = 'status', id, filename] = process.argv.slice(2);
const token = process.env.MONITORBOT_API_TOKEN;
if (!token) throw new Error('Set MONITORBOT_API_TOKEN in the environment.');
const base = new URL(process.env.MONITORBOT_API_URL || 'http://127.0.0.1:8081/');
if (!['http:', 'https:'].includes(base.protocol) || base.username || base.password || base.search || base.hash ||
    (base.protocol === 'http:' && !['127.0.0.1', 'localhost', '[::1]'].includes(base.hostname))) throw new Error('Use HTTPS for remote APIs or HTTP on loopback.');
const routes = { status: ['GET', 'status'], monitors: ['GET', 'monitors'], records: ['GET', 'records'],
  create: ['POST', 'records'], update: ['PATCH', `records/${encodeURIComponent(id || '')}`],
  resolve: ['POST', `incidents/${encodeURIComponent(id || '')}/resolve`],
  run: ['POST', `monitors/${encodeURIComponent(id || '')}/run`], pause: ['POST', `monitors/${encodeURIComponent(id || '')}/pause`], resume: ['POST', `monitors/${encodeURIComponent(id || '')}/resume`] };
routes.enable=['POST',`monitors/${encodeURIComponent(id || '')}/enable`];
routes.disable=['POST',`monitors/${encodeURIComponent(id || '')}/disable`];
routes.oncall=['GET','oncall'];
routes['monitor-show']=['GET',`monitors/${encodeURIComponent(id || '')}`];
routes['monitor-edit']=['PATCH',`monitors/${encodeURIComponent(id || '')}`];
routes['monitor-clone']=['POST',`monitors/${encodeURIComponent(id || '')}/clone`];
routes.archive=['POST',`monitors/${encodeURIComponent(id || '')}/archive`];
routes.restore=['POST',`monitors/${encodeURIComponent(id || '')}/restore`];
routes['monitor-export']=['GET','monitors/export'];
routes.preview=['POST','records/preview'];
routes.uptime=['GET',`monitors/${encodeURIComponent(id || '')}/uptime`];
if(command==='request'){
  const endpoint=filename || '';if(!/^[A-Z]+$/.test(id || '')||!endpoint.startsWith('v1/')||endpoint.includes('..')||endpoint.includes('://'))throw new Error('Use request METHOD v1/path [body.json].');
  routes.request=[id,endpoint.slice(3)];
}
if (!routes[command]) throw new Error('Use status, monitors, monitor-show/edit/clone/export, archive, restore, records, preview, create, update, resolve, run, pause, resume, enable, disable, uptime, oncall, or request METHOD v1/path [body.json].');
const [method, endpoint] = routes[command];
let body;
if (['create', 'update', 'preview', 'monitor-edit', 'monitor-clone'].includes(command)) body = fs.readFileSync((['create','preview'].includes(command) ? id : filename) || 0, 'utf8');
if(command==='request'&&process.argv[5])body=fs.readFileSync(process.argv[5],'utf8');
if (['resolve','archive','restore'].includes(command)) body = '{}';
const { randomUUID } = await import('node:crypto');
const response = await fetch(new URL('v1/' + endpoint, base.href.replace(/\/?$/, '/')), { method, redirect: 'error', signal: AbortSignal.timeout(60000), headers: {
  Authorization: `Bearer ${token}`, 'Content-Type': 'application/json',
  'Idempotency-Key': process.env.MONITORBOT_REQUEST_ID || randomUUID(),
  ...(process.env.MONITORBOT_REVISION ? { 'If-Match': `"${process.env.MONITORBOT_REVISION}"` } : {}),
}, ...(body ? { body } : {}) });
console.log(JSON.stringify(await response.json(), null, 2));
if (!response.ok) process.exitCode = 1;
