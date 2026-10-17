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
if (!routes[command]) throw new Error('Use status, monitors, records, create, update, resolve, run, pause, or resume.');
const [method, endpoint] = routes[command];
let body;
if (['create', 'update'].includes(command)) body = fs.readFileSync((command === 'create' ? id : filename) || 0, 'utf8');
if (command === 'resolve') body = '{}';
const { randomUUID } = await import('node:crypto');
const response = await fetch(new URL('v1/' + endpoint, base.href.replace(/\/?$/, '/')), { method, redirect: 'error', signal: AbortSignal.timeout(60000), headers: {
  Authorization: `Bearer ${token}`, 'Content-Type': 'application/json',
  'Idempotency-Key': process.env.MONITORBOT_REQUEST_ID || randomUUID(),
  ...(process.env.MONITORBOT_REVISION ? { 'If-Match': `"${process.env.MONITORBOT_REVISION}"` } : {}),
}, ...(body ? { body } : {}) });
console.log(JSON.stringify(await response.json(), null, 2));
if (!response.ok) process.exitCode = 1;
