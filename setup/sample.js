import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import { fileURLToPath } from 'node:url';
import { once } from 'node:events';
import { execFileSync, spawn } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import { SampleFiles } from '../api/samples.js';
import { smtpCapture } from './smtp-capture.js';

const minute = 60000, hour = 60 * minute, day = 24 * hour;

// A MonitorBot of a made-up company, with 30 days of history, for a demo account or a store review.
// Each start builds everything again, so changes by a visitor last until the next start. All checks,
// mail and pushes go to this process. MonitorBot itself runs unchanged, so every button works.
export async function sample({ directory }) {
  const token = process.env.MONITORBOT_SAMPLE_TOKEN || '';
  if (token.length < 32) throw new Error('Set MONITORBOT_SAMPLE_TOKEN to a random token of 32 or more characters.');
  const root = fileURLToPath(new URL('../', import.meta.url)), port = Number(process.env.MONITORBOT_SAMPLE_PORT || 8145), targetPort = port + 1;
  // With a domain (its names must lead to this machine) the checks show real-looking addresses.
  const domain = process.env.MONITORBOT_SAMPLE_DOMAIN || '', address = name => `http://${domain ? `${name}.${domain}` : 'localhost'}:${targetPort}`;
  const work = path.join(directory, 'sample'), marker = path.join(work, '.cstate-sample');
  // Only a folder that an earlier sample made is replaced.
  if (fs.existsSync(work)) { if (!fs.existsSync(marker)) throw new Error(`${work} is not a sample folder. It was kept.`); fs.rmSync(work, { recursive: true }); }
  fs.mkdirSync(path.join(work, 'site/content/issues'), { recursive: true, mode: 0o700 }); fs.writeFileSync(marker, '');
  const smtp = await smtpCapture(), now = Date.now(), iso = at => new Date(at).toISOString();

  const target = http.createServer((req, res) => {
    req.resume();
    const down = req.url.startsWith('/thumbnails'), delay = { '/checkout': 90, '/search': 45 }[req.url] || 12;
    setTimeout(() => { res.writeHead(down ? 503 : 200, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(down ? { error: 'worker pool exhausted' } : { ready: true })); }, delay + Math.random() * delay);
  });
  target.listen(targetPort, '127.0.0.1'); await once(target, 'listening');

  const secret = randomBytes(24).toString('hex');
  const monitors = [
    { id: 'website', name: 'Website', type: 'http', url: address('www') + '/', latency: 62 },
    { id: 'api', name: 'Public API', type: 'api', url: address('api') + '/ready', assertions: [{ type: 'json', path: 'ready', operator: 'equals', value: true }], latency: 38, outages: [[9.2, 47]] },
    { id: 'checkout', name: 'Checkout', type: 'http', url: address('pay') + '/checkout', latency: 148, outages: [[3.4, 26], [21.6, 12]] },
    { id: 'search', name: 'Search', type: 'http', url: address('search') + '/search', latency: 85, outages: [[16.1, 71]] },
    { id: 'image-processing', name: 'Image processing', type: 'http', url: address('images') + '/thumbnails', latency: 210, outages: [[0.02, 29]] },
    { id: 'database', name: 'Database', type: 'tcp', host: domain ? `db.${domain}` : 'localhost', portConfig: { port: targetPort }, latency: 3 },
    { id: 'nightly-backup', name: 'Nightly backup', type: 'heartbeat', period: 3600, grace: 600, secret, latency: null },
  ].map(monitor => ({ interval: minute, enabled: true, ...monitor }));

  // The history: one result each 10 minutes for 30 days. An outage is [days ago, minutes].
  const state = path.join(work, 'state'), history = {};
  fs.mkdirSync(state, { mode: 0o700 });
  for (const { id, latency, outages = [] } of monitors) {
    history[id] = [];
    for (let at = now - 30 * day + 5 * minute; at < now; at += 10 * minute) {
      const down = outages.some(([ago, length]) => at >= now - ago * day && at < now - ago * day + length * minute);
      const wave = 1 + 0.25 * Math.sin((at % day) / day * 2 * Math.PI);
      history[id].push({ at, ok: !down, latencyMs: latency === null ? null : Math.max(1, Math.round((down ? 6 : 1) * latency * wave * (0.85 + Math.random() * 0.3))), ...(down ? { reason: 'Unexpected status 503' } : {}) });
    }
  }
  new SampleFiles(path.join(state, 'samples')).save(history);
  const configuration = path.join(work, 'monitorbot.json');
  fs.writeFileSync(configuration, JSON.stringify({ runningMethod: 'cron', checkInterval: minute, monitors: monitors.map(({ latency, outages, ...monitor }) => monitor) }), { mode: 0o600 });

  // Only the settings below reach MonitorBot, not the ones of this shell.
  const env = { PATH: process.env.PATH, HOME: work, NODE_ENV: 'production', MONITORBOT_CONFIG: configuration, MONITORBOT_STATE_DIR: state, MONITORBOT_API_ENABLED: 'true', MONITORBOT_DASHBOARD: 'true',
    MONITORBOT_API_HOST: '127.0.0.1', MONITORBOT_API_PORT: String(port), MONITORBOT_API_TOKENS: JSON.stringify([{ token, scopes: ['read', 'write', 'control', 'respond', 'security', 'agent', 'admin'] }]), MONITORBOT_API_RATE_LIMIT: '600',
    TESTMODE: 'false', DEPLOYMENT_METHOD: 'local', LOCAL_CSTATE_PATH: path.join(work, 'site'), MONITORBOT_SMTP_URL: smtp.url, MONITORBOT_EMAIL_FROM: 'status@acme.example',
    MONITORBOT_SECURITY_ENABLED: 'true', MONITORBOT_ENVIRONMENT: 'Sample' };
  const backend = spawn(process.execPath, [path.join(root, 'index.js')], { cwd: work, stdio: ['ignore', 'ignore', 'inherit'], env });
  let beat, stopping = false;
  const stop = () => {
    if (stopping) return; stopping = true; clearInterval(beat);
    backend.kill('SIGTERM'); target.closeAllConnections(); target.close(); smtp.close();
    setTimeout(() => backend.kill('SIGKILL'), 5000).unref();
  };
  process.once('SIGINT', stop); process.once('SIGTERM', stop);
  backend.once('exit', code => { if (!stopping) process.exitCode = code || 1; stop(); });

  const base = `http://127.0.0.1:${port}/v1`;
  const call = async (method, route, body) => {
    const response = await fetch(base + route, { method, headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json', 'Idempotency-Key': randomUUID() }, body: body && JSON.stringify(body) });
    if (!response.ok) throw new Error(`${method} ${route}: ${response.status} ${await response.text()}`);
    return response.json();
  };
  const signal = () => fetch(`${base}/heartbeats/nightly-backup/${secret}/success`, { method: 'POST' }).catch(() => {});
  try {
    for (let tries = 0; ; tries++) {
      try { await call('GET', '/status'); break; } catch (error) { if (stopping || tries > 100) throw error; await new Promise(resolve => setTimeout(resolve, 200)); }
    }
    await signal(); beat = setInterval(signal, 10 * minute);
    await fill({ call, now, iso, work, push: address('push') });
    console.log(`Sample MonitorBot on http://127.0.0.1:${port}. Everything in it is made up.`);
  } catch (error) { stop(); throw error; }
}

async function fill({ call, now, iso, work, push }) {
  // On call
  for (const [id, name] of [['maya', 'Maya Chen'], ['jonas', 'Jonas Berg'], ['priya', 'Priya Nair']])
    await call('POST', '/oncall/members', { id, name, email: `${id}@acme.example`, push: { channel: 'ntfy', url: `${push}/${id}` }, preferences: { shifts: false } });
  await call('POST', '/oncall/schedules', { id: 'platform', name: 'Platform', members: ['maya', 'jonas', 'priya'], start: iso(now - 10 * day), rotationHours: 168, timezone: 'UTC', escalations: [{ afterMinutes: 1440, members: ['jonas'] }] });
  await call('POST', '/oncall/routes', { routes: [{ scheduleId: 'platform' }] });
  await call('POST', '/oncall/pages', { id: 'image-processing', scheduleId: 'platform', monitorId: 'image-processing', title: 'Image processing check failed' });

  // Incidents, a planned maintenance and a release note
  const past = (id, title, severity, affected, ago, minutes, summary, body) => call('POST', '/records', { id, recordType: 'incident', title, severity, affected, date: iso(now - ago * day), state: 'completed', resolvedAt: iso(now - ago * day + minutes * minute), summary, body });
  await past('checkout-errors', 'Some card payments failed', 'disrupted', ['Checkout'], 3.4, 26, 'A payment provider returned errors for part of the card payments.', 'We sent payments through the second provider. Failed payments were not charged.');
  await past('api-down', 'Public API did not answer', 'down', ['Public API'], 9.2, 47, 'A deploy used up all database connections.', 'We rolled the deploy back and set a lower connection limit for each server.');
  await past('slow-search', 'Search was slow', 'notice', ['Search'], 16.1, 71, 'An index rebuild ran during the day.', 'The rebuild now runs at night.');
  await call('POST', '/records', { id: 'database-upgrade', recordType: 'incident', kind: 'maintenance', title: 'Database upgrade', severity: 'notice', affected: ['Database'], state: 'active', scheduledStart: iso(now + 2 * day), scheduledEnd: iso(now + 2 * day + hour), summary: 'Read-only mode for up to 10 minutes.', body: 'You can read all data during the upgrade. Changes wait until it is finished.' });
  await call('POST', '/records', { id: 'release-4-2', recordType: 'release-note', title: 'Version 4.2', date: iso(now - 5 * day), summary: 'Faster image uploads and a new search page.', body: '- Uploads are about twice as fast.\n- Search has filters for date and type.' });
  await call('PATCH', '/responses/api-down', { lead: 'maya', responders: ['maya', 'jonas'], note: 'Connection count went from 80 to 500 right after the deploy.' });
  await call('PATCH', '/responses/api-down', { task: { title: 'Alert when database connections pass 80%', assignee: 'jonas', status: 'open' } });

  // Questions from agents, alerts and a runbook
  await call('POST', '/asks', { title: 'Restart the image workers?', detail: 'All 8 workers wait for the same lock. A restart clears it. 214 uploads wait in the queue and none is lost.', agent: 'Claude Code', device: 'ops-1', kind: 'approval', expiresIn: 86400 });
  await call('POST', '/asks', { title: 'Which region gets the new cache first?', detail: 'Frankfurt has less traffic now. Virginia has more customers who would notice a gain.', agent: 'Codex', device: 'build-2', kind: 'question', expiresIn: 86400 });
  await call('POST', '/alerts', { title: 'Disk of db-1 is 82% full', message: 'It grows about 1% a day. The oldest logs can go.', level: 'time-sensitive', source: 'db-1', key: 'db-1-disk' });
  await call('POST', '/alerts', { title: 'Version 4.2.1 is live', message: 'All 6 servers answer with the new version.', level: 'quiet', source: 'Deploy' });
  await call('PUT', '/skills/restart-image-workers', { files: [{ path: 'SKILL.md', content: '---\nname: restart-image-workers\ndescription: Restart the image workers without losing uploads. Use when Image processing is down and the queue grows.\n---\n\n# Restart the image workers\n\n1. Check that the queue still accepts uploads.\n2. Restart one worker and wait until it takes a job.\n3. Restart the other workers.\n4. Watch the queue until it is empty.\n' }] });

  // Security: a small repository on this disk, and the report of a scanner for it
  const code = path.join(work, 'storefront'), file = 'src/orders.js', source = "export async function findOrder(db, id) {\n  return db.query(`SELECT * FROM orders WHERE id = '${id}'`);\n}\n\nexport function redirectAfterLogin(req, res) {\n  res.redirect(req.query.next);\n}\n";
  fs.mkdirSync(path.join(code, 'src'), { recursive: true }); fs.writeFileSync(path.join(code, file), source);
  fs.writeFileSync(path.join(code, 'package.json'), JSON.stringify({ name: 'storefront', version: '4.2.1', private: true }, null, 2));
  const git = (...args) => execFileSync('git', ['-c', 'user.name=Acme', '-c', 'user.email=dev@acme.example', '-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null', ...args], { cwd: code, stdio: 'ignore', env: { PATH: process.env.PATH, HOME: work } });
  git('init', '-b', 'main'); git('add', '.'); git('commit', '-m', 'Version 4.2.1');
  const { repo } = await call('POST', '/security/repos', { name: 'storefront', url: code, auth_kind: 'local', schedule: 'manual', confirm_rights: true });
  const result = (ruleId, line, score, text, cwe, help) => ({ rule: { id: ruleId, shortDescription: { text }, help: { text: help }, properties: { tags: [cwe], 'security-severity': String(score) } },
    result: { ruleId, message: { text }, locations: [{ physicalLocation: { artifactLocation: { uri: file }, region: { startLine: line, snippet: { text: source.split('\n')[line - 1] } } } }] } });
  const results = [result('sql-injection', 2, 9.1, 'An order id from the request goes into SQL', 'CWE-89', 'Pass the id as a query parameter.'),
    result('open-redirect', 6, 5.4, 'The page after sign-in comes from the address', 'CWE-601', 'Allow only paths of this site.')];
  await call('POST', `/security/repos/${repo.id}/sarif`, { version: '2.1.0', runs: [{ tool: { driver: { name: 'Code scan', rules: results.map(entry => entry.rule) } }, results: results.map(entry => entry.result) }] });
}
