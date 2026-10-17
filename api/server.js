import http from 'node:http';
import fs from 'node:fs';
const apiSchema = JSON.parse(fs.readFileSync(new URL('./openapi.json', import.meta.url), 'utf8'));
import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { ApiError, requireValue } from './errors.js';
import { fingerprint } from './records.js';
import { sign } from './events.js';

function equal(a, b) {
  return timingSafeEqual(createHash('sha256').update(String(a)).digest(), createHash('sha256').update(String(b)).digest());
}
function send(res, status, value, headers = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff', ...headers }); res.end(JSON.stringify(value));
}
function parseJson(raw) {
  let parsed;
  try { parsed = JSON.parse(raw); } catch { throw new ApiError(400, 'Invalid JSON.'); }
  requireValue(parsed && typeof parsed === 'object' && !Array.isArray(parsed), 'Expected a JSON object.');
  return parsed;
}
async function body(req, max, parse = true) {
  requireValue(/^application\/json(?:;|$)/i.test(req.headers['content-type'] || ''), 'Use application/json.', 415);
  requireValue(!req.headers['content-encoding'], 'Content encoding is not supported.', 415);
  requireValue(!req.headers['content-length'] || Number(req.headers['content-length']) <= max, 'Request too large.', 413);
  const chunks = []; let size = 0;
  for await (const chunk of req) { size += chunk.length; requireValue(size <= max, 'Request too large.', 413); chunks.push(chunk); }
  const raw = Buffer.concat(chunks);
  return { raw, parsed: parse ? parseJson(raw) : null };
}
export function createApiServer({ config, records, runtime, store }) {
  const tokens = config.tokens || [];
  requireValue(tokens.length && tokens.every(t => typeof t.token === 'string' && t.token.length >= 32 &&
    Array.isArray(t.scopes) && t.scopes.every(s => ['read', 'write', 'control'].includes(s))), 'API tokens require at least 32 characters and explicit read/write/control scopes.');
  const hooks = config.hooks || [];
  requireValue(Array.isArray(hooks) && new Set(hooks.map(h => h.id)).size === hooks.length, 'Hooks need unique ids.');
  for (const hook of hooks) {
    requireValue(/^[a-z0-9-]+$/.test(hook.id) && typeof hook.secret === 'string' && hook.secret.length >= 32, 'Hooks need an id and a secret of at least 32 characters.');
    requireValue(['generic', 'github', 'gitlab'].includes(hook.kind), 'Unknown hook kind.');
    if (hook.kind !== 'generic') requireValue(hook.repository && hook.ref && Array.isArray(hook.monitors), 'Git hooks need repository, ref, and fixed monitor ids.');
  }
  const clients = new Map();
  const rate = config.rateLimit || 120;
  const server = http.createServer({ maxHeaderSize: 16384 }, async (req, res) => {
    try {
      const pathname = new URL(req.url, 'http://localhost').pathname;
      const ip = req.socket.remoteAddress;
      const now = Date.now();
      for (const [key, value] of clients) if (value.until <= now) clients.delete(key);
      requireValue(clients.has(ip) || clients.size < 10000, 'Too many clients.', 429);
      const client = clients.get(ip) || { count: 0, until: now + 60000 }; clients.set(ip, client);
      requireValue(++client.count <= rate, 'Rate limit exceeded.', 429);
      requireValue(!req.headers.origin, 'Browser-origin requests are not enabled.', 403);
      const hook = hooks.find(h => pathname === `/v1/hooks/${h.id}`);
      if (hook && req.method === 'POST') {
        // Authentication precedes JSON parsing. HMAC uses the exact transmitted bytes.
        if (hook.kind === 'gitlab') requireValue(equal(req.headers['x-gitlab-token'] || '', hook.secret), 'Invalid webhook authentication.', 401);
        else requireValue(typeof req.headers[hook.kind === 'github' ? 'x-hub-signature-256' : 'x-cstate-signature'] === 'string', 'Missing webhook signature.', 401);
        const { raw } = await body(req, config.maxBodyBytes || 131072, false);
        let parsed, delivery;
        if (hook.kind === 'generic') {
          const stamp = req.headers['x-cstate-timestamp']; delivery = req.headers['x-cstate-delivery'];
          requireValue(typeof stamp === 'string' && /^\d{10}$/.test(stamp) && Math.abs(now / 1000 - Number(stamp)) < 300 &&
            typeof delivery === 'string' && /^[\w-]{1,100}$/.test(delivery), 'Missing or expired webhook timestamp/delivery.', 401);
          requireValue(equal(req.headers['x-cstate-signature'], sign(hook.secret, stamp, delivery, raw)), 'Invalid webhook signature.', 401);
        } else {
          if (hook.kind === 'github') requireValue(equal(req.headers['x-hub-signature-256'], 'sha256=' + createHmac('sha256', hook.secret).update(raw).digest('hex')), 'Invalid webhook signature.', 401);
          delivery = createHash('sha256').update(raw).digest('hex');
          parsed = parseJson(raw);
          requireValue(hook.kind === 'github' ? req.headers['x-github-event'] === 'push' : req.headers['x-gitlab-event'] === 'Push Hook', 'Only push events are accepted.');
          requireValue((parsed.repository?.full_name || parsed.project?.path_with_namespace) === hook.repository && parsed.ref === hook.ref, 'Repository/ref is not allowed.', 403);
        }
        parsed ||= parseJson(raw);
        const key = `hook:${hook.id}:${delivery}`;
        const digest = fingerprint(req.method, pathname, raw);
        const previous = store.data.deliveries[key];
        if (previous && previous.expires >= now) {
          requireValue(previous.fingerprint === digest, 'Delivery was reused with different content.', 409);
          if (!previous.progress || previous.progress.finished) return send(res, 200, { ...previous.result, replayed: true });
        }
        let result;
        if (hook.kind === 'generic') {
          requireValue((hook.actions || []).includes(parsed.action), 'Webhook action is not allowed.', 403);
          if (parsed.action === 'record.create') {
            requireValue((hook.recordTypes || []).includes(parsed.record?.recordType), 'Webhook record type is not allowed.', 403);
            if (hook.affected) requireValue((parsed.record?.affected || []).every(name => hook.affected.includes(name)), 'Webhook system is not allowed.', 403);
            result = await records.write(parsed.record, { requestKey: key, fingerprint: digest });
          } else {
            requireValue(parsed.action === 'monitor.run' && (hook.monitors || []).includes(parsed.monitor), 'Webhook monitor is not allowed.', 403);
            result = await runHook(key, digest, [parsed.monitor]);
          }
        } else result = await runHook(key, digest, hook.monitors);
        return send(res, 200, result);
      }
      const authorization = req.headers.authorization || '';
      const principal = tokens.find(t => equal(authorization, `Bearer ${t.token}`));
      requireValue(principal, 'Bearer authentication required.', 401);
      const scope = req.method === 'GET' ? 'read' : pathname.startsWith('/v1/monitors') ? 'control' : 'write';
      requireValue(principal.scopes.includes(scope), 'Token scope does not allow this action.', 403);
      if (req.method === 'GET' && pathname === '/v1/openapi.json') return send(res, 200, apiSchema);
      if (req.method === 'GET' && pathname === '/v1/status') return send(res, 200, { apiVersion: '1.0', dryRun: records.dryRun, running: runtime.running, lastRun: runtime.lastRun });
      if (req.method === 'GET' && pathname === '/v1/monitors') return send(res, 200, { monitors: runtime.list() });
      const monitor = pathname.match(/^\/v1\/monitors\/([a-z0-9-]+)\/(run|pause|resume)$/);
      if (req.method === 'POST' && monitor) {
        const result = monitor[2] === 'run' ? await runtime.run(monitor[1]) : await runtime.pause(monitor[1], monitor[2] === 'pause');
        return send(res, 200, result);
      }
      const match = pathname.match(/^\/v1\/(records|incidents)(?:\/([a-z0-9-]+))?(?:\/(resolve))?$/);
      requireValue(match, 'Endpoint not found.', 404);
      const [, collection, id, resolve] = match;
      if (req.method === 'GET' && !resolve) {
        if (!id) return send(res, 200, { records: records.list().filter(r => collection !== 'incidents' || r.recordType === 'incident') });
        const record = records.get(id);
        requireValue(collection !== 'incidents' || record.recordType === 'incident', 'Incident not found.', 404);
        return send(res, 200, { record }, { ETag: `"${record.revision}"` });
      }
      requireValue((req.method === 'POST' && (!id || resolve)) || (req.method === 'PATCH' && id && !resolve), 'Method not allowed.', 405);
      const { raw, parsed } = await body(req, config.maxBodyBytes || 131072);
      const delivery = req.headers['idempotency-key'];
      requireValue(typeof delivery === 'string' && /^[\w-]{1,100}$/.test(delivery), 'Supply an Idempotency-Key of 1–100 letters, digits, underscores or hyphens.');
      if (id) requireValue(collection !== 'incidents' || records.get(id).recordType === 'incident', 'Incident not found.', 404);
      if (resolve) { requireValue(records.get(id).recordType === 'incident', 'Only incidents use resolve.'); parsed.state = 'completed'; }
      const result = await records.write(parsed, { id, forcedType: collection === 'incidents' ? 'incident' : undefined,
        expectedRevision: Number((req.headers['if-match'] || '').replace(/^"|"$/g, '')),
        requestKey: 'api:' + createHash('sha256').update(principal.token).digest('hex').slice(0, 16) + ':' + delivery,
        fingerprint: fingerprint(req.method, pathname, raw) });
      return send(res, id || result.replayed ? 200 : 201, result, { ETag: `"${result.record.revision}"` });
    } catch (error) {
      if (!res.headersSent) send(res, error.status || 500, { error: error.status ? error.message : 'Operation failed. Check the private service logs and retry with the same idempotency key.' });
      else res.destroy();
    }
  });
  async function runHook(key, digest, ids) {
    ids = [...new Set(ids)];
    const saved = store.data.deliveries[key];
    const existing = saved?.expires >= Date.now() ? saved : null;
    // Started checks are never repeated after a crash. Unstarted members of a
    // multi-monitor delivery remain resumable; completed results are retained.
    requireValue(!existing?.progress?.ids || JSON.stringify(existing.progress.ids) === JSON.stringify(ids), 'Webhook monitor configuration changed during a reserved delivery; inspect it before requesting another run.', 409);
    const started = existing?.progress?.started || [];
    const remaining = ids.filter(id => !started.includes(id));
    let delivery;
    const saveDelivery = next => {
      const previous = store.data.deliveries[key];
      store.data.deliveries[key] = next;
      try { store.save(); }
      catch (error) {
        if (previous) store.data.deliveries[key] = previous;
        else delete store.data.deliveries[key];
        throw error;
      }
      // Keep memory at the same dispatch/acknowledgement boundary as disk.
      delivery = next;
    };
    await runtime.run(remaining, {
      beforeStart: () => store.exclusive(() => {
        store.pruneDeliveries();
        const previous = store.data.deliveries[key];
        requireValue(!previous || previous.fingerprint === digest, 'Delivery was reused with different content.', 409);
        if (previous) delivery = previous;
        else {
          store.assertDeliveryCapacity();
          saveDelivery({ fingerprint: digest, result: { accepted: true, runs: [] },
            progress: { ids, started: [], finished: false }, expires: Date.now() + 86400000 });
        }
      }),
      beforeEach: id => store.exclusive(() => {
        // The boundary after which an interrupted check is not repeated. A
        // failed save must not mark an unstarted check as dispatched in memory.
        saveDelivery({ ...delivery, progress: { ...delivery.progress,
          started: [...delivery.progress.started, id] } });
      }),
      afterEach: entry => store.exclusive(() => {
        saveDelivery({ ...delivery, result: { ...delivery.result,
          runs: [...delivery.result.runs, entry] } });
      }),
    });
    await store.exclusive(() => {
      const completed = delivery.result.runs.map(run => run.id);
      const interrupted = delivery.progress.started.filter(id => !completed.includes(id));
      saveDelivery({ ...delivery, progress: { ...delivery.progress, finished: true },
        result: { ...delivery.result, ...(interrupted.length ? { interrupted } : {}) } });
    });
    return delivery.result;
  }

  server.requestTimeout = 15000; server.headersTimeout = 10000; server.timeout = 15000;
  server.maxRequestsPerSocket = 100;
  return server;
}
