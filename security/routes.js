import { authorize } from '../api/access.js';
import { capabilities } from '../api/access.js';
import { checklist } from './pentest.js';
import { SecurityError, need } from './util.js';

const id = /^[a-z0-9][a-z0-9-]{0,60}$/;

// Maps /v1/security/... to the service. Returns { status, body }. Reading needs "security";
// changing anything needs "admin" as well.
export async function routeSecurity(service, { method, segments, query, body, principal, console: host }) {
  authorize(principal, 'security'); service.guide?.seenAt(host);
  const write = () => authorize(principal, 'admin');
  // A CI token (security + ci, no admin) reads, imports SARIF and starts cheap scans. It changes nothing else.
  const ciOnly = () => capabilities(principal).includes('ci') && !capabilities(principal).includes('admin');
  const [head, a, b, c] = segments;
  // A read-only workspace refuses writes and scan starts, but still lets a person remove a repository or stop a scan.
  // A stopped workspace refuses everything except reads.
  if (method !== 'GET' && service.planState() !== 'active') {
    // Undo, deny and stop take something away, so they work without a plan as well.
    const removal = method === 'DELETE' || (head === 'responses' && ['undo', 'deny', 'stop'].includes(b)) || (head === 'breaks' && b === 'open');
    if (service.planState() === 'stopped' || !removal) service.assertWritable();
  }
  const ok = (value, status = 200) => ({ status, body: value });
  const known = () => { throw new SecurityError(404, 'Endpoint not found.'); };
  const only = (...methods) => { if (!methods.includes(method)) throw new SecurityError(405, 'Method not allowed.'); };

  if (!head) { only('GET'); return ok(await service.overview()); }

  if (head === 'repos') {
    if (!a) {
      only('GET', 'POST');
      if (method === 'GET') return ok({ repos: service.listRepos() });
      write(); return ok({ repo: await service.createRepo(body, principal) }, 201);
    }
    need(id.test(a), 'Repository not found.', 404);
    if (!b) {
      only('GET', 'PATCH', 'DELETE');
      if (method === 'GET') return ok({ repo: service.getRepo(a) });
      write();
      if (method === 'PATCH') return ok({ repo: await service.updateRepo(a, body, principal) });
      return ok(await service.deleteRepo(a, { checkoutOnly: query.get('checkout') === 'only' }, principal));
    }
    if (b === 'scans') {
      only('POST');
      // A CI token (security + ci) starts only the cheap scans: advisory or incremental, without the AI steps. Everything else needs admin.
      if (!capabilities(principal).includes('admin')) {
        need(capabilities(principal).includes('ci') && ['advisory', 'incremental'].includes(body.kind) && body.ai === false && !body.batch,
          'A CI token starts scans of kind advisory or incremental with "ai": false. Other scans need an admin token.', 403);
      }
      return ok({ scan: await service.start(a, body.kind || 'full', principal, { batch: body.batch ?? false, ai: body.ai }) }, 202);
    }
    if (b === 'estimate') { only('GET'); service.getRepo(a); return ok(await service.estimate(a)); }
    if (b === 'components') { only('GET'); return ok({ components: service.components(a) }); }
    if (b === 'updates') { only('GET', 'POST'); if (method === 'GET') return ok({ updates: service.dependencies(a).updates }); write(); return ok({ response: service.autopilot.run(a, body, principal) }, 201); }
    if (b === 'sarif') {
      only('POST');
      const scopes = capabilities(principal);
      need(scopes.includes('admin') || scopes.includes('ci'), 'Principal cannot perform this action.', 403);
      return ok(service.importSarif(a, body, principal));
    }
    if (b === 'export') { only('GET'); return ok(service.exportRepo(a, query.get('format') || 'sarif')); }
    known();
  }

  if (head === 'scans') {
    if (!a) { only('GET'); return ok({ scans: service.listScans({ repo: query.get('repo') || undefined, state: query.get('state') || undefined, kind: query.get('kind') || undefined, limit: query.get('limit') || 20 }) }); }
    only('GET', 'DELETE');
    if (method === 'GET') return ok({ scan: service.scanSummary(service.scan(a)) });
    write(); return ok({ scan: await service.stopScan(a) });
  }

  if (head === 'findings') {
    if (!a) {
      only('GET');
      return ok(service.list({ repo: query.get('repo') || undefined, state: query.has('state') ? query.get('state') : 'open', severity: query.get('severity') || undefined, kind: query.get('kind') || undefined,
        asset: query.get('asset') || undefined, verdict: query.get('verdict') || undefined, reachability: query.get('reachability') || undefined, threat: query.get('threat') || undefined, q: query.get('q') || undefined, limit: query.get('limit') || 50, cursor: query.get('cursor') || 0 }));
    }
    if (!b) {
      only('GET', 'PATCH');
      if (method === 'GET') return ok({ finding: service.getFinding(a) });
      need(!ciOnly(), 'A CI token cannot change findings.', 403);
      // A dismissal hides a finding for good, and the AI hunt reads its reason. Only an admin dismisses.
      if (body?.state === 'dismissed') write();
      return ok({ finding: await service.patchFinding(a, body, principal) });
    }
    if (b === 'fix') { only('POST'); write(); return ok(await service.fix(a, principal)); }
    if (b === 'agent') { only('POST'); need(!ciOnly(), 'A CI token cannot change findings.', 403); return ok(await service.agentPrompt(a, principal)); }
    if (b === 'fix-pr') { only('POST'); write(); return ok(await service.fixPr(a, principal)); }
    known();
  }

  // Repositories the GitHub App can see. Events from GitHub arrive at POST /github/events, which api/server.js handles because it needs the raw body.
  if (head === 'github') {
    if (a === 'repositories' && !b) { only('GET'); write(); return ok(await service.githubRepositories({ refresh: query.get('refresh') !== 'false' })); }
    known();
  }

  if (head === 'dependencies') { only('GET'); return ok(service.dependencies(query.get('repo') || undefined)); }

  if (head === 'providers') {
    if (!a) { only('GET', 'POST'); if (method === 'GET') { write(); return ok(service.listProviders()); } write(); return ok({ provider: await service.createProvider(body) }, 201); }
    write();
    if (!b) {
      only('PATCH', 'DELETE');
      if (method === 'PATCH') return ok({ provider: await service.updateProvider(a, body) });
      return ok(await service.deleteProvider(a));
    }
    if (b === 'test') { only('POST'); return ok(await service.testProvider(a)); }
    if (b === 'models') { only('GET'); return ok(await service.providerModels(a)); }
    known();
  }

  if (head === 'settings') {
    only('GET', 'PATCH');
    if (method === 'GET') return ok(service.settings());
    write(); return ok(service.updateSettings(body, principal));
  }

  // ---------- responses, runners, servers and the rest of docs/security-v7.md "Responses" ----------
  if (head === 'responses') {
    if (!a) { only('GET', 'POST'); if (method === 'GET') return ok(service.responses.list({ state: query.get('state'), needs_you: query.get('needs_you'), repo: query.get('repo'), limit: query.get('limit') || 50 })); write(); return ok({ response: body?.monitor_id ? await service.responses.fix.start(body, principal) : service.responses.start(body, principal) }, 201); }
    if (!b) { only('GET'); return ok({ response: service.responses.get(a) }); }
    only('POST'); write();
    if (b === 'approve' || b === 'deny') return ok({ response: await service.responses.answer(a, b === 'approve', body, principal) });
    if (['stop', 'retry', 'undo', 'seen'].includes(b)) return ok({ response: service.responses[b](a, principal) });
    known();
  }
  if (head === 'rules') {
    if (!a) { only('GET', 'POST'); if (method === 'GET') return ok(service.responses.listRules()); write(); return ok({ rule: service.responses.createRule(body, principal) }, 201); }
    write(); if (a === 'order') { only('POST'); return ok(service.responses.orderRules(body.ids, principal)); }
    only('PATCH', 'DELETE'); return ok(method === 'PATCH' ? { rule: service.responses.updateRule(a, body, principal) } : service.responses.deleteRule(a, principal));
  }
  if (head === 'runners') {
    if (!a) { only('GET', 'POST'); if (method === 'GET') return ok(service.runners.list()); write(); return ok(service.runners.create(body, principal), 201); }
    only('GET', 'PATCH', 'DELETE'); if (method === 'GET') return ok({ runner: service.runners.summary(service.runners.find(a)) });
    write(); return ok(method === 'PATCH' ? { runner: service.runners.update(a, body, principal) } : service.runners.remove(a, principal));
  }
  if (head === 'connections') {
    if (!a) { only('GET', 'POST'); write(); return method === 'GET' ? ok(service.connections.list()) : ok({ connection: service.connections.create(body, principal) }, 201); }
    write(); if (b === 'test') { only('POST'); return ok(await service.connections.test(a)); }
    only('PATCH', 'DELETE'); return ok(method === 'PATCH' ? { connection: service.connections.update(a, body, principal) } : service.connections.remove(a, principal));
  }
  if (head === 'updates') { only('GET'); return ok(service.autopilot.list(query.get('repo') || undefined)); }
  if (head === 'servers') {
    if (a === 'collector') { only('GET'); return ok({ script: service.servers.collector() }); }
    if (!a) { only('GET', 'POST'); if (method === 'GET') return ok(service.servers.list()); write(); return ok(service.servers.create(body, principal), 201); }
    if (b === 'packages') { only('GET'); return ok(service.servers.packages(a)); }
    if (b === 'check') { only('POST'); write(); return ok(await service.guide.tryServer(a)); }
    only('GET', 'PATCH', 'DELETE'); if (method === 'GET') return ok({ server: service.servers.get(a) });
    write(); return ok(method === 'PATCH' ? { server: service.servers.update(a, body, principal) } : service.servers.remove(a, principal));
  }
  if (head === 'domains') {
    if (!a) { only('GET', 'POST'); if (method === 'GET') return ok(service.surface.list()); write(); return ok({ domain: await service.surface.create(body, principal) }, 201); }
    write(); if (b === 'scan') { only('POST'); return ok({ domain: service.surface.scan(a) }, 202); }
    if (b === 'verify') { only('POST'); return ok({ domain: await service.surface.verify(a, principal) }); }
    only('PATCH', 'DELETE'); return ok(method === 'PATCH' ? { domain: service.surface.update(a, body, principal) } : service.surface.remove(a, principal));
  }
  if (head === 'hosts') {
    if (b === 'gate') { only('GET'); write(); return ok(await service.guide.gate(a)); }
    if (!a) { only('GET'); return ok(service.surface.listHosts({ domain: query.get('domain'), state: query.get('state'), q: query.get('q') })); }
    if (b === 'monitor') { only('POST'); write(); return ok(await service.surface.monitor(a, principal), 201); }
    if (b === 'check') { only('POST'); write(); return ok({ host: await service.surface.checkNow(a) }); }
    only('GET', 'PATCH'); if (method === 'GET') return ok({ host: service.surface.hostSummary(service.surface.host(a)) });
    write(); return ok({ host: service.surface.updateHost(a, body, principal) });
  }
  // ---------- the Threats tab (security/guide.js). The answers describe weak places, so a CI token cannot read them. ----------
  if (['threats', 'devices', 'decoys', 'breaks', 'backup-job'].includes(head)) {
    need(!ciOnly(), 'A CI token cannot read the threat list.', 403); const { guide } = service;
    if (head === 'threats') {
      if (!a) { only('GET', 'PATCH'); if (method === 'GET') return ok(guide.list()); write(); return ok(guide.update(body, principal)); }
      if (b === 'check') { only('POST'); write(); return ok(await guide.recheck(a, principal), 202); }
      if (b) known();
      only('GET', 'PATCH'); if (method === 'GET') return ok({ threat: guide.get(a) }); write(); return ok({ threat: guide.change(a, body, principal) });
    }
    write();
    if (head === 'devices') { only(...(a ? ['PATCH', 'DELETE'] : ['POST'])); return a && method === 'DELETE' ? ok(guide.removeDevice(a, principal)) : ok({ device: guide.saveDevice(a, body, principal) }, a ? 200 : 201); }
    if (head === 'decoys') { only(a ? 'DELETE' : 'POST'); return a ? ok(guide.removeDecoy(a, principal)) : ok(guide.createDecoy(body, principal), 201); }
    if (head === 'backup-job') { only('POST'); return ok(await guide.watchBackup(body, principal), 201); }
    only('POST'); if (a && b !== 'open') known();
    return a ? ok({ break: guide.endBreak(a, principal) }) : ok({ break: guide.startBreak(body, principal) }, 201);
  }
  if (head === 'suppliers') {
    if (!a) { only('GET', 'POST'); if (method === 'GET') return ok(service.news.list()); write(); return ok({ supplier: service.news.create(body, principal) }, 201); }
    only('DELETE'); write(); return ok(service.news.remove(a, principal));
  }
  if (head === 'news') { only('GET'); return ok(service.news.news({ limit: query.get('limit') })); }
  if (head === 'tests') {
    if (!a) { only('GET', 'POST'); if (method === 'GET') return ok(service.tests.list()); write(); return ok({ test: service.tests.create(body, principal) }, 201); }
    only('GET', 'DELETE'); if (method === 'GET') return ok({ test: service.tests.get(a) });
    write(); return ok({ test: service.tests.stop(a, principal) });
  }
  if (head === 'checks') { only('GET'); return ok({ checks: checklist }); }
  if (head === 'log') { only('GET'); write(); return ok(service.listLog({ limit: query.get('limit'), cursor: query.get('cursor') })); }

  if (head === 'usage') { only('GET'); write(); return ok(service.usage(query.get('month') || undefined)); }

  known();
}

// The routes that a runner (csr_…) or a server (css_…) uses with its own token. They are apart from the routes of people:
// such a token reads its jobs and sends its results, and nothing else.
export async function routeMachine(service, { method, segments, query, read, authorization, signal }) {
  const [head, a, b] = segments, ok = (value, status = 200) => ({ status, body: value }), denied = () => { throw new SecurityError(401, 'This route needs the token of a runner or a server.'); };
  if (head === 'servers' && a === 'report') { const server = service.servers.authenticate(authorization); if (!server) denied(); need(method === 'POST', 'Method not allowed.', 405); return ok(await service.servers.receive(server, await read('text', 2 * 1024 * 1024))); }
  const runner = service.runners.authenticate(authorization); if (!runner) denied();
  if (a === 'hello') { need(method === 'POST', 'Method not allowed.', 405); return ok(service.runners.hello(runner, await read('json', 512 * 1024))); }
  if (a === 'undone') { need(method === 'POST', 'Method not allowed.', 405); return ok(service.runners.undone(runner, await read('json', 8192))); }
  if (a === 'jobs' && !b) { need(method === 'GET', 'Method not allowed.', 405); const wait = Number(query.get('wait') || 0); need(Number.isFinite(wait) && wait >= 0 && wait <= 55, 'wait is 0 to 55 seconds.'); return ok(await service.runners.next(runner, { wait: service.planState() === 'active' ? wait : 0, signal })); }
  if (a === 'jobs') { need(method === 'POST', 'Method not allowed.', 405); return ok(service.runners.report(runner, b, await read('json', 4 * 1024 * 1024))); }
  if (a === 'servers' && b) { need(method === 'POST', 'Method not allowed.', 405); return ok(segments[3] === 'error' ? service.servers.failed(runner, b, (await read('json', 8192)).message) : await service.servers.fromRunner(runner, b, await read('text', 2 * 1024 * 1024))); }
  throw new SecurityError(404, 'Endpoint not found.');
}
