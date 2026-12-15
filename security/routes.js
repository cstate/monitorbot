import { authorize } from '../api/access.js';
import { capabilities } from '../api/access.js';
import { SecurityError, need } from './util.js';

const id = /^[a-z0-9][a-z0-9-]{0,60}$/;

// Maps /v1/security/... to the service. Returns { status, body }. Reading needs "security";
// changing anything needs "admin" as well.
export async function routeSecurity(service, { method, segments, query, body, principal }) {
  authorize(principal, 'security');
  const write = () => authorize(principal, 'admin');
  // A CI token (security + ci, no admin) reads, imports SARIF and starts cheap scans. It changes nothing else.
  const ciOnly = () => capabilities(principal).includes('ci') && !capabilities(principal).includes('admin');
  const [head, a, b, c] = segments;
  // A read-only workspace refuses writes and scan starts, but still lets a person remove a repository or stop a scan.
  // A stopped workspace refuses everything except reads.
  if (method !== 'GET' && service.planState() !== 'active') {
    const removal = method === 'DELETE' && (head === 'repos' || head === 'scans');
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
    if (b === 'updates') { only('GET'); return ok({ updates: service.dependencies(a).updates }); }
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
        verdict: query.get('verdict') || undefined, reachability: query.get('reachability') || undefined, q: query.get('q') || undefined, limit: query.get('limit') || 50, cursor: query.get('cursor') || 0 }));
    }
    if (!b) {
      only('GET', 'PATCH');
      if (method === 'GET') return ok({ finding: service.getFinding(a) });
      need(!ciOnly(), 'A CI token cannot change findings.', 403);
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
    write(); return ok(service.updateSettings(body));
  }

  if (head === 'usage') { only('GET'); write(); return ok(service.usage(query.get('month') || undefined)); }

  known();
}
