import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { once } from 'node:events';
import { StateStore } from '../api/store.js';
import { PublicMetrics, normalizeMetric, availabilityPoints, metricsPath } from '../monitoring/public-metrics.js';
import { MonitorMetrics } from '../monitoring/metrics.js';
import { collectMetric } from '../monitoring/collectors.js';
import { validateContentPath } from '../integrations/repository.js';
import { createApiServer } from '../api/server.js';

test('public metric visibility, finite/null values, sample ordering, publication and private persistence', async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'public-metrics-')); t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const store = new StateStore(root), writes = [];
  const service = new PublicMetrics({ store, dryRun: false, deployer: { async deploy(content, file) { writes.push({ content, file }); } } });
  await service.ingest({ series: [{ id: 'latency', title: 'API response time', unit: 'ms', public: true, token: 'must-not-copy',
    points: [{ at: 120000, value: null }, { at: 0, value: 0 }, { at: 60000, value: 21 }, { at: 60000, value: 23 }] },
    { id: 'internal', title: 'Private usage', points: [{ at: 0, value: 100 }] }] });
  const published = await service.publish(); assert.equal(published.filePath, metricsPath); assert.equal(published.series.length, 1);
  assert.deepEqual(published.series[0].points.map(p => p.value), [0, 23, null]);
  assert.equal(writes[0].file, metricsPath); assert.doesNotMatch(writes[0].content, /internal|must-not-copy|token/);
  assert.equal(new StateStore(root).data.publicMetrics.internal.public, false);
  assert.equal(validateContentPath(metricsPath), metricsPath); assert.throws(() => validateContentPath('data/monitorbot/secrets.json'), /Only Markdown/);
  assert.throws(() => normalizeMetric({ id: 'bad', title: 'Bad', points: [{ at: 0, value: NaN }] }), /finite/);
  assert.throws(() => normalizeMetric({ id: '../outside', title: 'Bad', points: [] }), /slug/);
  const original = store.save; store.save = () => { throw new Error('disk full'); };
  await assert.rejects(service.ingest({ id: 'new', title: 'New', points: [] }), /disk full/); assert.equal(service.list().length, 2); store.save = original;
  const dry = new PublicMetrics({ store, dryRun: true }); assert.equal((await dry.publish()).dryRun, true);
});
test('monitor aggregates retain zero, calculate duration-weighted availability and keep unobserved periods unknown', async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'metric-aggregates-')); t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const store = new StateStore(root);
  const samples = [{ at: 0, ok: true, latencyMs: 0 }, { at: 30000, ok: false, latencyMs: 800 }, { at: 60000, ok: true, latencyMs: 20 }, { at: 90000, ok: true, latencyMs: 30 }]; store.data.samples = { api: samples };
  assert.deepEqual(availabilityPoints(samples, { from: 0, to: 180000, intervalSeconds: 60 }).map(p => p.value), [50, 100, null]);
  assert.ok(availabilityPoints([{ at: 0, ok: true }, { at: 7200000, ok: true }], { from: 0, to: 180000, intervalSeconds: 60 }).every(p => p.value === null));
  const service = new PublicMetrics({ store, runtime: { monitors: [{ id: 'api' }] } });
  const result = await service.fromMonitors({ from: new Date(0).toISOString(), to: new Date(180000).toISOString(), series: [{ id: 'api-latency', monitorId: 'api', kind: 'latency', title: 'Latency', public: true }, { id: 'api-availability', monitorId: 'api', kind: 'availability', title: 'Availability', public: true }] });
  assert.deepEqual(result.series[0].points.map(p => p.value), [0, null, 20, 30]); assert.deepEqual(result.series[1].points.map(p => p.value), [50, 100, null]);
});
test('public availability and private metrics both leave stopped-worker intervals unknown', () => {
  for (const ok of [true, false]) {
    const samples = [{ at: 0, ok, maxGapMs: 60000 }, { at: 1200000, ok: true, maxGapMs: 60000 }];
    const metrics = new MonitorMetrics({ store: { data: { samples: { remote: samples } } } });
    assert.equal(metrics.read('remote', 0, 1200000).observedMs, 0);
    assert.equal(metrics.read('remote', 0, 1200000).availability, null);
    const publicPoints = availabilityPoints(samples, { from: 0, to: 1200000, intervalSeconds: 60 });
    assert.equal(publicPoints.length, 20);
    assert.ok(publicPoints.every(point => point.value === null));
  }
});
test('four collectors make real loopback HTTP requests with documented auth, timestamp and gap contracts', async t => {
  const calls = []; let malformed = false;
  const server = http.createServer(async (req, res) => {
    const chunks = []; for await (const chunk of req) chunks.push(chunk);
    calls.push({ url: req.url, method: req.method, headers: req.headers, body: chunks.length ? JSON.parse(Buffer.concat(chunks)) : null });
    res.setHeader('Content-Type', 'application/json');
    if (req.url.startsWith('/api/v1/query_range')) return res.end(JSON.stringify({ status: 'success', data: { resultType: 'matrix', result: [{ metric: { job: 'api' }, values: [[0, '0'], [60, 'NaN'], [120, '12']] }, ...(malformed ? [{ metric: {}, values: [] }] : [])] } }));
    if (req.url.startsWith('/api/3.1/summary.performance/42')) return res.end(JSON.stringify({ summary: { hours: [{ starttime: 0, avgresponse: 0, uptime: 30, downtime: 30, unmonitored: 3540 }, { starttime: 3600, avgresponse: null, uptime: 0, downtime: 0, unmonitored: 3600 }] } }));
    if (req.url === '/api/v2/query/timeseries') return res.end(JSON.stringify({ data: { type: 'timeseries_response', attributes: { times: [0, 60000], values: [[0, null]], series: [{}] } } }));
    if (req.url === '/graphql') return res.end(JSON.stringify({ data: { actor: { account: { nrql: { results: [{ beginTimeSeconds: 0, endTimeSeconds: 60, value: 0 }, { beginTimeSeconds: 60, endTimeSeconds: 120, value: null }] } } } } }));
    res.writeHead(404); res.end('{}');
  });
  server.listen(0, '127.0.0.1'); await once(server, 'listening'); t.after(() => { server.closeAllConnections(); server.close(); });
  const url = `http://127.0.0.1:${server.address().port}/`, range = { from: 0, to: 7200000, env: { METRIC_TOKEN: 'fixture-only-token', DD_API: 'fixture-api', DD_APP: 'fixture-app' } };
  const common = { id: 'metric', title: 'Fixture', unit: 'ms', public: true, url, tokenEnv: 'METRIC_TOKEN' };
  const prom = await collectMetric({ ...common, kind: 'prometheus', query: 'avg(api_duration)' }, range);
  assert.deepEqual(prom.points.map(p => p.value), [0, null, 12]); assert.match(calls.at(-1).url, /step=60/); assert.equal(calls.at(-1).headers.authorization, 'Bearer fixture-only-token');
  malformed = true; await assert.rejects(collectMetric({ ...common, kind: 'prometheus', query: 'api_duration' }, range), /multiple series/); malformed = false;
  const ping = await collectMetric({ ...common, kind: 'pingdom', checkId: 42, value: 'availability', unit: '%' }, range);
  assert.deepEqual(ping.points.map(p => p.value), [50, null]); assert.equal(ping.intervalSeconds, 3600);
  const dd = await collectMetric({ ...common, kind: 'datadog', query: 'avg:api.duration{*}', apiKeyEnv: 'DD_API', appKeyEnv: 'DD_APP' }, range);
  assert.deepEqual(dd.points.map(p => p.value), [0, null]); assert.equal(calls.at(-1).headers['dd-api-key'], 'fixture-api'); assert.equal(calls.at(-1).body.data.type, 'timeseries_request');
  const nr = await collectMetric({ ...common, kind: 'new-relic', accountId: 123, query: 'SELECT average(duration) AS value FROM Transaction TIMESERIES 1 minute SINCE 2 hours ago' }, range);
  assert.deepEqual(nr.points.map(p => p.value), [0, null]); assert.match(calls.at(-1).body.query, /account\(id:123\)/); assert.equal(calls.at(-1).headers['api-key'], 'fixture-only-token');
  await assert.rejects(collectMetric({ ...common, kind: 'new-relic', accountId: 123, query: 'SELECT average(duration) FROM Transaction' }, range), /TIMESERIES/);
  await assert.rejects(collectMetric({ ...common, kind: 'datadog', query: 'x', apiKeyEnv: 'MISSING', appKeyEnv: 'DD_APP' }, range), /credential/);
});
test('metric API enforces read/control scopes and publishes only explicitly public data', async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'metric-api-')); t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const store = new StateStore(root), token = 'metric-control-token'.repeat(3), reader = 'metric-reader-token'.repeat(3), writes = [];
  const publicMetrics = new PublicMetrics({ store, dryRun: false, deployer: { async deploy(data) { writes.push(data); } } });
  const server = createApiServer({ config: { tokens: [{ token, scopes: ['control'] }, { token: reader, scopes: ['read'] }] }, store, publicMetrics }).listen(0, '127.0.0.1'); await once(server, 'listening');
  t.after(() => { server.closeAllConnections(); server.close(); }); const base = `http://127.0.0.1:${server.address().port}`;
  const request = (route, body, auth = token) => fetch(base + route, { method: body ? 'POST' : 'GET', headers: { Authorization: `Bearer ${auth}`, 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
  assert.equal((await request('/v1/metrics', { id: 'public', title: 'Public', public: true, points: [{ at: 0, value: 0 }] })).status, 200);
  assert.equal((await request('/v1/metrics', { id: 'private', title: 'Private', points: [] })).status, 200);
  assert.equal((await request('/v1/metrics', { id: 'bad', title: 'Bad', points: [] }, reader)).status, 403);
  assert.equal((await (await request('/v1/metrics', undefined, reader)).json()).series.length, 2);
  assert.equal((await request('/v1/metrics/publish', {})).status, 200); assert.equal(JSON.parse(writes[0]).series.length, 1);
});

test('metric polling is opt-in, bounds its interval and reuses configured windows without overlapping', async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'metric-poll-')); t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const store = new StateStore(root); let now = 100000, calls = 0, writes = 0;
  const options = { store, now: () => now, dryRun: false, autoPublish: true, sources: [{ id: 'poll', title: 'Poll', kind: 'prometheus', query: 'up', public: true, windowSeconds: 60 }],
    deployer: { async deploy() { writes++; } }, fetchImpl: async url => { calls++; assert.equal(new URL(url).searchParams.get('start'), String((now-60000)/1000)); return { ok: true, json: async () => ({ status: 'success', data: { resultType: 'matrix', result: [] } }) }; } };
  await new PublicMetrics(options).tick(); assert.equal(calls, 0);
  assert.throws(() => new PublicMetrics({ ...options, pollIntervalSeconds: 1 }), /30 seconds/);
  const service = new PublicMetrics({ ...options, pollIntervalSeconds: 30 });
  await Promise.all([service.tick(), service.tick()]); assert.equal(calls, 1); assert.equal(writes, 1);
  await service.tick(); assert.equal(calls, 1); now += 30000; await service.tick(); assert.equal(calls, 2); assert.equal(service.lastCollection.ok, true);
});
