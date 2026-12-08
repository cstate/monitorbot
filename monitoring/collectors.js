import { requireValue } from '../api/errors.js';

export const collectorDocs = {
  prometheus: 'https://prometheus.io/docs/prometheus/latest/querying/api/#range-queries',
  pingdom: 'https://docs.pingdom.com/api/',
  datadog: 'https://docs.datadoghq.com/api/latest/metrics/query-timeseries-data-across-multiple-products/',
  'new-relic': 'https://docs.newrelic.com/docs/apis/nerdgraph/examples/nerdgraph-nrql-tutorial/',
};
const numeric = value => value === null || value === undefined || value === '' || !Number.isFinite(Number(value)) ? null : Number(value);
export async function collectMetric(source, { from = Date.now() - 86400000, to = Date.now(), fetchImpl = fetch, env = process.env } = {}) {
  requireValue(Object.hasOwn(collectorDocs, source.kind), 'Unsupported metric collector.');
  requireValue(Number.isFinite(from) && Number.isFinite(to) && from < to, 'Invalid collector time range.');
  const step = source.kind === 'pingdom' ? { hour: 3600, day: 86400, week: 604800 }[source.resolution || 'hour'] : source.intervalSeconds || 60;
  requireValue(Number.isInteger(step) && step > 0 && (to - from) / (step * 1000) <= 5000, 'Choose a collector interval producing at most 5000 points.');
  const credential = name => { requireValue(typeof name === 'string' && /^[A-Z][A-Z0-9_]*$/.test(name) && env[name], 'Configure the collector credential environment reference.'); return env[name]; };
  const base = new URL(source.url || ({ prometheus: 'http://localhost:9090/', pingdom: 'https://api.pingdom.com/', datadog: 'https://api.datadoghq.com/', 'new-relic': 'https://api.newrelic.com/' })[source.kind]);
  requireValue(['https:', 'http:'].includes(base.protocol) && !base.username && !base.password && !base.search && !base.hash, 'Use an explicit collector origin/path without credentials.');
  base.pathname = base.pathname.replace(/\/?$/, '/');
  const headers = { Accept: 'application/json' }; let endpoint, payload, method = 'GET';
  if (source.kind === 'prometheus') {
    requireValue(typeof source.query === 'string' && source.query.length <= 8000, 'Configure a Prometheus query.');
    endpoint = new URL('api/v1/query_range', base); endpoint.search = new URLSearchParams({ query: source.query, start: String(from / 1000), end: String(to / 1000), step: String(step) });
    if (source.tokenEnv) headers.Authorization = `Bearer ${credential(source.tokenEnv)}`;
  } else if (source.kind === 'pingdom') {
    requireValue(/^\d+$/.test(String(source.checkId)), 'Configure a Pingdom checkId.');
    requireValue(['hour', 'day', 'week'].includes(source.resolution || 'hour'), 'Use a Pingdom hour/day/week resolution.');
    endpoint = new URL(`api/3.1/summary.performance/${source.checkId}`, base); endpoint.search = new URLSearchParams({ from: String(Math.floor(from / 1000)), to: String(Math.floor(to / 1000)), resolution: source.resolution || 'hour', includeuptime: 'true', order: 'asc' });
    headers.Authorization = `Bearer ${credential(source.tokenEnv)}`;
  } else if (source.kind === 'datadog') {
    requireValue(typeof source.query === 'string' && source.query.length <= 8000, 'Configure a Datadog query.');
    endpoint = new URL('api/v2/query/timeseries', base); method = 'POST';
    if (source.bearerTokenEnv) headers.Authorization = `Bearer ${credential(source.bearerTokenEnv)}`;
    else { headers['DD-API-KEY'] = credential(source.apiKeyEnv); headers['DD-APPLICATION-KEY'] = credential(source.appKeyEnv); }
    payload = { data: { type: 'timeseries_request', attributes: { from, to, interval: step * 1000, queries: [{ data_source: 'metrics', query: source.query, name: 'a' }], formulas: [{ formula: 'a' }] } } };
  } else {
    requireValue(Number.isInteger(source.accountId) && source.accountId > 0 && typeof source.query === 'string' && source.query.length <= 8000 && /\bTIMESERIES\b/i.test(source.query), 'Configure an accountId and a TIMESERIES NRQL query with a numeric value alias.');
    requireValue(!/\bFACET\b/i.test(source.query), 'Publish one aggregate NRQL series; remove FACET.');
    endpoint = new URL('graphql', base); method = 'POST'; headers['API-Key'] = credential(source.tokenEnv);
    // The operator supplies the NRQL range explicitly; no hidden rewriting of their query.
    payload = { query: `{actor{account(id:${source.accountId}){nrql(query:${JSON.stringify(source.query)}){results}}}}` };
  }
  const response = await fetchImpl(endpoint, { method, headers: { ...headers, ...(payload ? { 'Content-Type': 'application/json' } : {}) },
    ...(payload ? { body: JSON.stringify(payload) } : {}), signal: AbortSignal.timeout(15000), redirect: 'error' });
  requireValue(response.ok, `Metric collector returned HTTP ${response.status}.`, 502);
  const data = await response.json(); let points, intervalSeconds = step;
  if (source.kind === 'prometheus') {
    requireValue(data.status === 'success' && data.data?.resultType === 'matrix' && Array.isArray(data.data.result), 'Invalid Prometheus range response.', 502);
    const series = data.data.result.filter(s => !source.labels || Object.entries(source.labels).every(([key, value]) => s.metric?.[key] === value));
    requireValue(series.length <= 1, 'Metric query returned multiple series; select labels or aggregate the query.', 502);
    points = (series[0]?.values || []).map(([at, value]) => ({ at: Number(at) * 1000, value: numeric(value) }));
  } else if (source.kind === 'pingdom') {
    const resolution = source.resolution || 'hour'; intervalSeconds = { hour: 3600, day: 86400, week: 604800 }[resolution];
    const intervals = data.summary?.[resolution + 's']; requireValue(Array.isArray(intervals), 'Invalid Pingdom performance response.', 502);
    points = intervals.map(row => ({ at: Number(row.starttime) * 1000, value: source.value === 'availability'
      ? Number(row.uptime) + Number(row.downtime) > 0 ? 100 * Number(row.uptime) / (Number(row.uptime) + Number(row.downtime)) : null
      : Number(row.uptime) + Number(row.downtime) === 0 ? null : numeric(row.avgresponse) }));
  } else if (source.kind === 'datadog') {
    const attributes = data.data?.attributes;
    requireValue(!data.errors && Array.isArray(attributes?.times) && Array.isArray(attributes.values) && attributes.values.length <= 1, 'Datadog query must return one series.', 502);
    const values = attributes.values[0] || [];
    requireValue(!values.length || values.length === attributes.times.length, 'Invalid Datadog time/value alignment.', 502);
    points = attributes.times.map((at, index) => ({ at: Number(at), value: numeric(values[index]) }));
    if (attributes.times.length > 1) intervalSeconds = (attributes.times[1] - attributes.times[0]) / 1000;
  } else {
    const rows = data.data?.actor?.account?.nrql?.results;
    requireValue(!data.errors && Array.isArray(rows), 'Invalid New Relic timeseries response.', 502);
    points = rows.map(row => {
      requireValue(Number.isFinite(row.beginTimeSeconds) && Object.hasOwn(row, source.valueField || 'value'), 'NRQL results need beginTimeSeconds and the configured value alias.', 502);
      return { at: row.beginTimeSeconds * 1000, value: numeric(row[source.valueField || 'value']) };
    });
    if (rows[0]?.endTimeSeconds > rows[0]?.beginTimeSeconds) intervalSeconds = rows[0].endTimeSeconds - rows[0].beginTimeSeconds;
  }
  const scale = source.scale ?? 1; requireValue(Number.isFinite(scale), 'Metric scale must be finite.');
  return { id: source.id, title: source.title, unit: source.kind === 'pingdom' ? source.value === 'availability' ? '%' : source.unit || 'ms' : source.unit || '', public: source.public === true, source: source.kind,
    intervalSeconds, staleAfterSeconds: source.staleAfterSeconds || intervalSeconds * 3,
    points: points.map(p => ({ at: new Date(p.at).toISOString(), value: p.value === null ? null : p.value * scale })) };
}
