import { requireValue } from '../api/errors.js';
import { collectMetric } from './collectors.js';

export const metricsPath = 'data/monitorbot/metrics.json';
export function normalizeMetric(input) {
  requireValue(input && typeof input === 'object' && /^[a-z0-9][a-z0-9-]{0,79}$/.test(input.id), 'Metric id must be a slug.');
  requireValue(typeof input.title === 'string' && input.title.trim() && input.title.length <= 160 && typeof (input.unit ?? '') === 'string' && (input.unit || '').length <= 20, 'Supply a metric title and short unit.');
  requireValue(input.public === undefined || typeof input.public === 'boolean', 'Metric public visibility must be boolean.');
  requireValue(Array.isArray(input.points) && input.points.length <= 5000, 'Supply up to 5000 metric points.');
  const points = input.points.map(point => {
    const at = typeof point.at === 'number' ? point.at : Date.parse(point.at);
    requireValue(Number.isFinite(at) && (point.value === null || typeof point.value === 'number' && Number.isFinite(point.value)), 'Metric points need a valid timestamp and finite number or null.');
    return { at: new Date(at).toISOString(), value: point.value };
  });
  const sorted = [...new Map(points.map(p => [p.at, p])).values()].sort((a,b) => a.at.localeCompare(b.at));
  const intervalSeconds = input.intervalSeconds ?? 60, staleAfterSeconds = input.staleAfterSeconds ?? intervalSeconds * 3;
  requireValue(Number.isFinite(intervalSeconds) && intervalSeconds > 0 && Number.isFinite(staleAfterSeconds) && staleAfterSeconds > 0, 'Metric intervals must be positive seconds.');
  requireValue(input.source === undefined || typeof input.source === 'string' && input.source.length <= 80, 'Metric source label is too long.');
  return { id: input.id, title: input.title.trim(), unit: input.unit || '', public: input.public === true,
    intervalSeconds, staleAfterSeconds, source: input.source || 'manual', points: sorted, updatedAt: sorted.at(-1)?.at || null };
}
export function availabilityPoints(samples, { from, to, intervalSeconds, maxGapMs = 3600000 }) {
  const interval = intervalSeconds * 1000, buckets = new Map();
  for (let i = 0; i < samples.length - 1; i++) {
    const sample = samples[i], end = Math.min(to, samples[i + 1].at);
    if (samples[i + 1].at - sample.at > (sample.maxGapMs || maxGapMs)) continue;
    for (let cursor = Math.max(from, sample.at); cursor < end;) {
      const start = Math.floor(cursor / interval) * interval, until = Math.min(end, start + interval), prior = buckets.get(start) || { known: 0, up: 0 };
      prior.known += until - cursor; if (sample.ok) prior.up += until - cursor; buckets.set(start, prior); cursor = until;
    }
  }
  const points = [];
  for (let at = Math.floor(from / interval) * interval; at < to; at += interval) {
    const bucket = buckets.get(at); points.push({ at: new Date(at).toISOString(), value: bucket?.known ? 100 * bucket.up / bucket.known : null });
  }
  return points;
}
export class PublicMetrics {
  constructor({ store, runtime, deployer, dryRun = true, sources = [], fetchImpl = fetch, env = process.env, pollIntervalSeconds = 0, autoPublish = false, now = Date.now }) {
    Object.assign(this, { store, runtime, deployer, dryRun, sources, fetchImpl, env, pollIntervalSeconds, autoPublish, now }); store.data.publicMetrics ||= {};
    requireValue(Number.isFinite(pollIntervalSeconds) && (pollIntervalSeconds === 0 || pollIntervalSeconds >= 30), 'Metric polling must be disabled or at least 30 seconds.');
    this.running = false; this.nextCollect = 0; this.lastCollection = null;
    requireValue(Array.isArray(sources) && sources.length <= 100 && new Set(sources.map(s => s.id)).size === sources.length, 'Metric sources need unique ids.');
  }
  list() { return Object.values(this.store.data.publicMetrics); }
  document() { return { schemaVersion: 1, series: this.list().filter(s => s.public) }; }
  async ingest(input) {
    requireValue(input.schemaVersion === undefined || input.schemaVersion === 1, 'Unsupported metric schema.');
    const series = input.series || [input]; requireValue(Array.isArray(series) && series.length <= 100, 'Supply up to 100 metric series.');
    const normalized = series.map(normalizeMetric); requireValue(new Set(normalized.map(s => s.id)).size === normalized.length, 'Duplicate metric ids.');
    return this.store.exclusive(() => {
      const previous = this.store.data.publicMetrics, next = { ...previous, ...Object.fromEntries(normalized.map(s => [s.id, s])) };
      requireValue(Object.keys(next).length <= 100, 'Metric capacity is 100 series.'); this.store.data.publicMetrics = next;
      try { this.store.save(); } catch (error) { this.store.data.publicMetrics = previous; throw error; }
      return { series: normalized };
    });
  }
  async collect(id, range) {
    const selected = id ? this.sources.filter(s => s.id === id) : this.sources;
    requireValue(selected.length, 'Configured metric source not found.', 404);
    const series = [];
    for (const source of selected) {
      const windowSeconds = source.windowSeconds ?? 86400;
      requireValue(Number.isFinite(windowSeconds) && windowSeconds > 0, 'Metric windowSeconds must be positive.');
      series.push(await collectMetric(source, { from: this.now() - windowSeconds * 1000, to: this.now(), ...range, fetchImpl: this.fetchImpl, env: this.env }));
    }
    return this.ingest({ series });
  }
  async tick() {
    if (this.running || this.stopping || !this.pollIntervalSeconds || !this.sources.length || this.now() < this.nextCollect) return;
    this.running = true; this.nextCollect = this.now() + this.pollIntervalSeconds * 1000;
    try {
      const result = await this.collect(); if (this.autoPublish) await this.publish();
      this.lastCollection = { at: new Date(this.now()).toISOString(), ok: true }; return result;
    } catch (error) { this.lastCollection = { at: new Date(this.now()).toISOString(), ok: false }; throw error; }
    finally { this.running = false; }
  }
  async fromMonitors(input) {
    requireValue(Array.isArray(input.series) && input.series.length <= 100, 'Supply monitor metric definitions.');
    const from = input.from ? Date.parse(input.from) : Date.now() - 86400000, to = input.to ? Date.parse(input.to) : Date.now();
    requireValue(Number.isFinite(from) && Number.isFinite(to) && from < to, 'Use valid from/to timestamps.');
    const series = input.series.map(definition => {
      requireValue(this.runtime.monitors.some(m => m.id === definition.monitorId), 'Monitor not found.', 404);
      requireValue(['latency', 'availability'].includes(definition.kind), 'Choose latency or availability.');
      const intervalSeconds = definition.intervalSeconds || 60;
      requireValue(intervalSeconds > 0 && (to - from) / (intervalSeconds * 1000) <= 5000, 'Choose a bounded aggregate interval.');
      const samples = this.store.data.samples[definition.monitorId] || [];
      const points = definition.kind === 'latency' ? samples.filter(s => s.at >= from && s.at <= to).slice(-5000).map(s => ({ at: s.at, value: s.ok && Number.isFinite(s.latencyMs) ? s.latencyMs : null }))
        : availabilityPoints(samples, { from, to, intervalSeconds, maxGapMs: this.runtime.maxGap?.(definition.monitorId) });
      return { ...definition, unit: definition.kind === 'latency' ? 'ms' : '%', source: 'monitorbot', points, intervalSeconds };
    });
    return this.ingest({ series });
  }
  async publish() {
    const document = this.document();
    if (!this.dryRun) await this.store.exclusive(async () => { await this.deployer.deploy(JSON.stringify(document, null, 2) + '\n', metricsPath); });
    return { dryRun: this.dryRun, filePath: metricsPath, ...document };
  }
}
