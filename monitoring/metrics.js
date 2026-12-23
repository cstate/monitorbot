export class MonitorMetrics {
  constructor({ store, now = Date.now, retention = 30 * 86400000, maxGap = () => 3600000 }) { Object.assign(this, { store, now, retention, maxGap }); store.data.samples ||= {}; }
  append(id, result, policy = {}, metadata = {}) {
    if (typeof result?.ok !== 'boolean') return;
    const stamp = metadata.at ?? this.now();
    const samples = this.store.data.samples[id] || [];
    const diagnosticCutoff = stamp - (policy?.retentionDays || 7) * 86400000;
    const retained = samples.filter(s => s.imported || s.at >= stamp - this.retention), detailedFrom = retained.length - ((policy?.maxSamples || 100) - 1);
    this.store.data.samples[id] = [...retained.map((sample,index) => {
      if (sample.at >= diagnosticCutoff && index >= detailedFrom || !sample.diagnostics) return sample;
      const { diagnostics, ...retained } = sample; return retained;
    }), { ...metadata, at: stamp, ok: result.ok, latencyMs: result.latencyMs ?? null,
      ...(result.reason ? { reason: String(result.reason).slice(0,1000) } : {}), ...(result.diagnostics ? { diagnostics: result.diagnostics } : {}) }].slice(-50000);
  }
  read(id, from = this.now() - 86400000, to = this.now()) {
    const samples = (this.store.data.samples[id] || []).filter(s => s.at <= to);
    const within = samples.filter(s => s.at >= from), maxGap = this.maxGap(id);
    let knownMs = 0, upMs = 0;
    for (let i = 0; i < samples.length; i++) {
      const end = Math.min(to, samples[i + 1]?.at ?? samples[i].at);
      const duration = Math.max(0, end - Math.max(from, samples[i].at));
      // A stopped worker is an unobserved interval, not proof of uptime.
      if (samples[i + 1]?.at - samples[i].at > (samples[i].maxGapMs || maxGap)) continue;
      knownMs += duration; if (samples[i].ok) upMs += duration;
    }
    return { id, from: new Date(from).toISOString(), to: new Date(to).toISOString(),
      availability: knownMs ? 100 * upMs / knownMs : null, observedMs: knownMs,
      samples: within, last: samples.at(-1) || null };
  }
}
