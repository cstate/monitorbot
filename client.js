import { randomUUID } from 'node:crypto';

export class MonitorBotClient {
  constructor({ url = 'http://127.0.0.1:8081/', token, fetchImpl = fetch }) {
    this.base = new URL(url);
    if (!token || !['https:', 'http:'].includes(this.base.protocol) || this.base.username || this.base.password || this.base.search || this.base.hash ||
      (this.base.protocol === 'http:' && !['localhost', '127.0.0.1', '[::1]'].includes(this.base.hostname))) throw new Error('Supply an API token and an HTTPS URL (HTTP is allowed on loopback).');
    this.token = token; this.fetch = fetchImpl;
  }
  async request(route, { method = 'GET', body, revision, requestId = randomUUID() } = {}) {
    const response = await this.fetch(new URL('v1/' + route, this.base.href.replace(/\/?$/, '/')), { method, redirect: 'error',
      signal: AbortSignal.timeout(60000), headers: { Authorization: `Bearer ${this.token}`, 'Content-Type': 'application/json',
        'Idempotency-Key': requestId, ...(revision ? { 'If-Match': `"${revision}"` } : {}) }, ...(body ? { body: JSON.stringify(body) } : {}) });
    const result = await response.json();
    if (!response.ok) throw Object.assign(new Error(result.error || 'MonitorBot request failed.'), { status: response.status, requestId });
    return result;
  }
  status() { return this.request('status'); }
  records() { return this.request('records'); }
  create(record, options = {}) { return this.request('records', { ...options, method: 'POST', body: record }); }
  update(id, changes, options = {}) { return this.request(`records/${encodeURIComponent(id)}`, { ...options, method: 'PATCH', body: changes }); }
  resolve(id, options = {}) { return this.request(`incidents/${encodeURIComponent(id)}/resolve`, { ...options, method: 'POST', body: {} }); }
  monitor(id, action) {
    if (!['run', 'pause', 'resume'].includes(action)) throw new Error('Unknown monitor action.');
    return this.request(`monitors/${encodeURIComponent(id)}/${action}`, { method: 'POST' });
  }
}
