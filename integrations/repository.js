import { ApiError } from '../api/errors.js';

export function validateContentPath(filePath) {
  if(['data/monitorbot/components.json','data/monitorbot/metrics.json','data/monitorbot/upstreams.json','config/_default/hugo.json'].includes(filePath))return filePath;
  if (typeof filePath !== 'string' || !/^content\/(issues|experiments|release-notes|changelog|roadmap|evals|agent-runs|decisions|research)\/[a-zA-Z0-9_./-]+\.md$/.test(filePath) ||
      filePath.split('/').some(part => part === '.' || part === '..' || !part)) {
    throw new Error('Only Markdown files inside a supported content section may be published.');
  }
  return filePath;
}
export class RepositoryPublisher {
  constructor({ provider, baseUrl, repository, branch, token, fetchImpl = fetch }) {
    const base = new URL(baseUrl || (provider === 'github' ? 'https://api.github.com/' : 'https://gitlab.com/api/v4/'));
    if (!['github', 'gitlab'].includes(provider) || base.protocol !== 'https:' || base.username || base.password || base.search || base.hash || !token || !branch || !repository ||
      (provider === 'github' && !/^[\w.-]+\/[\w.-]+$/.test(repository))) {
      throw new Error('Repository publishing needs an HTTPS API URL, repository, explicit branch, and token.');
    }
    base.pathname = base.pathname.replace(/\/?$/, '/');
    Object.assign(this, { provider, base, repository, branch, token, fetchImpl });
  }
  async request(url, method = 'GET', payload) {
    const response = await this.fetchImpl(url, { method, redirect: 'error', signal: AbortSignal.timeout(15000),
      headers: { 'Content-Type': 'application/json', 'User-Agent': 'cstate-monitorbot',
        ...(this.provider === 'github' ? { Accept: 'application/vnd.github+json', Authorization: `Bearer ${this.token}`, 'X-GitHub-Api-Version': '2022-11-28' } : { 'PRIVATE-TOKEN': this.token }) },
      ...(payload ? { body: JSON.stringify(payload) } : {}) });
    if (response.status === 404 && method === 'GET') return null;
    if (!response.ok) { await response.body?.cancel(); throw new ApiError(502, `Repository publisher returned HTTP ${response.status}.`); }
    return response.json();
  }
  async publish(content, filePath, { create = false } = {}) {
    validateContentPath(filePath);
    const endpoint = this.provider === 'github'
      ? new URL(`repos/${this.repository}/contents/${filePath.split('/').map(encodeURIComponent).join('/')}`, this.base)
      : new URL(`projects/${encodeURIComponent(this.repository)}/repository/files/${encodeURIComponent(filePath)}`, this.base);
    const lookup = new URL(endpoint); lookup.searchParams.set('ref', this.branch);
    const existing = await this.request(lookup);
    if (existing?.encoding === 'base64' && Buffer.from(existing.content || '', 'base64').toString('utf8') === content) return { unchanged: true };
    if (create && existing) throw new ApiError(409, 'An unmanaged content file already exists.');
    if (existing && existing.type && existing.type !== 'file') throw new ApiError(409, 'Publisher target is not a regular file.');
    const common = { branch: this.branch, content: Buffer.from(content).toString('base64') };
    return this.provider === 'github'
      ? this.request(endpoint, 'PUT', { ...common, message: 'Publish cState operational update', ...(existing ? { sha: existing.sha } : {}) })
      : this.request(endpoint, existing ? 'PUT' : 'POST', { ...common, encoding: 'base64', commit_message: 'Publish cState operational update', ...(existing ? { last_commit_id: existing.last_commit_id } : {}) });
  }
}
