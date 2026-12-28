import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { SecurityError } from './util.js';

// The GitHub side of cState Security. MonitorBot never holds the GitHub App key.
// cState Cloud holds it and gives MonitorBot short-lived installation tokens, signed with the workspace secret.
// A token lives in memory only. It is never stored, never logged and masked in every error text.

const GITHUB_TOKEN = /\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,})\b/g;
const REFRESH_MARGIN = 2 * 60000;
export const fullNamePattern = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\/[A-Za-z0-9_.-]{1,100}$/;

export const signBody = (secret, raw) => 'sha256=' + createHmac('sha256', secret).update(raw).digest('hex');
const digest = value => createHash('sha256').update(String(value)).digest();
// Constant-time check of an "sha256=<hex>" header against the HMAC of the raw bytes.
export function signatureMatches(secret, raw, header) {
  if (!secret || typeof header !== 'string') return false;
  return timingSafeEqual(digest(header), digest(signBody(secret, raw)));
}
// Version 2 between cState Cloud and MonitorBot covers the time, the method and the path too, so a request cannot be sent again
// later or to another route. X-CState-Signature-V2 is "sha256=" and the hex HMAC-SHA256 of "timestamp\nMETHOD\npath\nbody",
// with the path and the query that the receiver routes on. X-CState-Timestamp is Unix seconds, valid for 300 seconds either way.
export const signV2 = (secret, timestamp, method, path, raw) => 'sha256=' + createHmac('sha256', secret).update(`${timestamp}\n${method.toUpperCase()}\n${path}\n`).update(raw).digest('hex');
// Both versions, for a request to cState Cloud. Cloud reads version 2 once it knows it.
export function cloudHeaders(secret, method, path, raw, now = Date.now()) {
  const timestamp = String(Math.floor(now / 1000));
  return { 'X-CState-Signature': signBody(secret, raw), 'X-CState-Timestamp': timestamp, 'X-CState-Signature-V2': signV2(secret, timestamp, method, path, raw) };
}
// headers: the request headers, with lower-case names as Node gives them.
export function signatureV2Matches(secret, headers, method, path, raw, now = Date.now()) {
  const timestamp = headers['x-cstate-timestamp'], header = headers['x-cstate-signature-v2'];
  if (!secret || typeof header !== 'string' || typeof timestamp !== 'string' || !/^\d{1,12}$/.test(timestamp) || Math.abs(Math.floor(now / 1000) - Number(timestamp)) > 300) return false;
  return timingSafeEqual(digest(header), digest(signV2(secret, timestamp, method, path, raw)));
}

const localHost = new Set(['localhost', '127.0.0.1', '[::1]']);
function cleanUrl(value) {
  let url;
  try { url = new URL(String(value || '').trim()); } catch { return ''; }
  if (url.username || url.password || url.search || url.hash) return '';
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && localHost.has(url.hostname))) return '';
  return url.toString().replace(/\/+$/, '');
}

// An error from the GitHub API. `upstream` is the GitHub status; `status` is what MonitorBot answers.
export class GitHubError extends Error {
  constructor(upstream, message) { super(message); this.upstream = upstream; this.status = 502; }
}

export class GitHub {
  constructor({ cloudUrl = '', secret = '', apiUrl = 'https://api.github.com', fetchImpl = fetch, now = Date.now, timeout = 20000 } = {}) {
    // The Cloud workspace API sits next to the webhook: `.../api/v1/hooks/monitorbot/{id}` maps to `.../api/workspaces/{id}`.
    // A URL that ends in `/webhook` loses that ending. Any other address is used as given.
    this.base = cleanUrl(cloudUrl).replace(/\/api(?:\/v1)?\/hooks\/monitorbot\/([^/]+)$/, '/api/workspaces/$1').replace(/\/webhook$/, '');
    this.secret = typeof secret === 'string' && secret.length >= 32 ? secret : '';
    this.apiUrl = cleanUrl(apiUrl) || 'https://api.github.com';
    Object.assign(this, { fetchImpl, now, timeout });
    this.cache = new Map();
    this.pending = new Map();
  }

  get configured() { return !!(this.base && this.secret); }

  // Mask every token this process holds, and anything shaped like a GitHub token.
  scrub(text) {
    let out = String(text ?? '');
    for (const entry of this.cache.values()) if (entry.token) out = out.split(entry.token).join('***');
    return out.replace(GITHUB_TOKEN, '***').replace(/Authorization: (?:Basic|Bearer) \S+/gi, 'Authorization: ***');
  }

  // ---------- tokens from cState Cloud ----------
  async token({ installation_id, repository, permissions }) {
    if (!this.configured) throw new SecurityError(409, 'cState Cloud is not linked. Set MONITORBOT_CLOUD_WEBHOOK_URL and MONITORBOT_CLOUD_WEBHOOK_SECRET.', 'github_not_configured');
    const wanted = Object.fromEntries(Object.entries(permissions || {}).sort(([a], [b]) => a.localeCompare(b)));
    const key = [installation_id, String(repository).toLowerCase(), JSON.stringify(wanted)].join('|');
    const cached = this.cache.get(key);
    if (cached && cached.expires - REFRESH_MARGIN > this.now()) return cached.token;
    if (this.pending.has(key)) return this.pending.get(key);
    const job = this.mint(key, { installation_id, repository, permissions: wanted }).finally(() => this.pending.delete(key));
    this.pending.set(key, job);
    return job;
  }
  async mint(key, request) {
    const body = JSON.stringify(request);
    const answer = await this.cloud('POST', '/github/token', body);
    if (answer.status === 403) throw new SecurityError(409, 'This GitHub installation is not linked to your cState team. Link it in cState Cloud first.', 'github_not_linked');
    if (answer.status === 404) throw new SecurityError(409, 'cState Cloud does not know this GitHub installation.', 'github_unknown_installation');
    const { token, expires_at } = answer.json || {};
    if (!answer.ok || typeof token !== 'string' || !/^[\w-]{20,500}$/.test(token) || !Number.isFinite(Date.parse(expires_at))) throw new SecurityError(502, 'cState Cloud could not give a GitHub token.', 'github_token_failed');
    this.cache.set(key, { token, expires: Date.parse(expires_at) });
    for (const [name, entry] of this.cache) if (entry.expires <= this.now()) this.cache.delete(name);
    return token;
  }
  forget(token) { for (const [key, entry] of this.cache) if (entry.token === token) this.cache.delete(key); }

  // One signed request to the Cloud workspace API, with both versions of the signature.
  async cloud(method, route, raw = '') {
    let response;
    try {
      const url = new URL(this.base + route);
      response = await this.fetchImpl(this.base + route, { method, redirect: 'error', signal: AbortSignal.timeout(this.timeout),
        headers: { ...cloudHeaders(this.secret, method, url.pathname + url.search, raw, this.now()), ...(method === 'GET' ? {} : { 'Content-Type': 'application/json' }) }, ...(method === 'GET' ? {} : { body: raw }) });
    } catch { throw new SecurityError(502, 'cState Cloud could not be reached.', 'github_cloud_unreachable'); }
    let json = null;
    try { json = await response.json(); } catch { /* no JSON body */ }
    return { ok: response.ok, status: response.status, json };
  }

  // Repositories the App can see, as cState Cloud lists them.
  async repositories() {
    if (!this.configured) throw new SecurityError(409, 'cState Cloud is not linked. Set MONITORBOT_CLOUD_WEBHOOK_URL and MONITORBOT_CLOUD_WEBHOOK_SECRET.', 'github_not_configured');
    const answer = await this.cloud('GET', '/github/repositories', '');
    if (!answer.ok || !Array.isArray(answer.json?.installations)) throw new SecurityError(502, 'cState Cloud could not list the GitHub repositories.', 'github_list_failed');
    return answer.json.installations.slice(0, 200).map(item => ({ id: Number(item.id), account: item.account ? String(item.account).slice(0, 100) : null,
      repositories: (Array.isArray(item.repositories) ? item.repositories : []).slice(0, 5000).filter(repo => fullNamePattern.test(repo?.full_name || '')).map(repo => ({
        full_name: repo.full_name, default_branch: repo.default_branch ? String(repo.default_branch).slice(0, 100) : null, private: repo.private == null ? null : !!repo.private })) })).filter(item => Number.isInteger(item.id) && item.id > 0);
  }

  // ---------- GitHub REST API ----------
  async api(token, method, route, body) {
    let response;
    try {
      response = await this.fetchImpl(this.apiUrl + route, { method, redirect: 'error', signal: AbortSignal.timeout(this.timeout),
        headers: { Authorization: `Bearer ${token}`, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'cState-MonitorBot', ...(body === undefined ? {} : { 'Content-Type': 'application/json' }) },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
    } catch (error) { throw new GitHubError(0, 'GitHub could not be reached: ' + this.scrub(error.message).slice(0, 120)); }
    let json = null;
    try { json = await response.json(); } catch { /* an empty body is fine */ }
    if (!response.ok) {
      if (response.status === 401) this.forget(token);
      throw new GitHubError(response.status, this.scrub(`GitHub answered ${response.status}${json?.message ? ': ' + json.message : ''}`).slice(0, 300));
    }
    return json;
  }
  repoPath(fullName) {
    if (!fullNamePattern.test(fullName)) throw new SecurityError(400, 'That is not a GitHub repository name.');
    return '/repos/' + fullName.split('/').map(encodeURIComponent).join('/');
  }
  // The files a change touches, as GitHub compares the two commits from their merge base. Needs Contents: read.
  compare(token, fullName, base, head, page = 1) { return this.api(token, 'GET', `${this.repoPath(fullName)}/compare/${encodeURIComponent(base)}...${encodeURIComponent(head)}?per_page=100&page=${Number(page)}`); }
  createCheckRun(token, fullName, body) { return this.api(token, 'POST', this.repoPath(fullName) + '/check-runs', body); }
  updateCheckRun(token, fullName, id, body) { return this.api(token, 'PATCH', `${this.repoPath(fullName)}/check-runs/${Number(id)}`, body); }
  branchHead(token, fullName, branch) { return this.api(token, 'GET', `${this.repoPath(fullName)}/git/ref/heads/${branch.split('/').map(encodeURIComponent).join('/')}`); }
  commit(token, fullName, sha) { return this.api(token, 'GET', `${this.repoPath(fullName)}/git/commits/${encodeURIComponent(sha)}`); }
  fileAt(token, fullName, file, sha) { return this.api(token, 'GET', `${this.repoPath(fullName)}/contents/${file.split('/').map(encodeURIComponent).join('/')}?ref=${encodeURIComponent(sha)}`); }
  createBlob(token, fullName, content) { return this.api(token, 'POST', this.repoPath(fullName) + '/git/blobs', { content: Buffer.from(content).toString('base64'), encoding: 'base64' }); }
  createTree(token, fullName, body) { return this.api(token, 'POST', this.repoPath(fullName) + '/git/trees', body); }
  createCommit(token, fullName, body) { return this.api(token, 'POST', this.repoPath(fullName) + '/git/commits', body); }
  createRef(token, fullName, ref, sha) { return this.api(token, 'POST', this.repoPath(fullName) + '/git/refs', { ref, sha }); }
  createPull(token, fullName, body) { return this.api(token, 'POST', this.repoPath(fullName) + '/pulls', body); }
  findPulls(token, fullName, head, state = 'open') { return this.api(token, 'GET', `${this.repoPath(fullName)}/pulls?state=${state}&head=${encodeURIComponent(head)}`); }
}
