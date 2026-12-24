import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { GitHubError } from './github.js';
import { need, nowISO, SecurityError } from './util.js';

// Fix pull requests (off by default). The review model writes a patch, as for POST /findings/{id}/fix.
// MonitorBot checks that the patch applies to the current head of the tracked branch, then makes a branch and a pull request
// through the Git Data API. It never pushes with git, never merges and always says that a person must review the change.

const MAX_FILES = 5;
const MAX_FILE_BYTES = 400 * 1024;
const refuse = (message, code = 'fix_pr_refused') => new SecurityError(422, message, code);
const unsupported = /^(?:GIT binary patch|Binary files |old mode |new mode |rename |copy |similarity index|deleted file mode|new file mode |index .* 12|diff --cc)/;

// "a/src/x.js" or "b/src/x.js" or "/dev/null" from a ---/+++ line. Returns the path, or null for /dev/null.
function patchPath(token) {
  const name = token.split('\t')[0].trim();
  if (name === '/dev/null') return null;
  if (name.startsWith('"')) throw refuse('The patch uses a file name that needs quoting. cState does not open a pull request for it.');
  const file = name.replace(/^[ab]\//, '');
  const parts = file.split('/');
  if (!file || file.length > 300 || file.includes('\0') || path.posix.isAbsolute(file) || parts.some(part => part === '' || part === '.' || part === '..' || part.toLowerCase() === '.git')) throw refuse('The patch names a file path that cState does not write to.');
  if (/^\.github\/workflows\//i.test(file)) throw refuse('cState does not change workflow files. Make this change by hand.');
  return file;
}

// The files a unified diff touches. Creates and modifies are allowed. Deletes, renames, mode changes and binary patches are not.
export function parsePatch(text) {
  if (typeof text !== 'string' || !text.trim()) throw refuse('The model did not return a patch.');
  const files = new Map(), lines = text.replace(/\r\n/g, '\n').split('\n');
  for (let index = 0; index < lines.length; index++) {
    const line = lines[index];
    if (unsupported.test(line)) throw refuse('The patch creates, renames, deletes or changes the mode of a file, or holds binary data. cState does not open a pull request for it.');
    if (line.startsWith('--- ') && (lines[index + 1] || '').startsWith('+++ ')) {
      const from = patchPath(line.slice(4)), to = patchPath(lines[index + 1].slice(4));
      if (to === null) throw refuse('The patch deletes a file. cState does not open a pull request for it.');
      files.set(to, { create: from === null });
      index++;
    }
  }
  if (!files.size) throw refuse('The patch changes no file.');
  if (files.size > MAX_FILES) throw refuse(`The patch changes ${files.size} files. cState opens a fix pull request for ${MAX_FILES} files or fewer.`, 'fix_pr_too_large');
  return files;
}

function walk(root, prefix = '') {
  const out = new Map();
  for (const entry of fs.readdirSync(path.join(root, prefix), { withFileTypes: true })) {
    const relative = prefix ? prefix + '/' + entry.name : entry.name;
    if (entry.isSymbolicLink()) throw refuse('The patch makes a symbolic link. cState does not open a pull request for it.');
    if (entry.isDirectory()) for (const [name, value] of walk(root, relative)) out.set(name, value);
    else if (entry.isFile()) out.set(relative, fs.readFileSync(path.join(root, relative)));
  }
  return out;
}

export class FixPrs {
  constructor(service) { this.s = service; }

  async open(id, principal) {
    const s = this.s, { finding, repo } = s.findFinding(id);
    s.assertWritable();
    need(repo?.host === 'github' && repo.auth_kind === 'app' && repo.github, 'Fix pull requests need a repository added through the GitHub App.', 409, 'fix_pr_not_linked');
    need(repo.fix_prs === true, 'Fix pull requests are off for this repository. An admin turns them on in the repository settings.', 409, 'fix_pr_off');
    need(finding.kind !== 'secret', 'A leaked secret needs to be revoked first. cState does not open a pull request for it.', 409, 'fix_pr_kind');
    need(finding.kind !== 'advisory', 'Update the package with your package manager. cState does not edit lockfiles.', 409, 'fix_pr_kind');
    need(finding.file && finding.state !== 'fixed', 'This finding has no file to change, or it is fixed already.', 409, 'fix_pr_kind');
    const full = repo.github.full_name, branch = `cstate/fix-${finding.id}`;
    const token = await s.github.token({ installation_id: repo.github.installation_id, repository: full, permissions: { contents: 'write', pull_requests: 'write' } });
    try {
      // A pull request for this finding that is still open is returned as it is.
      if (finding.fix_pr) {
        const open = await s.github.findPulls(token, full, `${full.split('/')[0]}:${branch}`).catch(() => []);
        const same = (Array.isArray(open) ? open : []).find(pull => pull.number === finding.fix_pr.number);
        if (same) return { url: same.html_url, number: same.number, branch };
      }
      const { diff, note } = await s.fix(id, principal);
      const touched = parsePatch(diff);
      const ref = await s.github.branchHead(token, full, repo.default_branch), headSha = ref?.object?.sha;
      if (!/^[0-9a-f]{40}$/.test(headSha || '')) throw new SecurityError(502, 'GitHub did not return the head of the branch.', 'fix_pr_github');
      const headCommit = await s.github.commit(token, full, headSha);
      const result = await this.applyPatch(token, full, headSha, diff, touched, repo);
      const blobs = [];
      for (const file of result) blobs.push({ path: file.path, mode: file.mode, type: 'blob', sha: (await s.github.createBlob(token, full, file.content)).sha });
      const tree = await s.github.createTree(token, full, { base_tree: headCommit.tree.sha, tree: blobs });
      const commit = await s.github.createCommit(token, full, { message: `Fix: ${finding.title.replace(/\s+/g, ' ').slice(0, 100)}\n\nWritten by cState Security for finding ${finding.id}. A person must review this change.`, tree: tree.sha, parents: [headSha] });
      try { await s.github.createRef(token, full, `refs/heads/${branch}`, commit.sha); }
      catch (error) {
        if (error instanceof GitHubError && [409, 422].includes(error.upstream)) throw new SecurityError(409, `The branch ${branch} exists already. Delete it on GitHub, then try again.`, 'fix_pr_branch_exists');
        throw error;
      }
      let pull;
      try { pull = await s.github.createPull(token, full, { title: `Fix: ${finding.title.replace(/\s+/g, ' ').slice(0, 100)}`, head: branch, base: repo.default_branch, body: this.body(finding, repo, note, result), draft: false }); }
      catch (error) {
        // Do not leave a branch behind without a pull request.
        await s.github.api(token, 'DELETE', `${s.github.repoPath(full)}/git/refs/heads/${branch.split('/').map(encodeURIComponent).join('/')}`).catch(() => {});
        throw error;
      }
      finding.fix_pr = { url: pull.html_url, number: pull.number };
      finding.events.push({ at: nowISO(s.now), kind: 'fix_pr_opened', by: s.who(principal), note: pull.html_url });
      s.persist(repo.id);
      await s.events?.enqueue('security.fix_pr.opened', { repo: repo.name, finding: finding.id, severity: finding.severity, title: `Fix pull request opened for ${repo.name}`, url: pull.html_url, number: pull.number, branch });
      return { url: pull.html_url, number: pull.number, branch };
    } catch (error) {
      if (error instanceof GitHubError) {
        if ([401, 403, 404].includes(error.upstream)) throw new SecurityError(409, 'The cState GitHub App cannot write to this repository. Give it Contents and Pull requests write access in the GitHub App settings.', 'fix_pr_permission');
        throw new SecurityError(502, error.message, 'fix_pr_github');
      }
      throw error;
    }
  }

  // Apply the patch to the files as they are on the head of the tracked branch. Returns [{ path, content, mode }].
  async applyPatch(token, full, headSha, diff, touched, repo) {
    const s = this.s, work = fs.mkdtempSync(path.join(os.tmpdir(), 'cstate-fix-')), patchFile = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'cstate-fixp-')), 'change.patch');
    try {
      const before = new Map();
      for (const [file, { create }] of touched) {
        let current = null;
        try { current = await s.github.fileAt(token, full, file, headSha); } catch (error) { if (!(error instanceof GitHubError && error.upstream === 404)) throw error; }
        if (create) throw refuse(current ? `The patch creates ${file}, which exists already.` : `The patch creates ${file}. cState writes only changes to existing files.`, 'fix_pr_not_applicable');
        if (!current) throw refuse(`The patch changes ${file}, which is not on ${repo.default_branch}.`, 'fix_pr_not_applicable');
        if (Array.isArray(current) || current.type !== 'file' || current.encoding !== 'base64' || current.size > MAX_FILE_BYTES) throw refuse(`${file} is too large or is not a regular file.`, 'fix_pr_not_applicable');
        const content = Buffer.from(current.content, 'base64');
        if (content.includes(0)) throw refuse(`${file} is a binary file.`, 'fix_pr_not_applicable');
        before.set(file, content);
        fs.mkdirSync(path.dirname(path.join(work, file)), { recursive: true });
        fs.writeFileSync(path.join(work, file), content);
      }
      fs.writeFileSync(patchFile, diff.replace(/\r\n/g, '\n').replace(/\n*$/, '\n'));
      try { await s.git.git(['apply', '--recount', '--whitespace=nowarn', patchFile], { cwd: work }); }
      catch { throw refuse(`The patch does not apply to the current head of ${repo.default_branch}. Run a new scan and try again.`, 'fix_pr_not_applicable'); }
      const after = walk(work), changed = [];
      for (const [file, content] of after) if (!before.has(file) || !before.get(file).equals(content)) changed.push({ path: file, content, mode: await this.modeOf(repo, file) });
      // git reads more forms of a patch than parsePatch does. Only files that were checked above may come out of it.
      for (const file of after.keys()) if (!before.has(file)) throw refuse(`The patch writes ${file.slice(0, 200)}, which it does not name as a changed file.`);
      for (const file of before.keys()) if (!after.has(file)) throw refuse('The patch deletes a file. cState does not open a pull request for it.');
      if (!changed.length) throw refuse('The patch changes nothing.');
      if (changed.length > MAX_FILES) throw refuse(`The patch changes ${changed.length} files. cState opens a fix pull request for ${MAX_FILES} files or fewer.`, 'fix_pr_too_large');
      return changed;
    } finally {
      fs.rmSync(work, { recursive: true, force: true });
      fs.rmSync(path.dirname(patchFile), { recursive: true, force: true });
    }
  }
  // Keep the executable bit of a file. The local checkout is at the last scanned commit, which is near enough.
  async modeOf(repo, file) {
    try {
      const listing = await this.s.git.git(['ls-tree', 'HEAD', '--', file], { cwd: this.s.store.checkout(repo.id) });
      const mode = listing.split(' ')[0];
      return mode === '100755' ? '100755' : '100644';
    } catch { return '100644'; }
  }

  body(finding, repo, note, changed) {
    const hit = (finding.excerpt || []).map(row => `${String(row.line).padStart(4)}${row.hit ? ' >' : '  '} ${row.text}`).join('\n');
    const lines = [`cState Security found a problem in \`${repo.name}\` and wrote this change to fix it.`, '',
      '**A person must review this pull request before it is merged.** An AI model wrote the change. It can be wrong or incomplete. cState did not run the code or its tests.', '',
      `**Finding:** ${finding.title.replace(/\s+/g, ' ')}`, `**Severity:** ${finding.severity}${finding.cwe ? ` (${finding.cwe})` : ''}`, `**Where:** \`${finding.file}${finding.start_line ? ':' + finding.start_line : ''}\``];
    if (hit) lines.push('', '**Evidence**', '', '```', hit, '```');
    if (finding.exploit) lines.push('', `**How it is exploited:** ${finding.exploit}`);
    if (finding.verifier_note) lines.push('', `**Verifier note:** ${finding.verifier_note}`);
    if (note) lines.push('', `**What this change does:** ${note}`);
    lines.push('', `**Files changed:** ${changed.map(file => '`' + file.path + '`').join(', ')}`, '', `How to check: read the diff, run your tests and try the case above. Finding id: \`${finding.id}\`.`);
    return lines.join('\n').slice(0, 60000);
  }
}
