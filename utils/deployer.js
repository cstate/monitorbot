import fs from 'fs';
import path from 'path';
import ftp from 'ftp';
import { PassThrough } from 'stream';
import { simpleGit } from 'simple-git';
import config from '../config/config.js';
import { RepositoryPublisher, validateContentPath } from '../integrations/repository.js';

let publishing = Promise.resolve();
// Publications wait in line, so a server that stops answering must not hold the line for ever.
const publishTimeout = 60000;
// A Git address can hold a token: https://user:token@host. It must not reach a log, a state file or an API answer.
export const hideCredentials = text => String(text).replace(/(\w:\/\/)[^/@\s'"]+@/g, '$1***@');
function withoutCredentials(error) {
	const clean = new Error(hideCredentials(error?.message ?? error));
	if (error?.status) clean.status = error.status;
	if (error?.code) clean.code = error.code;
	return clean;
}

class Deployer {
	constructor(options = {}) {
		this.gitFactory = options.gitFactory || (directory => simpleGit(directory, { timeout: { block: publishTimeout } }));
		this.publishTimeout = options.publishTimeout || publishTimeout;
		this.fetchImpl = options.fetchImpl || fetch;
		this.ftpFactory = options.ftpFactory || (() => new ftp());
		// Determine the deployment method from config
		switch (config.deployment.method) {
			case 'github':
			case 'gitlab':
				this.deployMethod = this.repositoryDeploy;
				break;
			case 'ftp':
				this.deployMethod = this.ftpDeploy;
				break;
			case 'git':
				this.deployMethod = this.gitDeploy;
				break;
			case 'local':
				this.deployMethod = this.localDeploy;
				break;
			default: throw new Error('Unknown deployment method.');
		}
	}

	resolveCstatePath() {
		if (!process.env.LOCAL_CSTATE_PATH) {
			throw new Error(
				'LOCAL_CSTATE_PATH is required for local and git deployment. Set TESTMODE=true for dry runs.'
			);
		}

		return path.resolve(process.cwd(), process.env.LOCAL_CSTATE_PATH);
	}

	resolveTargetPath(basePath, filePath) {
		if (!filePath || path.isAbsolute(filePath)) {
			throw new Error('Deployment filePath must be a relative path inside LOCAL_CSTATE_PATH.');
		}

		const targetPath = path.resolve(basePath, filePath);
		if (targetPath !== basePath && !targetPath.startsWith(basePath + path.sep)) {
			throw new Error(`Deployment path escapes LOCAL_CSTATE_PATH: ${filePath}`);
		}
		let cursor = basePath;
		const rejectSymlink = candidate => {
			try { if (fs.lstatSync(candidate).isSymbolicLink()) throw new Error('Deployment paths must not contain symlinks.'); }
			catch (error) { if (error.code !== 'ENOENT') throw error; }
		};
		rejectSymlink(cursor);
		for (const part of path.relative(basePath, targetPath).split(path.sep)) {
			cursor = path.join(cursor, part);
			rejectSymlink(cursor);
		}
		return targetPath;
	}

	async deploy(content, filePath, options = {}) {
		const operation = publishing.then(() => this.performDeploy(content, filePath, options));
		publishing = operation.catch(() => {});
		return operation;
	}

	async performDeploy(content, filePath, options) {
		if (config.testMode) {
			console.log('--- Test Mode Deployment ---');
			console.log(`Would deploy to: ${filePath}`);
			console.log('Content:');
			console.log(content);
			console.log('--- End Test Mode Deployment ---');
			return; // Skip actual deployment in test mode
		}

		try {
			// Use the selected deployment method
			await this.deployMethod(content, filePath, options);
		} catch (err) {
			console.error('Deployment error:', hideCredentials(err.message));
			throw err;
		}
	}

	async repositoryDeploy(content, filePath, options) {
		const provider = config.deployment.method;
		const prefix = provider.toUpperCase();
		const publisher = new RepositoryPublisher({ provider, baseUrl: process.env[`${prefix}_API_URL`],
			repository: process.env[`${prefix}_REPOSITORY`], branch: process.env[`${prefix}_BRANCH`],
			token: process.env[`${prefix}_TOKEN`], fetchImpl: this.fetchImpl });
		return publisher.publish(content, validateContentPath(filePath), options);
	}

	// FTP Deployment
	async ftpDeploy(content, remotePath, options = {}) {
		for (const name of ['FTP_HOST', 'FTP_USER', 'FTP_PASSWORD', 'FTP_REMOTE_PATH']) {
			if (!process.env[name]) throw new Error(`${name} is required for FTP deployment.`);
		}
		const client = this.ftpFactory();
		const normalizedPath = path.posix.normalize(remotePath).replace(/^\/+/, '');
		if (!normalizedPath || normalizedPath.startsWith('../')) {
			throw new Error(`Invalid FTP deployment path: ${remotePath}`);
		}
		const targetPath = path.posix.join(process.env.FTP_REMOTE_PATH, normalizedPath);
		let timer;
		const expired = new Promise((_, reject) => { timer = setTimeout(() => { reject(new Error(`The FTP server did not finish within ${this.publishTimeout / 1000} seconds.`)); client.destroy?.(); }, this.publishTimeout); });
		try { await Promise.race([this.ftpUpload(client, content, targetPath, options), expired]); }
		finally { clearTimeout(timer); client.end(); }
	}

	async ftpUpload(client, content, targetPath, options) {
		await new Promise((resolve, reject) => {
			client.on('ready', resolve);
			client.on('error', reject);
			client.connect({
				host: process.env.FTP_HOST,
				user: process.env.FTP_USER,
				password: process.env.FTP_PASSWORD,
			});
		});

		if (options.create) {
			const existing = await new Promise((resolve, reject) => client.get(targetPath, (error, stream) => {
				if (error) return error.code === 550 ? resolve(null) : reject(new Error('FTP lookup failed.'));
				const chunks = []; let size = 0;
				stream.on('data', chunk => { size += chunk.length; if (size > 150000) { stream.destroy(); reject(new Error('FTP content exceeds managed size limit.')); } else chunks.push(chunk); });
				stream.on('error', reject); stream.on('end', () => resolve(Buffer.concat(chunks).toString()));
			}));
			if (existing === content) return;
			if (existing !== null) throw Object.assign(new Error('An unmanaged content file already exists.'), { status: 409 });
		}
		await new Promise((resolve, reject) => {
			client.mkdir(path.posix.dirname(targetPath), true, error => error ? reject(error) : resolve());
		});
		await new Promise((resolve, reject) => {
			const contentStream = new PassThrough();
			contentStream.end(content);
			client.put(contentStream, targetPath, (err) => {
				if (err) {
					reject(err);
				} else {
					resolve();
				}
			});
		});

		console.log(`Successfully deployed to ${targetPath} via FTP`);
	}

	// Git Deployment
	async gitDeploy(content, filePath, options = {}) {
		const repoPath = this.resolveCstatePath();
		const git = this.gitFactory(repoPath);
		try {
			const fullPath = this.resolveTargetPath(repoPath, filePath);
			if (options.create && fs.existsSync(fullPath)) {
				if (fs.readFileSync(fullPath, 'utf8') !== content) throw Object.assign(new Error('An unmanaged content file already exists.'), { status: 409 });
			}
			fs.mkdirSync(path.dirname(fullPath), { recursive: true });
			try { fs.writeFileSync(fullPath, content, options.create ? { flag: 'wx' } : {}); }
			catch (error) {
				// Recheck a racing creation instead of replacing an external editor's file.
				if (!options.create || error.code !== 'EEXIST') throw error;
				if (fs.readFileSync(fullPath, 'utf8') !== content) throw Object.assign(new Error('An unmanaged content file already exists.'), { status: 409 });
			}
			await git.add(fullPath);
			if ((await git.diff(['--cached', '--', fullPath])).trim()) await git.commit('Automated incident update', [fullPath]);
			await this.gitPush(git, process.env.GIT_REMOTE, process.env.GIT_BRANCH);
			console.log(`Successfully deployed via Git to ${hideCredentials(process.env.GIT_REMOTE)}`);
		} catch (err) {
			throw withoutCredentials(err);
		}
	}

	// Somebody else can commit to the status repository. Then the push is refused, now and every time after,
	// until this checkout has their commits. So take them in once and push again.
	async gitPush(git, remote, branch) {
		try { await git.push(remote, branch); }
		catch (error) {
			if (!/rejected|non-fast-forward|fetch first/i.test(error.message)) throw error;
			if ((await git.raw(['rev-parse', '--abbrev-ref', 'HEAD'])).trim() !== branch) throw error;
			await git.raw(['fetch', '--no-tags', remote, branch]);
			try { await git.raw(['rebase', 'FETCH_HEAD']); }
			catch (reason) {
				await git.raw(['rebase', '--abort']).catch(() => {});
				throw new Error('The status repository has other changes that do not fit with this one. Update LOCAL_CSTATE_PATH by hand: ' + reason.message);
			}
			await git.push(remote, branch);
		}
	}

	// Local Deployment
	async localDeploy(content, filePath, options = {}) {
		try {
			const basePath = this.resolveCstatePath();
			const fullPath = this.resolveTargetPath(basePath, filePath);
			const dirName = path.dirname(fullPath);

			// Ensure the directory exists
			if (!fs.existsSync(dirName)) {
				fs.mkdirSync(dirName, { recursive: true });
			}

			if (options.create && fs.existsSync(fullPath)) {
				if (fs.readFileSync(fullPath, 'utf8') === content) return;
				throw Object.assign(new Error('An unmanaged content file already exists.'), { status: 409 });
			}
			fs.writeFileSync(fullPath, content, options.create ? { flag: 'wx' } : {});
			console.log(`Successfully deployed to ${fullPath} locally`);
		} catch (err) {
			console.error('Local deployment error:', err);
			throw err;
		}
	}
}

export default Deployer;
