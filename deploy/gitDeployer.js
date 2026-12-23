import fs from 'fs';
import path from 'path';
import { simpleGit } from 'simple-git';
import { hideCredentials } from '../utils/deployer.js';

class GitDeployer {
	constructor() {
		if (!process.env.LOCAL_CSTATE_PATH) {
			throw new Error('LOCAL_CSTATE_PATH is required for Git deployment.');
		}

		this.repoPath = path.resolve(process.cwd(), process.env.LOCAL_CSTATE_PATH);
		this.git = simpleGit(this.repoPath);
	}

	async deploy(content, filePath) {
		try {
			if (!filePath || path.isAbsolute(filePath)) {
				throw new Error('Deployment filePath must be relative to LOCAL_CSTATE_PATH.');
			}
			const fullPath = path.resolve(this.repoPath, filePath);
			if (fullPath !== this.repoPath && !fullPath.startsWith(this.repoPath + path.sep)) {
				throw new Error(`Deployment path escapes LOCAL_CSTATE_PATH: ${filePath}`);
			}
			fs.mkdirSync(path.dirname(fullPath), { recursive: true });
			fs.writeFileSync(fullPath, content);
			await this.git.add(fullPath);
			if ((await this.git.diff(['--cached', '--', fullPath])).trim()) await this.git.commit('Automated incident update', [fullPath]);
			await this.git.push(process.env.GIT_REMOTE, process.env.GIT_BRANCH);
			console.log(`Successfully deployed via Git to ${hideCredentials(process.env.GIT_REMOTE)}`);
		} catch (err) {
			console.error('Git deployment error:', hideCredentials(err.message));
			throw new Error(hideCredentials(err.message));
		}
	}
}

export default GitDeployer;
