import fs from 'fs';
import path from 'path';

class LocalDeployer {
	constructor() {
		if (!process.env.LOCAL_CSTATE_PATH) {
			throw new Error('LOCAL_CSTATE_PATH is required for local deployment.');
		}

		this.basePath = path.resolve(process.cwd(), process.env.LOCAL_CSTATE_PATH);
	}

	async deploy(content, filePath) {
		try {
			if (!filePath || path.isAbsolute(filePath)) {
				throw new Error('Deployment filePath must be relative to LOCAL_CSTATE_PATH.');
			}
			const fullPath = path.resolve(this.basePath, filePath);
			if (fullPath !== this.basePath && !fullPath.startsWith(this.basePath + path.sep)) {
				throw new Error(`Deployment path escapes LOCAL_CSTATE_PATH: ${filePath}`);
			}
			fs.mkdirSync(path.dirname(fullPath), { recursive: true });
			fs.writeFileSync(fullPath, content);
			console.log(`Successfully deployed to ${fullPath} locally`);
		} catch (err) {
			console.error('Local deployment error:', err);
			throw err;
		}
	}
}

export default LocalDeployer;
