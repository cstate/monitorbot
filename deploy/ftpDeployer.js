import ftp from 'ftp';
import { PassThrough } from 'stream';
import path from 'path';

class FTPDeployer {
	constructor() {
		this.client = new ftp();
	}

	async deploy(content, remotePath) {
		try {
			for (const name of ['FTP_HOST', 'FTP_USER', 'FTP_PASSWORD', 'FTP_REMOTE_PATH']) {
				if (!process.env[name]) throw new Error(`${name} is required for FTP deployment.`);
			}
			const normalizedPath = path.posix.normalize(remotePath).replace(/^\/+/, '');
			if (!normalizedPath || normalizedPath.startsWith('../')) {
				throw new Error(`Invalid FTP deployment path: ${remotePath}`);
			}
			await this.connect();
			const targetPath = path.posix.join(process.env.FTP_REMOTE_PATH, normalizedPath);
			await this.upload(content, targetPath);
			console.log(`Successfully deployed to ${targetPath} via FTP`);
		} catch (err) {
			console.error('FTP deployment error:', err);
			throw err;
		} finally {
			this.close();
		}
	}

	async connect() {
		return new Promise((resolve, reject) => {
			this.client.on('ready', resolve);
			this.client.on('error', reject);
			this.client.connect({
				host: process.env.FTP_HOST,
				user: process.env.FTP_USER,
				password: process.env.FTP_PASSWORD,
			});
		});
	}

	async upload(content, remotePath) {
		return new Promise((resolve, reject) => {
			const contentStream = new PassThrough();
			contentStream.end(content);
			this.client.put(contentStream, remotePath, (err) => {
				if (err) {
					reject(err);
				} else {
					resolve();
				}
			});
		});
	}

	close() {
		this.client.end();
	}
}

export default FTPDeployer;
