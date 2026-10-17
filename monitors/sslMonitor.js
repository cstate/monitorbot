import tls from 'tls';
import config from '../config/config.js';
import IncidentManager from '../utils/incidentManager.js';
import chalk from 'chalk';

function inspectSslCertificate(options, connect = tls.connect) {
	return new Promise((resolve) => {
		let settled = false;
		let socket;
		const finish = (result) => {
			if (settled) return;
			settled = true;
			resolve(result);
		};

		try {
			socket = connect(options, () => {
				try {
					finish({ certificate: socket.getPeerCertificate() });
					socket.end();
				} catch (error) {
					socket.destroy();
					finish({ error });
				}
			});
			socket.once('error', (error) => finish({ error }));
			socket.setTimeout?.(15000, () => { socket.destroy(); finish({ error: new Error('SSL check timed out') }); });
		} catch (error) {
			finish({ error });
		}
	});
}

async function sslMonitor(site, dependencies = {}) {
	const incidentManager = dependencies.incidentManager || new IncidentManager();
	const connect = dependencies.connect || tls.connect;
	const host = site.url.replace(/https?:\/\//, '').replace(/\/.*$/, '');
	const options = {
		host,
		port: 443,
		servername: host,
	};
	const logStatus = (message, status) => {
		const color = status === 'success' ? chalk.green : chalk.red;
		console.log(color(`[${site.name}] ${message}`));
	};

	async function createSslIncident(title, description, severity) {
		if (config.testMode) {
			console.log(
				chalk.yellow('  [TEST MODE] Would create or update incident: ssl-certificate')
			);
			return;
		}

		logStatus('Taking action: create or update incident', 'fail');
		await incidentManager.createOrUpdateIncident(
			'ssl-certificate',
			title,
			description,
			severity,
			site
		);
	}

	async function resolveSslIncident() {
		if (config.testMode) {
			console.log(
				chalk.yellow('  [TEST MODE] Would resolve incident if existing: ssl-certificate')
			);
			return;
		}

		logStatus('Taking action: resolve incident if existing', 'success');
		await incidentManager.resolveIncidentIfExisting('ssl-certificate', site);
	}

	const result = await inspectSslCertificate(options, connect);
	if (result.error) {
		const description = `SSL Check failed: ${result.error.message}`;
		logStatus(description, 'fail');
		await createSslIncident(
			`${site.name} SSL connection error!`,
			description,
			'disrupted'
		);
		return;
	}

	const validTo = new Date(result.certificate.valid_to);
	const daysUntilExpiration = Math.round((validTo - new Date()) / (1000 * 60 * 60 * 24));
	if (daysUntilExpiration < config.sslMonitor.expirationThresholdDays) {
		const description = `SSL Check failed: Certificate expires in ${daysUntilExpiration} days`;
		logStatus(description, 'fail');
		await createSslIncident(
			`${site.name} SSL certificate expiring soon!`,
			description,
			'notice'
		);
	} else {
		logStatus('SSL Check successful', 'success');
		await resolveSslIncident();
	}
}

export default sslMonitor;
export { inspectSslCertificate };
