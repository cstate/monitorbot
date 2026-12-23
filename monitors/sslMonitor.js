import tls from 'tls';
import config from '../config/config.js';
import IncidentManager from '../utils/incidentManager.js';
import chalk from 'chalk';

function inspectSslCertificate(options, connect = tls.connect) {
	return new Promise((resolve) => {
		let settled = false;
		let socket;
		// A timer for the whole check. An idle timeout starts again with every byte that a slow server sends.
		const timer = setTimeout(() => { socket?.destroy(); finish({ error: new Error('SSL check timed out') }); }, 15000);
		const finish = (result) => {
			if (settled) return;
			settled = true;
			clearTimeout(timer);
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
		} catch (error) {
			finish({ error });
		}
	});
}

function thresholdDays(value) {
	if (typeof value === 'string' && value.trim() === '') return undefined;
	if (typeof value !== 'number' && typeof value !== 'string') return undefined;
	const days = Number(value);
	return Number.isFinite(days) && days >= 0 ? days : undefined;
}

async function sslMonitor(site, dependencies = {}) {
	const started = performance.now();
	const incidentManager = dependencies.incidentManager || new IncidentManager();
	const connect = dependencies.connect || tls.connect;
	const raw=site.url || site.host;
	const target=new URL(/^https?:\/\//.test(raw)?raw:'https://'+raw);
	const host=target.hostname;
	const options = {
		host,
		port: Number(target.port) || 443,
		servername: host,
	};
	// Order: this monitor's own days (set in the console or the monitor JSON), then the global
	// `sslMonitor` block (a JSON block replaces the built-in one, so it may carry none), then 14.
	const threshold = thresholdDays(site.expirationThresholdDays) ?? thresholdDays(config.sslMonitor?.expirationThresholdDays) ?? 14;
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
		return {ok:false,latencyMs:Math.round(performance.now()-started),reason:description,publications:incidentManager.takePublications?.() || []};
	}

	const validTo = new Date(result.certificate.valid_to);
	const daysUntilExpiration = Math.round((validTo - new Date()) / (1000 * 60 * 60 * 24));
	if (!Number.isFinite(daysUntilExpiration) || daysUntilExpiration < threshold) {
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
	return {ok:Number.isFinite(daysUntilExpiration) && daysUntilExpiration >= threshold,latencyMs:Math.round(performance.now()-started),publications:incidentManager.takePublications?.() || []};
}

export default sslMonitor;
export { inspectSslCertificate };
