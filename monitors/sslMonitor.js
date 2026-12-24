import net from 'net';
import tls from 'tls';
import config from '../config/config.js';
import { publishResult } from './probe.js';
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
	const connect = dependencies.connect || tls.connect;
	const raw=site.url || site.host;
	const target=new URL(/^https?:\/\//.test(raw)?raw:'https://'+raw);
	const host=target.hostname.replace(/^\[|\]$/g,'');
	const options = {
		host,
		port: Number(target.port) || 443,
		// An IP address has no server name. Node then compares the certificate with the address.
		servername: net.isIP(host) ? '' : host,
	};
	// Order: this monitor's own days (set in the console or the monitor JSON), then the global
	// `sslMonitor` block (a JSON block replaces the built-in one, so it may carry none), then 14.
	const threshold = thresholdDays(site.expirationThresholdDays) ?? thresholdDays(config.sslMonitor?.expirationThresholdDays) ?? 14;
	const logStatus = (message, status) => {
		const color = status === 'success' ? chalk.green : chalk.red;
		console.log(color(`[${site.name}] ${message}`));
	};

	const result = await inspectSslCertificate(options, connect);
	const latencyMs = Math.round(performance.now() - started);
	let problem;
	if (result.error) {
		problem = { title: `${site.name} SSL connection error!`, reason: `SSL Check failed: ${result.error.message}`, severity: 'disrupted' };
	} else {
		const validTo = new Date(result.certificate.valid_to);
		const days = Math.round((validTo - new Date()) / (1000 * 60 * 60 * 24));
		// A certificate that ends soon still works, so it is a notice. It never becomes an outage by itself.
		if (validTo <= new Date()) problem = { title: `${site.name} SSL certificate has expired!`, reason: 'SSL Check failed: Certificate has expired', severity: 'disrupted' };
		else if (!Number.isFinite(days) || days < threshold) problem = { title: `${site.name} SSL certificate expiring soon!`, reason: `SSL Check failed: Certificate expires in ${days} days`, severity: 'notice' };
	}
	logStatus(problem ? problem.reason : 'SSL Check successful', problem ? 'fail' : 'success');
	const outcome = { ok: !problem, latencyMs, ...(problem ? { reason: problem.reason, severity: problem.severity } : {}) };
	if (dependencies.dryRun ?? config.testMode) {
		console.log(chalk.yellow(`  [TEST MODE] Would ${problem ? 'create or update incident' : 'resolve incident if existing'}: ssl-certificate`));
		return { ...outcome, publications: [] };
	}
	logStatus(`Taking action: ${problem ? 'create or update incident' : 'resolve incident if existing'}`, problem ? 'fail' : 'success');
	return publishResult(outcome, manager => problem ? manager.createOrUpdateIncident('ssl-certificate', problem.title, problem.reason, problem.severity, site)
		: manager.resolveIncidentIfExisting('ssl-certificate', site), dependencies);
}

export default sslMonitor;
export { inspectSslCertificate };
