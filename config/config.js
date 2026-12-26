import dotenv from 'dotenv';
import fs from 'node:fs';

dotenv.config();

const testModeSetting = (process.env.TESTMODE ?? '').trim().toLowerCase();
if (testModeSetting && !['true', 'false', '1', 'yes', 'on'].includes(testModeSetting)) {
	console.warn('TESTMODE is not "true" or "false", so MonitorBot stays in dry run. Set TESTMODE=false to go live.');
}

// Live mode publishes pages and notifies people, so only an explicit false selects it.
// TESTMODE wins over the JSON file; an unset or empty TESTMODE leaves the file in charge.
function testMode(fileValue) {
	return testModeSetting ? testModeSetting !== 'false' : fileValue !== false;
}

const defaults = {
	deployment: {
		method: process.env.DEPLOYMENT_METHOD || 'local', // local, ftp, git, github, or gitlab
	},
	outputMode: 'incident', // incident, any v7 recordType, announcement, or maintenance
	publish: 'auto', // auto: a failed check is public at once, as "not confirmed". ask: only after a yes. never: checks write no posts
	clearAfter: 120000, // milliseconds that the checks must pass before an incident ends
	testMode: testMode(true), // Dry-run by default; explicitly opt into writes
	runningMethod: process.env.RUNNING_METHOD || 'cron', // cron, single, or API-only server
	checkInterval: Number(process.env.CHECK_INTERVAL || 5 * 1000), // milliseconds, only for cron running method
	parallelChecks: Number(process.env.PARALLEL_CHECKS || 10), // how many checks may run at the same time
	httpMonitor: {
		urls: [
			{
				id: 'example-site', // Unique identifier for the monitor
				name: 'Example Site',
				description: 'This is an example website', // Optional description
				url: 'https://www.example.com',
				method: 'GET', // HTTP method (default: GET)
				expectStatus: 200, // Expected HTTP status code (default: 200)
				followRedirect: false, // Follow redirects (default: false)
				outputMode: 'incident', // Optional per-monitor override
				record: {
					pin: false,
					severity: 'none',
					summary: 'Short status-adjacent update shown by cState v7.',
				},
			},
		],
	},
	sslMonitor: {
		expirationThresholdDays: 14, // Warn if expiring within 14 days
		sites: [
		],
	},
	dnsMonitor: {
		sites: [
			{
				name: "API",
				url: "https://www.example.com",
				dnsConfig: {
					host: "example.com", // The domain to resolve
					recordType: "A", // The type of DNS record (A, AAAA, MX, etc.)
					expectedValue: "93.184.215.13", // The expected IP address or value
				},
			},
			// Add more sites here
		],
	},
	portMonitor: {
		timeout: 5000, // Timeout in milliseconds
		sites: [
		],
	},
	pingMonitor: {
		timeout: 5, // Timeout in seconds
		sites: [
		],
	},
	escalationThreshold: 5, // Number of consecutive failures before escalating to 'down'
	initialDelay: 2, // Number of initial consecutive failures to ignore (optional)
	incidentMessages: {
		initial:
			'*Automated system alert* - We are sensing a disruption in our {{type}} monitor. This means that end users may experience issues with our "{{site.name}}". This may be temporary.',
		escalated:
			`This issue has been ongoing for a number of consecutive checks and has been escalated to a **severe** status. A human has been alerted and will take action as soon as possible. For support, please contact us on the information present on this website\'s homepage.`,
		resolved: 'The issue with our system "{{site.name}}" has been resolved.',
	},
};

let external={};
if(process.env.MONITORBOT_CONFIG){
 external=JSON.parse(fs.readFileSync(process.env.MONITORBOT_CONFIG,'utf8'));
 if(!external || typeof external!=='object' || Array.isArray(external))throw new Error('MONITORBOT_CONFIG must contain a JSON object.');
}
export default process.env.MONITORBOT_CONFIG ? {...defaults,httpMonitor:{urls:[]},dnsMonitor:{sites:[]},...external,
 testMode:testMode(external.testMode),runningMethod:process.env.RUNNING_METHOD || external.runningMethod || 'cron',
 checkInterval:Number(process.env.CHECK_INTERVAL || external.checkInterval || 30000)} : defaults;
