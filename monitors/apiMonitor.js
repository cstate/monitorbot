import { httpProbe } from './httpMonitor.js';
export default function apiMonitor(site, dependencies) { return httpProbe(site, dependencies, 'api-response'); }
