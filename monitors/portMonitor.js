import net from 'node:net';
import { publishProbe } from './probe.js';

export function inspectPort(site) {
  return new Promise((resolve, reject) => {
    const client = new net.Socket();
    const finish = error => { client.destroy(); error ? reject(error) : resolve(); };
    client.once('error', finish);
    client.setTimeout(site.timeout || 15000, () => finish(new Error('Timeout')));
    let host = site.host || site.url;
    if (/^https?:/.test(host)) host = new URL(host).hostname;
    client.connect(site.portConfig.port, host, () => finish());
  });
}
export default function portMonitor(site, dependencies = {}) {
  return publishProbe(site, 'port-connectivity', () => (dependencies.inspectPort || inspectPort)(site), dependencies);
}
