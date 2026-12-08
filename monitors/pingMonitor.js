import ping from 'ping';
import { publishProbe } from './probe.js';

export default function pingMonitor(site, dependencies = {}) {
  return publishProbe(site, 'ping', async () => {
    let host = site.host || site.url;
    if (/^https?:/.test(host)) host = new URL(host).hostname;
    const result = await (dependencies.probe || ping.promise.probe)(host, { timeout: Math.ceil((site.timeout || 5000) / 1000) });
    if (!result.alive) throw new Error('Host unreachable');
  }, dependencies);
}
