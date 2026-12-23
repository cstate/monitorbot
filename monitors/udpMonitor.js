import dgram from 'node:dgram';
import { publishProbe } from './probe.js';

export function inspectUdp(site) {
  return new Promise((resolve, reject) => {
    const socket = dgram.createSocket(site.family === 6 ? 'udp6' : 'udp4');
    const timer = setTimeout(() => finish(new Error('No UDP reply before timeout')), site.timeout || 5000);
    let finished = false;
    function finish(error) {
      if (finished) return; finished = true; clearTimeout(timer); socket.close();
      error ? reject(error) : resolve();
    }
    socket.once('error', finish);
    socket.once('message', reply => {
      const expected = site.udpConfig?.expect;
      finish(expected !== undefined && !reply.includes(Buffer.from(expected, site.udpConfig?.encoding || 'utf8'))
        ? new Error('Unexpected UDP response') : undefined);
    });
    // An address that does not resolve arrives here as an error. Sending after it would stop the process.
    socket.connect(site.udpConfig.port, site.host || site.url, error => {
      if (error || finished) return finish(error);
      socket.send(Buffer.from(site.udpConfig.payload ?? '', site.udpConfig.encoding || 'utf8'), error => { if (error) finish(error); });
    });
  });
}
export default function udpMonitor(site, dependencies = {}) {
  return publishProbe(site, 'udp-response', () => (dependencies.inspectUdp || inspectUdp)(site), dependencies);
}
