import { promises as dns } from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import { BlockList, isIP } from 'node:net';

// Requests to an address that a person typed. They must not reach this computer, its network or a metadata service.
const blocked = new BlockList();
for (const [address, bits] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
  ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 3]]) blocked.addSubnet(address, bits, 'ipv4');
// Tunnels that can carry a private IPv4 address, and documentation.
for (const [address, bits] of [['2001::', 32], ['2001:db8::', 32], ['2002::', 16]]) blocked.addSubnet(address, bits, 'ipv6');
const global6 = new BlockList(); global6.addSubnet('2000::', 3, 'ipv6');

export function isPublicAddress(address) {
  const kind = isIP(address);
  if (kind === 4) return !blocked.check(address, 'ipv4');
  return kind === 6 && global6.check(address, 'ipv6') && !blocked.check(address, 'ipv6');
}
export class PrivateAddressError extends Error {
  constructor() { super('The address is private.'); this.code = 'PRIVATE_ADDRESS'; }
}

// A fetch for POST requests. The name is resolved once, every answer is checked, and the connection goes to a checked
// address, so DNS cannot change the target in between. It follows no redirect.
export function createPublicFetch({ allowPrivate = false, resolve = host => dns.lookup(host, { all: true }), limit = 64 * 1024 } = {}) {
  return async (input, { method = 'GET', headers = {}, body, signal } = {}) => {
    const url = new URL(input), host = url.hostname.replace(/^\[|\]$/g, '');
    signal?.throwIfAborted();
    const found = isIP(host) ? [{ address: host, family: isIP(host) }] : await resolve(host);
    if (!found.length) throw Object.assign(new Error('No address.'), { code: 'ENOTFOUND' });
    if (!allowPrivate && !found.every(entry => isPublicAddress(entry.address))) throw new PrivateAddressError();
    const lookup = (name, options, done) => options.all ? done(null, found) : done(null, found[0].address, found[0].family);
    return new Promise((done, fail) => {
      const request = (url.protocol === 'https:' ? https : http).request(url, { method, signal, lookup, agent: false,
        headers: { 'User-Agent': 'cState-Monitor', ...headers, ...(body === undefined ? {} : { 'Content-Length': Buffer.byteLength(body) }) } }, response => {
        const chunks = []; let size = 0;
        const finish = () => {
          const empty = [204, 205, 304].includes(response.statusCode);
          try { done(new Response(empty ? null : Buffer.concat(chunks), { status: response.statusCode, headers: Object.entries(response.headers).filter(([, value]) => typeof value === 'string') })); } catch (error) { fail(error); }
        };
        response.on('data', chunk => { size += chunk.length; if (size > limit) { finish(); request.destroy(); } else chunks.push(chunk); });
        response.on('end', finish); response.on('error', fail);
      });
      request.on('error', fail); request.end(body);
    });
  };
}
