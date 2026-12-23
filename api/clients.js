import net from 'node:net';

// The address of the person behind a reverse proxy. X-Forwarded-For counts only when a trusted proxy sent it,
// because every client can write that header. The rightmost address that is not a trusted proxy is the client.
const privateRanges = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', 'fc00::/7', 'fe80::/10'];
const plain = value => String(value || '').trim().replace(/^\[([^\]]+)\](?::\d+)?$/, '$1').replace(/^(\d+\.\d+\.\d+\.\d+):\d+$/, '$1').replace(/%.*$/, '').replace(/^::ffff:(?=\d+\.)/i, '');

export function trustedProxies(list = []) {
  const block = new net.BlockList();
  block.addSubnet('127.0.0.0', 8); block.addAddress('::1', 'ipv6');
  for (const entry of list.flatMap(item => item === 'private' ? privateRanges : item === 'loopback' ? [] : [item])) {
    const [address, bits, more] = entry.split('/'), family = net.isIP(address);
    const size = bits === undefined ? (family === 4 ? 32 : 128) : Number(bits);
    if (!family || more !== undefined || !/^\d*$/.test(bits ?? '') || bits === '' || size > (family === 4 ? 32 : 128)) throw new Error(`MONITORBOT_TRUSTED_PROXIES: "${entry}" is not an address, a range such as 10.0.0.0/8, or "private".`);
    block.addSubnet(address, size, family === 4 ? 'ipv4' : 'ipv6');
  }
  return address => !!net.isIP(address) && block.check(address, net.isIP(address) === 4 ? 'ipv4' : 'ipv6');
}
export function clientAddress(req, trusted) {
  let address = plain(req.socket.remoteAddress);
  if (!trusted(address)) return address;
  for (const hop of String(req.headers['x-forwarded-for'] || '').split(',').reverse()) {
    const next = plain(hop); if (!net.isIP(next)) break;
    address = next; if (!trusted(address)) break;
  }
  return address;
}
// One household or office can hold a whole /64, so IPv6 clients share the limit of their /64.
export function clientGroup(address) {
  if (net.isIP(address) !== 6) return address;
  const [head, tail] = address.split('::'), left = head ? head.split(':') : [], right = tail ? tail.split(':') : [];
  const parts = tail === undefined ? left : [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill('0'), ...right];
  return parts.slice(0, 4).map(part => part.toLowerCase().replace(/^0+(?=.)/, '')).join(':') + '::/64';
}
