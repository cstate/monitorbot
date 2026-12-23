import { randomBytes } from 'node:crypto';
import net from 'node:net';

// Does a server offer a key exchange that a quantum computer cannot open later? Two small probes on a plain socket.
// They need no TLS or SSH library, so the answer does not depend on what this Node version supports.
const u16 = value => Buffer.from([value >> 8, value & 255]);
const vec = (bytes, size = 2) => { const head = Buffer.alloc(size); head.writeUIntBE(bytes.length, 0, size); return Buffer.concat([head, bytes]); };
const extension = (type, bytes) => Buffer.concat([u16(type), vec(bytes)]), list = values => vec(Buffer.concat(values.map(u16)));
const X25519MLKEM768 = 0x11ec;
// The fixed random value of a HelloRetryRequest (RFC 8446, 4.1.3).
const RETRY = 'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c';

// A TLS 1.3 hello that offers one group only and sends no key for it. A server that knows the group asks for the key.
function hello(host) {
  const name = extension(0, vec(Buffer.concat([Buffer.from([0]), vec(Buffer.from(host))])));
  const extensions = Buffer.concat([name, extension(10, list([X25519MLKEM768])), extension(13, list([0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0806])), extension(43, vec(u16(0x0304), 1)), extension(51, vec(Buffer.alloc(0)))]);
  const body = Buffer.concat([u16(0x0303), randomBytes(32), vec(randomBytes(32), 1), list([0x1301, 0x1302, 0x1303]), Buffer.from([1, 0]), vec(extensions)]);
  return Buffer.concat([Buffer.from([22, 3, 1]), vec(Buffer.concat([Buffer.from([1]), vec(body, 3)]))]);
}
function talk(ip, port, first, read) {
  return new Promise(resolve => {
    const socket = net.connect({ host: ip, port }, () => { if (first) socket.write(first); }); let bytes = Buffer.alloc(0);
    const end = value => { clearTimeout(timer); socket.destroy(); resolve(value); }, timer = setTimeout(() => end(null), 6000);
    socket.on('error', () => end(null)); socket.on('close', () => end(null));
    socket.on('data', chunk => { bytes = Buffer.concat([bytes, chunk]); if (bytes.length > 65536) return end(null); const value = read(bytes, socket); if (value !== undefined) end(value); });
  });
}
// true, false, or null when the server gave no clear answer.
export const tlsQuantum = (ip, host, port = 443) => talk(ip, port, hello(host), bytes => {
  if (bytes.length < 7) return undefined;
  // 40 handshake failure and 47 illegal parameter: no common group. 70 protocol version: no TLS 1.3 at all.
  if (bytes[0] === 21) return [40, 47, 70, 71].includes(bytes[6]) ? false : null;
  if (bytes[0] !== 22 || bytes[5] !== 2) return null;
  return bytes.length < 43 ? undefined : bytes.subarray(11, 43).toString('hex') === RETRY ? true : null;
});
// The list of key exchanges that an SSH server sends before any sign-in, or null.
export const sshExchanges = (ip, port = 22) => talk(ip, port, null, (bytes, socket) => {
  const line = bytes.indexOf('\n'); if (line < 0) return undefined; if (bytes.subarray(0, 4).toString() !== 'SSH-') return null;
  if (!socket.greeted) { socket.greeted = true; socket.write('SSH-2.0-cState\r\n'); }
  const packet = bytes.subarray(line + 1); if (packet.length < 26) return undefined;
  if (packet[5] !== 20) return null;
  const size = packet.readUInt32BE(22); if (size > 8192) return null; return packet.length < 26 + size ? undefined : packet.subarray(26, 26 + size).toString('latin1');
});
export const quantumSsh = exchanges => /mlkem|sntrup/.test(exchanges || '');
