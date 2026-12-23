import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

// Tokens and AI keys are encrypted at rest. The key is MONITORBOT_SECURITY_KEY, or a random
// 32-byte file (security.key, mode 0600) that MonitorBot makes in the security directory.
// The notification channels keep their own file, connectors.key, in the state directory.
export function loadKey(directory, env = process.env, name = 'security.key') {
  if (env.MONITORBOT_SECURITY_KEY) {
    if (env.MONITORBOT_SECURITY_KEY.length < 32) throw new Error('MONITORBOT_SECURITY_KEY needs at least 32 characters.');
    return createHash('sha256').update(env.MONITORBOT_SECURITY_KEY).digest();
  }
  const file = path.join(directory, name);
  if (fs.existsSync(file)) {
    if (fs.lstatSync(file).isSymbolicLink()) throw new Error(`${name} must not be a symlink.`);
    return Buffer.from(fs.readFileSync(file, 'utf8').trim(), 'base64');
  }
  const key = randomBytes(32);
  fs.writeFileSync(file, key.toString('base64') + '\n', { mode: 0o600, flag: 'wx' });
  return key;
}

export function seal(key, text) {
  const iv = randomBytes(12), cipher = createCipheriv('aes-256-gcm', key, iv);
  const body = Buffer.concat([cipher.update(String(text), 'utf8'), cipher.final()]);
  return ['v1', iv.toString('base64'), cipher.getAuthTag().toString('base64'), body.toString('base64')].join(':');
}

export function open(key, sealed) {
  const [version, iv, tag, body] = String(sealed).split(':');
  if (version !== 'v1') throw new Error('Unknown secret format.');
  const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(iv, 'base64'));
  decipher.setAuthTag(Buffer.from(tag, 'base64'));
  return Buffer.concat([decipher.update(Buffer.from(body, 'base64')), decipher.final()]).toString('utf8');
}

export const hint = value => '…' + String(value).slice(-4);
