import fs from 'node:fs';
import path from 'node:path';
import lockfile from 'proper-lockfile';

// A renewable filesystem lease works across container PID namespaces.
export function lockState(directory) {
  const file = path.join(directory, 'process.lock');
  try { if (fs.lstatSync(file).isSymbolicLink()) throw new Error('State lock must not be a symlink.'); }
  catch (error) { if (error.code !== 'ENOENT') throw error; }
  try {
    return lockfile.lockSync(directory, { lockfilePath: file, stale: 10000, update: 2000, retries: 0 });
  } catch (error) {
    if (error.code === 'ELOCKED') throw new Error('Another MonitorBot process owns this state directory. A crashed lease expires after 10 seconds.');
    throw error;
  }
}
