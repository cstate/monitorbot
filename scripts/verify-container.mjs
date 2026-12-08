import { execFileSync } from 'node:child_process';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';

const image = process.argv[2] || 'cstate-monitorbot:local';
const name = 'monitorbot-verify-' + randomUUID().slice(0, 8), volume = name + '-state';
const docker = (...args) => execFileSync('docker', args, { encoding: 'utf8', timeout: 60000, stdio: ['ignore', 'pipe', 'pipe'] }).trim();
const request = (route, method = 'GET', body, key = 'container-record') => JSON.parse(docker('exec', name, 'node', '-e',
  `const response = await fetch('http://127.0.0.1:8081${route}', { method: ${JSON.stringify(method)}, headers: { Authorization: 'Bearer ' + process.env.MONITORBOT_API_TOKEN, 'Content-Type': 'application/json', 'Idempotency-Key': ${JSON.stringify(key)} }, ${body ? 'body: ' + JSON.stringify(JSON.stringify(body)) : ''} }); console.log(JSON.stringify({status:response.status, body:await response.json()}));`));
const ready = async () => {
  for (let i = 0; i < 60; i++) {
    try { if (request('/v1/status').status === 200) return; } catch {}
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  throw new Error('Container API did not start.');
};
try {
  assert.equal(docker('image', 'inspect', '--format', '{{.Config.User}}', image), 'node');
  // API disabled by default: API-only mode must fail instead of exposing a service.
  assert.throws(() => docker('run', '--rm', '-e', 'RUNNING_METHOD=server', image), /Command failed/);
  docker('volume', 'create', volume);
  docker('run', '-d', '--name', name, '-v', `${volume}:/data`,
    '-e', 'RUNNING_METHOD=server', '-e', 'MONITORBOT_API_ENABLED=true', '-e', 'MONITORBOT_API_HOST=0.0.0.0',
    '-e', 'MONITORBOT_DASHBOARD=true',
    '-e', 'MONITORBOT_API_TOKEN=container-fixture-token-that-is-never-a-real-credential',
    '-e', 'TESTMODE=false', '-e', 'DEPLOYMENT_METHOD=local', '-e', 'LOCAL_CSTATE_PATH=/data/site', image);
  await ready();
  assert.equal(request('/v1/imports').body.providers.length,7);
  assert.equal(docker('exec', name, 'id', '-u'), '1000');
  const record = { id: 'container-experiment', recordType: 'experiment', title: 'Container persistence' };
  assert.equal(request('/v1/records', 'POST', record).status, 201);
  request('/v1/monitors/example-site/pause', 'POST');
  docker('restart', name); await ready();
  assert.equal(request('/v1/records', 'POST', record).body.replayed, true);
  assert.equal(request('/v1/records').body.records.length, 1);
  assert.equal(request('/v1/monitors').body.monitors.find(m => m.id === 'example-site').paused, true);
  docker('kill', name);
  await new Promise(resolve => setTimeout(resolve, 11000));
  docker('start', name); await ready();
  assert.equal(request('/v1/records').body.records.length, 1);
  assert.equal(docker('exec', name, 'stat', '-c', '%a', '/data/api-state.json'), '600');
  assert.match(docker('exec', name, 'cat', '/data/site/content/experiments/monitorbot-container-experiment.md'), /"recordType": "experiment"/);
  console.log('PASS MonitorBot container: API opt-in, non-root runtime, publication, private state, pause/replay after restart and abrupt-stop recovery.');
} finally {
  try { docker('rm', '-f', name); } catch {}
  try { docker('volume', 'rm', volume); } catch {}
}
