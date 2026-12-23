import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { spawn, execFile, spawnSync } from 'node:child_process';
import { promisify } from 'node:util';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';
import { MonitorBotClient } from '../client.js';
import { recordSections } from '../api/records.js';

const execute = promisify(execFile);
const root = fileURLToPath(new URL('..', import.meta.url));
const token = 'local-lifecycle-fixture-token-'.repeat(2);
test('real service, CLI, durable restart, process lock, and Hugo publication', { timeout: 45000 }, async t => {
  const temporary = fs.mkdtempSync(path.join(os.tmpdir(), 'monitorbot-lifecycle-'));
  const site = path.join(temporary, 'site'), state = path.join(temporary, 'private-state');
  fs.mkdirSync(site);
  const listener = net.createServer(); listener.listen(0, '127.0.0.1'); await once(listener, 'listening');
  const port = listener.address().port; await new Promise(resolve => listener.close(resolve));
  const environment = { ...process.env, MONITORBOT_API_ENABLED: 'true', MONITORBOT_API_HOST: '127.0.0.1',
    MONITORBOT_API_PORT: String(port), MONITORBOT_API_TOKEN: token, MONITORBOT_API_TOKENS: '',
    MONITORBOT_INBOUND_HOOKS: '[]', MONITORBOT_OUTBOUND_HOOKS: '[]', MONITORBOT_STATE_DIR: state,
    RUNNING_METHOD: 'server', TESTMODE: 'false', DEPLOYMENT_METHOD: 'local', LOCAL_CSTATE_PATH: site };
  let service;
  const stop = async () => {
    if (!service || service.exitCode !== null || service.signalCode) return;
    const exited = once(service, 'exit'); service.kill('SIGTERM'); await exited;
    assert.equal(service.exitCode, 0);
  };
  t.after(async () => { await stop(); fs.rmSync(temporary, { recursive: true, force: true }); });
  const start = async () => {
    service = spawn(process.execPath, ['index.js'], { cwd: root, env: environment, stdio: ['ignore', 'pipe', 'pipe'] });
    let output = ''; service.stdout.on('data', chunk => output += chunk); service.stderr.on('data', chunk => output += chunk);
    for (let attempt = 0; attempt < 150; attempt++) {
      if (output.includes('API listening')) return;
      if (service.exitCode !== null) throw new Error('Service failed: ' + output);
      await new Promise(resolve => setTimeout(resolve, 20));
    }
    throw new Error('Service startup timed out.');
  };
  await start();
  const client = new MonitorBotClient({ url: `http://127.0.0.1:${port}/`, token });
  assert.equal((await client.status()).dryRun, false);
  const created = {};
  for (const recordType of Object.keys(recordSections)) {
    created[recordType] = await client.create({ id: recordType, recordType, title: `Published "${recordType}"`,
      date: '2026-01-02T03:04:05Z', affected: ['API'], body: 'A published v7 record.', pin: true }, { requestId: `create-${recordType}` });
    assert.ok(fs.existsSync(path.join(site, created[recordType].filePath)));
  }
  const edited = await client.update('experiment', { state: 'completed' }, { revision: 1, requestId: 'complete-experiment' });
  assert.equal(edited.record.date, created.experiment.record.date);
  await client.resolve('incident', { revision: 1, requestId: 'resolve-incident' });
  await client.monitor('example-site', 'pause');
  const cli = await execute(process.execPath, ['control.js', 'records'], { cwd: root, env: {
    ...environment, MONITORBOT_API_URL: `http://127.0.0.1:${port}/` } });
  assert.equal(JSON.parse(cli.stdout).records.length, 9);
  const locked = await execute(process.execPath, ['index.js'], { cwd: root, env: environment }).then(() => null, error => error);
  assert.ok(locked); assert.match(locked.stderr, /process owns this state directory/);
  await stop(); await start();
  assert.equal((await client.records()).records.length, 9);
  assert.equal((await client.update('experiment', { state: 'completed' }, { revision: 1, requestId: 'complete-experiment' })).replayed, true);
  assert.equal((await client.request('monitors')).monitors.find(m => m.id === 'example-site').paused, true);
  assert.equal(fs.statSync(path.join(state, 'api-state.json')).mode & 0o777, 0o600);
  const crashed = once(service, 'exit'); service.kill('SIGKILL'); await crashed; service = null;
  await new Promise(resolve => setTimeout(resolve, 11000));
  await start();
  assert.equal((await client.records()).records.length, 9);
  await stop();
  const disabled = await execute(process.execPath, ['index.js'], { cwd: root, env: { ...environment, MONITORBOT_API_ENABLED: 'false' } }).then(() => null, error => error);
  assert.ok(disabled); assert.match(disabled.stderr, /Server mode requires MONITORBOT_API_ENABLED=true/);
  // Optional cross-repository check: the backend's actual files must be accepted by Hugo.
  const fixture = process.env.CSTATE_V7_FIXTURE || fileURLToPath(new URL('../../cstate-pages/test/fixtures/v7-index.json', import.meta.url));
  const theme = process.env.CSTATE_THEME_DIR || (fixture && path.resolve(path.dirname(fixture), '../..'));
  if (theme && spawnSync('hugo', ['version']).status === 0) {
    fs.cpSync(path.join(theme, 'exampleSite'), site, { recursive: true });
    const destination = path.join(temporary, 'public');
    await execute('hugo', ['--source', site, '--themesDir', path.dirname(theme), '--theme', path.basename(theme),
      '--destination', destination, '--cleanDestinationDir'], { maxBuffer: 2 * 1024 * 1024 });
    const records = JSON.parse(fs.readFileSync(path.join(destination, 'records/index.json'), 'utf8')).pages;
    for (const type of Object.keys(recordSections).filter(type => type !== 'incident')) {
      assert.ok(records.some(record => record.title === `Published "${type}"`), `Hugo output includes ${type}`);
    }
    const published = fs.readFileSync(path.join(destination, 'index.json'), 'utf8');
    assert.doesNotMatch(published, new RegExp(token));
    assert.ok(!fs.existsSync(path.join(destination, 'api-state.json')));
  } else t.diagnostic('Hugo cross-repository check requires Hugo and CSTATE_V7_FIXTURE or CSTATE_THEME_DIR.');
});
