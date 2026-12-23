import { randomBytes } from 'node:crypto';
import { loadKey, open, seal } from '../security/crypto.js';
import { createPublicFetch } from '../utils/publicFetch.js';
import { ChatDeliveryError, chatTestMessage, isChat, providerName, sendChatMessage, targetProblem } from '../integrations/chat-alerts.js';
import { alertGroups, defaultSeverity, severities } from '../integrations/chat-events.js';
import { requireValue } from './errors.js';
import { serviceAccess } from './access.js';
import { signedRequest } from './events.js';

const maxConnectors = 50, tokenEnv = 'CONNECTOR_TOKEN';
const groups = Object.keys(alertGroups);
const address = (label, example, help, hosts) => ({ fields: [{ name: 'url', label, example, secret: true, required: true }], help, ...(hosts ? { hosts } : {}) });
// The services a person can add in an app. `hosts` catches an address of another service. `help` says where the address is.
export const connectorKinds = Object.freeze({
  slack: { name: 'Slack', ...address('Webhook URL', 'https://hooks.slack.com/services/…', 'In Slack, open your app, then Incoming Webhooks. Add a webhook to a channel and copy its URL.', /^hooks\.slack(-gov)?\.com$/), link: 'https://api.slack.com/apps' },
  discord: { name: 'Discord', ...address('Webhook URL', 'https://discord.com/api/webhooks/…', 'In Discord, open the channel settings, then Integrations and Webhooks. Copy the webhook URL.', /^(?:(?:ptb|canary)\.)?discord(?:app)?\.com$/), path: /^\/api\/(?:v\d+\/)?webhooks\/\d+\/[^/]+/ },
  teams: { name: 'Microsoft Teams', ...address('Workflow URL', 'https://…', 'In Teams, add the workflow that posts to a channel when a webhook request is received. Copy its URL.') },
  'google-chat': { name: 'Google Chat', ...address('Webhook URL', 'https://chat.googleapis.com/v1/spaces/…', 'In Google Chat, open the space menu, then Apps & integrations and Webhooks. Copy the URL.', /^chat\.googleapis\.com$/) },
  telegram: { name: 'Telegram', help: 'Make a bot with @BotFather and add it to the chat. Paste its token and the chat id.', link: 'https://t.me/BotFather',
    fields: [{ name: 'token', label: 'Bot token', example: '123456789:AA…', secret: true, required: true }, { name: 'chat', label: 'Chat id', example: '-1001234567890', secret: false, required: true }] },
  mattermost: { name: 'Mattermost', ...address('Webhook URL', 'https://chat.example.com/hooks/…', 'In Mattermost, open Integrations, then Incoming Webhooks. Copy the webhook URL.') },
  ntfy: { name: 'ntfy', help: 'Paste the address of your topic. A protected topic also needs an access token.',
    fields: [{ name: 'url', label: 'Topic address', example: 'https://ntfy.sh/my-topic', secret: true, required: true }, { name: 'token', label: 'Access token', example: '', secret: true, required: false }] },
  webhook: { name: 'Webhook', ...address('URL', 'https://example.com/hooks/cstate', 'cState sends signed JSON to this address with POST.') },
});
const isText = (value, max) => typeof value === 'string' && value.trim().length > 0 && value.length <= max;

// Notification channels that people add in the apps. The address and the token are secrets: they are encrypted in the state,
// and no answer and no log line holds them. EventDispatcher sends to them, the same as to the channels of the server settings.
export class Connectors {
  constructor({ store, events, env = process.env, allowPrivate = env.MONITORBOT_CONNECTORS_PRIVATE === 'true', fetchImpl = createPublicFetch({ allowPrivate }), siteURL, dashboardURL, now = Date.now }) {
    Object.assign(this, { store, events, env, fetchImpl, siteURL, dashboardURL, now });
    this.publish();
  }
  get data() { return this.store.data.connectors || {}; }
  get key() { return this.loaded ||= loadKey(this.store.directory, this.env, 'connectors.key'); }

  target(entry, secrets = JSON.parse(open(this.key, entry.secret))) {
    return { id: entry.id, kind: entry.kind, url: secrets.url, ...(secrets.token ? { tokenEnv, env: { [tokenEnv]: secrets.token } } : {}), ...(entry.chat ? { chat: entry.chat } : {}),
      ...(entry.kind === 'webhook' ? { secret: secrets.signing } : {}), events: entry.events, severity: entry.severity, managed: true, fetchImpl: this.fetchImpl, settled: result => this.settled(entry.id, result) };
  }
  // Tells the sender which channels are on. One that cannot be read stays off, and the others still work.
  publish() {
    this.events?.setManaged(Object.values(this.data).filter(entry => entry.enabled).flatMap(entry => {
      try { return [this.target(entry)]; }
      catch { console.error(`The notification channel "${entry.id}" cannot be read. Check the connectors key, or add the channel again.`); return []; }
    }));
  }
  // The dispatcher calls this inside its own state change and saves after it.
  settled(id, { ok, detail }) { const entry = this.data[id]; if (entry) entry.last = { at: new Date(this.now()).toISOString(), ok, ...(ok ? {} : { detail: String(detail).slice(0, 200) }) }; }

  summary({ secret, ...entry }) { return entry; }
  list() {
    return { connectors: Object.values(this.data).map(entry => this.summary(entry)),
      // Channels from the server settings. They show in the apps, and they change on the server only.
      fixed: (this.events?.targets || []).filter(isChat).map(target => ({ id: target.id, kind: target.kind, name: providerName(target) })),
      kinds: Object.entries(connectorKinds).map(([kind, { hosts, path, ...entry }]) => ({ kind, ...entry })), groups, severities, dryRun: !!this.events?.dryRun };
  }
  find(id) { const entry = Object.hasOwn(this.data, id) ? this.data[id] : null; requireValue(entry, 'This notification channel does not exist.', 404); return entry; }

  // Reads and checks what the person typed. An empty secret keeps the stored one.
  parse(input, entry, stored = {}) {
    const info = connectorKinds[entry.kind], secrets = { ...stored }, next = { ...entry };
    for (const field of info.fields) {
      const value = input[field.name];
      if (value !== undefined && value !== null && value !== '') {
        requireValue(isText(value, 2000), `${field.label} is not valid.`);
        if (field.secret) secrets[field.name] = value.trim(); else next[field.name] = value.trim();
      }
      requireValue(!field.required || (field.secret ? secrets : next)[field.name], `${field.label} is needed.`);
    }
    if (input.name !== undefined) { requireValue(isText(input.name, 60), 'The name has 1 to 60 characters.'); next.name = input.name.trim(); }
    if (input.enabled !== undefined) { requireValue(typeof input.enabled === 'boolean', 'enabled is true or false.'); next.enabled = input.enabled; }
    if (input.events !== undefined) {
      requireValue(Array.isArray(input.events) && input.events.length > 0 && input.events.every(name => groups.includes(name)), `Choose at least one kind of alert: ${groups.join(', ')}.`);
      next.events = [...new Set(input.events)];
    }
    if (input.severity !== undefined) { requireValue(severities.includes(input.severity), `severity is one of ${severities.join(', ')}.`); next.severity = input.severity; }
    if (secrets.url) {
      let url; try { url = new URL(secrets.url); } catch { requireValue(false, 'This is not a web address. Copy the whole address, from https:// on.'); }
      requireValue((!info.hosts || info.hosts.test(url.hostname)) && (!info.path || info.path.test(url.pathname)), `This is not a ${info.name} webhook address. It starts with ${info.fields[0].example.replace('…', '')}`);
      if (entry.kind === 'webhook') {
        requireValue(!url.username && !url.password && !url.hash, 'The address must not contain a password or a #fragment.');
        requireValue(url.protocol === 'https:' || url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname), 'The address must start with https://.');
      }
      next.hint = url.hostname;
    } else next.hint = next.chat;
    if (entry.kind === 'webhook') secrets.signing ||= randomBytes(32).toString('base64url');
    if (entry.kind !== 'webhook') {
      const problem = targetProblem(this.target(next, secrets), secrets.token ? { [tokenEnv]: secrets.token } : {});
      requireValue(!problem, problem && problem[0].toUpperCase() + problem.slice(1).replaceAll(tokenEnv, 'The token') + '.');
    }
    return { next, secrets };
  }

  async send(entry, secrets) {
    const target = this.target(entry, secrets);
    try {
      if (isChat(target)) await sendChatMessage(target, chatTestMessage(target, { at: this.now(), siteURL: this.siteURL, dashboardURL: this.dashboardURL }), { fetchImpl: this.fetchImpl, env: target.env || {} });
      else {
        const response = await signedRequest(this.fetchImpl, target, { id: `test-${randomBytes(8).toString('hex')}`, type: 'connector.test', data: { title: 'Test message from cState Monitor' } }, 10000);
        if (!response.ok) throw new ChatDeliveryError(`HTTP ${response.status}`);
      }
    } catch (error) { requireValue(false, this.explain(entry, error), 422, 'test_failed'); }
  }
  // One sentence that says what to do. It never holds the address.
  explain(entry, error) {
    const name = entry.kind === 'webhook' ? 'The receiver' : connectorKinds[entry.kind].name, detail = error instanceof ChatDeliveryError ? error.message : String(error?.cause?.code || error?.code || error?.name || 'error').replace(/[^\w-]/g, '');
    if (/PRIVATE_ADDRESS/.test(detail)) return 'This address is on a private network. cState Monitor sends only to public addresses.';
    if (/ENOTFOUND|EAI_AGAIN/.test(detail)) return 'No server has this address. Check it for a typing error.';
    if (/TimeoutError|ETIMEDOUT|ABORT/i.test(detail)) return `${name} did not answer in time. Try again.`;
    if (/network error/.test(detail) || !/^HTTP/.test(detail)) return `cState Monitor could not reach ${name} (${detail.replace(/^network error \((.*)\)$/, '$1')}).`;
    if (/^HTTP (401|403|404|410)/.test(detail)) return `${name} does not know this ${entry.kind === 'telegram' ? 'bot or chat' : 'address'}. It may be deleted. Copy it again. (${detail})`;
    if (/^HTTP 429/.test(detail)) return `${name} gets too many messages now. Wait a minute, then try again.`;
    return `${name} refused the test message (${detail}).`;
  }

  // The test runs before the save, so a wrong address is never stored.
  async create(input, principal) {
    serviceAccess(principal, 'control');
    requireValue(Object.hasOwn(connectorKinds, input.kind ?? ''), `kind is one of ${Object.keys(connectorKinds).join(', ')}.`);
    const id = 'channel-' + randomBytes(6).toString('hex'), at = new Date(this.now()).toISOString();
    const { next, secrets } = this.parse(input, { id, kind: input.kind, name: connectorKinds[input.kind].name, enabled: true, events: groups, severity: defaultSeverity, createdAt: at });
    requireValue(Object.keys(this.data).length < maxConnectors, `There are ${maxConnectors} channels already.`, 409);
    if (input.test !== false) { await this.send(next, secrets); next.last = { at: new Date(this.now()).toISOString(), ok: true }; }
    next.secret = seal(this.key, JSON.stringify(secrets));
    await this.change(all => { requireValue(Object.keys(all).length < maxConnectors, `There are ${maxConnectors} channels already.`, 409); all[id] = next; });
    // The signing secret shows once, for the receiver of a webhook.
    return { connector: this.summary(next), ...(next.kind === 'webhook' ? { signingSecret: secrets.signing } : {}) };
  }
  async update(id, input, principal) {
    serviceAccess(principal, 'control');
    const entry = this.find(id), info = connectorKinds[entry.kind];
    const moved = info.fields.some(field => input[field.name]);
    // A channel whose secret cannot be read can still be turned off.
    const stored = moved || input.enabled !== false ? this.secretsOf(entry) : null;
    if (!stored) { await this.change(all => { all[id] = { ...this.find(id), enabled: false }; }); return { connector: this.summary(this.find(id)) }; }
    const { next, secrets } = this.parse(input, entry, stored);
    if (moved && input.test !== false) { await this.send(next, secrets); next.last = { at: new Date(this.now()).toISOString(), ok: true }; }
    if (moved) next.secret = seal(this.key, JSON.stringify(secrets));
    await this.change(all => { const current = this.find(id); all[id] = { ...next, last: moved ? next.last : current.last, ...(moved ? {} : { secret: current.secret }) }; });
    return { connector: this.summary(this.find(id)) };
  }
  secretsOf(entry) { try { return JSON.parse(open(this.key, entry.secret)); } catch { requireValue(false, 'The server cannot read this channel. Remove it and add it again.', 409); } }
  async remove(id, principal) { serviceAccess(principal, 'control'); this.find(id); await this.change(all => { delete all[id]; }); return { removed: true }; }
  async test(id, principal) {
    serviceAccess(principal, 'control');
    const entry = this.find(id);
    let failure; try { await this.send(entry, this.secretsOf(entry)); } catch (error) { failure = error; }
    await this.store.exclusive(() => { this.settled(id, { ok: !failure, detail: failure?.message }); this.store.save(); });
    if (failure) throw failure;
    return { sent: true, connector: this.summary(this.find(id)) };
  }
  // Alerts that wait for a channel that is off or gone are dropped with it.
  async change(action) {
    await this.store.exclusive(() => {
      const before = this.store.data.connectors, queued = this.store.data.events, all = { ...this.data };
      action(all);
      this.store.data.connectors = all;
      this.store.data.events = queued.filter(event => !/^channel-/.test(event.target) || all[event.target]?.enabled);
      try { this.store.save(); } catch (error) { this.store.data.connectors = before; this.store.data.events = queued; throw error; }
      this.publish();
    });
  }
}
