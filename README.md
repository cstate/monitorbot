# cState MonitorBot

The v7 local completion includes subscriptions, public metrics, migrations/upstreams, team access, remote workers, native clients and expanded integrations. Start with the [local runbook and proof limits](docs/local-completion-v7.md) and [configuration reference](docs/configuration-v7.md). These are development source changes after v7-r1; no new release is published.

The local completion work adds customer subscriptions with confirmation, component preferences, unsubscribe, CSV administration and captured-delivery tests. Start a complete temporary status-site/backend/mail-capture demo with `npm run demo`; see [customer subscriptions and development setup](docs/subscriptions-v7.md). This runs the current source and makes no third-party account calls. The static site still needs no backend.

The current v7 development checkout adds seven provider imports, HTTP/API assertions, UDP and Cron/Heartbeat probes, a private dashboard, on-call schedules/pages, notification delivery and cross-platform setup. Read the [v7 monitoring runbook](docs/monitoring-v7.md) for executable setup, curl examples, supported import formats and verification boundaries. These additions are beyond the published v7-r1 snapshot.

The optional `/dashboard/` console uses cState's shared identity and light/dark palette. It opens with API-token connection or configured local account sign-in; the operational workspace appears after connection succeeds. Desktop uses a compact sidebar, and phones use the View selector. API tokens remain in memory, the password field clears after connecting, and Disconnect returns to connection entry. Existing server capabilities and scopes control the available sections and actions. MonitorBot remains the CLI/service backend; the native cState apps are separate clients.

Console icons use the self-hosted Phosphor Regular subset from `@phosphor-icons/core` 2.1.1, matching the Astro site's `/brand/#icons` guidance. Navigation uses 20px icons; action/detail controls use 16px; native disclosure rows use 20px trailing chevrons. Decorative icons remain hidden from assistive technology and controls keep text labels. The included MIT notice is `dashboard/PHOSPHOR-LICENSE.txt`; no icon CDN, icon font or browser runtime dependency is required.

The cState MonitorBot is a Node.js-based monitoring tool that checks the status of websites and services and creates incident reports for your Hugo/cState static site. It's designed to be self-hosted and can deploy incident reports via local file system updates, FTP, or Git.

## Features

*   **Multiple Check Types:**
    *   **HTTP(S) Status:** Checks if websites are up and returning the expected HTTP status codes.
    *   **SSL Certificate:** Monitors SSL certificate validity and expiration dates.
    *   **DNS Resolution:** Verifies that DNS records are resolving correctly.
    *   **Port/TCP Connectivity:** Checks if specific ports on a server are reachable.
    *   **Ping (ICMP):** Measures latency and checks if hosts are reachable via ICMP echo requests.
*   **Flexible Deployment:**
    *   **Local:** Updates incident reports directly on the local file system where your Hugo/cState site is located.
    *   **FTP:** Deploys incident reports to a remote server via FTP.
    *   **Git:** Commits and pushes incident reports to a Git repository (e.g., GitHub, GitLab).
*   **Test Mode:** Allows you to run checks and see the results without actually creating or modifying incident files.
*   **Configurable:** Easily configure the sites to monitor, check intervals, and other settings.
*   **Color-Coded Output:** Uses `chalk` to provide clear and informative color-coded output in the console.
*   **Incident Report Format:** Generates cState v6/v7-compatible incident Markdown with `section: issue` and `automated: true` frontmatter.
*   **cState v7 Records:** Can optionally write experiment records to `content/experiments` without changing component health.
*   **Your own alerts:** `POST /v1/alerts` sends an alert from a script, a server or an agent to your cState inbox, from quiet to an alarm on the iPhone. See [docs/alerts-v7.md](docs/alerts-v7.md).
*   **Chat Alerts:** Posts checks, incidents, on-call pages, agent approvals, security findings, device problems and your own alerts to Slack, Discord, Telegram, Teams, Google Chat, Mattermost and ntfy. See [Chat alerts](#chat-alerts).
*   **Security scanning (off by default):** Watches your code repositories for advisories in the packages you ship, outdated packages, secrets and known bad patterns. With your own AI key it also reads the code and reports findings that a second pass confirmed. Set `MONITORBOT_SECURITY_ENABLED=true`. See [docs/security-v7.md](docs/security-v7.md).
*   **Extensible, e.g. for staff notifications (your own)**: Can act as push service for notifications if extended with custom code.

## Without Node

`cstate-monitor bot` is the same MonitorBot in Rust, in one file. It has the same commands, settings, API and state files. See [engine/README.md](engine/README.md#monitorbot-in-rust). The rest of this page is about MonitorBot on Node.

## Requirements

MonitorBot can run continuously on a Linux server, in Docker, or as a scheduled one-shot job. See the [systemd deployment example](examples/systemd/README.md) for an explicit service unit and environment file. The cState page generator remains independent of this process.

*   **Node.js:** A supported LTS release (Node 24 recommended; Node 22 is also supported). The package's `>=20` engine field is a syntax compatibility floor, not a recommendation to deploy the now end-of-life Node 20 release.
*   **npm:** Usually comes bundled with Node.js.
*   **Hugo/cState:** You should have a Hugo site set up with cState installed to display the incident reports.

## Installation

1. **Clone the repository:**

```bash
git clone https://github.com/cstate/monitorbot.git
cd monitorbot
```

2. **Install dependencies:**

```bash
npm install
```

## Configuration

1. **Environment Variables (`.env`):**

Create a `.env` file in the root of the project and configure the following variables based on your deployment method:

MonitorBot starts in dry-run mode. Keep `TESTMODE=true` until the target path and deployment method are verified. Only `TESTMODE=false` turns live mode on; any other value keeps dry run:

```
TESTMODE=true
DEPLOYMENT_METHOD=local  # local, ftp, or git
CHECK_INTERVAL=5000      # milliseconds, minimum 1000
RUNNING_METHOD=cron      # cron or single
```

**Local Deployment:**

```
LOCAL_CSTATE_PATH=../cstate  # Relative path to your Hugo/cState site
```

**FTP Deployment:**

```
FTP_HOST=your_ftp_host
FTP_USER=your_ftp_username
FTP_PASSWORD=your_ftp_password
FTP_REMOTE_PATH=/path/to/remote/cstate
```

**Git Deployment:**

```
GIT_REMOTE=your_git_remote_url (e.g., git@github.com:user/repo.git)
GIT_BRANCH=main  # Or your default branch
LOCAL_CSTATE_PATH=../cstate  # Relative path to your Hugo/cState site (for Git, it's used as a working directory)
```

2. **Configuration File (`config.js`):**

Modify the `config.js` file to set up the sites you want to monitor and adjust other settings:

```javascript
export default {
	runningMethod: 'cron', // 'cron' for continuous process or 'single' for check once and quit
	checkInterval: 5 * 1000, // 5 seconds (adjust as needed), only for cron running method
	testMode: true, // Set to false for actual deployment
	deployment: {
	method: 'local', // Deployment method: local, ftp, or git
	},
	httpMonitor: {
	urls: [
		{
		name: "Example Site",
		url: "https://www.example.com",
		followRedirect: false, // Follow redirects (default: false)
		expectStatus: 200, // Expected HTTP status code (default: 200)
		method: 'GET', // HTTP method (default: GET)
		maxRedirects: 5, // Maximum number of redirects to follow (default: 5)
		outputMode: 'incident', // incident, experiment, announcement, or maintenance
		publish: 'auto', // auto posts at once, ask waits for your approval, never writes no post
		},
		// ... more sites
	],
	},
	sslMonitor: {
	expirationThresholdDays: 14, // Warn if expiring within 14 days. A site can set its own expirationThresholdDays.
	sites: [
		{
		name: "Example Site",
		url: "https://www.example.com",
		},
		// ... more sites
	],
	},
	dnsMonitor: {
	sites: [
		{
		name: "Example Site",
		url: "https://www.example.com",
		dnsConfig: {
			host: "example.com",
			recordType: "A",
			expectedValue: "93.184.216.34", // Expected IP
		},
		},
		// ... more sites
	],
	},
	portMonitor: {
	timeout: 5000, // Timeout in milliseconds
	sites: [
		{
		name: "Example Site",
		url: "https://www.example.com",
		portConfig: {
			port: 80, // Port to check
		},
		},
		// ... more sites
	],
	},
	pingMonitor: {
	timeout: 5, // Timeout in seconds
	sites: [
		{
		name: "Example Site",
		url: "https://www.example.com",
		},
		// ... more sites
	],
	},
};
```

## Usage

### Test Mode (Dry Run)

To run the checks without creating/modifying incident files, keep `TESTMODE=true` (the default). Then run:

```bash
node index.js
```

If you edit the `config.js` file, you will need to restart the script for the changes to take effect.

This will output the results of the checks to the console in a color-coded format.

### Deployment Mode to Host (Create/Update Incidents)

*   Set `TESTMODE=false` only after a dry run succeeds.
*   Choose your deployment method with `DEPLOYMENT_METHOD=local`, `ftp`, `git`, `github`, or `gitlab` (or the equivalent `config.js` field).
*   Make sure your `.env` file is configured correctly for your chosen deployment method.
*   Run:

```bash
node index.js
```

This will perform the checks and create/update incident Markdown files in your Hugo/cState site based on the results.

### Output Modes

Monitor failures write incidents by default:

```javascript
{
  name: "API",
  url: "https://www.example.com",
  outputMode: "incident"
}
```

You can opt a monitor into another output mode:

* `incident`: writes unresolved incidents to `content/issues`. This is the default and is what drives operational status.
* `experiment`: writes a cState v7 experiment record to `content/experiments`. `severity: notice` is a component-side notice, not an outage or degradation.
* `announcement`: writes a resolved informational issue with `recordKind: announcement`.
* `maintenance`: writes a resolved informational issue with `recordKind: maintenance`.

Per-monitor record options:

```javascript
{
  name: "API",
  url: "https://www.example.com",
  outputMode: "experiment",
  record: {
    state: "active", // active, completed, archived
    severity: "notice", // none or notice for experiments
    pin: true,
    summary: "Search relevance rollout is active for API traffic."
  }
}
```

`pin: true` lets cState v7 show the record and its concise `summary` in the global homepage notice above components. Do not use `kind` in frontmatter; MonitorBot writes `recordKind`, while cState's API can continue exposing `kind` to consumers.

#### Scheduling

When the bot uses the `cron` running method, it schedules checks using the millisecond `checkInterval`. The default is 5 seconds. Runs never overlap: if one set of checks is still active, the next scheduled run is skipped.

**Example (run every 5 minutes):**

```dotenv
CHECK_INTERVAL=300000
```

### Deployment Mode in GitLab Pipelines *(experimental)*

This deployment mode relies on the cron scheduler of GitLab pipelines. The bot will run the checks once in the pipeline, perform an issue deployment if necessary and quit. The *incident state* is transferred between pipeline runs using the pipeline cache. 

> **Note**: when a cache miss occurs (e.g. due to a network error), the *incident state* is reset, which may result in false positives in your monitor. Deploying the `incident_state.json` every once in a while should make it more reliable, but for simple monitoring tasks using the cache should suffice most of the times.

*   Set `TESTMODE=false` and `RUNNING_METHOD=single`.
*   Choose your deployment method with `DEPLOYMENT_METHOD=local`, `ftp`, `git`, `github`, or `gitlab`.
*   Make sure your `.env` file is configured correctly for your chosen deployment method.
*   When choosing deployment method `git`, make sure to add the git package in the `.gitlab-ci.yml`, by uncommenting the corresponding line.

```yaml
# In .gitlab-ci.yml
  before_script:
    - echo "Installing dependencies..."
    - apk add git  # <-- uncomment this line when using Git deployment method
    - bun install --no-save
```

*   In GitLab, schedule a pipeline for this repository for a chosen interval in **Project** > **Build** > **Pipeline schedules**.

On a small GitLab runner, this pipeline should take about **~20 seconds**, depending on the amount of checks you do.

## Incident Report Format

Incident reports are generated as Markdown files in the `content/issues` directory of your Hugo/cState site. They use the following frontmatter:

```
---
title: "Incident Title"
date: 2024-01-10T12:00:00Z
resolved: false
section: issue
automated: true
severity: "down"  # Or "disrupted", "notice"
affected:
  - "Example Site"
id: "http-status-example-site"
---

Incident description here...
```

## cState v7 Experiment Record Format

Experiment records are generated in `content/experiments`:

```yaml
---
title: "API cache rollout"
date: 2026-05-09T09:00:00.000Z
recordType: experiment
recordKind: experiment
state: active
severity: notice
pin: true
affected:
  - "API"
summary: "Testing API cache behavior."
id: "http-status-api"
automated: true
---
```

Experiments do not drive the summary status. They can appear beside affected components or in the homepage announcement band depending on `severity` and `pin`.

## Dry-Run Frontmatter Snapshots

Run:

```bash
npm test
```

The test script verifies generated incident, experiment, announcement, and maintenance frontmatter against the shared cState v7 fixture. It also executes nested local/Git writes in temporary directories, imports and streams through the ESM FTP deployer, rejects escaped/missing paths, and proves SSL incident creation and resolution are awaited exactly once.

The canonical compatibility fixture lives at `cstate/test/fixtures/v7-index.json`. When the repositories are not checked out as siblings, set `CSTATE_V7_FIXTURE` to its absolute path.

## Contributing

Contributions are welcome! If you find a bug or want to add a new feature, please open an issue or submit a pull request.

## License

cState Monitor is open source under the [Mozilla Public License 2.0](LICENSE) (`MPL-2.0`). If you pass on a changed version, you share the source of the files that you changed. You can combine them with your own code under another license.

This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0. If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

Changes before 24 December 2026, including those of other contributors, were published under the MIT License, and a copy from that time keeps it.

## Optional v7 write API and integrations (#198)

Requires Node.js 20 or later. `npm test` covers the HTTP service, all record types, CLI access, restart/replay behavior, webhook validation, and publisher contracts. With Hugo installed and the canonical fixture configured, it also builds the actual published Markdown with the theme.

The Hugo site remains fully static. MonitorBot is a separate trusted backend: it prepares Markdown and publishes through local files, Git, FTP, or the GitHub/GitLab repository APIs. No token, webhook receiver, or running backend is needed to serve the public status page. Keep backend credentials off the public site and out of frontend JavaScript.

### Start privately

```sh
npm ci
export MONITORBOT_API_ENABLED=true
export MONITORBOT_API_TOKEN="$(openssl rand -hex 32)"
export RUNNING_METHOD=server
export TESTMODE=true
npm start
```

This starts a dry-run API on `127.0.0.1:8081`. `RUNNING_METHOD=cron` also runs configured monitors on their normal schedule; `single` remains available for CI checks without an HTTP listener. Start with dry-run responses, configure a publisher, then explicitly set `TESTMODE=false` to write. API startup fails without a strong token. For remote access use a private network or an HTTPS reverse proxy; the service does not enable browser CORS or cookie authentication.

Tokens can have separate permissions with `MONITORBOT_API_TOKENS='[{"token":"<random-secret>","scopes":["read"]}]'`; supported scopes are `read`, `write`, and `control`. This JSON replaces the single-token shortcut. Generate distinct tokens for each integration and rotate by changing the configuration and restarting. Request bodies are capped at 128 KiB, header/body timeouts are bounded, and each peer is limited to 120 requests per minute. Forwarded-IP headers are ignored.

### Publish and resolve

```sh
curl -sS http://127.0.0.1:8081/v1/records \
  -H "Authorization: Bearer $MONITORBOT_API_TOKEN" -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: api-canary-001' \
  --data '{"id":"api-canary","recordType":"experiment","title":"API cache rollout","affected":["API"],"state":"active","severity":"notice","pin":true,"body":"Testing with a small traffic slice."}'
```

Use `POST /v1/incidents` for incidents; `POST /v1/records` supports `incident`, `experiment`, `release-note`, `changelog`, `roadmap`, `eval-report`, `agent-run`, `decision`, and `research-note`. Incident state maps to the legacy `resolved`/`resolvedWhen` fields. Operational records use the v7 `recordType`, `recordKind`, `state`, `severity`, `pin`, `summary`, and `affected` contract and never turn into outages. Configured monitors also accept these output modes; announcements/maintenance retain their legacy informational behavior.

`GET /v1/records`, `GET /v1/records/{id}`, and their `/incidents` equivalents list/read only API-managed records. `PATCH /v1/records/{id}` updates fields. `POST /v1/incidents/{id}/resolve` with `{}` resolves an incident. Updates and resolution require `If-Match: "1"` (the latest revision/ETag) and a new `Idempotency-Key`. Publication dates and record types cannot change. Content is written to `content/<section>/monitorbot-<id>.md`; requests cannot choose paths or overwrite existing manually authored files.

Retry failed writes with the exact same body, route, and idempotency key. Results persist for 24 hours. The journal holds 10,000 entries. When it is full, a write or a webhook run never fails for that: MonitorBot drops the oldest entries (a webhook run that is still unfinished goes last) and logs one warning a minute. A retry that reuses a dropped key counts as a new request. A failed publication reserves its exact content before contacting the publisher and must be retried with the original request before another write can proceed. If the provider committed but the process stopped before acknowledging it, identical GitHub/GitLab content is detected on retry. A filename collision returns 409 without reserving the queue or changing the existing file. Use one MonitorBot process per state directory. A renewable lease prevents concurrent owners across containers; after an abrupt stop, wait 10 seconds before restarting. Graceful shutdown releases it immediately. The private state directory contains records, replay keys, and an outbound outbox; back it up and retain it across restarts. Do not mount it into the public web root. Dry-run requests return a proposal without publishing or adding it to the record listing.

Failed persistence checkpoints restore the prior in-memory reservation, record revision, replay key, pause state, and outbox. A write is acknowledged only after its final save succeeds. Repair the storage error and retry the original request. A hard stop during a write can leave `api-state.json.tmp`. MonitorBot then continues with `api-state.json`, the last complete state, and removes the unfinished file at the next save. Check results are in the `samples/` folder beside it, one file for each monitor; back up both. If publishing fails, MonitorBot repeats it by itself, first after 5 seconds and later every 5 minutes.

### Monitor controls and clients

`GET /v1/monitors` returns configured monitor ids and pause states. `POST /v1/monitors/{id}/run`, `/pause`, and `/resume` require `control` scope. Pause survives restart; an active check finishes before pause takes effect. Runs never overlap. The API cannot add probes or accept arbitrary URLs, commands, credentials, or deployment targets. Run responses describe check execution; consult the generated status JSON for service health.

```sh
npm run control -- status
npm run control -- monitors
npm run control -- create ./experiment.json
MONITORBOT_REVISION=1 MONITORBOT_REQUEST_ID=finish-canary npm run control -- update api-canary ./completed.json
npm run control -- run example-site
```

The CLI reads `MONITORBOT_API_URL` and `MONITORBOT_API_TOKEN`; tokens never appear in command arguments. Preserve `MONITORBOT_REQUEST_ID` when retrying a write. JavaScript integrations can import `MonitorBotClient` from `client.js` and call `create`, `update`, `resolve`, or `monitor`; provide `{ revision, requestId }` for retryable updates. The authenticated OpenAPI schema is at `/v1/openapi.json` and checked in at `api/openapi.json`.

### Monitor identity, history, and failure recovery

Give every configured monitor a unique, stable `id`, including regional probes that share an affected-system `name`. The runtime supplies `<type>-<position>` when an id is omitted; those fallback ids change when the configuration order changes. A display name selects the affected cState system and never joins independent monitors' incident state. Each monitor/check type keeps its own consecutive-failure counter. A passing check resets that counter even when the initial publication threshold has not been reached.

Each new outage or operational-record cycle receives a unique durable id and path. Escalation, recovery, and retries retain that cycle's original path/date; a second outage on the same day cannot replace the resolved document. New-file publication uses create-only protection and refuses to overwrite differing pre-existing content. The private `incident_state.json` journals the exact pending document before publishing. If a publication fails or its acknowledgement is lost, the next check first retries that frozen document before applying the new probe result. Preserve this file across restarts and back it up alongside `api-state.json`. Corrupt/unwritable state causes an execution failure rather than silently starting over. A leftover `incident_state.json.tmp` from an interrupted write is removed at the next save.

Legacy name-keyed open entries migrate to a monitor-id key while retaining their existing document path, initial date, and history. If multiple configured monitors of the same check type share that legacy name, automatic migration fails with an explicit error instead of letting a healthy sibling resolve it. Stop the service, back up state, identify the owner, move the legacy entry (for example `API-http-status`) to its exact `monitor:http-status:<id>:incident` key, then remove the legacy key. For record modes the final key component is the output mode and the legacy key also includes that mode. Keep the entry's original path/date; do not copy an ambiguous open entry to several monitors. If both a legacy entry and a monitor-id entry already own a document, the service also fails closed until the two histories are reconciled. Legacy subthreshold counters with no published document can safely reset.

`checked` means the probe and any required publication finished; a correctly published service outage is a successful execution. `failed` lists monitor ids whose execution, state persistence, or publication failed. Single mode exits nonzero for those errors, so CI cannot report success after a failed publication. Cron mode logs failed ids, keeps scheduling checks, and exposes the latest result through authenticated `GET /v1/status`. HTTP, DNS, ping, port, and SSL probes keep publication failures separate from probe failures, so a failed recovery write never becomes a new outage or an extra failed probe.

`record.published` currently describes API-authored publications. Automatic checks produce `monitor.run.completed` results; adapters that need per-monitor notifications should consume that event and inspect `checked`, `failed`, and `skipped`.

### Incoming webhooks

Configure fixed sources with `MONITORBOT_INBOUND_HOOKS` JSON. Each gets `POST /v1/hooks/<id>`:

```json
[
  {"id":"deployments","kind":"github","secret":"<32-plus-character-random-secret>","repository":"your-team/status","ref":"refs/heads/main","monitors":["example-site"]},
  {"id":"pipeline","kind":"gitlab","secret":"<different-random-secret>","repository":"your-team/status","ref":"refs/heads/main","monitors":["example-site"]},
  {"id":"automation","kind":"generic","secret":"<another-random-secret>","actions":["record.create","monitor.run"],"recordTypes":["experiment","release-note"],"affected":["API"],"monitors":["example-site"]}
]
```

GitHub push hooks use native `X-Hub-Signature-256` validation. GitLab push hooks use `X-Gitlab-Token` over HTTPS. Both require the configured repository and branch and run only the fixed monitor ids. Repeated payloads are deduplicated for 24 hours. Avoid pointing a hook at the same branch that MonitorBot publishes to unless the resulting check is intended.

Generic hooks accept `{"action":"record.create","record":{...}}` or `{"action":"monitor.run","monitor":"example-site"}`. Sign the exact bytes with HMAC-SHA256 over `<unix-seconds>.<delivery-id>.<raw-json>`. Send `X-CState-Timestamp`, `X-CState-Delivery`, and `X-CState-Signature: sha256=<hex>`. Timestamps must be within five minutes. Delivery ids persist across restarts; changed content under the same id is rejected. This can connect CI/CD, n8n, serverless functions, or an external alert adapter without granting a general API token. Hook permissions restrict record types, affected systems, actions, and monitor ids. A busy monitor run returns 409 before reserving the hook delivery, so retry the same signed request after the current run finishes (refresh a generic hook's timestamp/signature if necessary). A repository hook holds one runtime reservation for its entire configured monitor batch. The service freezes the configured monitor list for a reserved delivery and journals each monitor immediately before dispatch and saves its result afterwards. After a crash, a retry resumes only monitors that had not started. A started check without a completed checkpoint appears in `interrupted`; inspect the monitor/incident state before deliberately requesting a new run. Completed checks, including checks with execution errors in `failed`, are not repeated under the same delivery id. Older reserved deliveries without progress metadata remain deduplicated; inspect them and use a new delivery id when another check is intended.

### Outbound integrations

`MONITORBOT_OUTBOUND_HOOKS='[{"id":"automation","url":"https://hooks.example/events","secret":"<random-secret>","events":["record.published","monitor.run.completed"]}]'` sends signed JSON envelopes `{id,type,data}`. Receivers verify the same timestamp/delivery/body HMAC convention and deduplicate delivery ids. Destinations are fixed operator configuration and must use HTTPS. The outbox survives restarts and retries five times with backoff; failed events remain in private state for operator inspection. The outbox holds 1,000 events. When it is full, the oldest event of the target with the longest backlog is dropped with one log line, so a dead receiver never stops checks or publishing. Delivery failures do not roll back already-published content. No webhooks are sent in dry-run mode. Chat providers have native support: see [Chat alerts](#chat-alerts). `events` also takes the group names listed there. `ask.*`, `page.*`, `alert.*`, `device.alert` and `security.*` are sent only to a target that names them. Other notification services can be connected through an adapter that verifies the signature and translates this envelope.

<a id="slack-alerts"></a>

### Chat alerts

MonitorBot posts alerts to Slack, Discord, Telegram, Microsoft Teams, Google Chat, Mattermost and ntfy. Use one channel or several. A status page is optional.

**In the apps**

Open the Inbox of cState for iPhone or Mac and choose the bell at the top right. Choose a service, paste the address and send the test. An `owner` or a token with `control` scope can do this.

- MonitorBot sends the test before it saves. A wrong address is never stored.
- A generic webhook gets the same signed envelope as `MONITORBOT_OUTBOUND_HOOKS`. The app shows its signing secret once.
- Addresses and tokens are encrypted in `api-state.json`. The key is `MONITORBOT_SECURITY_KEY`, or the file `connectors.key` in the state directory. Back up both. Without the key you must add the channels again.
- The API is `/v1/connectors`. It never returns an address or a token.
- MonitorBot sends to public addresses only. For a receiver on your own network, set `MONITORBOT_CONNECTORS_PRIVATE=true`, or use the settings below.

Channels from the settings below also show in the apps. You change those on the server.

**Set up on the server**

1. Get an address from your provider and put it in MonitorBot's private `.env` file. With `monitorbot start --directory <directory>`, that is `<directory>/.env`. With Docker Compose, it is the `.env` file that `docker-compose.yml` loads as `env_file`.

   | Provider | Setting | Where to get it |
   | --- | --- | --- |
   | Slack | `MONITORBOT_SLACK_WEBHOOK_URL` | [api.slack.com/apps](https://api.slack.com/apps): make an app, turn on **Incoming Webhooks**, add one to the channel. [Guide](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/) |
   | Discord | `MONITORBOT_DISCORD_WEBHOOK_URL` | Channel settings → **Integrations** → **Webhooks**. For a thread, add `?thread_id=<id>` to the URL |
   | Telegram | `MONITORBOT_TELEGRAM_BOT_TOKEN` and `MONITORBOT_TELEGRAM_CHAT_ID` | Make a bot with [@BotFather](https://t.me/BotFather) and add it to the group. The chat id is a number (groups start with `-`) or a public `@name`. Optional: `MONITORBOT_TELEGRAM_THREAD_ID` for a topic |
   | Teams | `MONITORBOT_TEAMS_WEBHOOK_URL` | In the channel, open **Workflows** and choose the template that posts to a channel when a webhook request arrives |
   | Google Chat | `MONITORBOT_GOOGLE_CHAT_WEBHOOK_URL` | Space settings → **Apps & integrations** → **Webhooks** |
   | Mattermost | `MONITORBOT_MATTERMOST_WEBHOOK_URL` | **Integrations** → **Incoming Webhooks** |
   | ntfy | `MONITORBOT_NTFY_URL`, for example `https://ntfy.sh/my-topic` | Any topic, on ntfy.sh or your own server. Optional: `MONITORBOT_NTFY_TOKEN` for a protected topic. Everyone who knows a public topic can read it |

2. Optional: change what a channel gets. Without these settings, it gets every group, with security findings of high and critical severity.

   ```sh
   # Everything except approvals and security:
   MONITORBOT_ALERT_EVENTS=-asks,-security
   # Or only some groups: MONITORBOT_ALERT_EVENTS=checks,incidents
   # Lowest severity of a security finding: critical, high, medium, low or info
   MONITORBOT_ALERT_SEVERITY=medium
   ```

3. Optional: add links to the messages.

   ```sh
   MONITORBOT_PUBLIC_SITE_URL=https://status.example.com
   MONITORBOT_DASHBOARD_URL=https://monitor.example.com/dashboard
   ```

4. Send a test message to every channel: `monitorbot alerts-test --directory <directory>`. With Docker Compose: `docker compose exec monitorbot node bin/monitorbot.mjs alerts-test`. Each message lists the groups that the channel gets. If a provider refuses, the command prints its reason.
5. Set `TESTMODE=false` and restart MonitorBot. Dry-run mode (`TESTMODE=true`) sends nothing.

A webhook URL or a bot token lets anyone post to the channel. Keep it in `.env` only. MonitorBot never writes it to logs. `monitorbot doctor` adds `alerts: true` to its checks when every channel setting is valid.

**Groups**

| Group | What it posts |
| --- | --- |
| `checks` | 🔴 Check failed, 🟢 Check recovered. Local checks, remote workers and heartbeats |
| `incidents` | 🟠 Incident opened or reopened, 🔵 updated, ✅ resolved, 🛠️ maintenance |
| `pages` | 📟 On-call page with the people it paged, escalation, 👀 acknowledged, ✅ resolved |
| `devices` | 🔌 A watched server stops or starts sending reports, and [device alerts](docs/response-v7.md#device-alerts) such as a low battery |
| `asks` | 🤖 An AI agent needs approval or has a question, and the answer |
| `security` | 🚨 Findings in code, servers, hosts and suppliers, automatic responses, failed scans, the digest, fix pull requests |

- Everyone in the channel sees the titles of asks and findings, also people without that permission in cState. For a public channel, use `-asks,-security`.
- A message never holds the detail of an ask, a page or a finding. An ask can hold commands. Open cState to read it and to answer.
- A page or an ask that comes from cState Security also needs the `security` group.
- One failure is not told twice. A failed check that pages somebody posts "Check failed". The page itself posts only when it escalates or is acknowledged.
- `monitor.run.completed` never goes to chat.

A message shows a headline, the subject, the state, the time, the severity when there is one, a short summary and a link. The incident link is `<MONITORBOT_PUBLIC_SITE_URL>/issues/<file name>/`, Hugo's default address for cState incident files. A link to `localhost` is left out, because nobody else can open it. Mentions such as `@everyone` or `<!channel>` in names and titles notify nobody.

**More channels**

The settings above are the short form of a target in `MONITORBOT_OUTBOUND_HOOKS`. Use the long form for a second channel, or for different groups in each channel:

```sh
MONITORBOT_OUTBOUND_HOOKS='[{"id":"team","kind":"discord","url":"https://discord.com/api/webhooks/…"},{"id":"sec","kind":"slack","url":"https://hooks.slack.com/services/…","events":["security","asks"]},{"id":"phone","kind":"telegram","tokenEnv":"MY_BOT_TOKEN","chat":"-1001234567890","events":["pages"]}]'
```

`kind` is `slack`, `discord`, `telegram`, `teams`, `google-chat`, `mattermost` or `ntfy`. `events` takes group names, `all`, or single event names such as `security.finding`. A minus sign leaves a name out. `severity` is the lowest severity of a finding. Telegram and ntfy read their token from the environment variable that `tokenEnv` names. Telegram also takes `thread`, and `api` for your own Bot API server. `MONITORBOT_ALERT_EVENTS` and `MONITORBOT_ALERT_SEVERITY` apply only to the short form.

**Delivery and errors**

- Alerts go through the persistent outbox. A check never waits for a provider, and a provider failure never fails a check.
- Each channel gets at most one message a second, in order. A message that waits for a retry holds the later ones for that channel only.
- Server errors, timeouts (10 seconds) and network errors are retried after 2, 4, 8, 16, 32, 64 and 128 seconds. After 8 attempts, MonitorBot drops the message and logs it.
- HTTP 429 waits for the time that the provider asks for.
- Other 4xx answers, such as a deleted webhook or a bot outside the group, do not succeed on retry. MonitorBot drops the message and logs the reason.
- An invalid setting turns that channel off with one log line at startup. Monitoring and the other channels continue.

```text
Slack alert to "slack-alerts" failed (HTTP 500 internal_error); retry 2 of 8 in 2 s: Check recovered: Public API
Discord alert to "discord-alerts" was dropped (HTTP 404 Unknown Webhook). Check the Discord webhook URL: Check failed: Public API
Telegram alerts for "telegram-alerts" are off: the chat must be a number or a public @name.
```

Plain `http://` addresses work only for `localhost`, `127.0.0.1` and `[::1]`, for a mock server during development. The MonitorBot server sends the alerts. The cState apps do not post to chat themselves.

### Repository publishers

Choose `DEPLOYMENT_METHOD=github` with `GITHUB_REPOSITORY`, `GITHUB_BRANCH`, and `GITHUB_TOKEN`, or `DEPLOYMENT_METHOD=gitlab` with the equivalent `GITLAB_*` settings. Optional `GITHUB_API_URL` / `GITLAB_API_URL` support enterprise/self-hosted HTTPS APIs. These adapters use a repository contents/file API, preserve optimistic provider revisions, and cannot write outside supported content sections. Provider tokens need only the target repository's content-write permission. Local/Git publishing rejects symlink paths; Git commits only the requested file and does not include unrelated staged changes.

The container now installs dependencies at build time and runs Node as a non-root user. Build with `docker build -t cstate-monitorbot:local .`; mount a persistent volume at `/data`, supply the private environment, and bind its API port to loopback. For a mounted site, ensure the non-root container user can write its content directory and trigger your normal Hugo rebuild/deployment after publication. GitHub/GitLab commits normally trigger the site's existing CI pipeline.

### Run from CI without a server

[GitHub Actions](examples/github-monitor.yml) and [GitLab CI](examples/gitlab-monitor.yml) examples run configured monitors on demand or on a schedule and commit through the repository API. Install them explicitly in your status repository, keep its fixed configuration in `monitorbot/config.js`, and set a narrowly scoped private publishing token. Persist state between runs so failure counts and open incidents survive. CI caches are best-effort storage; use a persistent worker/volume when durable state is required. Keep these workflows on trusted branches and out of pull request pipelines. Repository commits trigger your normal static-site deployment. The examples reference the unpublished `v7` branch; pin a reviewed commit or release when adopting them.

Reference contracts: [GitHub repository contents](https://docs.github.com/en/rest/repos/contents), [GitLab repository files](https://docs.gitlab.com/api/repository_files/), [GitHub webhook signatures](https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries).
