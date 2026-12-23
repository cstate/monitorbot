# MonitorBot v7 monitoring and on-call

These commands describe the current development checkout, beyond v7-r1. They are not yet available through the old npm `latest` release. The public cState site stays static; install MonitorBot only where checks or authenticated writes are needed.

## Start on your computer or VPS

With Node 20+ installed, from this checkout:

```sh
npm ci
node bin/monitorbot.mjs init ./my-monitorbot
node bin/monitorbot.mjs doctor --directory ./my-monitorbot
node bin/monitorbot.mjs start --directory ./my-monitorbot
```

Open `http://localhost:8081/dashboard`. Use the token in `my-monitorbot/.env`. The dashboard keeps the entered token in page memory. A new configuration contains no example probes, uses a private state directory, and starts in dry-run mode. Create or import checks, then enable the ones to run. Configure a publishing destination and set `TESTMODE=false` when ready to publish and deliver notifications. `RUNNING_METHOD=server` serves the API without scheduled probes; normal setup uses `cron`.

`npm install -g .` installs the `monitorbot` command from a checkout. Windows PowerShell supports the same `monitorbot init`, `doctor` and `start` commands. Node and the system `ping` executable must be installed; no Go compiler is needed.

For background operation:

```sh
monitorbot service --directory ./my-monitorbot
```

This writes a launchd plist on macOS, Task Scheduler XML on Windows, or systemd user service on Linux and prints registration commands. It does not register or start a service automatically. Keep the configuration directory outside the source checkout so upgrades preserve it. `Formula/monitorbot.rb` supplies a Homebrew HEAD formula and `brew services` definition; its source must include this development work before installing it from the remote v7 branch. Native service registration on Windows/Linux and a Homebrew install still need platform verification.

## Import monitors

Use Import in the dashboard to choose a provider and upload/paste a JSON export. Preview shows compatible checks, skipped types, and adjustments. Suggest a service opens a new issue in `cstate/monitorbot`.

The CLI can import exports or fetch account definitions with a read-only API token:

```sh
node import.js pingdom --file pingdom-export.json --out reviewed.json
# MONITORBOT_IMPORT_TOKEN is the source provider token.
node import.js better-stack --out reviewed.json
node import.js sentry --organization your-org --out reviewed.json
# MONITORBOT_API_URL/TOKEN target your own private MonitorBot instance.
node import.js uptime-kuma --file kuma-monitors.json --apply
```

Imports add paused monitors. Duplicate provider ids are skipped without replacing existing monitors. Request headers/basic credentials, where supported, live in the private definition and are omitted from the ordinary monitor listing. The import preview/output file is private configuration, not public status content. Review authentication warnings and any unsupported options before enabling. Provider account tokens are not stored in imported definitions.

| Provider | Input and supported checks |
| --- | --- |
| Pingdom | API 3.1 list plus individual check details, or a `checks` export; HTTP, ping, TCP, UDP and DNS. |
| UptimeRobot | Legacy v2 `getMonitors` export/API with offset pagination; HTTP, keyword, ping, TCP and heartbeat. |
| Better Stack | v2 JSON API `data`/`attributes` with next-page URLs; HTTP/status/keyword, ping, TCP, UDP, DNS. Heartbeat exports with a period also convert. |
| Uptime Kuma | Legacy backup or a `monitorList` JSON object/array from its authenticated Socket.IO API; HTTP, keyword, basic JSON paths, ping, TCP, DNS and push. Kuma v2 removed the old JSON backup UI; there is no public REST import endpoint to assume. |
| HetrixTools | v3 `uptime-monitors` export/API with page pagination; website, ping, service/TCP, heartbeat, including cron schedules. SMTP and server-agent resource metrics need separate mappings. |
| Sentry | Organization Cron monitor API/export, including interval and crontab schedules/timezones. This adapter imports Cron definitions, not error-tracking issues. |
| Oh Dear | `/api/monitors` API/export and legacy `sites` exports; HTTP, ping and TCP. Crawling/AI/application-health checks are reported as unsupported when not representable. |

Every imported heartbeat gets a new secret. Replace the old job ping URL; jobs are not redirected automatically. Importing definitions does not migrate uptime history, subscribers, on-call rosters or provider notifications.

## Monitor types

Monitor definitions use stable ids and millisecond `interval`/`timeout` values. Heartbeat `period`, `grace`, and optional `maxRuntime` are seconds. Website is `http`; API uses the same HTTP transport with a separate identity. Existing SSL, DNS, port and ping configuration groups remain supported. An SSL monitor warns when its certificate expires within its own `expirationThresholdDays`; without one it uses the global `sslMonitor.expirationThresholdDays`, then 14. This warning is a `notice` and never becomes an outage. An expired certificate or a failed connection is an outage.

```json
{
  "id": "orders-api", "name": "Orders API", "type": "api",
  "url": "https://api.example.com/health", "method": "POST",
  "query": {"region": "eu"}, "headers": {"Content-Type": "application/json"},
  "body": {"probe": true}, "auth": {"type": "bearer", "tokenEnv": "CHECK_ORDERS_TOKEN"},
  "expectStatus": "200-299", "interval": 30000,
  "assertions": [
    {"type":"json","path":"data.ready","value":true},
    {"type":"header","name":"Content-Type","operator":"contains","value":"json"},
    {"type":"responseTime","operator":"lessThan","value":1000}
  ]
}
```

`tokenEnv` and `passwordEnv` name an environment variable. With a `control` token, the name must start with `CHECK_` or be in `MONITORBOT_CHECK_ENV` ([configuration](configuration-v7.md)). A redirect to another host does not receive the credentials. `timeout` limits the whole answer, not only the silence in it.

HTTP supports GET, HEAD, POST, PUT, PATCH, DELETE and OPTIONS, JSON/form/plain bodies through headers/body, basic/bearer/API-key authentication, status ranges, body/header assertions and dot/index JSON paths. JSONata/JavaScript evaluation is not supported. UDP requires a reply and can match an expected payload; an open UDP socket alone is not proof of health. TCP checks connection establishment. DNS supports custom resolvers and expected values, including MX/TXT responses. The scheduler checks due monitors every second and respects each monitor interval (or the default checkInterval). It runs up to `PARALLEL_CHECKS` checks at the same time (default 10). When a result cannot be published, it still counts for the history and on-call, and the next check comes after at most 5 minutes. A monitor runs from the machine hosting MonitorBot; importing a provider's regions does not deploy a global probe fleet.

Heartbeats support start/success/fail plus missed-deadline/grace handling. After a `fail`, only a `success` ends the incident; a new `start` does not. Crontab schedules use the configured IANA timezone. Retrieve a heartbeat URL with a control-scoped token; pinging that URL uses its secret instead of a bearer token:

```sh
curl --fail-with-body -H "Authorization: Bearer $MONITORBOT_API_TOKEN" \
  http://localhost:8081/v1/monitors/nightly-backup/heartbeat
curl --fail-with-body "$HEARTBEAT_URL/start"
# Run the job, then:
curl --fail-with-body "$HEARTBEAT_URL/success"
# Or: curl --fail-with-body "$HEARTBEAT_URL/fail"
```

## Publish with curl

All ordinary API calls use bearer authentication. Publishing records also requires an idempotency key. Updates require the current ETag revision.

```sh
curl --fail-with-body http://localhost:8081/v1/incidents \
  -H "Authorization: Bearer $MONITORBOT_API_TOKEN" \
  -H 'Content-Type: application/json' -H 'Idempotency-Key: deploy-api-001' \
  --data '{"id":"api-outage","title":"API unavailable","affected":["API"],"severity":"down","body":"Investigating elevated errors."}'

curl --fail-with-body http://localhost:8081/v1/incidents/api-outage/resolve \
  -H "Authorization: Bearer $MONITORBOT_API_TOKEN" -H 'Content-Type: application/json' \
  -H 'If-Match: "1"' -H 'Idempotency-Key: deploy-api-001-resolve' --data '{}'

curl --fail-with-body -H "Authorization: Bearer $MONITORBOT_API_TOKEN" \
  http://localhost:8081/v1/monitors/orders-api/uptime
```

Uptime responses contain timestamped samples and duration-weighted availability across observed intervals. Unobserved periods and empty history do not produce a fabricated 100%. These are local probe observations; the static site's incident-history availability remains a separate measurement.

Synchronize component names/categories from monitors or supply `systems` explicitly:

```sh
curl --fail-with-body http://localhost:8081/v1/components/sync \
  -H "Authorization: Bearer $MONITORBOT_API_TOKEN" -H 'Content-Type: application/json' --data '{}'
```

This publishes `data/monitorbot/components.json` through the normal publisher. Enable `params.monitorBotComponents: true` in your Hugo config to include it. Explicit configured systems take precedence; imported categories are added as needed. The generated inventory never overrides incident-driven health. Rebuild/deploy Hugo after local writes. API record listing still covers API-managed records, not arbitrary manually authored files.

## On-call

The dashboard creates members, rotations, paging routes, escalation steps, pages and cover requests. The API is under `/v1/oncall`; mutations require control scope. Members need email and an ntfy push topic. Page notifications always queue both channels; optional phone calls use the configured voice provider. Self-hosted MonitorBot has no Business-plan gate. Your providers determine delivery availability and costs.

Configure `MONITORBOT_SMTP_URL` and `MONITORBOT_EMAIL_FROM` for email. Subscribe the responder's ntfy app to their topic; private ntfy authorization can use the member's `push.tokenEnv`. The rule for names of environment variables in [checks](#monitor-types) counts here too. Configure `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN` and `TWILIO_FROM` for optional calls. No credentials belong in the public cState site.

Rotations use an explicit start timestamp and rotation length. Overrides/accepted cover requests replace the selected member for their window. Unacknowledged pages escalate after configured delays; acknowledgement stops further paging escalation and queued page calls. Resolution closes the page. Shift start/end, configurable reminder times, cover/rotation changes, always-on gaps/unrouted schedules and per-member long-running thresholds create email/push notifications. Inspect failed delivery state in Notifications; retries survive restart. Email, push and calls go out independently, and pages go first, so one slow provider does not hold a page. MonitorBot keeps the newest 500 notifications and drops shift news that waited longer than a day. Provider delivery is at least once, not an exactly-once promise. Dry-run notifications are recorded as `dry-run` and never sent. The first live start closes pages opened in dry run, so a check that still fails pages again.

Monitoring failures route through configured rules to one open page per monitor; a passing probe resolves it. An API-authored incident is published through the record API; create an on-call page explicitly when you want to page responders from CI. On-call pages remain private and do not automatically disclose internal response notes to the public status page.

## Chat notifications

MonitorBot posts to Slack, Discord, Telegram, Teams, Google Chat, Mattermost and ntfy, and sends signed JSON to your own webhooks. [Chat alerts](../README.md#chat-alerts) has the setup, the event groups and the error rules.

## Verification

```sh
npm test
node --test test/probes.test.mjs test/imports.test.mjs test/oncall.test.mjs test/dashboard.test.mjs test/setup.test.mjs test/components.test.mjs
ruby -c Formula/monitorbot.rb
```

Tests exercise real loopback HTTP/TCP/UDP/DNS/ping, provider pagination/detail envelopes, persisted import/heartbeat/on-call state, notification request formats, native service-file generation and a real Hugo component round trip. Provider account imports, delivered email/push/calls, marketplace installation and Windows/Linux service registration require their actual environments; local fixtures do not prove those live outcomes.

## Integration coverage and runtime choice

[The integration matrix](integrations-v7.md) covers every requested vendor, with working receivers, recipes and missing native connectors distinguished. The private support bridge is [cstate/support-integrations](https://github.com/cstate/support-integrations). No workspace app is installed automatically.

Keep Node.js for this release. `node scripts/benchmark-probes.mjs 20 25` on macOS ARM64/Node 26 measured 582 ms wall time, 60 ms CPU and 86 MiB RSS for 20 sequential HTTP checks with 500 ms deliberately spent waiting. This is a small loopback measurement, not a VPS capacity guarantee. Network timeouts and the current sequential publication path dominate larger slow batches; a native rewrite does not remove those waits. Node [single executable applications](https://nodejs.org/api/single-executable-applications.html) package the runtime rather than translating all application logic into a faster native daemon. Homebrew/service setup addresses installability without replacing the runtime. Large-scale concurrent probing remains separate work because the existing incident publisher loads and persists shared state per run.

The setup CLI generates service definitions; it does not install them. CI now includes Windows/macOS/Linux setup checks, but those new jobs have not been run remotely. Windows Task Scheduler uses a logon trigger, so it starts when that user signs in. The Homebrew formula targets the development v7 source; it is not yet a published formula/tap or a verified brew install.

The generated Windows task validates against [Microsoft’s Task Scheduler XSD](https://learn.microsoft.com/en-us/windows/desktop/taskschd/task-scheduler-schema). This proves the XML contract, not registration or background execution on Windows.
