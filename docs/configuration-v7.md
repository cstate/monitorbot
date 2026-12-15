# v7 development configuration

These capabilities are source changes after v7-r1. None requires a backend in a generated Hugo site.

Start with `monitorbot init /private/path/status`, then `monitorbot start --directory /private/path/status`. Init creates private random-token configuration, an empty monitor list and dry-run publication. `.env.example` documents every optional environment setting; `examples/config/monitorbot.json` is a valid eight-type, paused-only example. Never copy its heartbeat fixture secret into a real enabled job.

| Optional configuration | Default | Working examples and behavior |
| --- | --- | --- |
| `MONITORBOT_SUBSCRIPTIONS_ENABLED`, `MONITORBOT_PUBLIC_SITE_URL`, `MONITORBOT_PUBLIC_ORIGINS` | off; no URL; empty origins | [Subscriptions](subscriptions-v7.md): SMTP confirmation, preferences, import/export, consented channels. SMTP and sender must be configured for email. |
| `MONITORBOT_VAPID_SUBJECT`, `MONITORBOT_VAPID_PUBLIC_KEY`, `MONITORBOT_VAPID_PRIVATE_KEY`, `MONITORBOT_PUSH_HOSTS` | no keys; four documented push hosts | `monitorbot vapid-keys`; [Subscriptions](subscriptions-v7.md). Private key remains private. SMS uses the existing Twilio environment keys. |
| `MONITORBOT_METRIC_SOURCES`, `MONITORBOT_METRIC_POLL_SECONDS`, `MONITORBOT_METRIC_AUTO_PUBLISH` | empty; 0; false | [Metrics](public-metrics-v7.md): exact per-provider JSON contracts. Manual ingestion and explicit publication work without polling; enabled polling minimum 30 seconds. |
| `MONITORBOT_UPSTREAM_SOURCES`, `MONITORBOT_UPSTREAM_POLL_SECONDS`, `MONITORBOT_UPSTREAM_AUTO_PUBLISH` | empty; 0; false | [Migration/upstreams](migration-upstreams-v7.md): cState, Statuspage component, RSS/Atom mapping. Enabled polling minimum 60 seconds. |
| `MONITORBOT_CLOUD_WEBHOOK_URL`, `MONITORBOT_CLOUD_WEBHOOK_SECRET` | absent | [Agent asks and pages](response-v7.md#agent-asks-and-pages): signed ask/page events for the hosted backend that sends native-app push. HTTPS outside loopback; secret of 32 or more characters. Not sent in dry-run mode. The same pair also links the [GitHub App](security-v7.md#github-app) (events from Cloud, installation tokens) and signs [plan limits](security-v7.md#plan-limits) (`PUT /api/limits`). |
| `MONITORBOT_SECURITY_ENABLED`, `MONITORBOT_SECURITY_KEY`, `MONITORBOT_GITLEAKS`, `MONITORBOT_OPENGREP` | off; a key file `security.key` in the state directory; no binary; no binary | [Security scanning](security-v7.md): repositories, advisories, secrets, patterns and the optional AI scan. `MONITORBOT_SECURITY_KEY` (32+ characters) encrypts repository tokens and AI keys. The two paths point to optional Gitleaks and Opengrep binaries; the Docker image sets both. |
| `MONITORBOT_GITHUB_API_URL` | `https://api.github.com` | Base address of the GitHub REST API used for check runs, pull requests and file lists. Change it only for GitHub Enterprise or a test double. |
| `MONITORBOT_SKILLS`, `MONITORBOT_SKILLS_DIR`, `MONITORBOT_ENVIRONMENT` | on; `skills` inside `MONITORBOT_STATE_DIR`; no label | [Agent skills](response-v7.md#agent-skills): runbook folders with a `SKILL.md` that apps and coding agents read from `/v1/skills`. `MONITORBOT_SKILLS=off` (or `false`, `0`) is the opt-out. The label, such as `production` or `staging`, is sent with every skill. |
| `MONITORBOT_LOCAL_SIGNIN`, `MONITORBOT_SESSION_SECURE` | false; true | [Team access](team-access-v7.md): stop daemon, provision local owner with CLI, restart. Secure cookie may be false only for loopback HTTP development. |
| `MONITORBOT_IDENTITY_PROXY_ENABLED`, `MONITORBOT_IDENTITY_PROXY_SECRET`, `MONITORBOT_IDENTITY_PROXY_USERS`, `MONITORBOT_IDENTITY_PROXY_ADDRESSES` | false; absent; empty mappings; loopback peers | [Team access](team-access-v7.md) and `examples/access/`: explicit identity/role bindings plus trusted proxy key. No automatic account creation. |
| `MONITORBOT_WORKERS` | empty | [Workers](remote-workers-v7.md): id/location/dedicated token list; monitor `workers: []` uses local checks. Heartbeats remain local. |
| `MONITORBOT_COORDINATOR_URL`, `MONITORBOT_WORKER_ID`, `MONITORBOT_WORKER_TOKEN` | absent | Worker-only environment; `monitorbot worker --once` for a single pull/probe/result. HTTPS outside loopback. |
| `MONITORBOT_SLACK_WEBHOOK_URL` | absent (Slack alerts off) | [Slack alerts](../README.md#slack-alerts): check failures, recoveries and incident changes post to one Slack channel. `monitorbot slack-test` sends a test message. Add `MONITORBOT_PUBLIC_SITE_URL` for links. |
| `MONITORBOT_SLACK_ENABLED` and other `MONITORBOT_SLACK_*` app settings, `MONITORBOT_MAIL_SOURCES`, `MONITORBOT_ALERT_SOURCES` | Slack off; empty source lists | [Integration source](integration-source-v7.md), signed Slack manifest and fixed trusted local mail bindings. Preview/publish is explicit. |
| `MONITORBOT_API_RATE_LIMIT` | 120 requests/minute per client | Operator and dedicated worker buckets; ordinary JSON 128 KiB, import/metrics 10 MiB, mail 2 MiB, login/team 8 KiB, worker results 32 KiB. |
| `MONITORBOT_THEME_ROOT`, `MONITORBOT_DEMO_PORT`, `MONITORBOT_DEMO_SIGNIN`, `MONITORBOT_DEMO_WORKERS` | sibling theme; 8135; false; false | `npm run demo`: temporary API/site/target+SMTP fixtures. Fake sign-in/worker credentials are created only when requested. No service is registered. |

## API and publication

`api/openapi.json` describes the private backend. `/v1/auth/capabilities` is public; `/v1/auth/login` only signs in provisioned accounts. `GET /v1/auth/me` returns the current role/scopes. Owners manage `/v1/team` and read `/v1/team/audit`. Bearer scripts retain scopes; editor/responder/viewer permissions are enforced by handlers and services. Dedicated worker credentials cannot call record/operator routes.

Record writes use `Idempotency-Key`; edits/resolution also require the current `If-Match` revision. See [operator curl examples](operator-v7.md) and [checked agent example](../examples/agents/README.md). Team/monitor/subscriber configuration is private. Only fixed allowlisted content/data paths reach a publication destination.

The static page toggles remain opt-in: `params.publicMetrics`, `params.upstreamComponents`, `params.monitorBotComponents` and `params.subscriptions.backend`. Manual metrics/upstreams need no live service. Full-site privacy requires the host/proxy, including alternate JSON, feeds, calendars and assets.
