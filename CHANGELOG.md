# Changelog

## Unreleased chat alerts — 2026-12-23

- Chat alerts now go to Discord, Telegram, Microsoft Teams, Google Chat, Mattermost and ntfy as well as Slack, with the same content, order and retry rules. Each has a short setting, for example `MONITORBOT_DISCORD_WEBHOOK_URL`. See [Chat alerts](README.md#chat-alerts).
- New event groups: `checks`, `incidents`, `pages`, `devices`, `asks`, `security` and `all`. `MONITORBOT_ALERT_EVENTS` chooses them for the short settings; `events` of a target takes them too. Without a choice, a channel gets all of them, with findings of high and critical severity. `-asks` leaves a group out, and `MONITORBOT_ALERT_SEVERITY` changes the severity.
- On-call pages (with escalation and acknowledgement), agent asks and their answers, automatic security responses and news about software you use now reach chat channels and webhooks. Messages never hold the detail of an ask, a page or a finding.
- New `POST /v1/devices/alerts` for device problems such as a low battery. A watched server posts when it stops sending reports and when it starts again.
- `monitorbot alerts-test` sends a test message to every channel. `monitorbot doctor` reports `alerts` instead of `slackWebhook`. `slack-test` still works.
- **Changed:** Discord, Teams and Google Chat targets without `events` no longer get `monitor.run.completed`. An invalid one is turned off with a log line; before, it stopped the server at startup. After 8 failed attempts the message is dropped; before, it stayed in the queue.
- **Changed:** on-call pages from security scans name `cState Security` as their agent.

## Unreleased security scanning — 2026-12-15

- New module: MonitorBot watches code repositories for security problems. Off by default; set `MONITORBOT_SECURITY_ENABLED=true`. Contract and routes: [docs/security-v7.md](docs/security-v7.md). Plan: `cstate-pages/plans/023-cstate-security.md`.
- Advisory watch: lockfiles (npm, pnpm, Yarn, Composer, Bundler, Poetry, uv, pip requirements, Go, Cargo, Swift Package Manager) are parsed as text. OSV, EPSS and CISA KEV are asked about every stored package every 30 minutes. No push is needed.
- Update list, secrets scan (built-in token formats, or Gitleaks when `MONITORBOT_GITLEAKS` points to it), pattern scan (38 own rules, plus Opengrep when `MONITORBOT_OPENGREP` points to it), SARIF 2.1.0 import and export, CycloneDX export.
- Optional AI code scan with the owner's own key (Claude, OpenAI, Gemini, DeepSeek, OpenRouter): map, hunt, then a separate verify pass with read-only tools. Unverified findings stay in an "Unconfirmed" list and are never pushed. Spend caps per scan, per repository and per workspace; an estimate before a full scan; scans resume after a restart.
- New permission `security` (the owner role has it; `"security": true` on a user or a token scope grants it). Writes also need `admin`. New token scope `ci` for SARIF upload.
- Alerts go to the on-call page (optional), the cState Cloud webhook and `security.finding`, `security.scan` and `security.digest` outbound events. A target receives them only when it lists them in `events`. Payloads carry severity, repository name and count only.
- Web console: new Security view.
- Reachability: for each high or critical advisory on a direct dependency, a full scan says `used`, `not_used` or `unknown`. A text search decides for npm, Go and Rust. With an AI key, the triage model reads the lines that import the package. `not_used` keeps the finding and its severity but stops the push, unless the advisory is in CISA KEV. `GET /v1/security/findings?reachability=` filters.
- Batch scans: Claude, OpenAI and Gemini offer a batch API at half the price, with results within 24 hours. `POST /v1/security/repos/{id}/scans` takes `"batch": true`. Scheduled full scans use it when the provider has `batch: true` (the default where supported). The scan waits without a slot, carries on by itself and survives a restart. In batch mode the verifier cannot call tools.
- GitHub App: a repository can link to a cState GitHub App installation (`host: "github"`, `auth_kind: "app"`). cState Cloud holds the App key and gives MonitorBot a short-lived token per repository and per job. MonitorBot stores no token and logs none. New route `POST /v1/security/github/events` receives push, pull request and installation events from Cloud (admin token plus HMAC with `MONITORBOT_CLOUD_WEBHOOK_SECRET`, deliveries handled once); `GET /v1/security/github/repositories` lists what the App can see. A push to the tracked branch starts an incremental scan.
- Pull request checks (off by default, `pr_check` on the repository): a check named "cState Security" on each pull request of the repository itself (forks and drafts are ignored). It scans the changed files and reports only findings that are new in the change, as GitHub annotations (50 at most). `pr_check.fail_on` is `high` (default), `critical` or `none`; `pr_check.ai` adds the AI review. New scan kind `pr` with a `pr` object; `GET /scans?kind=`. A pull request check never changes the repository's findings or sends a push.
- Fix pull requests (off by default, `fix_prs` on the repository): `POST /v1/security/findings/{id}/fix-pr` makes a branch `cstate/fix-<finding id>` and a pull request from the fix patch, through the Git Data API. It refuses secrets, advisories, patches that do not apply, patches over 5 files and workflow files. A person must review the pull request; nothing is merged. Outbound event `security.fix_pr.opened`. The App needs Contents and Pull requests write access for this.
- Plan limits: `PUT /api/limits` (admin token plus HMAC) stores the limits of the plan; `GET /v1/limits` reads them. `security_repos` and `monitors` are enforced (`409`, `limit_security_repos`, `limit_monitors`). `state` `read_only` refuses security writes and scan starts; `stopped` refuses everything except reads. Error bodies may carry a `code`.
- `POST /v1/security/repos/{id}/scans` takes `"ai": false` to run a scan without the AI steps. A token with `security` and `ci` (the CI token) can now also start `advisory` or `incremental` scans with `"ai": false`, and read; it still cannot stop a scan or change anything. Finding summaries carry `first_scan_id` and `fix_pr`.
- Cloud push for `security.finding` carries `severity`, `repo` and, for one finding, `findingId`; `security.scan` carries `repo`; `security.digest` is pushed too.
- Docker image: Gitleaks 8.30.1 and Opengrep 2.1.0, pinned by version and SHA-256; a hash mismatch fails the build. `MONITORBOT_GITLEAKS` and `MONITORBOT_OPENGREP` are set in the image.
- Console: the repository sheet adds the GitHub App choice, pull request checks with the fail level and AI review, and fix pull requests; recent scans list pull request checks; a finding can open a fix pull request.
- Not in this release: hosted runner.

## Unreleased safety fixes — 2026-12-15

- A full subscriber queue (10,000 messages) no longer blocks publishing. Before, a queue full of failed messages made `POST /v1/records` and the automatic incident records return 503 `Subscriber delivery queue is full.` until someone edited `api-state.json`. Now MonitorBot drops the oldest failed messages first, then the oldest queued ones, and logs one warning a minute. The record is published and the notices that fit are queued.
- A subscriber message that fails its 5 attempts keeps `status: "failed"` and gets a `failedAt` time. It is removed 7 days later. Failed messages stored before this change count from their last attempt.
- A full idempotency journal (10,000 entries) no longer blocks publishing. Before, `POST /v1/records`, the other record writes and signed webhook runs returned 503 `Idempotency capacity reached; retry after older entries expire.` until entries expired after 24 hours. Now MonitorBot drops the oldest entries first (unfinished webhook runs last) and logs one warning a minute. A retry that reuses a dropped key counts as a new request.
- A signup confirmation can drop failed messages but never queued notices. If only queued messages are left, the signup returns 503 and nothing is stored.

## Unreleased safety fixes — 2026-12-14

- Only `TESTMODE=false` (or `testMode: false` in the JSON file) turns live mode on. `0`, `no`, `off` and typos now keep dry run and log a warning. **If you went live with one of those values, set `TESTMODE=false`.**
- `monitorbot doctor` reports the `dryRun` value the server would use, including the JSON file.
- A full outbound queue drops the oldest event of the longest backlog. It no longer stops check recording and paging or returns 503 on publishing.
- On-call pages opened in dry run are closed on the first live start, so they no longer block the real page.
- A JSON `sslMonitor` block without `expirationThresholdDays` uses 14 days instead of failing every SSL check.
- An SSL monitor now uses its own `expirationThresholdDays` (the "Warn before expiry" field in the console). Before, only the global value counted. A value that is not a number of 0 or more falls back to the global value, then to 14.

## Unreleased agent skills — 2026-12-12

- MonitorBot holds agent skills for its environment: one folder for each skill with a `SKILL.md` at its root. `GET /v1/skills` and `GET /v1/skills/{slug}` serve them to every signed-in principal, including the viewer and agent roles. `PUT` and `DELETE /v1/skills/{slug}` need the owner role or the `control` scope.
- `MONITORBOT_SKILLS` (default on; `off`, `false` or `0` is the opt-out), `MONITORBOT_SKILLS_DIR` (default `skills` inside the state directory) and `MONITORBOT_ENVIRONMENT` (optional label).
- Limits: 1 to 40 UTF-8 text files, 256 KB for each file, 1 MB for each skill, at most 4 path levels. Symlinks are refused. Hidden files are refused on write and ignored on read. Nothing outside the skills folder is served.
- `/v1/auth/capabilities` and the `/v1/status` capabilities report `skills`.

## Unreleased Slack alerts — 2026-12-07

- `MONITORBOT_SLACK_WEBHOOK_URL` posts check failures, recoveries and incident opened, updated, reopened and resolved events to a Slack channel. Messages use Block Kit with a plain-text fallback and show the service, state, time, severity and an incident or status-page link.
- Slack targets keep message order, retry server errors and timeouts up to 8 times, honor `Retry-After`, and drop 4xx answers with a log line. An invalid URL or a full outbox turns Slack off or skips the message; checks never fail because of Slack. Logs never include the webhook URL.
- `monitorbot slack-test` sends a test message. `monitorbot doctor` reports `slackWebhook` when the URL is set.
- Outbox items for removed targets no longer take batch slots from other targets.

## Unreleased dashboard icon and disclosure polish — 2026-11-01

- Applied self-hosted Phosphor Regular icons to navigation and actions, with explicit monitor-detail chevrons and trailing native-disclosure chevrons throughout the console.
- Unified action pills and 44px targets, improved narrow table/phone row alignment, and kept exact observation timestamps available alongside readable relative ages. Ages continue advancing while the console stays open.
- Retained native disclosure keyboard behavior, reduced motion, light/dark contrast, existing scopes and the private API boundary. The Astro brand page now documents icon sizes, labels and disclosure behavior.

## Unreleased workflow correctness — 2026-10-31

- Public uptime honors each remote observation's maximum gap instead of filling missing intervals with healthy values.
- Reject worker/local execution switches while a monitoring incident cycle is open; completed remote cycles are cleared when the switch is accepted.
- Reject results for superseded probe definitions, issue fresh assignments and hold monitor edits/archives while prepared publications finish. Added handoff, restart, gap and replay regressions.

## Unreleased dashboard follow-up — 2026-10-31

- Applied the exact cState identity, ember actions, adaptive light/dark colors and compact desktop sidebar to the web console; phone navigation retains its native View selector.
- Separated connection entry from the authenticated workspace. Disconnected users no longer see unusable monitor/navigation/export controls. Added explicit connecting/error/retry states, field focus and token disconnect; existing local sign-in, capabilities and scopes remain.

- Collapse completed connection setup, retain one refresh action per view and show Last check on mobile.
- Preserve requested cover status for read-only viewers. Native cState apps remain clients of the MonitorBot CLI/service.

## Unreleased operator design repairs — 2026-10-30

- Active incidents lead the searchable/filterable record stream. Errors appear beside their fields with visible recovery and preserved input.
- Mobile views retain full monitor states/actions, subscriber/metric fields and shift schedule identity; navigation has a native view selector and URL state. Loaded-state age and refresh are explicit.
- Added typed observation/upstream forms, schedule/routing window/override/date controls and monitor/component selectors; advanced JSON imports remain available. Private API and publication contracts are unchanged.


## 1.1.0-dev.0 — local v7 completion, 2026-10-30

- Confirmed customer subscriptions, component/record preferences, suppression/import/export, durable delivery, VAPID browser push and SMS request transports; separate on-call delivery.
- Public metric exports and four collector contracts; private monitor editing/archives/diagnostics; timezone-aware schedules, repeat escalation, response tasks and maintenance.
- Ten additional raw/template alert lifecycles, signed Slack commands, trusted MIME intake, X transport, migration/export and public upstream snapshots. Provider accounts remain unconnected.
- Optional local team sign-in, roles/audit, trusted identity proxy and full-site proxy recipes. Dedicated remote workers reuse probes and central publication; missing observations remain Unknown.
- Native-client API flows and installable dashboard shell; explicit agent publication examples.
- Reviewed npm file lists, complete container COPY graph, local source/checksum preparation and clean-package checks. Docker runtime, signed native UI/push, real providers and public installs remain separate validation.

These source changes are newer than the published v7-r1 companions. No package or release is published by local preparation.
