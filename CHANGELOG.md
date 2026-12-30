# Changelog

## Unreleased

- New in the engine: access for a browser. The role `browser` can only read the status, monitors, response times, alerts and quiet times, and always has an end time (`POST /v1/peers` with `expires`, 30 days at most). `GET /v1/status` says `browsers: true`.
- New in the engine: `engine/web`, the connection for a page in the browser, as WebAssembly.
- New in the engine: a channel of the kind `cstate` has the field `push`. It is `false` when cState Cloud keeps the alert but cannot send a notification.
- Fixed in the engine: a Mac says that macOS blocks the screen or control also while cState Remote does not run. Before, the iPhone sent you to a setting that did not show.
- New in the engine: `POST /v1/remote/show` opens the missing step of remote control on the Mac. See [docs/live.md](docs/live.md).
- New in the engine: `cstate-monitor attach` goes on with a terminal of the phone in this window. On a Mac, the phone can open that window itself. See [docs/live.md](docs/live.md).
- Fixed in the engine: finished requests to a Mac no longer count against the limit of 32. Before, a volume slider could fill it.
- Fixed in the engine: `cstate-monitor ensure` replaces an engine that started before an update of the program, also when the version is the same. It does not touch an engine that another copy of the program started.
- The list of terminals asks all of them at once. One that hangs no longer delays the others.
- The history of a monitor in the engine always keeps the check that ends an outage, so the length of an outage is right in a long period.
- New: server alerts for services. You get an alert when Supervisor, cron, nginx, PHP-FPM, a database or another known service should run and does not. The same goes for a program that Supervisor cannot start.
- New findings without an alert: Supervisor runs but nothing uses it, a systemd service failed, OPcache is off, PHP shows errors to visitors, Xdebug is on, and a small server has no swap space.
- `Server` has the new field `stopped`: the names of what should run and does not. A signal from a server can have the topic `health`, and a rule can use it.
- Snooze a finding for hours, for days, until a date and time, or **until it is fixed**. Send `"snoozed_until": null` for the last one. After that, the next time is news again. **Dismiss** still keeps a finding quiet for good.
- A snooze with an end now holds until its end, also when the problem goes away and comes back.
- When a snooze ends and the problem is still there, you get an alert again. Before, the finding opened without one.
- A server that sends its own report needs the new script once. Until then, a finding says that its script is old.

## 1.2.0 — 2026-12-28

- New kind of monitor: `mcp`, for an MCP server that AI apps use. It must answer and give its list of tools. When a tool is new, gone or has another text, you get an alert, because a changed text can give an AI app new instructions. The old and the new protocol work. Without a sign-in, a server that asks for one counts as up.
- New in the engine: `cstate-monitor mcp` gives AI apps on this computer 26 tools, and `cstate-monitor connect claude-code` adds it to an AI app. Neither needs Node. See [engine/README.md](engine/README.md#access-for-agents).
- New in the engine: access for agents. An AI app gets its own token (`cse_…`) with rights. A change without the right waits, and you approve it in the app or with a tap. The history says who did something and through which app. See [engine/README.md](engine/README.md#access-for-agents).
- New in the engine: your own iPhone can control the computer that it runs on. A terminal that goes on when the phone is away, the sites on localhost, and on a Mac the screen, control and actions. Everything is off until you allow it for a device: `cstate-monitor remote allow <device>`. See [docs/live.md](docs/live.md).
- New: a device remembers the Tailscale address of another device, and an invitation carries it. So the two connect directly from everywhere, also without a relay.
- New: a relay of cState for devices that cannot connect directly. See [docs/relay.md](docs/relay.md).
- New: a server finding says when a version has a backdoor. It is critical, also when there is no fix yet.
- New: a bug that attackers use, without a fix, is a critical finding. Other serious bugs without a fix are one quiet finding.
- New: Debian testing, Debian unstable and Kali get the package check. For other systems, a finding says that cState cannot check the packages.
- New: security news about packages on your servers counts, and so do headlines about a backdoor.
- New: programs and scripts in a temporary folder show also when they have no right to run.
- Fixed: an open finding that becomes critical alerts again. Before, only a bug that attackers use did.
- Fixed: one bug with two advisories counts once.
- Fixed: a long list of advisories is read in parts. Before, some bugs of a large package were missed.
- Fixed: a changed advisory is read at once. Before, that could take 14 days.

## 1.1.0 — 2026-12-26

The first release with programs for Mac and Linux. MonitorBot on Node and in Rust have the same functions and state files.

- MonitorBot on Node now also has everything for status pages, vendors, quiet times and **Let an agent look** from "Alerts you can trust".
- Fixed in Rust: with remote workers, a monitor with `publish: ask` now asks you. Before, no question came and no post appeared.
- Fixed: the check after a fix waits for a scheduled run that is busy. Before, it was tried again only after 20 seconds or a minute.

### Alerts you can trust — 2026-12-25

- New: vendors (`/v1/vendors`). 27 large services have a ready source. Your own check runs next to their status page: "We saw it at 14:02. They posted at 14:41." It writes the post for you and exports the outages of a month as CSV.
- New for status pages: a check can ask before it writes a post (`publish`: `auto`, `ask` or `never`). The question is an approval, so it reaches your phone. A post that nobody confirmed says so, and "no" makes it a false alarm that does not count. Monitors that you add now ask first. Checks that were there keep `auto`.
- An incident ends only after the checks pass for two minutes (`clearAfter`). With several workers, two places must see a problem before it becomes an incident.
- Posts can say what works, what does not, what people can do, when the next news comes, when the problem began, and a severity for each component. When the next news is late, Monitor asks you for it.
- New: quiet times for work (`/v1/quiet`), in the engine and in MonitorBot. Planned maintenance is quiet too.
- Added the care list to the engine: certificates against their own lifetime, domains, bills that grew, disks, untested backups and your own dates (`/v1/care`, `/v1/numbers`).
- New: **Let an agent look** (`POST /v1/security/responses` with a monitor). An agent finds the cause of a failed check and writes a fix. A person approves it, and the same check decides.
- New in the engine: monitors that depend on another one, one alert when most monitors fail, rings only when a fault lasts, a weekly quiet test of each channel, and rules for the result of a job. See [engine/README.md](engine/README.md#alerts).
- Changed: an alert of a monitor is a normal message first. It gets loud after 2 minutes. `ringAfter: 0` brings the old way back.

### MonitorBot in Rust — 2026-12-24

- New: `cstate-monitor bot`, the whole MonitorBot in Rust, without Node. It has the same commands, settings, API and state files, so one version can take over from the other. See [engine/README.md](engine/README.md#monitorbot-in-rust). MonitorBot on Node stays.
- The cState app for the Mac runs the Rust version for Security and for status pages from a git repository. It needs no Node.js any more.
- Fixed: **Undo** on a response that still runs also stops its waiting steps. Before, a waiting step could run after the undo.
- Fixed: a private key with Windows line ends is hidden in AI prompts and in excerpts, as other keys are.
- Fixed: an error text of git hides the token of a secret in the form `login:token`.
- Fixed: a person on call with `null` for the reminders or the long-running times no longer stops the on-call messages of everybody.
- Fixed: an undo that fails now ends as **Needs you** with the reason. Before, the response said "Undone" while the step was still in place.
- Fixed: a runner that you remove while it waits gets no more jobs.
- Fixed: a scanned host can no longer hold up a scan of a domain with an upgrade answer or with a page of broken `<title` tags. A bad source map address no longer ends the check of a host.
- Fixed: a refused change of a host changes nothing. A fix request for a finding of a server or a host answers 409 in place of 500.
- Fixed: a certificate check works for an IP address, and a timeout with a fraction works.
- Fixed: a Statuspage source with a wrong component no longer takes the first one. News feeds with several links per entry are read.

### Security and git pages on a Mac — 2026-12-24

- The cState app for the Mac runs this server itself, for Security and for status pages from a git repository. You install and configure nothing.
- `MONITORBOT_SITE_ADOPT=true` reads the systems and the posts of a cState site that exists already. An edit changes the file of the post and keeps its date and its other settings. `MONITORBOT_SITE_PULL=true` also gets new commits.
- `MONITORBOT_ENGINE_FILE` sends Security alerts to the cState Monitor engine on the same computer, so they use its notifications and channels.
- A repository can be a folder on this computer. A scan reads the last commit of the branch and changes nothing in the folder.
- Fewer false alarms: SQL that is built from a variable is no longer a finding. SQL that is built from request input is. A secret in test code is low.
- A scan of a large repository no longer blocks the server, and leaves out files after 1 GB.

### New license — 2026-12-24

- cState Monitor, with the engine, now has the MPL-2.0 license in place of MIT and ISC. If you pass on a changed version, you share the files that you changed. A copy that you got under MIT keeps it.

### CState Monitor engine — 2026-12-24

- New: `engine/`, a program in Rust that runs monitors on a Mac or a Linux server without Node. The Mac app brings it. It keeps everything in one SQLite file. See [engine/README.md](engine/README.md).
- It checks websites, ports, ping, DNS, certificates, UDP and jobs that report in, opens incidents and sends alerts to the same channels.
- Devices reach it directly with [iroh](https://iroh.computer), so a server needs no domain, no certificate and no open port. A one-time code or your account gives a device access.
- A monitor can have backups. Another Mac or server goes on with the checks when the first one does not answer, and hands the results back.
- An update keeps the options of the service, such as `--public-only`. `service install --reset` removes them.
- A copy of a monitor starts paused, as in MonitorBot. `add --type ssl` obeys `--every`. An answer to a request says `canApprove: false`.

### On-call removal and Console inbox — 2026-12-24

- `DELETE /v1/oncall/members/{id}` removes a person from every schedule and escalation. It answers 409 when a schedule would have nobody on call.
- `DELETE /v1/oncall/schedules/{id}` removes a schedule with its routes and cover requests. It answers 409 while an open page uses it.
- `POST /v1/oncall/covers/{id}/decline` and `/withdraw`: the asked person says no, or the person who asked takes it back. A closed cover can no longer be accepted.
- `GET /v1/status` reports `capabilities.oncallRemove` and `capabilities.coverDecline`, so the apps show these actions only on a server that has them.
- `GET /v1/devices/alerts` lists the last report of each device and check. Reports keep their title and detail from now on.
- The Console has an Inbox with approvals, alerts and device alerts. Approve or deny with an optional reason, and acknowledge or resolve alerts.
- The Console can add, test, change, turn off and delete notification channels, and read, upload and delete agent skills. On-call gets a list of people, with Delete, and Delete schedule, Decline and Withdraw.

### Monitors for editors — 2026-12-23

- New scope `monitors`: add, change, run, pause and archive checks. The `editor` role has it now. A `control` token includes it. Exports with secrets, on-call and channels still need `control`.
- cState Cloud can name the person behind a request with a signed header, `X-CState-Person`. MonitorBot then shows that name in timelines and pages. The person never gets more rights than the token.

### Alerts API — 2026-12-23

- `POST /v1/alerts` sends an alert from a script, a server or an agent to your cState inbox. An `agent` token is enough. See [docs/alerts-v7.md](docs/alerts-v7.md).
- Five levels: `quiet`, `normal`, `time-sensitive`, `critical` and `alarm`. The last three can repeat until somebody acknowledges the alert.
- A `key` keeps one problem in one alert. `POST /v1/alerts/resolve` with that key ends it.
- Chat channels and signed webhooks get the new group `alerts`. An alert for named people and a quiet alert stay out of chat.
- With `MONITORBOT_ALERT_EVENTS=all`, chat channels get these alerts too. Add `-alerts` to leave them out.
- Update cState Cloud before MonitorBot. An older Cloud refuses the new events.

### Notification channels in the apps — 2026-12-23

- You can add Slack, Discord, Teams, Google Chat, Telegram, Mattermost, ntfy and signed webhooks in the iPhone and Mac apps. The API is `/v1/connectors`. See [Chat alerts](README.md#chat-alerts).
- MonitorBot sends a test message before it saves an address. Addresses and tokens are encrypted and never returned. It refuses private addresses, unless `MONITORBOT_CONNECTORS_PRIVATE=true`.
- With cState Cloud connected, incidents and checks that fail or recover also become notifications on your devices. Update cState Cloud before MonitorBot.
- **Back up** the new file `connectors.key` in the state directory, together with `api-state.json`.

### Safety review — 2026-12-23

**Changed behavior. Read these before you update:**

- A check or push topic that a `control` token saves can name only environment variables that start with `CHECK_` or are in `MONITORBOT_CHECK_ENV`. Before, such a token could send any variable, also the admin token, to any address. Checks that exist now keep working.
- `X-Forwarded-For` counts only from a trusted proxy. If your proxy runs on another machine or container, set `MONITORBOT_TRUSTED_PROXIES`. `docker-compose.yml` sets `private`.
- New security setting `approvals`: `smart` (default), `responder` or `admin`. In `smart`, an admin approves what nobody can take back, and a responder approves the rest. A token with only `write` or `control` cannot approve a security step. An approval counts only for the steps in that ask. Asks carry `requires` and `canApprove`.
- A pull request check that did not read a part of the change fails with the title "Not checked completely". Before, it passed. An outage of a tool stays `neutral`.
- Check results moved from `api-state.json` to one file for each monitor in `samples/`. MonitorBot moves them at the first save. Back up both.
- A certificate that ends soon stays a `notice`. Before, it became `down` after some checks. Update the server before the remote workers.
- After a heartbeat `fail`, only a `success` ends the incident. Before, the next `start` ended it.
- A repository that moves to another host needs a new token. The stored one is never sent there.
- A repository above 5000 MB is refused. `MONITORBOT_SECURITY_MAX_CHECKOUT_MB` changes the limit.
- The `.gitleaks.toml`, `.gitleaksignore` and `gitleaks:allow` comments of a repository no longer hide secrets. Use `MONITORBOT_GITLEAKS_CONFIG` for your own rules.

**Fixed:**

- Anonymous requests cannot use up the rate limit of heartbeats, runners and signed-in people.
- A hard stop during a write no longer blocks the next start or the publishing of incidents. Saving stays fast with many monitors.
- An unfinished publication is repeated by MonitorBot itself and no longer blocks all later ones. An alert pages on-call also when the status site cannot be reached. A Git push that was rejected fetches, rebases and tries once more.
- On-call email, push and calls go out independently, and pages go first. One slow provider does not hold a page.
- `autonomy: off` stops work that started by itself, and closes its asks. A removed repository gets no more commits. A stopped plan starts no jobs, but still takes heartbeats and results.
- A Cloudflare shield comes down also when the answer of Cloudflare got lost or MonitorBot restarted. Webhook and cloud agent steps no longer stay `running` for good after a restart.
- A finding becomes `fixed` only when its file was read again or is gone. A failed scan runs again after 15 minutes, then later each time, and sends one alert.
- Secrets are masked before code goes to an AI provider, also private keys, `.env` values and imported SARIF. A fix pull request cannot add a file that the review did not show.
- Large or hostile lockfiles and `.env` files no longer stop the server.
- A redirect to another host does not receive the credentials of a check. `timeout` limits the whole answer. A UDP name that does not resolve no longer stops the process. Heartbeat schedules follow their own timezone.
- Checks run at the same time (`PARALLEL_CHECKS`, default 10), so one slow site does not delay the others.
- When the status site cannot be reached, the result is saved and on-call is paged. A check with a long interval tries again after 5 minutes.
- Monitors with an interval of an hour or more show their availability.
- Remote workers publish only when an outage starts, gets worse or ends, and never publish internal addresses. A monitor that is removed or paused no longer blocks its worker.
- Versions such as `1.0rc1` and `1.0.post1` sort correctly. A suggested fix is never a commit or a lower version. Python package names match in every spelling.
- A batch scan ends when its provider is gone, or after 26 hours. An advisory check no longer closes findings of a newer scan.
- An address that nobody confirms gets at most 3 mails a day, and is removed after 2 days. A list full of such addresses no longer stops new people.
- The Git token no longer appears in logs and errors. An FTP server that does not answer stops after 60 seconds.
- An incident notice to thousands of subscribers no longer stops the server. Before, 2,000 subscribers stopped it for 9 seconds, and the time grew with the square.
- A healthy check writes only its own result, so many subscribers do not slow the checks. The server and host lists in Security read each finding once.
- Mail to subscribers goes out at 10 a second (`MONITORBOT_SUBSCRIBER_BATCH`). Before, it was 5.
- JSON checks from Uptime Kuma compare as text, as Uptime Kuma does, and keep their comparison.

### AI threats — 2026-12-23

- New **Threats** tab in Security. It lists 26 threats, most of them easier for attackers with AI. It says which are open here, and shows at most three things to do first. Each threat has steps with the time they take, what they stop and how to check them. Routes: [docs/security-v7.md](docs/security-v7.md#threats).
- **Who can reach it** sorts websites, open ports and devices into Everyone, Only you and Off. cState tries the ports of each server from outside, because Docker opens ports past ufw. What it cannot prove stands apart.
- **Let only us in** closes a site for everyone except your addresses, through Cloudflare, until you end it. cState tests the gate from outside after it goes up.
- **Close for a break** does this for several sites. On the day you are back, cState asks before it opens anything.
- **Decoys**: a note with an address that nobody needs. Opening the address makes a critical finding and one alert.
- New checks: post-quantum key exchange for websites and SSH, MCP servers without a sign-in, AI servers on open ports, admin keys of Supabase in a web page, commands and keys in the settings of AI coding tools.
- `ip_gate` takes `minutes: null` (a person ends it). Rules cannot use it. A finding carries `threat`, and `GET /v1/security/findings` takes `threat`.
- `collector.sh` also reports the key exchanges of SSH. Copy it to your servers again to get this check there.

### Chat alerts — 2026-12-23

- Chat alerts now go to Discord, Telegram, Microsoft Teams, Google Chat, Mattermost and ntfy as well as Slack, with the same content, order and retry rules. Each has a short setting, for example `MONITORBOT_DISCORD_WEBHOOK_URL`. See [Chat alerts](README.md#chat-alerts).
- New event groups: `checks`, `incidents`, `pages`, `devices`, `asks`, `security` and `all`. `MONITORBOT_ALERT_EVENTS` chooses them for the short settings; `events` of a target takes them too. Without a choice, a channel gets all of them, with findings of high and critical severity. `-asks` leaves a group out, and `MONITORBOT_ALERT_SEVERITY` changes the severity.
- On-call pages (with escalation and acknowledgement), agent asks and their answers, automatic security responses and news about software you use now reach chat channels and webhooks. Messages never hold the detail of an ask, a page or a finding.
- New `POST /v1/devices/alerts` for device problems such as a low battery. A watched server posts when it stops sending reports and when it starts again.
- `monitorbot alerts-test` sends a test message to every channel. `monitorbot doctor` reports `alerts` instead of `slackWebhook`. `slack-test` still works.
- **Changed:** Discord, Teams and Google Chat targets without `events` no longer get `monitor.run.completed`. An invalid one is turned off with a log line; before, it stopped the server at startup. After 8 failed attempts the message is dropped; before, it stayed in the queue.
- **Changed:** on-call pages from security scans name `cState Security` as their agent.

### Security scanning — 2026-12-15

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

### Safety fixes — 2026-12-15

- A full subscriber queue (10,000 messages) no longer blocks publishing. Before, a queue full of failed messages made `POST /v1/records` and the automatic incident records return 503 `Subscriber delivery queue is full.` until someone edited `api-state.json`. Now MonitorBot drops the oldest failed messages first, then the oldest queued ones, and logs one warning a minute. The record is published and the notices that fit are queued.
- A subscriber message that fails its 5 attempts keeps `status: "failed"` and gets a `failedAt` time. It is removed 7 days later. Failed messages stored before this change count from their last attempt.
- A full idempotency journal (10,000 entries) no longer blocks publishing. Before, `POST /v1/records`, the other record writes and signed webhook runs returned 503 `Idempotency capacity reached; retry after older entries expire.` until entries expired after 24 hours. Now MonitorBot drops the oldest entries first (unfinished webhook runs last) and logs one warning a minute. A retry that reuses a dropped key counts as a new request.
- A signup confirmation can drop failed messages but never queued notices. If only queued messages are left, the signup returns 503 and nothing is stored.

### Safety fixes — 2026-12-14

- Only `TESTMODE=false` (or `testMode: false` in the JSON file) turns live mode on. `0`, `no`, `off` and typos now keep dry run and log a warning. **If you went live with one of those values, set `TESTMODE=false`.**
- `monitorbot doctor` reports the `dryRun` value the server would use, including the JSON file.
- A full outbound queue drops the oldest event of the longest backlog. It no longer stops check recording and paging or returns 503 on publishing.
- On-call pages opened in dry run are closed on the first live start, so they no longer block the real page.
- A JSON `sslMonitor` block without `expirationThresholdDays` uses 14 days instead of failing every SSL check.
- An SSL monitor now uses its own `expirationThresholdDays` (the "Warn before expiry" field in the console). Before, only the global value counted. A value that is not a number of 0 or more falls back to the global value, then to 14.

### Agent skills — 2026-12-12

- MonitorBot holds agent skills for its environment: one folder for each skill with a `SKILL.md` at its root. `GET /v1/skills` and `GET /v1/skills/{slug}` serve them to every signed-in principal, including the viewer and agent roles. `PUT` and `DELETE /v1/skills/{slug}` need the owner role or the `control` scope.
- `MONITORBOT_SKILLS` (default on; `off`, `false` or `0` is the opt-out), `MONITORBOT_SKILLS_DIR` (default `skills` inside the state directory) and `MONITORBOT_ENVIRONMENT` (optional label).
- Limits: 1 to 40 UTF-8 text files, 256 KB for each file, 1 MB for each skill, at most 4 path levels. Symlinks are refused. Hidden files are refused on write and ignored on read. Nothing outside the skills folder is served.
- `/v1/auth/capabilities` and the `/v1/status` capabilities report `skills`.

### Slack alerts — 2026-12-07

- `MONITORBOT_SLACK_WEBHOOK_URL` posts check failures, recoveries and incident opened, updated, reopened and resolved events to a Slack channel. Messages use Block Kit with a plain-text fallback and show the service, state, time, severity and an incident or status-page link.
- Slack targets keep message order, retry server errors and timeouts up to 8 times, honor `Retry-After`, and drop 4xx answers with a log line. An invalid URL or a full outbox turns Slack off or skips the message; checks never fail because of Slack. Logs never include the webhook URL.
- `monitorbot slack-test` sends a test message. `monitorbot doctor` reports `slackWebhook` when the URL is set.
- Outbox items for removed targets no longer take batch slots from other targets.

### Dashboard icon and disclosure polish — 2026-11-01

- Applied self-hosted Phosphor Regular icons to navigation and actions, with explicit monitor-detail chevrons and trailing native-disclosure chevrons throughout the console.
- Unified action pills and 44px targets, improved narrow table/phone row alignment, and kept exact observation timestamps available alongside readable relative ages. Ages continue advancing while the console stays open.
- Retained native disclosure keyboard behavior, reduced motion, light/dark contrast, existing scopes and the private API boundary. The Astro brand page now documents icon sizes, labels and disclosure behavior.

### Workflow correctness — 2026-10-31

- Public uptime honors each remote observation's maximum gap instead of filling missing intervals with healthy values.
- Reject worker/local execution switches while a monitoring incident cycle is open; completed remote cycles are cleared when the switch is accepted.
- Reject results for superseded probe definitions, issue fresh assignments and hold monitor edits/archives while prepared publications finish. Added handoff, restart, gap and replay regressions.

### Dashboard follow-up — 2026-10-31

- Applied the exact cState identity, ember actions, adaptive light/dark colors and compact desktop sidebar to the web console; phone navigation retains its native View selector.
- Separated connection entry from the authenticated workspace. Disconnected users no longer see unusable monitor/navigation/export controls. Added explicit connecting/error/retry states, field focus and token disconnect; existing local sign-in, capabilities and scopes remain.

- Collapse completed connection setup, retain one refresh action per view and show Last check on mobile.
- Preserve requested cover status for read-only viewers. Native cState apps remain clients of the MonitorBot CLI/service.

### Operator design repairs — 2026-10-30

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
