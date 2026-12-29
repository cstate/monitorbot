# cState Security in MonitorBot (v7)

Plan: `cstate-pages/plans/023-cstate-security.md`. This file is the API and behavior contract of the module. The web console, the apps and the CLI build against it.

MonitorBot watches code repositories. It reports advisories in the packages a team ships, outdated packages, secrets, known bad patterns and, with the owner's own AI key, confirmed vulnerabilities. Nothing leaves the server except OSV, EPSS and KEV lookups (package names and versions only) and calls to the AI provider the owner chose.

## Setup

```
MONITORBOT_SECURITY_ENABLED=true        # default false
MONITORBOT_SECURITY_KEY=<32+ chars>     # optional; encrypts tokens and AI keys. Without it MonitorBot makes security.key (0600) in the state directory
MONITORBOT_GITLEAKS=/usr/local/bin/gitleaks   # optional binary
MONITORBOT_GITLEAKS_CONFIG=/etc/gitleaks.toml   # optional; your own rules. Default: security/gitleaks.toml, the rules of Gitleaks
MONITORBOT_SECURITY_MAX_CHECKOUT_MB=5000   # optional; a larger repository is refused
MONITORBOT_OPENGREP=/usr/local/bin/opengrep   # optional binary
MONITORBOT_GITHUB_API_URL=https://api.github.com   # optional; only for GitHub Enterprise or a test double
```

The Docker image carries Gitleaks 8.30.1 and Opengrep 2.1.0, pinned by SHA-256, and sets the two paths. The GitHub App needs `MONITORBOT_CLOUD_WEBHOOK_URL` and `MONITORBOT_CLOUD_WEBHOOK_SECRET` (32+ characters) too, see "GitHub App".

Data lives in `<state>/security/`: `security.json` (repositories, providers, settings, advisory cache, usage), `repos/<id>/{findings,components,scans}.json` and `checkouts/<id>/`. The store is plain JSON with atomic writes (plan 023, open decision 5: no SQLite for the first release).

## Permission

New scope `security`. The `owner` role has it. A signed-in user of another role gets it when an admin sets `"security": true` on the user (`POST /v1/team`). A token lists `"security"` in `scopes`. Reads need `security`. Changes to repositories, providers, settings and scans need `admin` as well. A principal without `security` gets `403` and sees no finding.

A CI token has the scopes `security` and `ci` and no `admin`. It reads everything the `security` scope reads. It imports SARIF (`POST /repos/{id}/sarif`). It starts scans only of kind `advisory` or `incremental` with `"ai": false`, and it cannot be a batch scan. It cannot stop a scan, change a finding, a repository, a provider or a setting, or ask for a fix. Every other request from it gets `403`.

All routes are under `/v1/security`. Responses are JSON. Times are ISO 8601 UTC. Money is US cents as a number with up to two decimals (a small scan can cost 0.35 cents).

## Vocabulary

| Field | Values |
| --- | --- |
| severity | `critical`, `high`, `medium`, `low`, `info` |
| kind | `advisory`, `secret`, `pattern`, `ai`, `import` |
| state | `open`, `fixed`, `dismissed`, `snoozed` |
| verdict | `confirmed`, `plausible` (kept in "Unconfirmed", never pushed). Refuted findings are dropped and counted |
| scan.kind | `full`, `incremental`, `advisory`, `pr` (a pull request check) |
| scan.state | `queued`, `fetching`, `inventory`, `dependencies`, `secrets`, `patterns`, `reachability`, `mapping`, `hunting`, `verifying`, `waiting`, `done`, `partial`, `failed` |
| scan.end_reason | `null`, `budget`, `limit_size`, `limit_files`, `limit_time`, `stopped`, `no_ai`, `batch_failed`, `error` |
| auth_kind | `token`, `ssh`, `local`, `app` (GitHub App) |
| repo.host | `git` (default), `github` |
| pr_check.fail_on | `high` (default), `critical`, `none` |
| provider.kind | `anthropic`, `openai`, `gemini`, `deepseek`, `openrouter` |

## Routes

### `GET /v1/security`

```json
{
  "enabled": true,
  "repos": 2,
  "counts": {
    "open": {"critical": 1, "high": 3, "medium": 7, "low": 2, "info": 0},
    "unconfirmed": 4,
    "dismissed": 5, "snoozed": 1, "fixed": 12
  },
  "running": [ScanSummary],
  "spend": {"month": "2026-12", "cents": 143, "cap_cents": 10000},
  "ai": {"configured": true, "providers": 1},
  "github": {"configured": true, "installations": 1},
  "tools": {"git": true, "gitleaks": false, "opengrep": false},
  "last_watch_at": "2026-12-15T10:30:00.000Z"
}
```

### Repositories

`GET /repos` → `{"repos": [Repo]}`. `POST /repos` (admin) → `201 {"repo": Repo}`. `PATCH /repos/{id}` (admin). `DELETE /repos/{id}` (admin) removes the repository and its findings; `DELETE /repos/{id}?checkout=only` removes only the checkout.

When a `PATCH` moves a repository to another host or protocol, it must also carry `secret` (a new token or key, or an empty string). MonitorBot never sends the stored one to a new host.

Create body:

```json
{
  "name": "api",
  "url": "https://github.com/acme/api.git",
  "auth_kind": "token",
  "secret": "github_pat_…",
  "default_branch": "main",
  "schedule": "weekly",
  "ai_enabled": false,
  "budget_month_cents": 2000,
  "notes": "",
  "confirm_rights": true
}
```

`confirm_rights: true` is required: the user states the right to scan this code. `url` is an HTTPS or SSH git URL, or an absolute local path with `auth_kind: "local"`. `secret` is a token (`token`) or a private deploy key (`ssh`). It is write-only.

A repository added through the GitHub App sends no `url`, `auth_kind` or `secret`:

```json
{
  "host": "github",
  "github": {"installation_id": 123456, "full_name": "acme/api"},
  "default_branch": "main",
  "schedule": "weekly",
  "pr_check": {"enabled": true, "fail_on": "high", "ai": false},
  "fix_prs": false,
  "confirm_rights": true
}
```

MonitorBot sets `auth_kind: "app"` and `url: "https://github.com/acme/api.git"`, and takes `name` and `default_branch` from the repository when you leave them out. It asks cState Cloud for a short-lived token before it stores anything. A repository added this way keeps its address and access: `PATCH` refuses `url`, `auth_kind`, `secret`, `host` and `github`. Remove it and add it again to link another repository. Adding a repository that is linked already answers `409`.

`pr_check` and `fix_prs` need `host: "github"`. A field left out of `pr_check` keeps its value. `pr_check.ai` needs `ai_enabled`; turning AI scanning off turns it off too.

A new repository counts against the plan limit `security_repos` (see "Plan limits"). Over the limit the answer is `409` with `"code": "limit_security_repos"`.

```json
Repo = {
  "id": "api", "name": "api", "url": "https://github.com/acme/api.git", "auth_kind": "token",
  "host": "git", "github": null,
  "pr_check": {"enabled": false, "fail_on": "high", "ai": false}, "fix_prs": false,
  "secret_hint": "…f3a9",
  "default_branch": "main", "schedule": "daily|weekly|manual", "ai_enabled": false,
  "budget_month_cents": 2000, "notes": "", "map": null,
  "last_commit": "9f1c2ab", "last_scan_id": "scan-…", "last_scan": ScanSummary | null,
  "counts": {"critical": 0, "high": 1, "medium": 2, "low": 0, "info": 0},
  "components": 214, "spend_month_cents": 31,
  "checkout": {"present": true, "bytes": 1843200},
  "created_at": "…"
}
```

`POST /repos/{id}/scans` `{"kind": "full", "batch": false, "ai": false}` (admin) → `202 {"scan": ScanSummary}`. `kind` defaults to `full`; `advisory` only re-matches stored components. One scan per repository at a time. A request during a scan queues one follow-up and returns the queued scan.

`"ai": false` runs the scan without the AI steps (mapping, hunting, verifying and the AI part of reachability), on a repository that has AI on. Advisories, secrets, patterns and the text search of reachability still run. The scan carries `"ai": false`; its AI steps show `skipped`. The AI findings stay as they were. The scan does not mark files as seen by the AI, so the next scan with AI still reviews them. Left out, the repository setting decides. `"ai": true` is the same as leaving it out and does not turn AI on. A batch scan cannot use `"ai": false`. A CI token may send `kind` `advisory` or `incremental` with `"ai": false` only.

`GET /repos/{id}/estimate` → `{"units": 60, "tokens_low": 410000, "tokens_high": 900000, "cents_low": 40, "cents_high": 190, "cap_cents": 200, "within_cap": true, "ai": true}`. Without an AI provider `ai` is false and the cents are 0.

### Scans

```json
ScanSummary = {
  "id": "scan-…", "repo_id": "api", "repo_name": "api", "commit": "9f1c2ab", "kind": "full",
  "state": "hunting", "step": "hunting", "label": "Hunting", "mode": "live",
  "waiting": null,
  "done_units": 14, "total_units": 60,
  "started_at": "…", "ended_at": null, "end_reason": null,
  "tokens_in": 120000, "tokens_out": 8000, "cost_cents": 21,
  "steps": [{"step": "fetching", "state": "done", "ms": 1800, "note": "9f1c2ab"}, …],
  "counts": {"opened": 3, "fixed": 0, "refuted": 2},
  "ai": false,
  "pr": {"number": 7, "title": "…", "head_sha": "…", "head_ref": "feature", "base_ref": "main", "base_sha": "…",
         "conclusion": "success|neutral|failure|cancelled|skipped|null", "new_findings": 0, "files_checked": 4, "findings": [{"kind": "secret", "severity": "high", "title": "…", "file": "src/a.js", "start_line": 3}]}
}
```

`ai` appears only when a scan was started with `"ai": false`. `pr` appears only on a scan of kind `pr`.

`GET /scans?repo=&state=running|ended&kind=&limit=20` → `{"scans": [ScanSummary]}`. A repository keeps its last 50 scans and, apart from them, its last 50 pull request checks. `GET /scans/{id}` → `{"scan": ScanSummary}`. `DELETE /scans/{id}` (admin) stops the scan and keeps what it confirmed (`end_reason: "stopped"`).

`steps[].state` is `pending`, `running`, `waiting`, `done`, `skipped` or `failed`. `note` says why a step was skipped ("gitleaks not installed", "No AI provider").

#### Batch scans (half price)

`POST /repos/{id}/scans` takes `{"kind": "full", "batch": true}`. A batch scan runs the same steps. The map, the hunt and the verify pass each go to the provider's batch API as one job at half the token price, and results come back within 24 hours (usually much sooner). Claude, OpenAI and Gemini offer it. Without a batch-capable provider, `batch: true` is a 400.

- `mode` is `"live"` or `"batch"`. Scheduled full scans use batch when the provider has `batch: true`.
- While a job runs, `state` is `"waiting"` (label "Waiting for the provider") and `waiting` is `{"step": "hunting", "requests": 42, "submitted_at": "…", "next_check_at": "…"}`. The scan is not running; it holds no slot. MonitorBot checks the job and carries on by itself, also after a restart.
- In batch mode the verifier cannot call tools. It gets the code around the claim and the trace files in the prompt, and answers `plausible` when that is not enough.
- A job that fails or expires ends the scan as `partial` with `end_reason: "batch_failed"` and a note. The reason is in `error`. The same happens when the provider is removed or changed, or when it gives no result for 26 hours.
- The estimate (`GET /repos/{id}/estimate`) adds the batch price, half of the live one: `"batch": {"available": true, "cents_low": 20, "cents_high": 95}`.

### Findings

`GET /findings?repo=&state=open&severity=&kind=&verdict=confirmed&q=&limit=50&cursor=` → `{"findings": [FindingSummary], "next_cursor": null, "counts": {…as GET /v1/security counts, for the filter}}`. Default sort: severity, KEV first, newest first.

```json
FindingSummary = {
  "id": "fnd-…", "repo_id": "api", "repo_name": "api", "kind": "advisory",
  "severity": "critical", "title": "lodash 4.17.15: prototype pollution",
  "cwe": "CWE-1321", "file": "package-lock.json", "start_line": null, "end_line": null,
  "state": "open", "verdict": "confirmed", "snoozed_until": null,
  "component": {"ecosystem": "npm", "name": "lodash", "version": "4.17.15", "direct": true, "fixed_version": "4.17.21"} | null,
  "advisory": {"id": "GHSA-…", "aliases": ["CVE-…"], "kev": false, "epss": 0.042, "cvss": 7.4} | null,
  "reachability": {"state": "not_used", "basis": "static", "note": "Nothing in the code or config names this package.", "files": [], "checked_at": "…"} | null,
  "first_seen": "…", "last_seen": "…",
  "first_scan_id": "scan-…" | null,
  "fix_pr": {"url": "https://github.com/acme/api/pull/41", "number": 41} | null
}
```

`first_scan_id` is the scan that first saw the finding. A client counts the new findings of a scan as those whose `first_scan_id` equals the scan id. It is `null` for an imported finding. A finding that comes back after it was fixed keeps its first scan.

`GET /findings/{id}` → `{"finding": FindingDetail}`:

```json
FindingDetail = FindingSummary + {
  "excerpt": [{"line": 41, "text": "const q = `SELECT … ${id}`", "hit": true}],
  "trace": [{"file": "src/routes/user.js", "line": 12, "note": "Source: req.query.id"}],
  "source": "req.query.id", "sink": "db.query(…)",
  "exploit": "…", "fix": "…", "verifier_note": "…",
  "state_reason": null, "state_by": null,
  "events": [{"at": "…", "kind": "opened|fixed|reopened|dismissed|snoozed|sent_to_agent|fix_pr_opened", "by": "scan|<principal>", "note": null}],
  "git_url": "https://github.com/acme/api/blob/9f1c2ab/src/routes/user.js#L12" | null,
  "fix_pr_available": false
}
```

Secret excerpts are masked (`AKIA************`). `PATCH /findings/{id}` `{"state": "dismissed", "reason": "test fixture"}` or `{"state": "snoozed", "snoozed_until": "2026-12-22T14:00:00Z"}` or `{"state": "snoozed", "snoozed_until": null}` or `{"state": "open"}`. Needs `security`. A dismissal reason is required. A fixed finding cannot be snoozed (409). `POST /findings/{id}/fix` (admin) asks the review model for a patch: `{"diff": "--- a/…", "note": "…", "cost_cents": 3}`. It needs an AI provider and never changes the checkout. `POST /findings/{id}/agent` records "sent to agent" and returns `{"prompt": "…"}`, the finding as a task for a coding agent.

How long a finding stays quiet:

| Choice | Request | Ends | When the problem goes away and comes back |
|---|---|---|---|
| Dismiss | `dismissed` with a reason | Never. A person opens it again | Quiet |
| Snooze for a time | `snoozed` with a time | At that time | Quiet until that time |
| Snooze until it is fixed | `snoozed` with `null` | When a check no longer finds the problem | It opens again |

A finding that opens again is news: it sends the same alert as a new finding, and a rule can act on it. `snoozed_until` is `null` in every other state. An older server refuses `null`.

#### Fix pull requests (off by default)

`POST /findings/{id}/fix-pr` (admin) → `200 {"url": "https://github.com/acme/api/pull/41", "number": 41, "branch": "cstate/fix-fnd-…"}`. It needs a repository added through the GitHub App with `"fix_prs": true`, an AI provider, and an App installation that has Contents and Pull requests write access. It is the only thing in MonitorBot that writes to a repository.

It asks the review model for the patch (the same call as `POST /findings/{id}/fix`, so it costs the same), checks that the patch applies to the files as they are on the head of the tracked branch, and makes the branch with the Git Data API (blob, tree, commit, ref). It opens a pull request against the tracked branch. The body names the finding and its evidence and says that a person must review the change. Nothing is merged.

It refuses (`4xx`, plain message) when: `fix_prs` is off (`409`, `fix_pr_off`); the finding is a secret (rotate it first) or an advisory (update with your package manager) (`409`, `fix_pr_kind`); the patch does not apply cleanly (`422`, `fix_pr_not_applicable`); the patch touches more than 5 files (`422`, `fix_pr_too_large`); the patch creates, deletes or renames a file, changes a mode, is binary, or touches `.github/workflows/` (`422`); the branch exists already and no open pull request uses it (`409`, `fix_pr_branch_exists`); or the App cannot write (`409`). A repository not added through the GitHub App answers `409`, `fix_pr_not_linked`. A GitHub failure answers `502`, `fix_pr_github`. Other refusals of a patch carry `fix_pr_refused`. When the finding has an open fix pull request, the call returns it and creates nothing.

The finding stores `fix_pr` and gets an event `fix_pr_opened`. `fix_pr_available` in `FindingDetail` tells a client when the call can run. MonitorBot sends the outbound event `security.fix_pr.opened` (see "Alerts").

#### Reachability (advisory findings)

A full scan asks, for each high or critical advisory on a direct dependency, whether the code uses the package at all. `reachability.state` is `used`, `not_used` or `unknown`. `basis` is `static` (a text search of the checkout, no AI) or `ai` (the triage model read the lines that import the package and the advisory text). `files` are up to 5 paths that import it.

- Static `not_used` is only given for npm, Go and Rust, where the import name is the package name. It means no source file and no config file names the package. It can still be loaded some other way, so the note says so.
- Other ecosystems and transitive packages stay `unknown` unless the AI step reads the imports and decides.
- `unknown` never hides a finding. `not_used` does not change the severity. It stops the push alert unless the advisory is in the CISA KEV list.
- `GET /findings?reachability=used|not_used|unknown` filters. Dependencies rows carry the same `reachability` object.

### Dependencies

`GET /repos/{id}/components` → `{"components": [{ecosystem, name, version, direct, manifest_path, advisories}]}`.
`GET /dependencies?repo=` → the Dependencies tab in one call:

```json
{
  "advisories": [{"finding_id": "fnd-…", "repo_id": "api", "repo_name": "api", "package": "lodash", "ecosystem": "npm",
    "version": "4.17.15", "fixed_version": "4.17.21", "advisory_id": "GHSA-…", "aliases": ["CVE-…"],
    "severity": "critical", "kev": true, "epss": 0.91, "direct": true}],
  "updates": [{"repo_id": "api", "package": "express", "ecosystem": "npm", "current": "4.18.0", "newest_in_range": "4.18.3",
    "newest": "5.1.0", "removes": ["GHSA-…"], "too_new": false, "direct": true}]
}
```

Advisories are in risk order: KEV, then EPSS above 0.10, then severity, then direct before transitive.

### SARIF and export

`POST /repos/{id}/sarif` (admin, or a token with `security` and `ci`) imports SARIF 2.1.0 as findings of kind `import`. Body: the SARIF document, `Content-Type: application/json`, up to 10 MB. Returns `{"imported": 12, "updated": 3, "skipped": 0}`.
`GET /repos/{id}/export?format=sarif|cyclonedx` → the document.

### AI providers

`GET /providers` (admin) → `{"providers": [Provider], "kinds": [{kind, name, base_url, retention_note, default_triage_model, default_review_model}]}`.
`POST /providers` (admin) `{"kind": "anthropic", "key": "sk-…", "triage_model": "…", "review_model": "…", "zdr": false}` (`zdr` only applies to OpenRouter). `batch` (boolean) turns on batch mode for scheduled full scans; it is only valid when `batch_supported` is true (Claude, OpenAI, Gemini). It defaults to true where supported. `PATCH /providers/{id}`, `DELETE /providers/{id}`. `POST /providers/{id}/test` → `{"ok": true, "model": "…", "latency_ms": 640, "retention_note": "…"}` or `{"ok": false, "error": "…"}`. `GET /providers/{id}/models` → `{"models": ["…"]}`.

```json
Provider = {"id": "prov-…", "kind": "anthropic", "name": "Claude", "base_url": "https://api.anthropic.com",
  "key_hint": "…9d2c", "triage_model": "…", "review_model": "…", "zdr": false,
  "batch_supported": true, "batch": true,
  "retention_note": "…", "quality": {"confirmed": 31, "real": 26, "share": 0.84, "warning": null}}
```

`quality.warning` is a sentence when the share of real confirmed findings is under 60%. The key is never returned.

### Settings and usage

`GET /settings`, `PATCH /settings` (admin):

```json
{
  "budgets": {"scan_cents": 200, "repo_month_cents": 2000, "workspace_month_cents": 10000},
  "alerts": {"critical_push": true, "secret_push": true, "page_oncall": false, "scan_failed_inbox": true, "digest": "weekly"},
  "watch_minutes": 5,
  "full_scan": "weekly",
  "autonomy": {"mode": "learning", "acts_from": null},
  "approvals": "smart"
}
```

`GET /usage?month=2026-12` (admin) → `{"month": "2026-12", "total_cents": 143, "cap_cents": 10000, "by_repo": [{id, name, cents}], "by_step": [{step, cents, tokens_in, tokens_out}], "by_model": [{model, cents, tokens_in, tokens_out}], "estimate_note": "Estimates from token counts. The provider invoice is the truth."}`.

## Responses: agents and actions that do the work

Plan: `cstate-pages/plans/028-security-autopilot.md`. MonitorBot turns a **signal** (something happened) into a **response** (steps that deal with it). A **rule** links the two. A **runner** or a **connection** does the steps. The order is contain, fix, prove, ship, watch, undo.

MonitorBot never runs a command, a build or an agent itself. A runner does, on a Mac or a server that the owner controls, and only what the runner's own file allows.

| Word | Meaning |
| --- | --- |
| signal | `package`, `server`, `surface`, `finding`, `secret`, `supplier`, `update` |
| phase | `contain`, `fix`, `ship`, `tell`, `undo` |
| action | `agent`, `update`, `command`, `open`, `cloud_agent`, `shield`, `webhook`, `page` |
| approval | `auto`, `ask` |
| response.state | `asking`, `running`, `watching`, `done`, `blocked`, `failed`, `stopped`, `undoing`, `undone` |
| step.state | `waiting`, `asking`, `queued`, `running`, `done`, `blocked`, `failed`, `skipped`, `undone` |
| deliver | `patch` (show the diff), `pr` (open a pull request), `push` (commit to the tracked branch) |
| autonomy.mode | `learning`, `auto`, `ask`, `off` |
| approvals | `smart` (default), `responder`, `admin` |

**Autonomy.** `settings.autonomy = {"mode": "learning", "acts_from": "2026-12-29T…"}`. In `learning` every step asks first and the answer is recorded. Seven days after the first runner or connection is added, MonitorBot changes to `auto` and says so in a push. In `auto`, steps with approval `auto` run at once and steps with `ask` still ask. In `ask` every step asks. In `off` MonitorBot makes no responses, and work that it started by itself ends: queued and running agent jobs stop and open asks close. A command that runs on a server, a call that is on its way, and everything that a person started or approved go on. A change to `ask` or `learning` sends queued steps back to ask first. `PATCH /settings {"autonomy": {"mode": "auto"}}` changes it at any time.

**Approval.** A step that asks makes a normal ask (`/v1/asks`, `agent: "cState Security"`), so a phone, a watch, the Mac app, Slack and the CLI can answer it. `POST /responses/{id}/approve` and `/deny` do the same. The push for a step that asks is the push of that ask. `security.response` is only for the other states. An ask waits 24 hours, then the step is `skipped`. An approval counts only for the steps in that ask; a later step asks again.

**Who approves.** `settings.approvals` decides it, and a change counts at once for open asks:

| Value | Who can approve |
| --- | --- |
| `smart` (default) | `admin` for a step that nobody can take back or review first: `deliver: "push"`, a command without an undo, a shield with `minutes: null`. A person with `respond` for the rest |
| `responder` | Everyone with `respond` |
| `admin` | Only `admin` |

Everyone who can answer asks can still deny. A token with only `write` or `control` cannot approve a security step. `POST /v1/asks/{id}/answer` then gets `403`, `approval_not_allowed`. The ask carries `requires` and `canApprove`, so an app can hide the button. `POST /responses/{id}/approve` always needs `admin`.

**Removed repository.** Its open responses, jobs and tests stop. A pushed commit of a removed repository has no undo.

**Shields.** MonitorBot saves how to take a shield down before it goes up. If the answer of Cloudflare gets lost or MonitorBot restarts in between, the step is `failed` and MonitorBot takes the shield down.

### Overview additions

`GET /v1/security` also has:

```json
{
  "needs_you": 2,
  "autonomy": {"mode": "learning", "acts_from": "…"},
  "responses": {"asking": 1, "running": 1, "watching": 0, "blocked": 1, "failed": 0, "done_30d": 14, "median_reaction_ms": 48000},
  "runners": {"total": 2, "online": 1}, "connections": 1,
  "servers": {"total": 2, "silent": 0, "open": 3},
  "surface": {"domains": 1, "hosts": 14, "open": 2},
  "suppliers": {"total": 9, "news": 1},
  "updates": {"ready": 3, "waiting": 11, "held": 1}
}
```

`needs_you` counts responses in `asking`, `blocked` or `failed` that nobody has marked as seen. The advisory watch runs every `settings.watch_minutes` (default 5).

### Findings on servers, hosts and tests

`kind` gains `server`, `surface`, `supplier` and `pentest`. A finding that is not in a repository has `"asset": {"type": "server|host|supplier", "id": "web-1", "name": "web-1"}`, `repo_id` equal to `"server:web-1"` (or `host:…`, `supplier:…`) and `repo_name` equal to the asset name. `asset` is `null` for a repository finding. Every `/findings` route works on them. `GET /findings?asset=server:web-1` filters by asset. They have `detail` (plain text, what was seen) in FindingDetail, and `fix` says what to do. Every finding has `exploited` (true when attackers use the bug now, or the package is malicious). `PATCH /findings/{id}` dismisses an asset finding, for example an SSH key that you added. A server finding also has `"package": {"name", "version", "fixed_version", "source"}` and `"advisories": [{"id", "kev"}]`: one finding covers one package, not one advisory.

### Responses

`GET /responses?state=&needs_you=true&limit=50` → `{"responses": [Response]}`, newest first. `state` takes a comma list. `GET /responses/{id}` → `{"response": Response}` with `log` and `result.diff` on each step. `repo=` filters by repository. The list has only the last 5 events of each response; one response has them all.

Fields that the example leaves out: a response also has `key`, `seen`, `signal.packages` and `signal.topic`. A step also has its own input (`deliver`, `command`, `minutes`, …), `link`, `can_undo`, `lowered` and `result.has_diff`.

```json
Response = {
  "id": "rsp-…", "title": "Update lodash to 4.17.21 in api", "state": "running", "needs_you": false,
  "signal": {"kind": "package", "severity": "critical", "exploited": true, "title": "…", "detail": "…",
             "repo_id": "api" | null, "server_id": null, "host": null, "supplier": null, "finding_ids": ["fnd-…"]},
  "rule": {"id": "rule-…", "name": "Exploited package"} | null, "by": "rule" | "<principal>",
  "steps": [Step], "created_at": "…", "started_at": "…" | null, "ended_at": null,
  "reaction_ms": 48000 | null,
  "watch": {"until": "…", "for": "proof" | "merge", "note": "Waiting for the next scan"} | null,
  "can_undo": true,
  "events": [{"at": "…", "by": "…", "text": "Approved"}]
}
Step = {
  "id": "s1", "phase": "fix", "action": "update", "title": "Update 1 package and run the checks", "approval": "auto",
  "state": "running", "note": "Running npm test", "runner": {"id": "run-…", "name": "Studio Mac"} | null,
  "connection": {"id": "con-…", "name": "Cloudflare"} | null, "ask_id": null, "started_at": "…", "ended_at": null, "undo_at": "…" | null,
  "result": {"agent": "opencode", "model": "…", "summary": "…", "commit": "…", "branch": "…", "pr_url": null, "files": ["package-lock.json"],
             "checks": [{"name": "test", "ok": true, "ms": 8100, "tail": "…"}], "cost_cents": 4} | null
}
```

`POST /responses` (admin) starts one by hand: `{"finding_id": "fnd-…", "steps": [StepInput]}`, or `{"repo_id"|"server_id"|"host": "…", "title": "…", "steps": […]}`. Starting by hand is the approval: the steps do not ask. `POST /responses/{id}/approve|deny|stop|retry|undo|seen` (admin; `retry` also works on a stopped response and counts as approval; `approve` and `deny` take `{"note"}`; `seen` takes a failed or blocked one off the "needs you" list) → `{"response"}`.

```json
StepInput = {"phase": "fix", "action": "agent", "approval": "auto",
  "agent": "any" | "opencode" | "claude" | "codex" | "<name in the runner file>",   // agent, update, open
  "runner": "any" | "run-…", "deliver": "patch" | "pr" | "push",                                   // agent, update
  "command": "restart-php", "params": {"site": "shop"}, "minutes": 60,                             // command: undo after that many minutes, when the command has an undo
  "connection": "con-…", "shield": "under_attack" | "ip_gate" | "block_path", "path": "/admin",    // shield, cloud_agent, webhook
  "instructions": "extra words for the agent (up to 2000 characters)"}
```

A step that no runner can do is `blocked` and says why ("No runner has this repository. Add it to the runner file on your Mac."). It starts by itself when a fitting runner connects.

**Proof.** The runner runs the checks named in its file and reports each result. An agent's own claim is never proof. After `push`, MonitorBot scans the new commit. The response stays `watching` until the finding is fixed and no watched monitor went down, at most 60 minutes. After `pr` it watches for 7 days and ends when the finding is fixed. If a monitor that the repository names in `autopilot.monitors` goes down in that time, the undo runs. Without named monitors MonitorBot asks first.

### Rules

`GET /rules` → `{"rules": [Rule], "templates": [Rule]}`. `POST /rules`, `PATCH /rules/{id}`, `DELETE /rules/{id}` (admin).

```json
Rule = {"id": "rule-…", "name": "Exploited package", "enabled": true, "builtin": "exploited-package" | null,
  "when": {"signal": "package", "exploited": true | null, "min_severity": "high" | null, "repo": null, "server": null, "supplier": null, "topic": "software" | "intrusion" | "exposure" | "health"},
  "steps": [StepInput], "fired": 3, "last_fired_at": "…" | null}
```

MonitorBot starts with 10 rules, in this order: exploited package (update), critical package (update), ordinary updates (update), signs of a break-in on a server (page, then ask to open an agent on your Mac), exploited server software and critical server software (named command `update-packages`), exposed host (ask to open an agent), supplier breach (page), leaked secret (page), confirmed finding (agent, pull request). `exploited: false` in `when` is stored as `null`. `topic` is optional and only for `server` signals. The first rule that fits a signal wins, from top to bottom; `POST /rules/order {"ids": […]}` sets the order.

### Runners

`GET /runners` → `{"runners": [Runner]}`. `POST /runners {"name": "Studio Mac"}` (admin) → `{"runner": Runner, "token": "csr_…"}`; the token shows once. `PATCH /runners/{id} {"name", "paused"}`. `DELETE /runners/{id}`.

```json
Runner = {"id": "run-…", "name": "Studio Mac", "online": true, "last_seen_at": "…" | null, "paused": false, "platform": "darwin", "host": "studio.local", "version": "2.1.0",
  "agents": [{"id": "opencode", "name": "opencode", "version": "1.18.31", "model": "lmstudio/qwen3.5-27b" | null, "local": true}],
  "repos": [{"name": "api", "address": "github.com/acme/api", "deliver": ["patch", "pr", "push"], "checks": ["test"]}],
  "commands": [{"name": "update-packages", "title": "Install security updates", "phase": "fix", "params": ["server"], "undo": false, "server": "web-1" | null}],
  "servers": ["web-1"], "live_tests": ["staging.example.com"], "sandbox": "sandbox-exec" | "bwrap" | null, "job": {"id": "job-…", "title": "…"} | null, "created_at": "…"}
```

The runner routes take the runner token only: `POST /runner/hello` (the lists above) → `{"runner": {"id", "name"}, "paused": false}`; `GET /runner/jobs?wait=25` → `{"job": Job | null}` (long poll, so a job starts in about a second); `POST /runner/jobs/{id}` `{"state": "running|done|failed", "note", "log", "summary", "result"}` → `{"cancel": false}`; `POST /runner/undone` `{"of": "job-…", "ok": true, "note"}` (a timed command ended by itself); `POST /runner/servers/{name}` (text/plain collector report) and `/runner/servers/{name}/error` `{"message"}`. `result.deliver` says how the change really went out: a runner may choose a more careful way than it was asked for. `job` in `Runner` names one job, also when a long and a short one run together. A runner does one long job (`agent`, `update`, `pentest`) and one short job (`command`, `undo`, `open`) at the same time. MonitorBot never sends a script to a runner: the collector is part of the runner. A runner that stays silent for 90 seconds loses its job. An agent job goes back to the queue once. A command never runs twice.

```json
Job = {"id": "job-…", "kind": "agent|update|command|open|pentest|undo", "title": "…", "minutes": 30,
  "repo": {"id": "api", "name": "api", "address": "github.com/acme/api", "branch": "main"} | null,
  "agent": "any", "deliver": "push", "task": "…", "message": "commit message",
  "packages": [{"ecosystem": "npm", "name": "lodash", "from": "4.17.15", "to": "4.17.21", "file": "package-lock.json"}],
  "command": "…", "params": {}, "undo_minutes": 60 | null, "revert": "<commit>" | null, "of": "job-…" | null,
  "test": {"level": "code|live", "targets": ["https://…"], "budget_cents": 500} | null}
```

### Connections

`GET /connections` (admin) → `{"connections": [Connection], "kinds": [{"kind", "name", "does", "fields": [{"name", "label", "secret", "required"}]}]}`. `POST /connections`, `PATCH`, `DELETE`, `POST /connections/{id}/test` → `{"ok", "note"}` (admin). `Connection = {"id", "kind", "name", "secret_hint", "config": {…}, "created_at", "last_used_at"}`.

| kind | Does | Needs |
| --- | --- | --- |
| `cloudflare` | Shields: Under Attack mode, a gate that lets only your addresses in, a blocked path | API token with Zone WAF edit and Zone Settings edit, `zone_id`, `allow_ips` for the gate |
| `copilot` | GitHub Copilot cloud agent, opens a pull request | Fine-grained token with Agent tasks write; Copilot Business or Enterprise |
| `cursor` | Cursor cloud agent, opens a pull request | Cursor API key |
| `github_workflow` | Starts a workflow you wrote, for example with Claude Code | Fine-grained token with Actions write, `workflow`, `ref` |
| `webhook` | Signed POST to your own address | `url`, `secret` (32+ characters) |

A shield always ends: `minutes` is 5 to 1440 (default 60). MonitorBot restores the earlier setting then, or when a person presses Undo.

### Updates

`GET /updates?repo=` (or `GET /repos/{id}/updates` for one repository) → `{"updates": [Update]}`. `Update = {"repo_id", "repo_name", "package", "ecosystem", "file", "direct", "from", "to", "kind": "patch|minor|major", "reason": "exploited|malicious|advisory|normal", "removes": ["GHSA-…"], "state": "ready|waiting|held|running", "ready_at": "…" | null, "note": "Waits 7 days: released 2 days ago", "signs": ["New install script"]}`. `POST /repos/{id}/updates {"packages": ["lodash"]}` (admin; without `packages`, everything that is `ready`) → `{"response"}`.

`repo.autopilot = {"enabled": false, "level": "patch|minor|major", "wait_days": 7, "deliver": "push|pr|patch", "monitors": []}` in `RepoSummary` and `PATCH /repos/{id}`. An exploited or malicious package does not wait. A release with a new install script, a new publisher or a lost provenance record is `held` until a person looks, whatever the reason. `POST /repos/{id}/updates` with its name clears it. `to`, `kind` and `ready_at` can be `null`: a known bug without a fixed version is `held`.

### Servers

`GET /servers` → `{"servers": [Server]}`. `POST /servers {"name": "web-1"}` (admin) → `{"server", "token": "css_…"}`; the token shows once. When it is lost, remove the server and add it again. A runner can also read servers over SSH and report them; these appear by themselves. `GET /servers/{id}` adds `listeners` (`{proto, address, port, process, public}`), `ssh`, `users`, `keys` (fingerprints), `containers`, `login`, `allow` (firewall), `expected` and `events` (`{at, text}`). `GET /servers/{id}/packages` lists every package with its source. `PATCH /servers/{id} {"name", "paused", "expected": {"listeners": ["0.0.0.0:5432"]}}`. `DELETE /servers/{id}`. `GET /servers/collector` → `{"script"}`. `POST /servers/report` takes the server token and the text report.

```json
Server = {"id": "web-1", "name": "web-1", "source": "ssh" | "push", "paused": false, "checking": false, "state": "ok" | "silent" | "new", "last_report_at": "…",
  "os": "Ubuntu 26.04.1 LTS", "kernel": "…", "uptime_s": 48000, "reboot_required": false, "address": "203.0.113.4" | null,
  "software": [{"name": "nginx", "version": "1.30.9", "source": "nginx.org", "where": "system" | "<container>", "auto_update": false, "exploited": false, "fixed_version": null, "latest": "1.30.9" | null, "ends_at": "2028-12-31" | null}],
  "counts": {…open by severity}, "packages": 812, "firewall": "ufw active" | null, "auto_updates": "system packages only" | "off" | "on" | null, "pending": 0 | null, "stopped": ["Supervisor"], "error": null}
```

`stopped` names the services and Supervisor programs that should run and do not. It lists open high findings only, so a dismissed one is not in it.

The collector is a read-only shell script. It reads package versions, the state of services and Supervisor programs, three PHP settings, listening ports, SSH settings, SSH key fingerprints, cron and timer names, new files under web roots with PHP in upload folders, and recent sign-in counts. It also lists new programs and scripts in `/tmp`, `/var/tmp` and `/dev/shm`, with or without the right to run. MonitorBot counts bugs that have a fix (rule `software`). A distribution lists many without one: a backdoor or a bug in CISA KEV without a fix is a critical finding (`software-unfixed`), and the other serious ones are one `info` finding (`software-waiting`). A version with a backdoor is always critical. Debian testing, Debian unstable and Kali use the advisories of Debian 14. A system without advisories gets a medium finding (`coverage`). An open finding that becomes critical or exploited alerts again. It sends no file contents, no key material, no environment variables and no log lines.

**Services and PHP** (`security/health.js`). These findings have the topic `health` and belong to no threat. Only `high` sends an alert.

| Rule | Finding | Severity |
|---|---|---|
| `service` | A known service starts with the server and does not run: Supervisor, cron, nginx, Apache, Caddy, PHP-FPM, MySQL, MariaDB, PostgreSQL, Redis, Valkey, memcached, Docker, HAProxy, Traefik | `high`. `low` when another web server or PHP-FPM runs, or when Supervisor has no programs |
| `service` | Another systemd service failed | `medium` |
| `service` | Supervisor did not load its programs, or all of them are stopped | `medium` |
| `service` | Supervisor runs, but nothing uses it | `low` |
| `program` | Supervisor cannot keep a program running (`FATAL` or `BACKOFF`) | `high` |
| `php` | PHP shows errors to visitors | `medium` |
| `php` | OPcache is off, or Xdebug is on | `low` |
| `memory` | Less than 4 GB of memory and no swap space | `low` |
| `coverage` | The report script is older than this check | `low` |

- The script waits 20 seconds and asks again when a service does not run, so an update that restarts it makes no alert.
- A service that you turned off with `systemctl disable` makes no finding. Supervisor is the exception while its settings name a program.
- The state of Supervisor programs needs root. Without it, an open `program` finding stays as it was.
- PHP settings come from the PHP-FPM that runs on the server itself, from a folder of the system such as `/usr/sbin`. A PHP-FPM in another folder is not asked, because the script can run as root. Settings of one pool, PHP in a container, `mod_php` and FrankenPHP are not read.
- `script|2` in the report is the version of the script. Raise it in `collector.sh` and `scriptVersion` together. `collector.sh` has three equal copies: `security/`, `engine/bot/src/security/` and `lib/runner/` in cstate-cli.

### Attack surface

`GET /domains` → `{"domains": [{"id", "name", "verified": true, "verify": {"record": "_cstate.example.com", "value": "cstate-…"} | null, "active": true, "last_scan_at", "scanning": false, "error": null, "hosts": 14, "open": 2}]}`. `error` says why the last look failed. `POST /domains {"name", "confirm_rights": true}`, `PATCH /domains/{id} {"active"}`, `DELETE`, `POST /domains/{id}/scan`, `POST /domains/{id}/verify` (admin). A MonitorBot with a cState Cloud plan needs the TXT record before it sends a request to a host. A self-hosted one takes `confirm_rights`.

`GET /hosts?domain=&state=&q=` → `{"hosts": [Host]}`. `GET /hosts/{name}`. `PATCH /hosts/{name} {"public": true, "ignored": false, "note": ""}`. `POST /hosts/{name}/monitor` makes a monitor for the host → `{"host", "monitor_id"}`. `scanning` is `false` or `{"step", "done", "total"}`. Every host gets a full check once a day. New names are looked for every hour and checked at once.

```json
Host = {"name": "admin.example.com", "domain_id": "example-com", "state": "live|quiet|dangling", "new": false, "addresses": ["…"], "cname": null, "behind": "Cloudflare" | null,
  "ports": [443], "http": {"status": 200, "title": "Sign in", "server": "nginx"} | null, "tls": {"expires_at": "…", "issuer": "…", "ok": true} | null,
  "product": "Grafana" | null, "sign_in": true, "public": null | true, "ignored": false, "found_by": ["certificates", "names", "monitor", "mail", "page"],
  "server_id": "web-1" | null, "monitor_id": null, "counts": {…}, "note": "" , "checked_at": "…" | null, "first_seen": "…", "last_seen": "…"}
```

`http` also has `location`, the address of a redirect.

### Suppliers and news

`GET /suppliers` → `{"suppliers": [{"id", "name", "why": "MX record of example.com" | "Added by you", "words": ["…"], "confirmed": true, "added_at": "…", "news": 1}]}`. `POST /suppliers {"name", "words"}`, `DELETE /suppliers/{id}` (admin). `GET /news?limit=50` → `{"news": [{"id", "title", "url", "source", "at", "matches": [{"type": "supplier|software|package", "name", "where", "hit"}], "exploited": true, "breach": false}]}`. Feeds are read every 5 minutes. An item counts only when its headline names something you use, installed system packages included. For a system package, the headline must also be about Linux or packages. A supplier breach from one source is a `plausible` finding; two sources, or CISA, make it `confirmed` and start the rule.

### Tests (pentests)

`GET /tests` → `{"tests": [Test]}`; `POST /tests` (admin) `{"level": "code", "repo_id": "api", "agent": "any", "runner": "any", "checks": ["idor", …], "minutes": 45, "budget_cents": 500}` or `{"level": "live", "host": "staging.example.com", …}`; `GET /tests/{id}`; `DELETE /tests/{id}` stops it. `GET /checks` → `{"checks": [{"id", "name", "asks"}]}`. `Test = {"id", "level", "repo_id", "host", "state": "queued|running|done|failed|stopped", "runner", "agent", "checks", "note", "summary", "findings": 3, "finding_ids": ["fnd-…"], "created_at", "ended_at", "cost_cents"}`, and also `title`, `minutes`, `budget_cents`, `by`, `started_at`; one test has its `log`. A live test needs a verified host, `confirm_rights: true` and a runner whose file has `"live_tests"` with that host. Results are findings of kind `pentest`. They start as `plausible` unless the runner reports evidence that it replayed.

### Threats

What AI made easier for attackers, which of it is open here, and what to do first. The texts live in `security/threat-guide.js`, the state in `security/guide.js` (`security.json`, `main.threats`). Plan: `cstate-pages/plans/030-ai-threats.md`. A token with `ci` but without `admin` gets `403` on every route here. Reads need `security`, writes also `admin`.

`GET /v1/security/threats` →

```json
{"first": [{"id": "…", "kind": "hole|start|step|question", "threat": "open-door", "step": "only-us", "title": "Decide who can reach web-1", "line": "PostgreSQL listens for the whole internet (port 5432)", "minutes": 5, "severity": "high", "exploited": false, "finding": "fnd-…", "asset": {"type": "server", "id": "web-1", "name": "web-1"}, "response_id": null, "question": null, "action": {"kind": "reach", "label": "Choose who gets in"}}],
 "holes": 4, "clear": false, "alarm": null,
 "reach": {"everyone": [], "only_you": [], "off": [], "unknown": [], "counts": {"everyone": 6, "only_you": 2, "off": 1, "unknown": 0}},
 "threats": [{"id": "open-door", "group": "servers", "icon": "globe", "title": "…", "state": "open", "open": 3, "worst": "high", "line": "3 open", "checked_at": "…", "missed": 0, "until": null, "said_at": null, "question": null}],
 "groups": [{"id": "servers", "title": "Servers and websites"}], "questions": [{"id": "team", "text": "…", "answer": "yes"}],
 "device_kinds": [], "decoys": [], "break": null, "backup": null, "reviewed": "2026-12-23"}
```

- `first` has at most three rows. One of them can be a question, and it comes last. `holes` counts all of them.
- `clear` is `true` only when no critical or high finding is open anywhere in Security and at least one check ran. It is `null` before the first check.
- `alarm` is a sign of a break-in. It is never in `first`.
- `state` of a threat, the first that fits: `accepted`, `working` (a response runs for all its findings), `open`, `hidden`, `ask`, `unchecked`, `yours`, `done`, `clear`.
- A row in `reach` is `{type: "host|port|device|gone", id, name, note, warn, public, gate: {response_id, until}|null, closable, stale, said, checked_at, server_id?, port?, kind?}`. At most 200 per lane. `unknown` is what cState cannot prove, and it is never counted as safe.
- `action.kind`: `reach`, `fix`, `finding`, `test`, `monitor`, `decoy`, `device`, `shield` or `open` (with `tab`, and `part` where the tab has parts).

| Route | Body and answer |
|---|---|
| `PATCH /threats` | `{"answers": {"team": "yes|no|unsure|null"}}` → the same list |
| `GET /threats/{id}` | `{"threat": {…, "happens", "proof", "steps": [{"id", "title", "minutes", "stops", "how", "commands", "action", "auto", "after", "open", "state"}], "avoid", "sources", "hidden", "accepted", "findings", "more"}}` |
| `PATCH /threats/{id}` | `steps: {"passkeys": "done|todo"}`, `accept: {"reason", "until"}` (180 days at most) or `null`, `hidden: true|false`. A tick for a step that cState checks itself gets `409`, `step_open` |
| `POST /threats/{id}/check` | `202 {"started": ["web-1"]}` |
| `POST /hosts/{name}/check`, `POST /servers/{id}/check` | Looks from outside now and answers when it is done: `{"host": HostSummary|null}` (`null`: the name left DNS), `{"open": [22], "tried": [22, 80], "checked_at"}` |
| `GET /hosts/{name}/gate` (admin) | `{"host", "can", "why", "public", "up", "connection_id", "zone", "allow_ips", "self", "self_allowed"}`. `why` says why cState cannot close this host |
| `POST`, `PATCH`, `DELETE /devices[/{id}]` | `{"name", "kind", "lane": "everyone|only_you|off"}`. A person types the list. cState never scans your network |
| `POST`, `DELETE /decoys[/{id}]` | `{"name"}` → `201 {"decoy", "path": "/d/…", "lines": ["…{origin}…"]}`. The path shows once; only its hash is stored |
| `POST /backup-job` | `{"name", "hours"}` → `201 {"monitor_id", "path", "hours"}`. A heartbeat monitor that the job calls when it ends |
| `POST /breaks`, `POST /breaks/{id}/open` | `{"until", "hosts": ["admin.example.com"], "duty"}`. One gate for each host. On the end date cState asks; nothing opens by itself |

**Let only your addresses in.** Start a response with `{"action": "shield", "shield": "ip_gate", "connection": "con-…", "minutes": null}` and a `host`. `minutes: null` means that a person ends it (`POST /responses/{id}/undo`). Only a person can start an endless gate, never a rule. cState refuses the address of its own console. After the gate goes up or down, cState opens the page from its own address and moves the host to `only_you` only when Cloudflare refuses it.

**Decoys.** `GET /d/{token}` on the MonitorBot address is public and always answers `404`, for a real and for an unknown token. A real one makes a finding with the address and program of the visitor, and one alert.

`GET /findings?threat={id}` filters. A finding carries `threat: {id, title}|null` in its detail. The overview carries `threats: {open, first, total}`; without this block the server is older and the apps hide the area.

### Audit log

`GET /log?limit=100&cursor=` (admin) → `{"log": [{"at", "by", "action", "subject", "note"}], "next_cursor"}`. Every change to a repository, rule, runner, connection, server, domain or setting, every approval and every step is here. The log keeps the newest 5000 lines, and there is no route to clear it.

## GitHub App

MonitorBot never holds the App key. cState Cloud holds it, receives the GitHub webhooks and relays them. MonitorBot asks Cloud for a short-lived installation token for one repository and the permissions the job needs: `contents: read` to fetch code, `checks: write` to post a check, `contents: write` and `pull_requests: write` for a fix pull request. The token lives in memory until two minutes before it expires. It is never written to disk, never logged and cut out of every error text. Git gets it as an HTTP header scoped to github.com in its environment, never on a command line and never in `.git/config`.

The link uses the webhook of the Cloud workspace: `MONITORBOT_CLOUD_WEBHOOK_URL` (for cState Cloud: `https://cloud.cstate.app/api/v1/hooks/monitorbot/{id}`) and `MONITORBOT_CLOUD_WEBHOOK_SECRET`. The same secret signs every call in both directions.

### Events from Cloud

`POST /v1/security/github/events`. Headers: `Authorization: Bearer <admin token>`, `X-CState-Signature: sha256=<hex HMAC-SHA256 of the raw body, key = the webhook secret>`, `X-GitHub-Delivery`. Both checks must pass: `401` for a bad signature, `403` for a token without `admin`. Answer `202 {"status": "queued" | "ignored" | "duplicate"}`.

```json
{
  "delivery": "…", "event": "push|pull_request|installation|installation_repositories", "action": "opened",
  "installation_id": 123456,
  "repository": {"id": 1, "full_name": "acme/api", "clone_url": "…", "default_branch": "main", "private": true} | null,
  "ref": "refs/heads/main", "before": "…", "after": "…",
  "pull_request": {"number": 7, "title": "…", "draft": false, "head": {"sha": "…", "ref": "…", "repo_full_name": "acme/api"}, "base": {"ref": "main", "sha": "…"}} | null,
  "repositories_added": [{"full_name": "acme/api"}] | null, "repositories_removed": [{"full_name": "…"}] | null
}
```

- A delivery id is handled once. A repeat answers `duplicate` and does nothing. The log keeps the last 1000 ids for seven days.
- `push` on the tracked branch of a linked repository starts a scan: `incremental`, or `full` when the repository has no scan yet. It is skipped when `after` is the commit already scanned or is all zeros. The `schedule` of the repository does not matter.
- `pull_request` with action `opened`, `reopened`, `synchronize` or `ready_for_review` queues a pull request check, when the repository has `pr_check.enabled`. Drafts are ignored. A pull request whose head repository is not the base repository (a fork) is ignored: fork code could be written to leak secrets.
- `installation` and `installation_repositories` update the stored list of repositories.
- Anything else answers `ignored`. When the plan is `read_only` or `stopped`, every `push` and `pull_request` answers `ignored`.

`GET /v1/security/github/repositories?refresh=false` (admin) → `{"configured": true, "source": "cloud|stored", "synced_at": "…", "installations": [{"id": 123456, "account": "acme", "repositories": [{"full_name": "acme/api", "default_branch": "main", "private": true, "linked": "api" | null}]}]}`. It asks Cloud for a fresh list unless `refresh=false`; when Cloud cannot answer, it returns the stored list with a `warning`. `linked` is the id of the MonitorBot repository that uses it.

### Cloud calls

| Call | Signature | Answer |
| --- | --- | --- |
| `POST {workspace api}/github/token` body `{"installation_id", "repository": "owner/name", "permissions": {…}}` | `X-CState-Signature` over the raw body | `{"token": "ghs_…", "expires_at": "…"}`; `403` not linked, `404` unknown |
| `GET {workspace api}/github/repositories` | over the empty string | `{"installations": [{"id", "account", "repositories": [{"full_name", "default_branch", "private"}]}]}` |

`{workspace api}` is `https://cloud.cstate.app/api/workspaces/{id}`, built from the webhook URL: `/api/v1/hooks/monitorbot/{id}` becomes `/api/workspaces/{id}`, and a URL that ends in `/webhook` loses that ending.

### Pull request checks

A pull request event queues a scan of kind `pr`. One scan runs per repository at a time, so a check waits for a scan that runs. A newer commit of the same pull request replaces a check that has not started and stops one that runs. A repository holds at most 20 waiting checks; one more is refused with `429`.

The check posts a GitHub Check Run named `cState Security`: `queued` when the event arrives, `in_progress` when the scan starts, then `completed`. MonitorBot asks GitHub (compare API) for the files the change touches and fetches only the head and the merge base commit, one level deep. It scans the changed files, and the lockfiles that changed, for advisories (OSV), secrets and code patterns. With `pr_check.ai`, `ai_enabled`, a provider and room in the budget, it runs the AI steps on those files too. It runs them live, never in batch. The AI sees only the changed files.

Only new findings count. A finding is not new when the repository already has it (open, dismissed or snoozed; findings do not depend on the commit) or when the same files at the merge base have it. If a tool cannot finish on both versions, its findings are left out and the summary says so.

| Result | Check conclusion |
| --- | --- |
| No new finding | `success`, title "No new findings in this change" |
| New findings, none at or above `pr_check.fail_on` (or `fail_on` is `none`) | `neutral` |
| A new finding at or above `fail_on` (`high` means high and critical) | `failure` |
| A part of the change was not read: 300 or more files, or a lockfile that cannot be parsed | `failure`, title "Not checked completely"; `neutral` when `fail_on` is `none` |
| A tool or a source did not answer (OSV, Opengrep, Gitleaks), or a source file is too large | `neutral`, title "Not checked completely" |
| The scan failed (fetch, token, GitHub) | `neutral`, with the reason; a broken check never blocks a merge |
| A person stopped it, or a newer commit replaced it | `cancelled` |

Up to 50 annotations (GitHub's limit per call): critical and high are `failure`, medium is `warning`, low and info are `notice`. Excerpts are masked. Unconfirmed AI findings are counted in the summary and not listed. The summary never says the code is safe: it says what the check looked at.

A pull request scan has `kind: "pr"` and a `pr` object. It never changes the findings, components, updates, `last_commit` or `last_scan` of the repository, and it sends no push or event.

## Plan limits

cState Cloud sends the limits of the plan. MonitorBot with no limits stored has none.

`PUT /api/limits` (not under `/v1`). Needs an `admin` token and `X-CState-Signature: sha256=<hex HMAC-SHA256 of the raw body, key = the webhook secret>`. Body:

```json
{"seats": 5, "pages": 3, "monitors": 50, "history_days": 90, "security_repos": 5, "state": "active", "until": null, "issued_at": "2026-12-15T10:00:00.000Z"}
```

The five counts are whole numbers or `null` (no limit). `state` is `active`, `read_only` or `stopped`. `until` is an ISO date or `null`; it is informational (the end of the period, for a client to show). `issued_at` must be newer than the stored one: an older body answers `409` with `"code": "limits_stale"`; one more than ten minutes in the future answers `400`. The file `limits.json` in the state directory is written atomically (mode 0600).

`GET /v1/limits` (any signed-in token) → `{"limits": {…, "received_at": "…"} | null, "usage": {"monitors": 12, "security_repos": 2}}`.

| Limit | Effect |
| --- | --- |
| `security_repos` | Adding a repository over the limit answers `409`, `"code": "limit_security_repos"`: "Your plan includes 5 repositories. Remove one, or change the plan in cState Cloud." |
| `monitors` | Creating, cloning or restoring a monitor through the API over the limit answers `409`, `"code": "limit_monitors"`. Monitors in config files and migrations are not counted. |
| `seats`, `pages`, `history_days` | Stored and shown by `GET /v1/limits`. MonitorBot does not enforce them. |
| `state: "read_only"` | Security writes and scan starts answer `403`, `"code": "limit_read_only"`. Reads, removing a repository or a scan, and the plan update still work. GitHub events answer `ignored`. Scheduled scans and the advisory watch pause. |
| `state: "stopped"` | Every request except a read answers `403`, `"code": "limit_stopped"`. Sign-in, sign-out, `PUT /api/limits` and the GitHub events (which answer `ignored`) still work. |

Error bodies with a `code` look like `{"error": "…", "code": "limit_read_only"}`.

## Alerts

| Event | Inbox | Push | On-call page |
| --- | --- | --- | --- |
| Response that asks, is blocked or failed | yes | now | by rule |
| Response that is done or undone | yes | now | no |
| Advisory in KEV, or critical with a fix | yes | now | optional |
| Confirmed critical or high finding | yes | now | optional |
| Secret in the default branch | yes | now | no |
| Medium or low finding, new updates | no | digest | no |
| Scan failed or stopped at a budget | yes | no | no |

The cState Cloud webhook gets `security.finding`, `security.scan` and `security.digest` events. Push text carries no detail: "1 critical finding in api". The signed body is `{"event", "id", "title", "detail", "hasDetail", "target": "all", "user_emails": […]}` and, for the security events, these optional fields:

- `security.finding`: `severity` (`critical` or `high`), `repo` (the repository name) and `findingId` (only when one finding caused the alert).
- `security.response`: `responseId`, `state`, `severity` and `repo` (when the response has one).
- `security.scan` (a failed scan or one stopped at a budget): `repo`.
- `security.digest`: no extra field.

Pull request checks send no alert and no push. They only post their check to GitHub.

Outbound event targets (`events` list of a target) can ask for `security.finding`, `security.response`, `security.scan`, `security.digest` and `security.fix_pr.opened`, or for the group `security`. [Chat alerts](../README.md#chat-alerts) post them to Slack, Discord, Telegram and others. A page or an ask from cState Security goes only to a channel with this group. `security.finding` with severity `info` is a news item about software you use. The last one carries `{"repo", "finding", "severity", "title", "url", "number", "branch"}`.

## Scan rules

- A repository cannot weaken its own secrets scan: its `.gitleaks.toml`, `.gitleaksignore` and `gitleaks:allow` comments do not count.
- MonitorBot stops a fetch above `MONITORBOT_SECURITY_MAX_CHECKOUT_MB`, or when less than 1 GB (or 5 %) of the disk is free. The error code is `checkout_too_large`.
- The checkout is untrusted. Shallow clone, hooks off, no submodules, no LFS, never install or build, lockfiles parsed as text.
- Limits: repository size, file size (400 KB), file count and wall time. A scan over a limit ends as `partial` with the limit in `end_reason`.
- Gitleaks and Opengrep are optional. A missing binary skips its step with a note.
- Secrets are masked in every excerpt, prompt and answer.
- Model output must pass the JSON schema. An AI finding starts work only through a rule, and only after the second check confirmed it. Refuted findings are counted, not shown.
- "No AI" is valid. The fetch, inventory, dependency, secret and pattern steps and the text-search part of the reachability step run without a key.
- The step order is `fetching`, `inventory`, `dependencies`, `secrets`, `patterns`, `reachability`, `mapping`, `hunting`, `verifying`. In a batch scan the reachability question is sent with the map.
- A batch scan records the dependency, secret and pattern results as soon as the first job is sent. Only the AI findings wait. A batch scan keeps the code it started with until it ends.
- Batch usage is recorded at half the list price. The estimate in the console is still an estimate.
- The advisory watch asks OSV about every stored component every `watch_minutes` and needs no push.
- An empty list reads "No open findings in the last scan". The product never says "secure".

## CLI

`cstate security repos|scan|findings|upload|responses|updates|servers|surface|news|suppliers|tests` calls these routes. `cstate runner` is the runner.

## Security view

The web console shows a Security item after On-call. It hides when `GET /v1/security` fails (403, 404 or no JSON). With `enabled:false` only admins see it, with the setup line.

- Repository sheet: with cState Cloud linked, a new repository chooses "GitHub App" (a list of the repositories the App can see, none already added) or "Git address". A repository linked to GitHub shows its link, "Check pull requests" with the level that fails the check (high and critical, critical only, never) and an AI review switch, and "Open fix pull requests" (off, with one line that it writes to the repository). The repository row shows the GitHub link and these settings. Recent scans list pull request checks with the pull request number and the result. A finding that allows it shows "Open a fix pull request", then a link to the pull request.
- Files: `dashboard/security-view.mjs` (frame, Findings, Repositories), one file for each other tab (`security-responses`, `-updates`, `-servers`, `-surface`, `-tests`, `-setup`), `dashboard/ui.mjs` (components), styles at the end of `dashboard/style.css`.
- Tabs: Findings, Responses, Updates, Servers, Surface, Tests, Repositories, Setup. Responses shows what needs you first. The overview strip above them counts open findings by severity and acts as filters.
- Polling: `GET /security` every 5 seconds while `running` is not empty, every 30 seconds otherwise, and not while the tab is hidden.
- Findings use `state`, `verdict`, `severity`, `kind`, `repo` and `q`. Open means `state=open&verdict=confirmed`. Unconfirmed means `verdict=plausible`.
- Dismiss sends `reason` as `<chip>: <note>`. Snooze sends `snoozed_until` as an ISO 8601 time, or `null` for "Until it is fixed". Both show an undo toast that sends `state:open`.
- Keys on the list: `j`/`k` move, `Enter` opens, `d` dismiss, `s` snooze. Keyboard actions skip animation.
- Setup saves each setting on change with `PATCH /settings` and sends the whole section it changed.
- Motion tokens are `--t-press`, `--t-hover`, `--t-ui`, `--t-exit` and `--t-morph`. Reduced motion sets all to 1 ms.

## From alert to fix

`POST /v1/security/responses` with `monitor_id` starts an agent on a check that fails now. `repo_id` and `command` (the command of the runner file that ships the change) are remembered for each monitor. `agent`, `runner` and `instructions` are optional.

1. The agent reads the repository, the newest commits and, when the runner file has `log:` for the repository, the end of the log. It writes a change. Nothing leaves the runner.
2. A person reads the cause, the fix and the difference, and approves. This question comes in every mode, also when a person started the work.
3. The runner applies exactly that change, runs the checks and pushes. It keeps the change itself, so what was approved cannot be replaced on the way. Then it runs the command.
4. The same check runs again, every 20 seconds for 30 minutes. Only a passed check ends the response as `done`. Without one it ends as `failed`.

One monitor has one open response. A second request gives the same one. The response carries `cause`, `fix`, `draft` (words for the status page, never published by itself) and `proof`. The engine on a Mac also keeps `cause` and `fix` in the incident.
