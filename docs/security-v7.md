# cState Security in MonitorBot (v7)

Plan: `cstate-pages/plans/023-cstate-security.md`. This file is the API and behavior contract of the module. The web console, the apps and the CLI build against it.

MonitorBot watches code repositories. It reports advisories in the packages a team ships, outdated packages, secrets, known bad patterns and, with the owner's own AI key, confirmed vulnerabilities. Nothing leaves the server except OSV, EPSS and KEV lookups (package names and versions only) and calls to the AI provider the owner chose.

## Setup

```
MONITORBOT_SECURITY_ENABLED=true        # default false
MONITORBOT_SECURITY_KEY=<32+ chars>     # optional; encrypts tokens and AI keys. Without it MonitorBot makes security.key (0600) in the state directory
MONITORBOT_GITLEAKS=/usr/local/bin/gitleaks   # optional binary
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
- A job that fails or expires ends the scan as `partial` with `end_reason: "batch_failed"` and a note. The reason is in `error`.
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

Secret excerpts are masked (`AKIA************`). `PATCH /findings/{id}` `{"state": "dismissed", "reason": "test fixture"}` or `{"state": "snoozed", "snoozed_until": "2026-12-22"}` or `{"state": "open"}`. Needs `security`. A dismissal reason is required. `POST /findings/{id}/fix` (admin) asks the review model for a patch: `{"diff": "--- a/…", "note": "…", "cost_cents": 3}`. It needs an AI provider and never changes the checkout. `POST /findings/{id}/agent` records "sent to agent" and returns `{"prompt": "…"}`, the finding as a task for a coding agent.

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

`GET /providers` → `{"providers": [Provider], "kinds": [{kind, name, base_url, retention_note, default_triage_model, default_review_model}]}`.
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
  "watch_minutes": 30,
  "full_scan": "weekly"
}
```

`GET /usage?month=2026-12` (admin) → `{"month": "2026-12", "total_cents": 143, "cap_cents": 10000, "by_repo": [{id, name, cents}], "by_step": [{step, cents, tokens_in, tokens_out}], "by_model": [{model, cents, tokens_in, tokens_out}], "estimate_note": "Estimates from token counts. The provider invoice is the truth."}`.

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
| Advisory in KEV, or critical with a fix | yes | now | optional |
| Confirmed critical or high finding | yes | now | optional |
| Secret in the default branch | yes | now | no |
| Medium or low finding, new updates | no | digest | no |
| Scan failed or stopped at a budget | yes | no | no |

The cState Cloud webhook gets `security.finding`, `security.scan` and `security.digest` events. Push text carries no detail: "1 critical finding in api". The signed body is `{"event", "id", "title", "detail", "hasDetail", "target": "all", "user_emails": […]}` and, for the security events, these optional fields:

- `security.finding`: `severity` (`critical` or `high`), `repo` (the repository name) and `findingId` (only when one finding caused the alert).
- `security.scan` (a failed scan or one stopped at a budget): `repo`.
- `security.digest`: no extra field.

Pull request checks send no alert and no push. They only post their check to GitHub.

Outbound event targets (`events` list of a target) can ask for `security.finding`, `security.scan`, `security.digest` and `security.fix_pr.opened`. The last one carries `{"repo", "finding", "severity", "title", "url", "number", "branch"}`.

## Scan rules

- The checkout is untrusted. Shallow clone, hooks off, no submodules, no LFS, never install or build, lockfiles parsed as text.
- Limits: repository size, file size (400 KB), file count and wall time. A scan over a limit ends as `partial` with the limit in `end_reason`.
- Gitleaks and Opengrep are optional. A missing binary skips its step with a note.
- Secrets are masked in every excerpt, prompt and answer.
- AI never starts an action. Model output must pass the JSON schema. Refuted findings are counted, not shown.
- "No AI" is valid. The fetch, inventory, dependency, secret and pattern steps and the text-search part of the reachability step run without a key.
- The step order is `fetching`, `inventory`, `dependencies`, `secrets`, `patterns`, `reachability`, `mapping`, `hunting`, `verifying`. In a batch scan the reachability question is sent with the map.
- A batch scan records the dependency, secret and pattern results as soon as the first job is sent. Only the AI findings wait. A batch scan keeps the code it started with until it ends.
- Batch usage is recorded at half the list price. The estimate in the console is still an estimate.
- The advisory watch asks OSV about every stored component every `watch_minutes` and needs no push.
- An empty list reads "No open findings in the last scan". The product never says "secure".

## CLI

`cstate security repos|scan|findings|upload <file.sarif>` calls these routes.

## Security view

The web console shows a Security item after On-call. It hides when `GET /v1/security` fails (403, 404 or no JSON). With `enabled:false` only admins see it, with the setup line.

- Repository sheet: with cState Cloud linked, a new repository chooses "GitHub App" (a list of the repositories the App can see, none already added) or "Git address". A repository linked to GitHub shows its link, "Check pull requests" with the level that fails the check (high and critical, critical only, never) and an AI review switch, and "Open fix pull requests" (off, with one line that it writes to the repository). The repository row shows the GitHub link and these settings. Recent scans list pull request checks with the pull request number and the result. A finding that allows it shows "Open a fix pull request", then a link to the pull request.
- Files: `dashboard/security-view.mjs` (view), `dashboard/ui.mjs` (components), styles at the end of `dashboard/style.css`.
- Tabs: Findings, Dependencies, Repositories, Setup. The overview strip above them counts open findings by severity and acts as filters.
- Polling: `GET /security` every 5 seconds while `running` is not empty, every 30 seconds otherwise, and not while the tab is hidden.
- Findings use `state`, `verdict`, `severity`, `kind`, `repo` and `q`. Open means `state=open&verdict=confirmed`. Unconfirmed means `verdict=plausible`.
- Dismiss sends `reason` as `<chip>: <note>`. Snooze sends `snoozed_until` as `YYYY-MM-DD`. Both show an undo toast that sends `state:open`.
- Keys on the list: `j`/`k` move, `Enter` opens, `d` dismiss, `s` snooze. Keyboard actions skip animation.
- Setup saves each setting on change with `PATCH /settings` and sends the whole section it changed.
- Motion tokens are `--t-press`, `--t-hover`, `--t-ui`, `--t-exit` and `--t-morph`. Reduced motion sets all to 1 ms.
