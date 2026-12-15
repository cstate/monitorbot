# cState Security in MonitorBot (v7)

Plan: `cstate-pages/plans/023-cstate-security.md`. This file is the API and behavior contract of the module. The web console, the apps and the CLI build against it.

MonitorBot watches code repositories. It reports advisories in the packages a team ships, outdated packages, secrets, known bad patterns and, with the owner's own AI key, confirmed vulnerabilities. Nothing leaves the server except OSV, EPSS and KEV lookups (package names and versions only) and calls to the AI provider the owner chose.

## Setup

```
MONITORBOT_SECURITY_ENABLED=true        # default false
MONITORBOT_SECURITY_KEY=<32+ chars>     # optional; encrypts tokens and AI keys. Without it MonitorBot makes security.key (0600) in the state directory
MONITORBOT_GITLEAKS=/usr/local/bin/gitleaks   # optional binary
MONITORBOT_OPENGREP=/usr/local/bin/opengrep   # optional binary
```

Data lives in `<state>/security/`: `security.json` (repositories, providers, settings, advisory cache, usage), `repos/<id>/{findings,components,scans}.json` and `checkouts/<id>/`. The store is plain JSON with atomic writes (plan 023, open decision 5: no SQLite for the first release).

## Permission

New scope `security`. The `owner` role has it. A signed-in user of another role gets it when an admin sets `"security": true` on the user (`POST /v1/team`). A token lists `"security"` in `scopes`. Reads need `security`. Changes to repositories, providers, settings and scans need `admin` as well. A principal without `security` gets `403` and sees no finding.

All routes are under `/v1/security`. Responses are JSON. Times are ISO 8601 UTC. Money is US cents as a number with up to two decimals (a small scan can cost 0.35 cents).

## Vocabulary

| Field | Values |
| --- | --- |
| severity | `critical`, `high`, `medium`, `low`, `info` |
| kind | `advisory`, `secret`, `pattern`, `ai`, `import` |
| state | `open`, `fixed`, `dismissed`, `snoozed` |
| verdict | `confirmed`, `plausible` (kept in "Unconfirmed", never pushed). Refuted findings are dropped and counted |
| scan.kind | `full`, `incremental`, `advisory` |
| scan.state | `queued`, `fetching`, `inventory`, `dependencies`, `secrets`, `patterns`, `mapping`, `hunting`, `verifying`, `done`, `partial`, `failed` |
| scan.end_reason | `null`, `budget`, `limit_size`, `limit_files`, `limit_time`, `stopped`, `no_ai`, `error` |
| auth_kind | `token`, `ssh`, `local`, `app` (reserved) |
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

```json
Repo = {
  "id": "api", "name": "api", "url": "https://github.com/acme/api.git", "auth_kind": "token",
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

`POST /repos/{id}/scans` `{"kind": "full"}` (admin) → `202 {"scan": ScanSummary}`. `kind` defaults to `full`; `advisory` only re-matches stored components. One scan per repository at a time. A request during a scan queues one follow-up and returns the queued scan.

`GET /repos/{id}/estimate` → `{"units": 60, "tokens_low": 410000, "tokens_high": 900000, "cents_low": 40, "cents_high": 190, "cap_cents": 200, "within_cap": true, "ai": true}`. Without an AI provider `ai` is false and the cents are 0.

### Scans

```json
ScanSummary = {
  "id": "scan-…", "repo_id": "api", "repo_name": "api", "commit": "9f1c2ab", "kind": "full",
  "state": "hunting", "step": "hunting", "label": "Hunting",
  "done_units": 14, "total_units": 60,
  "started_at": "…", "ended_at": null, "end_reason": null,
  "tokens_in": 120000, "tokens_out": 8000, "cost_cents": 21,
  "steps": [{"step": "fetching", "state": "done", "ms": 1800, "note": "9f1c2ab"}, …],
  "counts": {"opened": 3, "fixed": 0, "refuted": 2}
}
```

`GET /scans?repo=&state=running|ended&limit=20` → `{"scans": [ScanSummary]}`. `GET /scans/{id}` → `{"scan": ScanSummary}`. `DELETE /scans/{id}` (admin) stops the scan and keeps what it confirmed (`end_reason: "stopped"`).

`steps[].state` is `pending`, `running`, `done`, `skipped` or `failed`. `note` says why a step was skipped ("gitleaks not installed", "No AI provider").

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
  "first_seen": "…", "last_seen": "…"
}
```

`GET /findings/{id}` → `{"finding": FindingDetail}`:

```json
FindingDetail = FindingSummary + {
  "excerpt": [{"line": 41, "text": "const q = `SELECT … ${id}`", "hit": true}],
  "trace": [{"file": "src/routes/user.js", "line": 12, "note": "Source: req.query.id"}],
  "source": "req.query.id", "sink": "db.query(…)",
  "exploit": "…", "fix": "…", "verifier_note": "…",
  "state_reason": null, "state_by": null,
  "events": [{"at": "…", "kind": "opened|fixed|reopened|dismissed|snoozed|sent_to_agent", "by": "scan|<principal>", "note": null}],
  "git_url": "https://github.com/acme/api/blob/9f1c2ab/src/routes/user.js#L12" | null
}
```

Secret excerpts are masked (`AKIA************`). `PATCH /findings/{id}` `{"state": "dismissed", "reason": "test fixture"}` or `{"state": "snoozed", "snoozed_until": "2026-12-22"}` or `{"state": "open"}`. Needs `security`. A dismissal reason is required. `POST /findings/{id}/fix` (admin) asks the review model for a patch: `{"diff": "--- a/…", "note": "…", "cost_cents": 3}`. It needs an AI provider and never changes the checkout. `POST /findings/{id}/agent` records "sent to agent" and returns `{"prompt": "…"}`, the finding as a task for a coding agent.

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
`POST /providers` (admin) `{"kind": "anthropic", "key": "sk-…", "triage_model": "…", "review_model": "…", "zdr": false}` (`zdr` only applies to OpenRouter). `PATCH /providers/{id}`, `DELETE /providers/{id}`. `POST /providers/{id}/test` → `{"ok": true, "model": "…", "latency_ms": 640, "retention_note": "…"}` or `{"ok": false, "error": "…"}`. `GET /providers/{id}/models` → `{"models": ["…"]}`.

```json
Provider = {"id": "prov-…", "kind": "anthropic", "name": "Claude", "base_url": "https://api.anthropic.com",
  "key_hint": "…9d2c", "triage_model": "…", "review_model": "…", "zdr": false,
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

## Alerts

| Event | Inbox | Push | On-call page |
| --- | --- | --- | --- |
| Advisory in KEV, or critical with a fix | yes | now | optional |
| Confirmed critical or high finding | yes | now | optional |
| Secret in the default branch | yes | now | no |
| Medium or low finding, new updates | no | digest | no |
| Scan failed or stopped at a budget | yes | no | no |

The cState Cloud webhook gets `security.finding` and `security.scan` events with severity, repository name and count only. Push text carries no detail: "1 critical finding in api".

## Scan rules

- The checkout is untrusted. Shallow clone, hooks off, no submodules, no LFS, never install or build, lockfiles parsed as text.
- Limits: repository size, file size (400 KB), file count and wall time. A scan over a limit ends as `partial` with the limit in `end_reason`.
- Gitleaks and Opengrep are optional. A missing binary skips its step with a note.
- Secrets are masked in every excerpt, prompt and answer.
- AI never starts an action. Model output must pass the JSON schema. Refuted findings are counted, not shown.
- "No AI" is valid. Steps 1 to 5 run without a key.
- The advisory watch asks OSV about every stored component every `watch_minutes` and needs no push.
- An empty list reads "No open findings in the last scan". The product never says "secure".

## CLI

`cstate security repos|scan|findings|upload <file.sarif>` calls these routes.

## Security view

The web console shows a Security item after On-call. It hides when `GET /v1/security` fails (403, 404 or no JSON). With `enabled:false` only admins see it, with the setup line.

- Files: `dashboard/security-view.mjs` (view), `dashboard/ui.mjs` (components), styles at the end of `dashboard/style.css`.
- Tabs: Findings, Dependencies, Repositories, Setup. The overview strip above them counts open findings by severity and acts as filters.
- Polling: `GET /security` every 5 seconds while `running` is not empty, every 30 seconds otherwise, and not while the tab is hidden.
- Findings use `state`, `verdict`, `severity`, `kind`, `repo` and `q`. Open means `state=open&verdict=confirmed`. Unconfirmed means `verdict=plausible`.
- Dismiss sends `reason` as `<chip>: <note>`. Snooze sends `snoozed_until` as `YYYY-MM-DD`. Both show an undo toast that sends `state:open`.
- Keys on the list: `j`/`k` move, `Enter` opens, `d` dismiss, `s` snooze. Keyboard actions skip animation.
- Setup saves each setting on change with `PATCH /settings` and sends the whole section it changed.
- Motion tokens are `--t-press`, `--t-hover`, `--t-ui`, `--t-exit` and `--t-morph`. Reduced motion sets all to 1 ms.
