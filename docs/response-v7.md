# Local v7 on-call and incident response

MonitorBot's optional private service owns this data. A plain Hugo build needs no schedule service, subscriber database or notification credentials. Start a local copied-site drill with `npm run demo`. Use the demo's loopback SMTP capture and loopback push URL for test members; do not enter real recipients during a drill.

## Schedules and calendar

Create members with mandatory email/ntfy push destinations, then a schedule and paging route. In the dashboard, Edit schedule loads existing settings; Preview coverage validates without saving. Upcoming shifts includes explicit coverage gaps, a personal member filter and an iCalendar download.

Schedules support `timezone` (IANA, default UTC), `rotationHours` for elapsed time or `rotation: {unit: "day" | "week", every: 1}` for calendar periods. Calendar rotations keep the local start time across daylight-saving changes. A first-shift value without an offset is interpreted in the configured timezone. An ambiguous first-shift local time uses its earlier instant; a nonexistent first-shift time advances across the gap. Supply an explicit offset for a different choice.

`restrictions` is an array of `{days:["Mon",...],start:"09:00",end:"17:00"}`. Omit days for daily coverage. Start is inclusive, end exclusive. Overnight windows belong to the weekday on which they start; equal endpoints mean 24 hours. Restrictions follow actual wall-clock time: a missing spring window has no coverage; a repeated autumn window is covered in each occurrence, with intervening gaps retained. Exclusions accept local dates or explicit timestamp windows. An explicit override takes precedence over exclusions/restrictions and can also create a gap when memberId is empty. Edit its JSON in Additional windows & overrides. Calendar export uses UTC instants, avoiding ambiguous TZID imports.

Example schedule body for `POST /v1/oncall/schedules`:

```json
{"id":"primary","name":"API response","members":["alice","bob"],"start":"2026-10-26T09:00:00+02:00","timezone":"Europe/Vilnius","rotation":{"unit":"day","every":1},"restrictions":[{"days":["Mon","Tue","Wed","Thu","Fri"],"start":"09:00","end":"17:00"}],"exclusions":["2026-12-25"],"overrides":[],"escalations":[{"afterMinutes":5,"members":["bob"]}],"repeat":{"everyMinutes":5,"count":2}}
```

Repeats start after the last escalation step and stop after `count` (1–10). Acknowledgement cancels queued initial/repeat pages; recovery resolves the monitor's open pages. Long-running reminders continue until resolution. Shift/reminder/gap/cover events remain separate from customer subscriptions. There is no paid-plan gate in the self-hosted service.

Routes may filter `monitors`, `affected`, `severities`, `kinds`, `timezone` and `restrictions`. Empty lists match all. At a failed check, its actual publication kind/severity is preferred; otherwise its configured output mode/severity is used. Cover requests and acceptance use the same schedule override windows. No parallel schedule model is introduced.

```sh
node control.js request GET 'v1/oncall/calendar?memberId=alice'
node control.js request POST v1/oncall/preview schedule.json
node control.js request POST v1/oncall/covers cover.json
node control.js request POST v1/oncall/covers/COVER_ID/accept empty.json
```

The calendar endpoint returns `{events,ics}`; it is private, authenticated and bounded to 32 days. Only software/local coverage is proven. Real email/phone/push delivery requires operator-configured providers.

## Coordination and postmortems

Open Response beside a managed incident to assign a lead/responders, add private notes and action items (assignee, due time, status). `GET/PATCH /v1/responses/:id` also supports existing private pages. Mutations append a timestamped principal to the private timeline. No response note or contact information is copied into site data or public events. A public update must be published explicitly through the record editor/API.

Resolved incidents/pages expose `GET /v1/responses/:id/postmortem`. Its draft uses the same Summary, Timeline, Root Cause, Resolution, and Corrective and Preventative Measures headings as cstate-cli's postmortem template. It includes the public summary/opened/resolved times. Private response notes/tasks are omitted. Review the downloaded draft before adding it to incident content.

## Agent asks and pages

An AI coding agent (or any script) can ask a human for approval and wait for the answer. A responder answers from the cState app, the dashboard API or `cstate answer`. Asks are private state; nothing is published.

Give the agent its own token with the `agent` role. It can create asks and pages, read its own asks and `GET /v1/status`. It cannot read other data, publish, edit monitors or answer an ask.

```env
MONITORBOT_API_TOKENS=[{"id":"claude-code","name":"Claude Code","token":"<32-or-more-random-characters>","role":"agent"},{"id":"phone","name":"Alex","token":"<another-random-token>","role":"responder"}]
```

A local account works too: `node bin/monitorbot.mjs user set claude --name "Claude Code" --role agent --directory /path/to/operator`.

| Endpoint | Role | Result |
| --- | --- | --- |
| `POST /v1/asks` `{title, detail?, agent?, device?, kind?, expiresIn?}` | agent, responder and above | 201 `{ask}`. `title` up to 200 characters, `detail` up to 4000, `kind` is `approval` (default) or `question`, `expiresIn` is seconds (default 3600, maximum 86400). |
| `GET /v1/asks?state=pending\|all` | agent (own asks), responder and above (all) | `{asks:[...]}`, newest first. Default `pending`. |
| `GET /v1/asks/{id}?wait=<0-55>` | same as list | `{ask}`. With `wait`, the request is held until the ask leaves `pending` or the wait ends. Poll again while the state is `pending`. |
| `POST /v1/asks/{id}/answer` `{decision: "approve"\|"deny", note?}` | responder and above | `{ask}`; 409 when the ask is not pending. `note` up to 1000 characters. Written to the audit log as `ask.answered`. |
| `POST /v1/pages` `{title, detail?, agent?}` | agent, responder and above | 201 `{page}`: the same on-call page object as `POST /v1/oncall/pages`. 409 when no route accepts it. |

Ask object: `{id, title, detail, agent, device, kind, state, createdAt, expiresAt, answeredAt, answeredBy, note, requires, canApprove}`. `requires` is `null`, or `respond` or `admin` for a pending ask of cState Security ([who approves](security-v7.md#responses-agents-and-actions-that-do-the-work)). `canApprove` says if the caller can approve it now; if not, an approval gets 403 with the code `approval_not_allowed`, and a denial still works. `state` is `pending`, `approved`, `denied` or `expired`. Dates are ISO 8601; absent values are `null`. A pending ask expires on the next read or scheduler tick after `expiresAt`. The service keeps the newest 500 asks. A viewer cannot read asks because `detail` can hold commands.

`POST /v1/pages` uses the existing on-call routes, schedules, escalations and delivery. It pages the first route that matches a page without a monitor: no `monitors` filter, and `kinds` either empty or containing `agent`. Acknowledge and resolve it with the existing `/v1/oncall/pages/{id}/acknowledge|resolve` endpoints.

### Hosted-backend webhook

Set `MONITORBOT_CLOUD_WEBHOOK_URL` and `MONITORBOT_CLOUD_WEBHOOK_SECRET` to send ask, page, incident and check events to the hosted backend that delivers native-app push. The body is JSON:

```json
{"event":"ask.created","id":"<ask or page id>","title":"Push to main","detail":"git push origin main","target":"all","user_emails":["alice@example.test"]}
```

`event` is `ask.created`, `ask.answered`, `page.triggered`, `page.resolved`, `incident.opened`, `incident.updated`, `incident.resolved`, `monitor.down` or `monitor.recovered`. The events `alert.created`, `alert.acknowledged` and `alert.resolved` have more fields, see [alerts-v7.md](alerts-v7.md#events-for-cstate-cloud). Ask events use `target: "all"` with the email of every on-call member. Page events use `target: "oncall"` with the emails of the page recipients; an escalation sends `page.triggered` again for the added members. Incident and monitor events use `target: "all"` without emails, so the backend tells every responder. An incident event has `recordId`, `severity` and `affected`, and `detail` is its public summary. An incident that a check opened sends only `monitor.down`. Maintenance sends nothing. Update the hosted backend first, because an older one refuses the new events. `detail` is an empty string when absent. The header `X-CState-Signature: sha256=<hex>` is the HMAC-SHA256 of the exact body with the secret. Delivery never delays the API response: one attempt with a 5-second limit, then two retries, then the event is dropped and logged. No event is sent in dry-run mode. Page events come from the on-call service, so monitor pages, Slack pages and agent pages all emit them.

### Chat channels and webhooks

Asks and pages also go to [chat alerts](../README.md#chat-alerts). The group `pages` posts `page.triggered`, `page.acknowledged` and `page.resolved`. The group `asks` posts `ask.created` and `ask.answered`. Leave a group out with `-asks`. A signed webhook gets these events when its `events` list names them. The payload has the title, agent, device and state, the names of the paged people, and `hasDetail`. It never has the detail or an email address. `page.acknowledged` does not go to the hosted backend.

## Alerts from scripts and agents

`POST /v1/alerts` sends an alert to the cState inbox. Nobody has to answer it, and it needs no schedule. See [alerts-v7.md](alerts-v7.md).

| Use | When |
| --- | --- |
| Alert | People must know something. The sender chooses how loud it is |
| Page | The person on call must act. Schedules and escalations decide who that is |
| Ask | An agent waits for a yes or a no |

## Device alerts

A Mac, a phone or a script can report a device problem. MonitorBot tells the channels and webhooks that get the group `devices`.

`POST /v1/devices/alerts` with `{device, kind, title, deviceId?, state?, detail?}` answers 202 `{accepted, duplicate}`. It needs the agent role or above.

- `kind` is `battery`, `heat`, `storage`, `network`, `offline`, `update` or `other`.
- `state` is `problem` (default) or `ok`. `ok` posts only after a problem.
- The same report counts once until the state changes or 6 hours pass. Send `deviceId` when two devices can have the same name.
- `device` and `deviceId` have up to 120 characters, `title` up to 200 and `detail` up to 1000.

```sh
curl https://monitor.example.com/v1/devices/alerts -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"device":"Build Mac","kind":"storage","title":"Build Mac has 4 GB free"}'
```

A server in [server watch](security-v7.md) does this itself. It posts when no report came for 6 hours, and again with the next report.

## Agent skills

An agent skill is a folder with a `SKILL.md` at its root (YAML frontmatter with `name` and `description`, then instructions) and optional text files. MonitorBot holds the skills that belong to its environment, such as runbooks for these servers and these monitors. The cState apps and coding agents read them from the server that they are about. Skills are private state; nothing is published.

Skills are on by default. `MONITORBOT_SKILLS=off` (or `false`, `0`) turns them off. `MONITORBOT_SKILLS_DIR` sets the folder; the default is `skills` inside the state directory (`MONITORBOT_STATE_DIR`). `MONITORBOT_ENVIRONMENT` is an optional label such as `production` or `staging`. Each skill is the folder `<dir>/<slug>/`. You can write it through the API, with `cstate skills push <folder>`, or by hand on the server.

```markdown
---
name: restart-api
description: Restart the API safely. Use when the API monitor fails.
metadata:
  cstate-category: incident
  cstate-systems: api, checkout-web
---

# Restart the API
```

`cstate-category` is `incident`, `security`, `deploy`, `monitoring` or `general` (default). `cstate-systems` is a comma-separated list of the monitor ids or names the skill is for; empty means every system. Without frontmatter, `name` is the slug and `description` is empty.

| Endpoint | Role | Result |
| --- | --- | --- |
| `GET /v1/skills` | every signed-in principal, including viewer and agent | `{enabled, environment, can_manage, skills: [SkillSummary]}`, sorted by slug. When skills are off: `{enabled: false, environment, can_manage: false, skills: []}`. |
| `GET /v1/skills/{slug}` | same as list | `{skill: SkillDetail}`; 404 when the skill is missing or skills are off. |
| `PUT /v1/skills/{slug}` `{files: [{path, content}]}` | owner, or a token with the `control` scope | 200 `{skill: SkillSummary}`. Replaces the whole folder: the files go to a temporary folder that is then renamed. 422 when the slug or a file breaks a rule; 404 when skills are off. Body up to 3 MiB. |
| `DELETE /v1/skills/{slug}` | owner, or a token with the `control` scope | 204 without a body; 404 when the skill is missing or skills are off. |

`can_manage` is true when the caller may use `PUT` and `DELETE`. Editor, responder, viewer and agent get 403 on both. Writes also work in dry-run mode, the same as monitor edits, because they change only private state. `PUT` and `DELETE` are written to the audit log.

SkillSummary: `{id, slug, name, description, category, version, checksum, size, files_count, min_role, workspace_id, environment, systems, source, author, updated_at}`. On this server `id` is `0`, `version` is `1`, `min_role` is `"viewer"`, `source` is `"server"`, and `workspace_id` and `author` are `null`. `size` is the total in bytes. `updated_at` is the newest file modification time (ISO 8601). `systems` is a list of strings. SkillDetail is SkillSummary plus `files: [{path, content}]`, sorted by path.

Compare `checksum` to find a change; `version` does not change. To compute it, sort the files by path in byte order and take the SHA-256 (hex) of the concatenation of `path`, a NUL byte, `content` and a NUL byte for each file, all as UTF-8. The files `SKILL.md` = `a` and `notes/x.md` = `b` give `7ea4923650854dec8faec4e4a5fcffc587a1c194cf39237cd23436d9f4760f2e`.

File rules, on read and on write:

- The slug matches `^[a-z0-9][a-z0-9-]{0,63}$`.
- A skill has 1 to 40 files and a `SKILL.md` at its root.
- Paths are relative, use only `A-Z a-z 0-9 . _ / -`, and have at most 4 levels. No `..`, no leading `/`, no two paths that differ only by letter case.
- Hidden files and folders (a name that starts with `.`, such as `.DS_Store` or `.git`) are refused on write with 422. On read they are ignored: never served and never counted in `size`, `files_count` or `checksum`.
- Files are UTF-8 text without NUL bytes. Each file is at most 256 KB; the skill is at most 1 MB.
- Symlinks are never followed. The service resolves real paths and serves nothing outside the skills folder.

A folder on disk that breaks a rule is left out of the list and answers 404; the reason is written to the service log once. The service serves at most 200 skills.

## Maintenance

Create an incident with `kind: "maintenance"`, `scheduledStart` and `scheduledEnd` (explicit timezone). Its Markdown is informational, excluded from outage aggregation. Existing manual maintenance remains valid. Select its published window in On-call → Reminders & transitions. Configuration stores `recordId`, reminders in minutes and `automatic` (default false). It refuses a different window until that window has been published on the record.

Configured reminders notify only maintenance subscribers, filtered by components. Start/end notices also work with manual transitions. Automatic transitions use RecordService revision/idempotency/publication and its customer delivery path. A restart after the complete window skips a stale start and completes it once. Saving a new configuration is an explicit new automation revision. Dry-run mode does not advance existing automation or deliver messages.

Hugo supports an independent static feed: add `calendar` to `outputs.home`, with `outputFormats.calendar: {baseName: maintenance, mediaType: text/calendar, isPlainText: true, protocol: "https://"}`. The example site enables it at `maintenance.ics`. Both skins show the feed when maintenance exists. Individual downloads use the same scheduled window and stable event identity. Static users publish/edit maintenance through files and rebuild as before.

Verification: clock-driven spring/autumn windows, overnight weekdays, exclusions/overrides, gaps, cover/restart, finite repeats, acknowledgement cancellation, private tasks/postmortems, reminders/start/end and local publication→subscriber thresholds pass. Both-skin calendars validate escaping, UTC dates, stable identity and 75-octet UTF-8 folding. Actual dashboard preview/save/filter, task completion, note persistence and postmortem preparation were exercised. Captured SMTP/loopback push are local proof; no provider account or real recipient was contacted.

Sources: [Luxon timezone/calendar APIs](https://moment.github.io/luxon/api-docs/index.html), [iCalendar RFC5545](https://datatracker.ietf.org/doc/html/rfc5545), [Hugo output formats](https://gohugo.io/configuration/output-formats/).
