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

## Maintenance

Create an incident with `kind: "maintenance"`, `scheduledStart` and `scheduledEnd` (explicit timezone). Its Markdown is informational, excluded from outage aggregation. Existing manual maintenance remains valid. Select its published window in On-call → Reminders & transitions. Configuration stores `recordId`, reminders in minutes and `automatic` (default false). It refuses a different window until that window has been published on the record.

Configured reminders notify only maintenance subscribers, filtered by components. Start/end notices also work with manual transitions. Automatic transitions use RecordService revision/idempotency/publication and its customer delivery path. A restart after the complete window skips a stale start and completes it once. Saving a new configuration is an explicit new automation revision. Dry-run mode does not advance existing automation or deliver messages.

Hugo supports an independent static feed: add `calendar` to `outputs.home`, with `outputFormats.calendar: {baseName: maintenance, mediaType: text/calendar, isPlainText: true, protocol: "https://"}`. The example site enables it at `maintenance.ics`. Both skins show the feed when maintenance exists. Individual downloads use the same scheduled window and stable event identity. Static users publish/edit maintenance through files and rebuild as before.

Verification: clock-driven spring/autumn windows, overnight weekdays, exclusions/overrides, gaps, cover/restart, finite repeats, acknowledgement cancellation, private tasks/postmortems, reminders/start/end and local publication→subscriber thresholds pass. Both-skin calendars validate escaping, UTC dates, stable identity and 75-octet UTF-8 folding. Actual dashboard preview/save/filter, task completion, note persistence and postmortem preparation were exercised. Captured SMTP/loopback push are local proof; no provider account or real recipient was contacted.

Sources: [Luxon timezone/calendar APIs](https://moment.github.io/luxon/api-docs/index.html), [iCalendar RFC5545](https://datatracker.ietf.org/doc/html/rfc5545), [Hugo output formats](https://gohugo.io/configuration/output-formats/).
