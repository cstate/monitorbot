# Self-hosted remote workers (v7 source)

Single-machine probes remain the default. A monitor can instead select configured workers. One worker runs each check; available selected workers rotate in order. There is no geographic fleet, consensus or automatic hosted region. The coordinator publishes records, customer events, pages and selected metrics; a worker only probes its assignment and returns a bounded result.

On the coordinator, provision separate random worker tokens in private configuration:

```env
MONITORBOT_WORKERS=[{"id":"office","location":"Office VPS","token":"<32-or-more-random-characters>"},{"id":"home","location":"Home","token":"<different-32-or-more-random-characters>"}]
```

Set `workers: ["office", "home"]` on a pull monitor (HTTP/API/TCP/UDP/DNS/Ping/TLS); it will no longer run in the coordinator's local scheduler. Heartbeats stay on the coordinator. In the dashboard's monitor editor, enter comma-separated worker IDs; leave empty for the local machine. Unknown IDs are rejected. Explicitly enable the monitor after reviewing its target and worker selection.

Switching between workers and local checks returns 409 while the current monitoring incident cycle is open. Recover the local monitor first; for a remote incident, recover the monitor or resolve its record, then retry the switch. This keeps the incident with its original publisher until the cycle is finished. A completed remote cycle is cleared when switching execution location.

On each existing machine, use this checkout and Node 20+:

```env
MONITORBOT_COORDINATOR_URL=https://operator.example.test
MONITORBOT_WORKER_ID=office
MONITORBOT_WORKER_TOKEN=<the-office-token>
```

```sh
npm ci
node bin/monitorbot.mjs worker
# Execute at most one assigned check:
node bin/monitorbot.mjs worker --once
```

HTTPS is required except for loopback fixtures. No daemon/service is installed. Keep private target credentials on trusted workers; environment references in probe definitions must exist on the worker. Assignments can contain inline target credentials where the operator configured them. Workers receive no Git/provider credentials, subscriber addresses, arbitrary command, public-record body or full registry. Dedicated worker tokens cannot call the record/monitor control APIs. Revoke by removing/rotating a worker token in coordinator config and restarting it.

The coordinator issues an assignment ID, fixed monitor ID/definition and expiry. Result JSON accepts only worker/monitor/assignment identity, timestamp, Boolean health, bounded latency/reason, `severity: "notice"` for a certificate that ends soon, and selected HTTP diagnostics. Update the coordinator before the workers: an older coordinator refuses that field. It rechecks assignment and enabled state, filters diagnostics through the configured capture/redaction policy and records worker/location metadata privately. Duplicate submissions replay the acknowledgement. A prepared result resumes after restart without probing again or publishing the record twice. Expired unreported checks add no observation and create no incident.

Changing the probe target, name or other assigned probe fields invalidates outstanding unprepared results; the worker must pull a fresh assignment. While a prepared result is publishing, edits and archives return 409 until replay finishes. Existing prepared publication and duplicate-acknowledgement semantics are retained.

The dashboard lists location/last-seen/connected state. A worker is offline after 60 seconds without a pull/report. Remote monitor health becomes Unknown after max(60 seconds, two intervals) without an observation. No missing worker becomes a synthetic success or outage; uptime aggregation excludes long unobserved gaps. One selected worker's latest actual check drives existing failure thresholds and recovery; no quorum claim is made. Remote publications use the API-owned record path, so they appear in operator record/response workflows. MonitorBot publishes when an outage starts, when it becomes `down`, and when it ends. The public text is the configured one; the reason, which can hold internal addresses, stays in the private history. Text, severity and a manual resolve by an operator stay.

When the status site cannot be reached, the coordinator keeps the result and tries again by itself. The worker continues with its other monitors. A waiting result of a removed or paused monitor is dropped.

`MONITORBOT_DEMO_SIGNIN=true MONITORBOT_DEMO_WORKERS=true npm run demo` creates two fake local worker credentials in its printed temporary metadata; start workers against that loopback coordinator to inspect the flow. Default demo clears inherited workers. `test/workers.test.mjs` launches two actual Node worker processes against a loopback target and verifies central failure/recovery, worker isolation, assignment/replay, stale Unknown and restart completion. This proves software behavior, not independent geographic availability.
