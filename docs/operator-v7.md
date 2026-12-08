# Local v7 operator workflows

Start the credential-free copied-site stack with `npm run demo`. Open its dashboard and use the local token printed by the demo. All authoring is against the temporary site. A normal setup starts in dry-run mode.

The dashboard supports monitor definitions, private history/diagnostics, API-owned incidents and all eight operational record types, component inventory, subscribers, public metrics, on-call and imports. Read-only tokens can inspect health/history; definition access, export, monitor changes, subscribers and metrics require control. Record writes require write. The server enforces these scopes.

## Monitor lifecycle

Edit validates the same fields as initial configuration. A monitor's id/type are immutable. Config-file edits become persisted local overrides; imported/managed definitions stay in the private state. Pause is a temporary execution override; disable changes the stored definition. Clone requires a new id and starts paused; cloned heartbeats get a new secret. Archive (including HTTP DELETE) retains samples and public incidents, removes it from execution, and persists even for config-file monitors. Restore starts paused. Archive does not claim an outage is resolved: restore/recover or update the public incident deliberately. Edits during an active check return 409; retry once it finishes.

Definitions and exports redact credential-like fields. A masked value is preserved on edit. `GET /v1/monitors/export?includeSecrets=true` explicitly exports full definitions for private backups. Redacted files are review artifacts, not credential-complete migrations.

HTTP/API forms support method, authentication/environment references, headers, JSON/text body, expected statuses and assertions. Protocol and heartbeat forms expose their own fields. Advanced JSON remains available. Detailed HTTP bodies are off by default. Enable `diagnostics.body` only for a selected monitor; bounded excerpts and selected headers remain private. Known request credentials and sensitive keys are redacted. Retention defaults to seven days/100 detailed samples; configure `diagnostics.retentionDays` (1–30), `maxSamples` (1–1000), `maxBodyBytes` (0–16384) and `headers`. Remaining health/latency history retains the existing sample limit. Avoid body capture for responses containing personal data or unstructured secrets that cannot be recognized from request credentials.

## Records and inventory

Preview returns validated Markdown/path without persistence or publication. Publish uses RecordService revision checks and idempotency keys. Edit/resolve reuses the returned revision. The list covers API-owned records; legacy automatically generated incident files remain owned by the probe publisher. Operational records do not count as outages. Component publication shows the exact inventory before writing the fixed site-data path. Subscriber imports never send mail merely because a file is loaded.

## CLI and curl

Use an environment token, never a URL token. Remote endpoints require HTTPS.

```sh
node control.js monitor-show api
node control.js monitor-edit api edit.json
node control.js monitor-clone api clone.json
node control.js archive api
node control.js restore api
node control.js monitor-export
node control.js preview incident.json
```

`edit.json` can be `{"name":"Public API","interval":60,"diagnostics":{"body":false}}`. `clone.json` must contain a new `id` and may contain `name`. Generic `node control.js request METHOD v1/path body.json` covers every documented endpoint.

```sh
curl --fail-with-body "$MONITORBOT_API_URL/v1/monitors/api" -H "Authorization: Bearer $MONITORBOT_API_TOKEN"
curl --fail-with-body -X PATCH "$MONITORBOT_API_URL/v1/monitors/api" -H "Authorization: Bearer $MONITORBOT_API_TOKEN" -H 'Content-Type: application/json' --data-binary @edit.json
curl --fail-with-body -X POST "$MONITORBOT_API_URL/v1/monitors/api/clone" -H "Authorization: Bearer $MONITORBOT_API_TOKEN" -H 'Content-Type: application/json' --data-binary @clone.json
curl --fail-with-body -X POST "$MONITORBOT_API_URL/v1/monitors/api/archive" -H "Authorization: Bearer $MONITORBOT_API_TOKEN" -H 'Content-Type: application/json' --data '{}'
curl --fail-with-body -X POST "$MONITORBOT_API_URL/v1/monitors/api/restore" -H "Authorization: Bearer $MONITORBOT_API_TOKEN" -H 'Content-Type: application/json' --data '{}'
curl --fail-with-body -X POST "$MONITORBOT_API_URL/v1/records/preview" -H "Authorization: Bearer $MONITORBOT_API_TOKEN" -H 'Content-Type: application/json' --data-binary @incident.json
```

Local verification includes actual HTTP 503 diagnostics, persisted configured/managed edits, cloned heartbeat secrets, archive/restart/restore, rejected invalid/busy edits, HTTP scope checks, side-effect-free record previews, and desktop/mobile authoring into a temporary Hugo site. Provider delivery and production deployment are separate results.

## Operator design repairs

The v7 dashboard puts active incidents first and provides search/state filters. Its selected view is stored in the URL; mobile uses a View selector. Updated age identifies the loaded snapshot, and Refresh view reloads the current panel. Monitor states and actions, metric/subscriber fields and shift schedule identity remain available in mobile rows.

Metrics supports typed observation entry (including explicit missing samples and zero), retaining existing series history/visibility. Components supports typed private upstream snapshots. Schedule and route windows, exclusions and overrides have ordinary controls; advanced JSON remains available. Known monitors/components can be selected. Saving private data still does not publish it: use the existing explicit Publish selected controls.

Validation preserves input and places error feedback near the field/action. This does not change the server's authorization, idempotency or publication contracts.
