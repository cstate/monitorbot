# Local v7 migration and upstream services

No external account is required. Use a saved export or local public-feed fixture. `npm run demo` enables the optional static upstream section on its copied site. It never starts remote polling or delivery integrations from inherited environment settings.

## Reviewed migration

The dashboard's Import → History & subscriber migration previews counts, unsupported fields and conflicts before enabling Apply. Import writes through the existing publisher, never overwrites a different managed record, imports monitors paused, and suppresses record/subscriber notification events. Newly imported active email addresses become pending; unsubscribed/suppressed addresses stay suppressed. Applying a migration does not send confirmation mail.

Canonical JSON:

```json
{
  "schemaVersion": 1,
  "kind": "cstate-export",
  "records": [{"id":"old-api-outage","recordType":"incident","title":"API outage","date":"2023-12-31T23:30:00-05:00","state":"completed","resolvedAt":"2024-01-01T01:00:00-05:00","severity":"disrupted","affected":["API, North"],"body":"Original public history"}],
  "monitors": [{"id":"api","type":"http","name":"API, North","url":"https://example.com/","enabled":false}],
  "samples": [{"monitorId":"api","at":"2024-01-01T01:00:00-05:00","ok":true,"latencyMs":0}],
  "subscribers": [{"email":"reader@example.com","status":"unsubscribed","preferences":{"components":["API, North"]}}]
}
```

All nine record kinds use the existing record validation. Canonical records require original dates and explicit unique ids. Incident resolution times retain their original offset/instant. Missing historical resolution time remains unknown, rather than becoming the import time. Components remain exact strings (including commas). Unknown fields are reported and omitted; migrate custom frontmatter separately. A collision in the destination publisher is rejected; preview cannot inspect every remote/manual file.

Optional CSV strings replace their corresponding JSON arrays:

- `incidentCSV`: headers `id,title,date,state,resolvedAt,severity,affected,body`; affected is a quoted JSON array. Additional supported record fields may be columns. Use true/false for pin.
- `sampleCSV`: headers `monitorId,at,ok,latencyMs`; ok is true/false, blank latency is unknown and zero stays zero.
- `subscriberCSV`: headers `email,status,components,events,recordTypes`; preference lists are JSON arrays. No subscriber token, push secret or management link is imported.

Sample histories merge by monitor/timestamp without replacing an existing observation. They retain original instants and unknown/zero latency. Imported samples survive the ordinary 30-day probe cleanup, up to the existing 50,000 samples per monitor; preview rejects an import that already exceeds that capacity. New samples eventually rotate the oldest entries at the same capacity. No historic probe success is invented between gaps. Current diagnostics/reasons are excluded from backups/import samples.

`GET /v1/migrations/export` creates a **private** backup containing subscriber addresses. It omits tokens, private response notes, source-correlation metadata and detailed diagnostics. Monitor credentials are redacted unless `includeSecrets=true` is explicitly requested with control scope. Redacted exports may need credential repair before import (especially heartbeats). Archived source definitions restore paused with their history; they never activate automatically.

To move an existing cState site without its old backend:

```sh
node bin/monitorbot.mjs migrate export-site --directory /path/to/site > history.json
# Equivalent: node migrate.js export-site --directory /path/to/site
```

This reads YAML/JSON-frontmatter Markdown under supported content sections. Unsupported frontmatter/extra fields and section mismatches are reported in the document. Body indentation is retained. It does not read `.env`, backend state, tokens or unrelated files. Preview the resulting document before applying.

A verified provider mapping accepts `{format:"statuspage-incidents",incidents:[...]}` with optional `componentNames` by id. It maps the documented [public history contract](https://www.githubstatus.com/api), original dates/resolutions, impact, components and ordered public updates. This is a saved-document importer, not an account API fetch. Freshping and other unverified history formats must be converted to canonical input; no native undocumented exporter/importer is advertised.

API flow (control scope):

```sh
node control.js request POST v1/migrations/preview preview-request.json
node control.js request POST v1/migrations/apply apply-request.json
node control.js request GET v1/migrations/export
```

Both request files contain `document`; apply also carries `expectedHash` returned by preview. Apply is refused in dry-run mode. Large migrations use batches (up to 1,000 records/monitors, 100,000 samples, 10,000 email addresses within the 10 MiB request limit). Publication can partially finish if a destination fails; retry the same document/preview after resolving its error. Existing matching records/samples/subscribers are skipped without duplicate notifications.

## Independent upstream status

Hugo renders manual `data/upstreams.json` or explicitly published `data/monitorbot/upstreams.json` when `params.upstreamComponents: true`. Each entry also needs public true. Manual ids override generated ids. Only the normalized fields below enter public JSON; credentials or arbitrary extra fields are discarded.

```json
{"schemaVersion":1,"components":[{"id":"provider-api","name":"Provider API","source":"Example provider","url":"https://status.example.com/","status":"down","observedAt":"2026-10-30T00:00:00Z","maxAgeSeconds":900,"public":true}]}
```

Supported states are ok, notice, disrupted, down and unknown. Missing/stale/future observations display Unknown. Upstream rows remain separate from your systems: they never affect summaryStatus, incidents, on-call pages, subscriber events or uptime. The generated site makes no runtime upstream request. Rebuild to refresh its snapshot/freshness; live polling belongs to optional MonitorBot.

The Components screen saves snapshots privately, selects public entries and publishes the fixed upstream data path. Manual source edits remain possible without a backend. Suggest a service links to MonitorBot's issue form.

Optional configured read-only sources:

```sh
MONITORBOT_UPSTREAM_SOURCES='[{"id":"provider-api","name":"Provider API","kind":"statuspage","url":"https://status.example.com/api/v2/summary.json","publicURL":"https://status.example.com/","componentId":"COMPONENT_ID","public":false,"maxAgeSeconds":900}]'
MONITORBOT_UPSTREAM_POLL_SECONDS=0
MONITORBOT_UPSTREAM_AUTO_PUBLISH=false
```

Use `cstate` with an optional exact component name, `statuspage` with componentId/name, or `rss`/`atom`. Feed adapters show the newest update with Unknown unless an explicit `statusMap` maps structured category terms, for example firing→down/resolved→ok. Ordinary prose is never guessed into operational status. No universal provider catalog or HTML scraping is included. URLs are configured by the operator, use HTTPS (HTTP only for loopback fixtures), and never contain account credentials. Polling defaults off, minimum 60 seconds; collection failures retain the prior timestamp so it becomes stale. Automatic publication defaults off; selection stays explicit.

Private routes are `/v1/upstreams` (GET/POST), `/collect` and `/publish` (POST). All require control scope. The public `index.json.upstreams` document is additive and default-empty.

Verification: JSON and three CSV formats; multi-year site/export round trips; exact resolution/components, unknown timestamps, zero/gaps, pause/suppression/restart/no-event behavior; raw public cState/Statuspage/Atom/RSS through a real loopback HTTP server; both skins/default-off/manual precedence/stale Unknown/no-outage impact. Actual browser preview/apply and upstream publication into a copied site pass, with 390px and desktop screenshots. A fresh Hugo build contains both migrated detail routes and correct dates. Hugo 0.158's live watcher omitted one of two simultaneously created routes in the drill; cold-build acceptance is recorded separately instead of claiming that warm preview succeeded. No provider account was accessed.
