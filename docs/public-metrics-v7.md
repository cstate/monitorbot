# Static public metrics

This development feature is newer than v7-r1. Hugo renders local data into SVG, readable tables and the public `index.json.metrics` object. It makes no provider/browser backend request. MonitorBot can optionally prepare and publish selected data through its existing publisher.

## Manual static data

Enable `params.publicMetrics: true` in the site's existing configuration. Leave it unset to keep the current static-only appearance and an empty public metric document.

Create `data/metrics.json`:

```json
{
  "schemaVersion": 1,
  "series": [{
    "id": "api-latency", "title": "API response time", "unit": "ms", "public": true,
    "intervalSeconds": 60, "staleAfterSeconds": 180,
    "points": [
      {"at": "2026-10-29T12:00:00Z", "value": 0},
      {"at": "2026-10-29T12:01:00Z", "value": null},
      {"at": "2026-10-29T12:02:00Z", "value": 28}
    ]
  }]
}
```

Or create `assets/metrics.csv` with header `id,title,unit,at,value,public`. Use one row per sample and a blank value for an unknown observation. `public` must be exactly `true` to display it. JSON lives in `data`; CSV lives in `assets` because Hugo 0.158's automatic data loader rejects raw CSV row arrays under `data`. Hugo's resource unmarshaller handles this CSV without a preprocessing server or network call.

Manual JSON/CSV wins over a generated series with the same id. Only explicitly public series are rendered/exported. Timestamp offsets normalize to UTC with millisecond precision retained. Zero is an observation; null and gaps break the chart. Old data shows its age/unknown current value rather than a synthetic success. Charts are static SVG; a disclosure exposes the most recent 30 samples in a table. The full public points remain in `index.json`.

Schema: `cstate/test/fixtures/v7-metrics.schema.json`. Existing API version 2.1 and incident/record fields remain compatible. The embed exports `selectMetrics(data, {ids, now})`, returning only public selected series and a null current value for stale/gap samples; widget display controls are a later plan-006 task.

## Optional MonitorBot publication

All metric management is authenticated. Reads need `read`; changes need `control`. The public site never receives a private token.

- `GET /v1/metrics`: private configured/ingested series.
- `POST /v1/metrics`: ingest a schema document or one metric; visibility defaults to false.
- `POST /v1/metrics/from-monitors`: prepare selected local `latency` or duration-weighted `availability` series. Supply `series:[{id,monitorId,kind,title,public}]` and optional ISO `from`/`to`.
- `POST /v1/metrics/collect`: run configured provider sources; optional `id`, `from`, `to`.
- `POST /v1/metrics/publish` with `{}`: publish only selected public series to **`data/monitorbot/metrics.json`**, the sole additional allowlisted path. Rebuild/normal host automation then updates the static site.

Definitions/samples persist privately. Each metric has at most 5000 finite/null points, sorted/deduplicated by timestamp; capacity is 100 series. Provider query/auth fields never enter the normalized public document. Failed ingestion restores previous state. Dry-run publication returns the preview document without deployment.

Latency exports use real check timestamps and preserve failed/absent latency as gaps. Availability weights observed durations, excludes unobserved gaps over an hour consistently with the existing private metric model, and emits null where a bucket has no observations. It is measured availability, not a guarantee covering unmonitored periods.

## Collector source contracts

Configure optional `MONITORBOT_METRIC_SOURCES` as a JSON array. Collectors run only when explicitly requested or when polling is explicitly enabled; opening the dashboard or starting the static site makes no vendor call. Set `MONITORBOT_METRIC_POLL_SECONDS=60` (minimum 30) for optional polling and `MONITORBOT_METRIC_AUTO_PUBLISH=true` for explicit public-series publication after a successful poll. Both default off. Each source may set `windowSeconds` (default 86400), bounding retained collection history without rewriting queries. Manual historical-file ingestion remains available. Credentials use environment variable references, never literal values in public data.

```json
[
  {"id":"api-prom","kind":"prometheus","url":"http://prometheus:9090/","query":"avg(api_duration_seconds)","unit":"ms","scale":1000,"title":"API response time","public":true,"intervalSeconds":60},
  {"id":"api-pingdom","kind":"pingdom","checkId":123,"tokenEnv":"PINGDOM_METRIC_TOKEN","resolution":"hour","title":"API response time","public":false},
  {"id":"api-datadog","kind":"datadog","url":"https://api.datadoghq.eu/","query":"avg:api.duration{env:production}","apiKeyEnv":"DD_API_KEY","appKeyEnv":"DD_APP_KEY","unit":"ms","title":"API response time","public":false},
  {"id":"api-newrelic","kind":"new-relic","accountId":123,"query":"SELECT average(duration) AS value FROM Transaction SINCE 1 hour ago TIMESERIES 1 minute","valueField":"value","tokenEnv":"NR_USER_KEY","unit":"s","title":"API response time","public":false}
]
```

- [Prometheus range queries](https://prometheus.io/docs/prometheus/latest/querying/api/#range-queries): Unix-second matrix values; NaN/Inf become gaps. A query must return one series, or `labels` must select one. Optional bearer `tokenEnv`.
- [Pingdom performance](https://docs.pingdom.com/api/): hour/day/week interval arrays, milliseconds for response time; `value:"availability"` produces percent over observed uptime+downtime, excluding unmonitored time. No observations produce null.
- [Datadog v2 timeseries](https://docs.datadoghq.com/api/latest/metrics/query-timeseries-data-across-multiple-products/): milliseconds and aligned value arrays. Configured site/region origin, API/application keys or `bearerTokenEnv`, and one aggregate query. Returned sample spacing is retained.
- [New Relic NerdGraph/NRQL](https://docs.newrelic.com/docs/apis/nerdgraph/examples/nerdgraph-nrql-tutorial/): configured account, TIMESERIES and numeric `value` alias; no FACET series. The NRQL query explicitly owns its time range; the collector does not rewrite its query text. Configure the EU origin when required.

Units/scaling must describe the selected query. Credentials and account-side permissions still need an operator for real use. Development tests send real HTTP requests only to a loopback fixture that returns documented provider shapes; no vendor account has been queried.

```sh
node --test test/public-metrics.test.mjs
node ../../cstate/scripts/verify-public-metrics.mjs
```

The local demo also publishes real loopback probe latency into a copied Hugo site for rendered acceptance. This is distinct from real provider compatibility.
