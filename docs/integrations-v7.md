# cState v7 integration coverage

Checked against primary vendor documentation on 2026-10-30. See [additional source contracts and install bundles](integration-source-v7.md) for current fixtures, templates and exact limits. This development work is newer than v7-r1 and is not published. A provider name here does not mean a connected account or certified marketplace app. Credentials stay in MonitorBot or the private support bridge; the public Hugo site stays static.

## Concise current matrix

| Priority | Capability / services | Current evidence |
| --- | --- | --- |
| 1 | Customer SMTP confirmation/preferences; operator SMTP/ntfy; optional SMS/voice/browser push | Actual loopback SMTP and ntfy capture; provider SMS/voice/push contracts. Real delivery pending. |
| 2 | Monitoring: HTTP/API, heartbeat, ping, TCP, UDP, DNS, SSL; seven provider imports | Real local probes and paused import flows; provider export/pagination fixtures. No accounts connected. |
| 3 | Public metrics: static JSON/CSV plus Prometheus, Pingdom, Datadog v2, New Relic collectors | Both-skin static charts and exact loopback request/response contracts. Real queries pending. |
| 4 | Alertmanager, Grafana, PagerDuty, Google Cloud, Datadog; Updown, Better Stack, Pingdom, HetrixTools; Checkly, UptimeRobot, New Relic, Site24x7, Dynatrace, Jira templates | Local outage/duplicate/update/recovery/restart lifecycles. Raw vs template/relay details below. |
| 5 | Signed Slack incident/on-call controls; trusted MIME intake; webhook/API; outbound Slack/Discord/Telegram/Teams/Google Chat/Mattermost/ntfy/X | Actual local handlers and injected transport tests. Workspace/mailbox/social account setup pending. |
| 6 | Floating widget/badge and public support selection/theme for Intercom, Crisp, Chatwoot, Zendesk | Actual desktop/mobile public panels; signed local Canvas and install bundles. Provider installation pending. |
| 7 | Teams/private pages, audiences, dedicated workers, native clients | Role/session/deny tests, actual protected Caddy output and two local workers; native builds and typed client drill. OIDC hosting, real regions and native screen/push proof pending. |
| 8 | Zapier/Jira workflow recipes, StatusCake relay, Freshping migration, Runscope | Tested workflow templates; StatusCake requires cycle-producing relay; saved Freshping export transformation only; Runscope unresolved. |

## Working in this source tree

- Seven paused, reviewed import adapters: Pingdom, UptimeRobot, Better Stack, Uptime Kuma export, HetrixTools, Sentry Cron and Oh Dear. See [monitoring-v7.md](monitoring-v7.md) for type and export limitations.
- HTTP/API, heartbeat/cron, ping, TCP, UDP, DNS and SSL probes, private uptime/latency history, optional public metric publication and curl controls.
- Authenticated alert receivers: Alertmanager, Grafana, PagerDuty v3, Google Cloud Monitoring 1.2, Datadog with the explicit template below, a generic event shape, ten additional raw/template alert contracts, signed Slack command source and trusted MIME intake. These create/resolve incidents through the existing publisher and feed configured on-call routing. Provider-side test alerts still need a real account.
- Outbound Slack, Discord, Telegram, Teams Workflows, Google Chat, Mattermost and ntfy alerts; signed generic events with durable retry. Email via SMTP, ntfy push and optional Twilio calls for on-call.
- Floating card/compact/footer badge and custom events in html-embed. Private support bridge for Crisp/Chatwoot iframe panels, Intercom signed Canvas and a Zendesk remote-app recipe.

## Alert receiver setup

Configure a fixed component for each source. Keep the API on your private network or put it behind your existing HTTPS proxy when a cloud vendor must call it. Give that vendor a dedicated write-scoped token. Most alert senders can configure an Authorization header; an ordinary bearer token is not the HMAC signature used by the separate generic `/v1/hooks` route.

```sh
MONITORBOT_API_TOKENS='[{"token":"REPLACE_WITH_32_OR_MORE_RANDOM_CHARACTERS","scopes":["write"]}]'
MONITORBOT_ALERT_SOURCES='[{"id":"infra","kind":"alertmanager","component":"Public API","severity":"disrupted"}]'
```

POST JSON to `/v1/integrations/infra/events`, with `Authorization: Bearer <token>`. Kinds include `alertmanager`, `grafana`, `pagerduty`, `google-cloud`, `datadog`, `generic` and the ten source/template kinds in [additional contracts](integration-source-v7.md). At most 100 alerts per request. Set an on-call route with `affected:["Public API"]` to page the matching schedule. Dry run previews publications without changing public incidents or paging anyone.

Alertmanager/Grafana use each alert's fingerprint and startsAt to distinguish outage cycles. Configure resolved notifications. PagerDuty uses the incident id; acknowledged and unrelated events are ignored. Reopening the same resolved PagerDuty incident is not a new outage cycle in this adapter. Google Cloud uses incident_id and open/closed. Generic producers must supply a unique id per outage cycle and reuse it for recovery. Unknown resolved incidents do not create resolved-history noise. Request retries reuse existing records. Late repeats cannot reopen a completed outage.

For a generic producer, Jira automation or a transformed webhook:

```sh
curl --fail-with-body "$MONITORBOT_URL/v1/integrations/infra/events" \
  -H "Authorization: Bearer $MONITORBOT_TOKEN" -H 'Content-Type: application/json' \
  --data '{"id":"deploy-123-outage-1","ok":false,"title":"API requests are failing"}'
# Recovery: same id, ok:true. Configure this source's kind as generic.
```

Datadog's webhook payload template (JSON; add the Authorization header in Datadog):

```json
{"cycle":"$ALERT_CYCLE_KEY","transition":"$ALERT_TRANSITION","title":"$ALERT_TITLE"}
```

Triggered/Re-Triggered create/update; Recovered resolves. Warn, No Data and Renotify are ignored until the operator deliberately chooses their public-status policy. The receiver does not publish arbitrary provider annotations, private URLs or stack traces as Markdown bodies.

For controls not assigned a shorthand command, the existing CLI now accepts:

```sh
node control.js request POST v1/oncall/pages page.json
node control.js request POST v1/components/sync components.json
```

## Monitoring and incident sources

“Recipe” means the vendor supports the transport but a transformation or operator workflow must be configured. It is not a native adapter in this tree.

| Service | Current cState support and next step | Primary source |
| --- | --- | --- |
| Checkly | Implemented custom-template failure/recovery parser and private cycle correlation; reminders/degraded/SSL ignored. Local tested; provider validation pending. | [Webhooks](https://www.checklyhq.com/docs/integrations/alerts/webhooks/) |
| Datadog | Working templated alert/recovery receiver; configure the template above. Importing Datadog synthetic definitions is separate work. | [Webhook variables/auth](https://docs.datadoghq.com/integrations/webhooks/) |
| New Relic | Implemented workflow JSON template using issueId/state and JSON escaping. Local tested; provider validation pending. | [Alert workflows](https://docs.newrelic.com/docs/alerts/get-notified/alert-event-workflows/) |
| PagerDuty | Working v3 triggered/resolved receiver with custom bearer header. Other incident events and OAuth installation are not implemented. | [V3 events and custom headers](https://docs.pagerduty.com/developer/webhooks-overview) |
| Pingdom | Implemented raw uptime/transaction state-change parser and recurring-cycle correlation; test events ignored. Local tested; authenticated relay/provider validation may be required. | [API](https://docs.pingdom.com/api/) |
| Prometheus | Working Alertmanager firing/resolved receiver. Point webhook_configs to the receiver with http_config.authorization; enable send_resolved. | [Webhook receiver configuration](https://prometheus.io/docs/alerting/latest/configuration/#webhook_config) |
| Freshping | Migration-only priority: Freshworks disabled free accounts and stopped renewals from March 6, 2026; remaining paid accounts last to expiry. Saved exports can be transformed into MonitorBot JSON. No Freshping-specific importer or new live connector is claimed. | [Freshworks deprecation FAQ](https://support.freshping.io/support/solutions/articles/50000011808-freshping-deprecation-frequently-asked-questions) |
| Grafana | Working grouped firing/resolved receiver with per-alert fingerprint. Configure a webhook contact point and bearer Authorization. | [Webhook payload](https://grafana.com/docs/grafana-cloud/observe-and-act/alert-and-measure-reliability/alerting/configure-notifications/manage-contact-points/integrations/webhook-notifier/) |
| Better Uptime / Better Stack | Implemented raw outgoing incident parser plus monitor import. Local tested; configure bearer header; provider validation pending. | [Current API](https://betterstack.com/docs/uptime/api/list-all-existing-monitors/) |
| HetrixTools | Implemented raw online/offline parser and private timestamped cycle correlation plus v3 import. Local tested; authenticated relay/provider validation required. | [Webhook format](https://docs.hetrixtools.com/webhook-notifications/) |
| Runscope | Research unresolved: current vendor documentation could not be verified reliably. Do not advertise a working connector. Existing operator-owned result exporters can call the generic API. | [Vendor docs entry](https://www.runscope.com/docs/) |
| Site24x7 | Implemented custom JSON template with dashboard link/outage time. Local tested; verify recovery time substitution with provider. | [Webhook configuration](https://www.site24x7.com/help/admin/third-party-integration/webhooks.html) |
| StatusCake | Recipe requiring an explicit payload transformation; vendor offers webhook alerting. No native parser or monitor import yet. | [Supported integrations](https://www.statuscake.com/integrations/) |
| UptimeRobot | Implemented current custom JSON alert template with incidentStartTime and v2/legacy definition import. Local tested; provider validation pending; v3 definition import remains separate. | [Legacy API](https://uptimerobot.com/api/legacy/) |
| Updown.io | Implemented raw check.down/check.up event arrays keyed by downtime id. Local tested; authenticated relay/provider validation may be required. | [Push API](https://updown.io/api) |
| Webhook to Incident | Working generic receiver plus the existing signed create/run hooks. Fixed component binding; publication uses the configured Git/local/FTP provider. | [Local API guide](monitoring-v7.md) |
| Email to Incident | Implemented trusted local .eml/stdin pipe and authenticated MIME intake. Preview by default; explicit source publication and threaded resolution. Local tested; mailbox transport remains operator setup. | [API boundary](monitoring-v7.md) |
| Google Cloud Monitoring | Working 1.2 open/closed receiver; configure bearer authentication at an operator-controlled relay if the chosen notification channel cannot send it. Pub/Sub requires its own consumer. | [Notification schema/transports](https://docs.cloud.google.com/monitoring/support/notification-options) |
| API | Working curl/Node/CI create, update, resolve, components, uptime, monitor and on-call controls. | [OpenAPI](../api/openapi.json) |
| Dynatrace | Implemented custom problem template using unique PID and OPEN/RESOLVED. Local tested; provider validation pending. | [Custom webhooks](https://docs.dynatrace.com/docs/analyze-explore-automate/notifications-and-alerting/problem-notifications/webhook-integration) |
| Sentry | Working Cron-definition import. Error tracking and Uptime HTTP definitions are not imported; route deliberate alerts through a workflow/bridge. | [Cron API](https://docs.sentry.io/api/crons/retrieve-monitors-for-an-organization/) |
| Oh Dear | Working HTTP/ping/TCP monitor import; supported request options are reviewed while paused. Full browser/AI/other check types are skipped. | [Monitors API](https://ohdear.app/docs/api/monitors) |
| Uptime Kuma | Working monitorList/legacy backup import for compatible types. Current Kuma's internal Socket.IO interface is not a public REST API; obtain an operator export. | [Internal API](https://github.com/louislam/uptime-kuma/wiki/Internal-API) |

## Notifications, support and editing

| Service | Current cState support and next step | Primary source |
| --- | --- | --- |
| X | Implemented optional OAuth user-token text-post transport via durable outbox. Local contract tested; user consent/account access and actual posting remain unverified. | [X developer platform](https://developer.twitter.com/) |
| Slack | Implemented signed slash commands/interactivity, workspace/user scopes and private install manifest, alongside outbound messages. Local tested; workspace installation/delivery pending. | [Incoming webhooks](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/) |
| Intercom | Working local signed Canvas endpoint in private support-integrations repo; install/configure a private workspace app. The public floating widget is independent. | [Canvas](https://developers.intercom.com/docs/canvas-kit) |
| Microsoft Teams | Working Adaptive Card envelope for a Teams Workflows webhook. Use Workflows, since old Office 365 connector webhooks were retired in May 2026. | [Microsoft retirement notice](https://devblogs.microsoft.com/microsoft365dev/retirement-of-office-365-connectors-within-microsoft-teams/) |
| Discord | Alerts as embeds with a colour for each level; `allowed_mentions` stops mentions. Tested against a local mock. | [Webhook API](https://discord.com/developers/docs/resources/webhook) |
| Telegram, Mattermost, ntfy | Alerts through the Bot API, an incoming webhook and a topic. Tested against a local mock. | [Telegram](https://core.telegram.org/bots/api#sendmessage), [Mattermost](https://developers.mattermost.com/integrate/webhooks/incoming/), [ntfy](https://docs.ntfy.sh/publish/) |
| Google Chat | Working incoming webhook text payload. | [Incoming webhook guide](https://developers.google.com/workspace/chat/quickstart/webhooks) |
| Zendesk | Private remote-app manifest/iframe recipe in support-integrations; no customer-ticket mutations or certified marketplace app. | [ZAF](https://developer.zendesk.com/documentation/apps/app-developer-guide/using-the-apps-framework/) |
| Zapier | Executable inbound/outbound Webhooks recipe with local receiver lifecycle proof. Template/recipe; no installed or published app. | [Custom requests](https://help.zapier.com/hc/en-us/articles/8496326446989-Send-webhooks-in-Zap-workflows) |
| Jira | Implemented automation templates keyed per issue/outage and local lifecycle tests. Template/recipe; not an installed rule or OAuth app. | [Automation action](https://support.atlassian.com/cloud-automation/docs/jira-automation-actions/) |
| Crisp | Private iframe panel schema and running bridge; no conversation access required. | [Iframe widgets](https://docs.crisp.chat/guides/plugins/widgets/iframe-widget/) |
| Chatwoot | Private Dashboard App URL recipe using the same panel, ignoring customer context. | [Dashboard apps](https://app.chatwoot.com/hc/user-guide/articles/1677691702-how-to-use-dashboard-apps) |

## External metrics

Local probe latency/uptime, optional public static metric publication/charts and explicit read-only collectors are implemented in the development source. [Public metrics setup](public-metrics-v7.md) covers selected queries, visibility, units and local contract tests. Provider accounts remain unconnected. Scheduled polling is opt-in; provider-specific historical migration is separate from metric-window collection/manual backfill. The contracts below are now exercised by loopback fixtures:

| Source | Contract and work remaining |
| --- | --- |
| Pingdom Metrics | [summary.performance](https://docs.pingdom.com/api/) returns interval response times and optional uptime/downtime. Collector must preserve interval resolution and unmonitored time. |
| Datadog Metrics | [Timeseries API](https://docs.datadoghq.com/api/latest/metrics/query-timeseries-points/) supports queries; vendor recommends v2 for new collectors. Configure site/region, permission and units. |
| New Relic Metrics | [NRQL/NerdGraph](https://docs.newrelic.com/docs/nrql/get-started/introduction-nrql-new-relics-query-language/) supports queried timeseries. Needs explicit account/query and bounded publication of public aggregates. |
| Prometheus Metrics | [query_range](https://prometheus.io/docs/prometheus/latest/querying/api/#range-queries) provides timestamp/value matrices. Needs configured query/step, unit mapping, stale-value handling and static JSON publication. |

## Instatus comparison and intentional boundaries

[Instatus monitor types](https://instatus.com/help/monitoring/types), [API](https://instatus.com/help/api), [on-call](https://instatus.com/help/incident-response/on-call) and [integrations](https://instatus.com/help/integrations) informed this expansion. cState remains a static publisher with an optional self-hosted monitoring/response process. We do not claim Instatus parity: a hosted global probe fleet, managed push/mobile operations, telephony operations, multi-tenant hosted accounts and vendor OAuth installations remain outside local validation. MIME intake and four provider metric collector contracts now exist in source. Own SMTP, ntfy and voice credentials enable on-call without a cState plan gate.

Tests prove local source behavior and documented request shapes. Only real provider installation and delivery can establish account-specific compatibility. No customer accounts, notifications, marketplace listings, stable releases or v7 release were changed while implementing this expansion.
