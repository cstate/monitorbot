# Additional local v7 integration source

Research checked 2026-10-30. All provider traffic in acceptance tests is fixture/injected or loopback. A local parser, request transport or manifest is not proof that a vendor account is configured.

## Alert contracts

POST to `/v1/integrations/SOURCE/events` with a dedicated write bearer. Configure `MONITORBOT_ALERT_SOURCES` entries with a fixed `id`, `kind`, `component` and optional severity. The source cannot choose a content path or change the component binding. Custom-template sources have ready-to-copy files under `examples/integrations/`; substitute them using the vendor's documented template engine, then inspect a vendor test event before enabling production publication. These template files are not literal JSON until rendered. Free-form names are omitted where the vendor's string escaping is unclear; the configured component remains the public identity.

| Kind | Input / outage identity / recovery | Source and validation boundary |
| --- | --- | --- |
| `updown` | Raw event array; downtime.id; check.up resolves check.down | [Push API](https://updown.io/api). Other SSL/performance events ignored. No native Authorization-header setup is claimed; use an authenticated operator relay if needed. |
| `better-stack` | Default outgoing incident data; data.id; resolved_at resolves | [Default/API templates](https://betterstack.com/docs/uptime/api/create-outgoing-webhook-integration/). Monitor/comment/ack events ignored. Configure a bearer header. Reopen of an already completed incident id remains ignored. |
| `uptimerobot` | Custom JSON with monitorID, alertType and incidentStartTime; monitor+start identity; type 2 resolves | [Webhook variables](https://help.uptimerobot.com/en/articles/14498593-webhook-integration). Enable JSON/custom headers. SSL/domain events ignored. No v3 definition import is claimed. |
| `hetrixtools` | Raw monitor_id/status/timestamp; private correlation joins offline/online cycles | [Raw payload](https://docs.hetrixtools.com/uptime-monitoring-webhook-notifications/). No claimed native bearer-header support; use an authenticated relay. Shared Cloudflare IPs alone do not authorize requests. |
| `pingdom` | Raw check_id/current_state/state_changed_timestamp; private correlation joins DOWN/UP or FAILING/SUCCESS | [State-change webhooks](https://www.pingdom.com/resources/webhooks/). Test descriptions ignored. BeepManager is a different format. An authenticated relay may be required. |
| `checkly` | Explicit custom JSON; checkId + private cycle; ALERT_RECOVERY resolves ALERT_FAILURE | [Variables](https://www.checklyhq.com/docs/integrations/alerts/webhooks/). Use bearer header, configure failure/recovery and skip reminder events. Degraded/SSL events stay unselected. This source does not claim Checkly HMAC verification; native signing can terminate at a trusted relay. |
| `new-relic` | Explicit workflow JSON; issueId; CLOSED resolves ACTIVATED | [Variables](https://docs.newrelic.com/docs/alerts/get-notified/custom-variables-alert-event-workflows/), [JSON helper](https://docs.newrelic.com/docs/alerts/get-notified/message-templates/). Other states ignored. |
| `site24x7` | Explicit JSON; stable dashboard link + outage Unix time; UP resolves DOWN/CRITICAL/TROUBLE | [Parameters](https://www.site24x7.com/help/admin/configuration-profiles/incident-parameters.html), [headers/JSON setup](https://www.site24x7.com/help/admin/third-party-integration/webhooks.html). Verify your monitor retains the outage timestamp on recovery. |
| `dynatrace` | Minimal custom problem template; PID (unique system id); RESOLVED resolves OPEN | [Template/headers](https://docs.dynatrace.com/docs/analyze-explore-automate/notifications-and-alerting/problem-notifications/webhook-integration), [state/PID contract](https://docs.dynatrace.com/docs/dynatrace-api/environment-api/settings/schemas/builtin-problem-notifications). No raw event-v2/Workflow OAuth app claimed. |
| `jira` | Automation templates; issue.id per outage; resolved template closes | [Automation JSON escaping](https://support.atlassian.com/cloud-automation/docs/jira-smart-values-json-functions/). Filter the rule to deliberate public incidents. Use a new issue per outage; reopening the same completed id is ignored. |

Fixtures in `test/fixtures/integrations/` name the source, date/version, input shape and authentication boundary. Each kind has executable failure/duplicate/update/recovery/restart tests. Pingdom/HetrixTools/Checkly preserve private source correlation metadata with the managed record; stale timestamped recoveries do not resolve a later outage. Correlation fields are excluded from generated Markdown and public record events. Provider account samples may differ; the docs above define the supported contract.

StatusCake remains a relay/recipe: its [verified legacy form](https://www.statuscake.com/kb/knowledge-base/how-to-use-the-web-hook-url/) has Up/Down and a shared token but no stable outage id/event time in that documented payload. A relay must supply a unique cycle before forwarding generic JSON. We have not claimed reliable cross-cycle raw support. Freshping remains export migration (P6). Runscope remains unresolved because current primary payload documentation could not be verified. Existing Alertmanager/Grafana/PagerDuty/Google Cloud/Datadog receivers remain supported.

## Signed Slack app

Prepare the manifest in `examples/slack/manifest.json`, replacing only the HTTPS MonitorBot host. Install it privately in your workspace yourself. It requests `commands`; response URLs return ephemeral results without chat-history/conversation permissions or a bot API token. Set:

```sh
MONITORBOT_SLACK_ENABLED=true
MONITORBOT_SLACK_TEAM_ID=T_REPLACE
MONITORBOT_SLACK_APP_ID=A_REPLACE
MONITORBOT_SLACK_SIGNING_SECRET=REPLACE_PRIVATELY
MONITORBOT_SLACK_USERS='{"U_REPLACE":{"memberId":"alice","scopes":["read","write","control"]}}'
```

A valid Slack signature, timestamp within five minutes, fixed workspace/app and explicit user scope are required. A user-provided name never determines authorization. `/cstate help` lists commands. `create/update/resolve`, maintenance, lead/responders, private tasks/notes, page acknowledgement and cover requests call the existing services. Member parameters accept configured Slack user IDs, `<@USER_ID>` or local member IDs. Example:

```text
/cstate create {"id":"api-outage","title":"API requests failing","severity":"disrupted","affected":["Public API"]}
/cstate update api-outage {"body":"Investigating the database connection."}
/cstate lead api-outage U_REPLACE
/cstate task api-outage {"title":"Verify recovery","assignee":"U_REPLACE"}
/cstate ack PAGE_ID
/cstate resolve api-outage
```

The HTTP handler durably queues and acknowledges before slow Git/FTP publication. Local tests prove that publication has not happened before acknowledgement. Background processing sends the actual result to the signed Slack response URL. Failed replies retry without redoing a completed operation. A process interruption during a non-record mutation asks for dashboard review instead of automatically repeating it. Interactive Resolve and Acknowledge buttons enforce the same scopes. Workspace installation and Slack delivery remain external validation.

Sources: [Slack verification](https://docs.slack.dev/authentication/verifying-requests-from-slack/), [three-second acknowledgement](https://docs.slack.dev/interactivity/implementing-slash-commands/).

## Trusted email-to-incident pipe

`mailparser` handles MIME; HTML/attachments are not published. Configure a fixed source/component; default mode returns a Markdown preview. `publish:true` is an explicit operator decision. `allowResolve:true` permits `X-CState-Action: resolve` only on a known thread. Message-ID deduplicates; References/In-Reply-To thread updates, including after restart. From is ignored for authorization. The trusted local transport or authenticated relay is responsible for deciding which mail reaches the pipe; do not route an unfiltered public mailbox to a publishing source.

```sh
MONITORBOT_MAIL_SOURCES='[{"id":"approved-mail","component":"Public API","publish":false,"allowResolve":false}]'
# The local daemon owns the state/publisher; the pipe uses its private write token.
node bin/monitorbot.mjs mail --source approved-mail --file approved.eml
# Or use stdin from your administrator-controlled local MTA rule:
node mail.js --source approved-mail < approved.eml
```

The endpoint is `POST /v1/mail/approved-mail`, Content-Type `message/rfc822`, with write bearer authorization. It is bounded to 2 MiB, requires Message-ID/plain text and refuses unknown sources. A spoofed From header cannot bypass the token/source binding. Tests exercise actual HTTP MIME intake, previews, duplicates, threaded update/recovery and absent public sender metadata. No public SMTP listener or mailbox credentials are included. [MailParser contract](https://nodemailer.com/extras/mailparser).

## Outbound X and workflow bundles

An optional outbox target `{id:"x",kind:"x",tokenEnv:"X_USER_TOKEN",events:["record.published"]}` posts the public title to `https://api.x.com/2/tweets` using an operator-supplied OAuth user access token. The live X service applies current content/access limits; a rejection stays failed/queued and is never reported as a published post. The transport uses the existing bounded, at-least-once outbox; it does not claim exactly-once social posting, obtain OAuth consent, or purchase API access. Local tests verify the request and confirmed post-id handling. [Current post API](https://docs.x.com/x-api/posts/create-post).

`examples/integrations/jira-*.json` and `zapier-workflow.json` provide executable field/request recipes. Local generic/provider tests exercise their request lifecycle. They are not installed Jira rules or a published Zapier app. Use operator-controlled signature verification before trusting a Catch Hook as an authenticated source.

Support-integrations includes `node scripts/bundle.mjs --url https://YOUR_BRIDGE/ --output FRESH_DIRECTORY` to produce private Crisp/Chatwoot/Intercom/Zendesk install settings. Workspace install/marketplace validation remains separate. Public component/record/theme selection is completed with the shared-contract presentation work in P10.
