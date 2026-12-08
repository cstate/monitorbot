# Changelog

## Unreleased Slack alerts — 2026-12-07

- `MONITORBOT_SLACK_WEBHOOK_URL` posts check failures, recoveries and incident opened, updated, reopened and resolved events to a Slack channel. Messages use Block Kit with a plain-text fallback and show the service, state, time, severity and an incident or status-page link.
- Slack targets keep message order, retry server errors and timeouts up to 8 times, honor `Retry-After`, and drop 4xx answers with a log line. An invalid URL or a full outbox turns Slack off or skips the message; checks never fail because of Slack. Logs never include the webhook URL.
- `monitorbot slack-test` sends a test message. `monitorbot doctor` reports `slackWebhook` when the URL is set.
- Outbox items for removed targets no longer take batch slots from other targets.

## Unreleased dashboard icon and disclosure polish — 2026-11-01

- Applied self-hosted Phosphor Regular icons to navigation and actions, with explicit monitor-detail chevrons and trailing native-disclosure chevrons throughout the console.
- Unified action pills and 44px targets, improved narrow table/phone row alignment, and kept exact observation timestamps available alongside readable relative ages. Ages continue advancing while the console stays open.
- Retained native disclosure keyboard behavior, reduced motion, light/dark contrast, existing scopes and the private API boundary. The Astro brand page now documents icon sizes, labels and disclosure behavior.

## Unreleased workflow correctness — 2026-10-31

- Public uptime honors each remote observation's maximum gap instead of filling missing intervals with healthy values.
- Reject worker/local execution switches while a monitoring incident cycle is open; completed remote cycles are cleared when the switch is accepted.
- Reject results for superseded probe definitions, issue fresh assignments and hold monitor edits/archives while prepared publications finish. Added handoff, restart, gap and replay regressions.

## Unreleased dashboard follow-up — 2026-10-31

- Applied the exact cState identity, ember actions, adaptive light/dark colors and compact desktop sidebar to the web console; phone navigation retains its native View selector.
- Separated connection entry from the authenticated workspace. Disconnected users no longer see unusable monitor/navigation/export controls. Added explicit connecting/error/retry states, field focus and token disconnect; existing local sign-in, capabilities and scopes remain.

- Collapse completed connection setup, retain one refresh action per view and show Last check on mobile.
- Preserve requested cover status for read-only viewers. Native cState apps remain clients of the MonitorBot CLI/service.

## Unreleased operator design repairs — 2026-10-30

- Active incidents lead the searchable/filterable record stream. Errors appear beside their fields with visible recovery and preserved input.
- Mobile views retain full monitor states/actions, subscriber/metric fields and shift schedule identity; navigation has a native view selector and URL state. Loaded-state age and refresh are explicit.
- Added typed observation/upstream forms, schedule/routing window/override/date controls and monitor/component selectors; advanced JSON imports remain available. Private API and publication contracts are unchanged.


## 1.1.0-dev.0 — local v7 completion, 2026-10-30

- Confirmed customer subscriptions, component/record preferences, suppression/import/export, durable delivery, VAPID browser push and SMS request transports; separate on-call delivery.
- Public metric exports and four collector contracts; private monitor editing/archives/diagnostics; timezone-aware schedules, repeat escalation, response tasks and maintenance.
- Ten additional raw/template alert lifecycles, signed Slack commands, trusted MIME intake, X transport, migration/export and public upstream snapshots. Provider accounts remain unconnected.
- Optional local team sign-in, roles/audit, trusted identity proxy and full-site proxy recipes. Dedicated remote workers reuse probes and central publication; missing observations remain Unknown.
- Native-client API flows and installable dashboard shell; explicit agent publication examples.
- Reviewed npm file lists, complete container COPY graph, local source/checksum preparation and clean-package checks. Docker runtime, signed native UI/push, real providers and public installs remain separate validation.

These source changes are newer than the published v7-r1 companions. No package or release is published by local preparation.
