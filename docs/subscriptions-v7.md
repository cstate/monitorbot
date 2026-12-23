# Customer subscriptions in the v7 development source

This feature is newer than v7-r1 and is not published. The optional MonitorBot process stores subscribers and sends updates. Hugo remains static. On-call pages and public subscriptions are separate; changing one does not change the other.

## Local demo without credentials

Keep the cstate theme checkout beside cstate-extra, install this checkout's locked dependencies with `npm ci --ignore-scripts`, and run:

```sh
npm run demo
```

The command copies exampleSite into a new temporary directory, starts the actual MonitorBot API/dashboard on localhost:8135, Hugo on localhost:8136 and a loopback fixture/mail viewer on localhost:8137. It prints the temporary location and a demo-only dashboard token. The monitor starts paused. No real provider is called, no SMTP message is relayed, and all publication writes stay in the copied site. Ctrl+C stops these processes without installing a service. Set `MONITORBOT_DEMO_PORT` to change the first of the three consecutive ports, or `MONITORBOT_THEME_ROOT` when the theme is elsewhere.

Open the status page → Subscribe → Get updates. Use an address ending in `.test`; the mail viewer shows the actual captured SMTP message and its confirmation URL. Confirm, select components, then publish an incident through the demo dashboard token/API to exercise customer delivery. The demo does not prove real email deliverability or hosted availability.

## Configure an existing installation

Start from `node bin/monitorbot.mjs init /private/path/status-monitor` and keep that directory outside the site's Git/public directories. The current development CLI must be run from this source checkout; an older global npm package is not a substitute.

```dotenv
MONITORBOT_SUBSCRIPTIONS_ENABLED=true
MONITORBOT_PUBLIC_SITE_URL=https://status.example.com/
MONITORBOT_PUBLIC_ORIGINS=["https://status.example.com"]
MONITORBOT_SMTP_URL=smtps://user:password@mail.example.com:465
MONITORBOT_EMAIL_FROM=status@example.com
```

Keep normal dry-run mode while reviewing configuration. `TESTMODE=false` enables real publishing and delivery; use it only on an operator-configured installation. The local demo explicitly uses it with loopback capture and a temporary site.

In the Hugo site's existing `params` section:

```yaml
params:
  subscriptions:
    backend: https://monitor.example.com/
    # Optional external community/provider links, without a MonitorBot backend:
    links:
      - label: Community
        url: https://example.com/community
```

The backend URL is public configuration; it is not an operator token. Public signup/manage routes have an explicit browser-origin allowlist. Keep all write/control tokens private. A reverse proxy must preserve the `/v1/` path. Without `subscriptions.backend`, both skins show working RSS/Atom/API links and any configured external links, with no placeholder email/push actions or backend requests.

## Behavior

- Email signup queues a confirmation; ordinary public updates require confirmation. One address gets at most 3 link mails a day. MonitorBot forgets an address that nobody confirmed after 2 days. When the list is full (10,000), the oldest unconfirmed address makes room. Repeating an address does not disclose membership, replace active preferences, or lift suppression.
- Management links use an opaque URL fragment so tokens are not sent in HTTP URL/query logs. The component removes the fragment when it opens. Confirmation and preference mutations consume that token and return a replacement. Unsubscribe revokes that subscriber's links and removes their queued mail.
- Incidents and maintenance are selected by default. Other v7 record kinds are opt-in. Empty component selection means all components; a component-specific preference still receives site-wide updates with no affected component.
- Subscriber records, destinations, link hashes and outbox live only in the private state directory. Public records/feeds contain none of them.
- Queues persist across restarts. MonitorBot sends 10 messages a second, five at the same time, with bounded retry (`MONITORBOT_SUBSCRIBER_BATCH`, 1 to 100). Keep it below the limit of your mail provider; failed deliveries remain visible in private state. A message that fails five times is marked `failed` and removed after seven days. The queue holds 10,000 messages. When it is full, publishing never waits for it: MonitorBot drops the oldest failed messages first, then the oldest queued ones, and logs a warning (at most one a minute). A signup confirmation may drop failed messages but never queued notices; if only queued ones remain, the signup returns 503. No exactly-once delivery claim is made for an SMTP provider accepting mail before a process interruption.
- CSV imports send nothing and do not activate addresses. Unsubscribed/suppressed states survive import/export. Explicit administrator consent is required to activate an import or add an SMS/chat/webhook destination.
- Webhooks/chat use administrator-configured outbound target IDs; the public site does not register arbitrary destination URLs.

## Browser push and SMS source

`node bin/monitorbot.mjs vapid-keys` generates local VAPID keys. Keep the private key in MonitorBot; set `MONITORBOT_VAPID_PUBLIC_KEY`, `MONITORBOT_VAPID_PRIVATE_KEY`, and `MONITORBOT_VAPID_SUBJECT=mailto:status@example.com`. Push requires HTTPS (or a localhost development context), browser support and the visitor's permission. The theme includes its service worker only for this opt-in flow. Push endpoint hosts default to the known browser push providers; configure `MONITORBOT_PUSH_HOSTS` for another provider deliberately. Expired push endpoints are suppressed.

SMS uses the documented Twilio Messages request format with `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN` and `TWILIO_FROM`. Managed SMS destinations require explicit consent. Tests use injected transports; no paid messages, browser permissions or real push devices were used during development.

## Routes and verification

Public: `GET /v1/public/capabilities`, `POST /v1/subscriptions`, `POST /v1/subscriptions/manage` (`action`: get/confirm/update/unsubscribe, `token` in body), `POST /v1/subscriptions/push`.

Private, control scope: `GET/POST /v1/subscribers`, `PATCH /v1/subscribers/:id`, `POST /v1/subscribers/import` with `csv` or `subscribers`, and `GET /v1/subscribers/export`. Addresses never appear in public responses. See OpenAPI for request descriptions.

```sh
node --test test/subscribers.test.mjs
npm test
node ../../cstate/scripts/verify-subscriptions.mjs
node ../../cstate/scripts/verify-compatibility.mjs
```

The suite exercises real loopback HTTP and SMTP, confirmation, filtering, imports, unsubscribe/restart, write rollback, retry, push expiry, and SMS/webhook request contracts. Actual provider installation/delivery remains external validation.

Primary transport references: [web-push](https://github.com/web-push-libs/web-push) and [Twilio Messages](https://www.twilio.com/docs/messaging/api/message-resource).
