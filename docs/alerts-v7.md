# Alerts from scripts, servers and agents

Send an alert with one HTTP request. It lands in the cState inbox and, through cState Cloud, on every iPhone, iPad and Mac of the people it is for.

```sh
curl https://monitor.example.com/v1/alerts -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"title":"Backup failed","message":"The disk of db-1 is full.","level":"time-sensitive"}'
```

You can also send alerts to cState Cloud without a MonitorBot server. The fields are the same. See [cstate.app/docs/alerts](https://cstate.app/docs/alerts/).

## What you need

1. A token with the `agent` role or above. An agent token sends alerts and reads and resolves its own. It cannot read other data. See [Agent asks and pages](response-v7.md#agent-asks-and-pages).
2. For notifications on devices: a cState Cloud workspace, with `MONITORBOT_CLOUD_WEBHOOK_URL` and `MONITORBOT_CLOUD_WEBHOOK_SECRET`. The answer has `"push": true` when both are set and dry-run mode is off.

Without cState Cloud, the alert is in the inbox of every app that is connected to this server. The app shows a notification for it while the app is open.

## Fields

| Field | Limit | Meaning |
| --- | --- | --- |
| `title` | required, 200 characters | The first line |
| `message` | 2000 characters | The rest. The inbox shows all of it. A notification can show less |
| `level` | see below | How loud it is. Default `normal` |
| `url` | 1000 characters, `http` or `https` | The alert gets the button **Open link** |
| `key` | 200 characters | Names the problem, for example `backup-db-1`. See [One problem, one alert](#one-problem-one-alert) |
| `source` | 100 characters | Who sends it. Default: the name of the token |
| `to` | 50 addresses | Emails of members, as a list or one string. Default: every responder, editor and owner of the workspace |
| `retry` | 30 to 3600 seconds | Notify again after this time, until somebody acknowledges. Only for `time-sensitive`, `critical` and `alarm` |
| `expire` | 60 to 10800 seconds | Stop the repeats after this time. Default 3600. Needs `retry` |

## Levels

| Level | On an iPhone |
| --- | --- |
| `quiet` | Only in the inbox. No notification, no chat message |
| `normal` | A notification with a sound |
| `time-sensitive` | Breaks through a Focus and the scheduled summary, when the person allows it |
| `critical` | Sounds in silent mode, on devices that allow critical alerts. Other devices get a time-sensitive notification |
| `alarm` | Rings as an alarm, also in silent mode. It needs iOS 26 and **Sound alarms** in the Notifications screen of the app. Other devices get what `critical` gives |

- Critical alerts need the approval of Apple for the app. The app has no approval yet, so a critical alert arrives as time-sensitive.
- An alarm needs iOS to wake the app. iOS can do that late, or not at all when the person closed the app by hand. The notification still arrives.
- A Mac shows new alerts while cState runs.

## One problem, one alert

Give the same `key` each time your script sees the same problem.

- The first post makes the alert: status 201.
- The next posts change its text and level and add one to `count`: status 200. People are not notified again.
- A louder level notifies people again. It also opens an acknowledged alert again. Only a louder post changes `retry` and `expire`.
- When the problem is over, resolve the key. The alert leaves every inbox.
- A key without a post for 24 hours is free. The next post makes a new alert.

Each token has its own keys. Two senders cannot change the alerts of each other.

```sh
curl https://monitor.example.com/v1/alerts/resolve -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"key":"backup-db-1"}'
```

## Endpoints

| Endpoint | Role | Result |
| --- | --- | --- |
| `POST /v1/alerts` | agent, responder and above | 201 or 200 `{alert, push}` |
| `GET /v1/alerts?state=open\|all` | agent (own alerts), responder and above (all) | `{alerts: [...]}`, newest first. `open` is the default and includes acknowledged alerts |
| `GET /v1/alerts/{id}` | same as list | `{alert}` |
| `POST /v1/alerts/{id}/acknowledge` | responder and above | `{alert}`. Stops the repeats and the alarms for everybody |
| `POST /v1/alerts/{id}/resolve` | agent (own alerts), responder and above | `{alert}`. The alert is over |
| `POST /v1/alerts/resolve` `{key}` | agent, responder and above | `{alert}`, or `{"alert": null}` when no unresolved alert has the key |

Alert object:

```json
{"id":"0b0e…","title":"Backup failed","message":"The disk of db-1 is full.","level":"time-sensitive","url":null,"key":"backup-db-1","source":"db-1","to":[],"retry":60,"state":"open","count":1,"createdAt":"2026-12-23T09:00:00.000Z","updatedAt":"2026-12-23T09:00:00.000Z","expiresAt":"2026-12-23T10:00:00.000Z","acknowledgedAt":null,"acknowledgedBy":null,"resolvedAt":null}
```

- `state` is `open`, `acknowledged` or `resolved`.
- A wrong field gets 400 with the reason in `error`. A missing alert, or one of another agent, gets 404.
- The body is JSON. MonitorBot keeps the newest 500 alerts in `api-state.json`. Resolved alerts leave first.
- The machine-readable description is [`api/openapi.json`](../api/openapi.json). A server gives it at `GET /v1/openapi.json`, but not to an agent token.

## Examples

Tell people when a command fails:

```sh
./backup.sh || curl https://monitor.example.com/v1/alerts -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"title":"Backup failed","level":"critical","key":"backup","retry":60,"expire":3600}'
```

Wait until somebody has it (Node.js):

```js
const headers = { Authorization: `Bearer ${process.env.TOKEN}`, 'Content-Type': 'application/json' };
const api = 'https://monitor.example.com/v1/alerts';
let { alert } = await (await fetch(api, { method: 'POST', headers, body: JSON.stringify({ title: 'Checkout is down', level: 'alarm', retry: 60 }) })).json();
while (alert.state === 'open') {
  await new Promise(done => setTimeout(done, 15000));
  ({ alert } = await (await fetch(`${api}/${alert.id}`, { headers })).json());
}
console.log(`${alert.acknowledgedBy} has it`);
```

## Chat channels and webhooks

The group `alerts` sends `alert.created`, `alert.acknowledged` and `alert.resolved` to [chat alerts](../README.md#chat-alerts). The message has the title, the text, the link and the source.

- An alert with `to` never goes to a channel, because everybody in the channel would read it. A `quiet` alert does not go there either.
- A signed webhook gets these events when its `events` list names `alerts` or the event.
- `MONITORBOT_ALERT_EVENTS=all,-alerts` leaves the group out.

## Events for cState Cloud

MonitorBot sends three events to the hosted backend with the [signature of all events](response-v7.md#hosted-backend-webhook).

```json
{"event":"alert.created","id":"<alert id>:<count>","alertId":"<alert id>","title":"Backup failed","detail":"The disk of db-1 is full.","level":"critical","source":"db-1","url":"https://…","key":"backup-db-1","retry":60,"expiresAt":"2026-12-23T10:00:00.000Z","notify":true,"target":"all","user_emails":[]}
```

- `alert.created` comes for every post. `notify` is false when the post is not louder than the one before.
- `alert.acknowledged` has `by`, the name of the person. `alert.resolved` has no extra field.
- `url`, `key`, `retry` and `expiresAt` are absent when the alert has none.
- The events of one alert go out in order. MonitorBot tries for about 8 minutes, then it drops the event and logs it. A restart in that time drops it too. The alert stays in `GET /v1/alerts`.
- When a person acknowledges or finishes an alert in the app, cState Cloud calls `acknowledge` or `resolve` here.
- Update cState Cloud first. An older version refuses these events.

## Data

The text of an alert is private state on this server. It passes through cState Cloud and the push service of Apple to the devices. Do not put passwords or tokens in an alert.
