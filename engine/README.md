# cState Monitor engine

One program that watches sites, servers and jobs from a Mac or a Linux server. The Mac app, `cstate monitor` and `install.sh` all use it.
It is written in Rust and needs no other files. The iPhone app uses the same crate as a library for keys and connections (`--no-default-features`).

## Start

On a Mac, cState starts it. On Linux, run this as root:

```bash
curl -fsSL https://cstate.app/install.sh | sh
```

With a code from the app (**Add a server**), put it at the end: `| sh -s -- <code>`. The server then shows up in the app.
`install.sh` checks the download against `SHA256SUMS` and installs a systemd service with its own user. It installs the `cstate` command too.
`--uninstall` removes the service and both programs. The history and the key of the server stay in `/var/lib/private/cstate-monitor`. An update keeps the options of the service, such as `--public-only`. `service install --reset` removes them.

## Commands

```bash
cstate-monitor add https://example.com --every 60 --backup frankfurt
cstate-monitor list
cstate-monitor backup example-com frankfurt helsinki
cstate-monitor --at frankfurt incidents
cstate-monitor invite
cstate-monitor service install
```

`cstate monitor`, `cstate locations` and `cstate join` are the same commands in the `cstate` CLI. `--json` prints JSON.

## How it connects

- A computer is known by its key: an id of 52 characters. It listens for apps on `127.0.0.1:8972` only, with a token in its folder.
- Other devices connect with iroh: directly in the same network, directly over the internet, or through a relay that cannot read the traffic.
- A device gets in with a one-time code (10 minutes) or because an own app allowed it. Roles: `admin`, `editor`, `viewer`, `backup`, which may only ask what it must take over, and `browser`, which may only look at monitors and alerts and always has an end time.
- A device of a teammate has one workspace. It sees and changes nothing outside of it.

## Control from the phone

The owner's iPhone can open a terminal and the local sites of this computer. On a Mac it can also see and control the screen. Nothing is allowed at first, and no teammate can get it.

```sh
cstate-monitor remote                          # who may do what
cstate-monitor remote allow "My iPhone"        # terminal and local sites
cstate-monitor remote deny "My iPhone"
cstate-monitor remote stop                     # end all open sessions
cstate-monitor attach                          # go on here with the newest terminal of the phone
```

The phone must open this computer one time first, so that it sends its key. Each terminal, site and control session then needs a signature from the secure chip of the phone. [docs/live.md](../docs/live.md) has the protocol.

A terminal has the rights of the user that runs this program. The Linux service that `install` makes as root has a user without a shell, so it offers no terminal. Install it as your own user for that.

## Backups

A backup asks the first computer every 20 seconds which monitors name it. After three questions and 40 seconds without an answer it checks them itself.
Each backup waits for the ones before it. A later backup takes only the monitors that an earlier one cannot run.
When the first computer is back, it gets the results, the open incidents and the outages that ended meanwhile. Then the backup stops.
An incident that moves between computers sends no second message.
A server that goes silent opens an alert. A Mac that sleeps does not. A monitor for a job (`heartbeat`) cannot have backups, because the job calls one address.

## The care list

`GET /v1/care?days=30` answers with what needs the owner, sorted by date: certificates, domains, bills, the disk, untested backups and own dates. `POST /v1/care` adds a date, `POST /v1/care/<id>/done` closes one, `POST /v1/care/look` reads certificates and registries now. `POST /v1/numbers` makes an address for one number, and `curl -d 857 <address>` sends it. The engine looks once a day. The end date of a domain comes from rdap.org, or from the WHOIS server of its country.

## Alerts

A message that does not go out waits up to 24 hours and is sent again, in the order of the events.
A job that reports in (`heartbeat`) gets extra time before it counts as late: 10% of its period, at least one minute and at most one hour.

### One cause, one alert

- `dependsOn` names another monitor. While that one fails, this one waits: no alert, and no downtime in its history.
- When most monitors (three or more) fail in the same minute, one alert says "Our view may be broken" and names them.
- An alert says why, for how long, and what else is down.

### How loud

`PATCH /v1/alerting` sets this for the location. `ringAfter` in a monitor wins over the setting.

| Setting | Use |
| --- | --- |
| `ringAfter` | Seconds before an alert is loud. Default 120. Until then it is a normal message. Chats get it at once |
| `alarmAfter` | Seconds after that, when nobody reacted, until it is an alarm. Default: never |
| `night` | `{"from":"22:00","to":"07:00","zone":"Europe/Vilnius","level":"alarm"}`: another level at night |
| `weeklyTest` | A quiet test of each chat channel that got no message for a week. Default on |
| `watched` | A sign of life to cState Cloud every 5 minutes. When it stops, Cloud alerts your people. Default off, because a Mac sleeps |

`GET /v1/connectors` gives `reachedAt` for each channel, and `people` for cState Cloud. After 14 days without proof an alert says so.

### The result of a job

A signal can carry `count`, `size` (bytes), `age` (seconds), `seconds` and `log`, as JSON or in the query. `cstate job` in the CLI sends them.

- `expect` holds the rules: `count` and `size` are the least, `age` the most, `seconds` the shortest run, `shrink` the largest drop in percent against the last good result.
- Zero items or zero bytes is never good, unless `allowZero` is true. A value that has a rule and is missing is not good.
- Such a job "runs, but gives nothing". It is not green.
- `event` turns the monitor around: it waits for sales or sign-ups. `{"type":"heartbeat","event":"sale","period":7200}` says "No sale for 9 hours. Normal is 2 hours."

`GET /v1/survive?page=https://status.example.com` compares the server, DNS and domain of a page with those of the watched websites.

## Posts from checks

These settings are for the server of a status page (MonitorBot), on Node and in Rust.

- `publish` says what a failed check does to the page: `auto` posts at once and says "Nobody has confirmed it yet". `ask` asks you first, as an approval. `never` posts nothing. Set it for all monitors or for one. Monitors from before keep `auto`. New ones start with `ask`.
- `clearAfter` is how long the checks must pass before the incident ends, in milliseconds. The default is 120000.
- With several workers, two places must see the problem before it becomes an incident.
- A post can have `works`, `broken`, `workaround`, `nextUpdate`, `impactStart` and `impacts`.
- `POST /v1/quiet` with `monitors`, `minutes` and `reason` starts a quiet time. `DELETE /v1/quiet/<id>` ends it and lists what is still down. The engine has it too.

## Access for agents

```sh
cstate-monitor connect               # the AI apps on this computer
cstate-monitor connect claude-code   # also codex, opencode, claude, cursor. --dry-run shows the change
cstate-monitor disconnect claude-code
cstate-monitor disconnect "Fixer 1"  # an agent that you named. connect "Fixer 1" gives its access back
```

`connect` adds `cstate-monitor mcp` to the settings of the app. This MCP server has 26 tools and needs no Node. It can list and change monitors, read incidents, ask you, prepare posts and read your prompts. The `cstate` command has the same tools and four more: skills, and how a project runs.

`src/mcp_catalog.json` holds the names, texts and inputs of the tools. It is the same file as `lib/mcp/catalog.json` in cstate-cli and `resources/mcp/catalog.json` in cState Cloud. Change all three together.

Each AI app on this computer gets its own token. `connect` and `mcp` ask for it, so nobody copies one.

- `POST /v1/agents` with `{"name": "Claude Code"}` makes a token that starts with `cse_`. Only a program of the person on this computer can call it. The engine keeps the hash only.
- `GET /v1/agents` lists them with the last use. `PATCH /v1/agents/<id>` with `{"monitors": false}` takes the right to change monitors away. `DELETE` ends the access.
- An access that was ended stays ended. Only `{"again": true}` brings it back, and `cstate connect` sends that.
- An agent can read, change monitors, ask and send alerts. It cannot answer an ask, change settings or make another token.

An ask can carry `action` with `method`, `path`, `body` and `revision`. The engine makes this change itself after a person approves it, one time, exactly as the ask shows it. An ask is also an alert, so the push reaches the phone.

## Vendors

The server of a status page has this, on Node and in Rust.

- `GET /v1/vendors` lists the ready sources and the vendors you watch.
- `POST /v1/vendors` with `{"id": "github"}` starts to watch one. `component`, `affected`, `works`, `broken`, `check` and `public` are optional. Another vendor needs `name` and `page`, and its page must be made with Statuspage.
- `GET /v1/vendors/<id>/draft` writes the post and publishes nothing.
- `GET /v1/vendors/outages?month=2026-12` gives the outages of a month, also as CSV.

## Environment

| Variable | Use |
| --- | --- |
| `CSTATE_MONITOR_DATA` | The folder with the database, the key and the token |
| `CSTATE_CLOUD_URL` | Another cState Cloud for push alerts. Default `https://cloud.cstate.app` |
| `CHECK_…` | Secrets for checks. A monitor can name only variables that start with `CHECK_` |
| `MONITORBOT_CHECK_ENV` | More names that a monitor may use, with commas between them |

## Build and release

```bash
./build.sh ios
./build.sh mac
./build.sh linux
./build.sh cli
./build.sh sums
```

- `ios` makes `apple/` for the iPhone project. Without it the app builds, but it has no direct connections.
- `mac` makes the program that `cstate-macos/build.sh` puts into the app.
- A release on GitHub needs these files from `dist/`: `cstate-monitor-linux-x86_64`, `cstate-monitor-linux-aarch64`, `cstate-monitor-macos`, `cstate-cli.tar.gz` and `SHA256SUMS`. `install.sh` downloads them from the latest release.

## MonitorBot in Rust

`cstate-monitor bot` is MonitorBot without Node: records, on-call, alerts, agents, integrations, cState Security and posts to a status page.
The code is in `bot/`. The Mac app runs it for Security and for status pages from a git repository (`cstate-monitor desk`).

```bash
cstate-monitor bot init ./status
cstate-monitor bot start --directory ./status
cstate-monitor bot help
```

- It has the same commands, settings, API and state files as MonitorBot on Node. `bot start` does the work of `node index.js`.
- You can change from one version to the other: stop one, then start the other with the same folder. Never run both with one folder.
- It has its own monitors and its own port, apart from the monitors of the commands above.

It differs from MonitorBot on Node here:

- A check of a site fails when the site offers only old TLS ciphers (CBC, or a key exchange without ECDHE). Node accepts them.
- Mail to a server that knows only `HELO` or `CRAM-MD5` does not go out.
- Some error texts about broken JSON have other words.

Each file in `bot/src` has the name of its file in the Node version. Change both together. `bot/src/security/providers.rs` holds the prices of `security/prices.json`.
