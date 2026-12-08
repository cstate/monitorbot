# Local v7 completion — 2026-10-30

P0–P11 source work is implemented in development branches. Stable master/v6.0.2, cstate/example, tags/releases and tickets were outside this work. No source was committed or pushed. Hugo remains fully static; operator state, delivery and credentials stay in the optional backend.

## Run and inspect

```sh
npm ci --ignore-scripts
npm run demo
# Temporary API/dashboard 8135, Hugo site 8136, SMTP/target fixture 8137.
# Ctrl-C stops the stack. It registers no service or external provider.
```

`MONITORBOT_DEMO_SIGNIN=true npm run demo` creates fake local owner/editor/responder/viewer accounts. `MONITORBOT_DEMO_WORKERS=true` prepares two fake worker credentials. The generated `demo.json` is private temporary fixture metadata. The monitor starts paused. Never reuse demo passwords/tokens as production credentials.

[Configuration](configuration-v7.md), [integration matrix](integrations-v7.md), [agent example](../examples/agents/README.md), [native/mobile](native-mobile-v7.md), [team/private serving](team-access-v7.md), [workers](remote-workers-v7.md), [migration/upstreams](migration-upstreams-v7.md) and [public metrics](public-metrics-v7.md) document actual source behavior.

## Local acceptance and packages

```sh
npm test
npm run test:package
MONITORBOT_THEME_ROOT=/path/to/cstate \
CSTATE_WIDGET_CONTRACT=/path/to/html-embed/status-contract.mjs \
CSTATE_ACCEPTANCE_OUTPUT=/tmp/cstate-local-drill \
  npm run test:acceptance
```

Use a fresh acceptance output directory. The harness initializes private state, imports a paused definition, enables/runs a loopback target, creates an actual public incident, pages a local rotation, confirms/delivers subscriber mail into SMTP capture, acknowledges, restarts, recovers/resolves, builds Hugo metrics/feeds/widget data and exercises explicit agent preview/publication/resolution. It verifies public output contains no subscriber/operator address or bearer. There are no third-party requests or real recipients.

From the theme checkout, `node scripts/prepare-v7-artifacts.mjs /tmp/cstate-local-artifacts` prepares five current-source/npm archives plus SHA256SUMS and source provenance. The output directory must be empty. It does not use `git archive HEAD`, so reviewed uncommitted source is included; user research, generated output and operator state are excluded. Npm tarballs use normal `npm install`; source checkouts use lockfile-based `npm ci` (npm intentionally omits package-lock.json from its published tarball). The existing Dockerfile, Homebrew HEAD formula and service generators are source preparations. No daemon is installed.

## Verification boundary

Evidence is in `/tmp/cstate-completion-20261029/`: MonitorBot 99 passing tests on Node 20.20.2/22.23.4 (plus separately passing Caddy test), CLI 17, embed 3, support 4, website 3/check/build; Hugo 0.158/0.167 both-skin static regressions and JSON/XML/calendar/inline-script validation; all-nine-kind offline authoring; actual desktop/390px flows; independent local workers; native builds/Swift client drill; clean npm packages and container COPY graph. `p11-drill/result.json` records the full daemon drill.

Actual Docker runtime could not be exercised because its daemon is unavailable. iOS/macOS builds and compiled client HTTP/Keychain/action flows pass, but native screen interaction was unavailable through computer use. Real provider delivery, workspace/app installation, identity hosting, geographic hosts, signed devices/push, Homebrew/native service registration, remote CI, public package installs and publication remain unverified/external. None is implied by local fixtures or prepared archives.
