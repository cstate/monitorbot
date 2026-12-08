# Native clients and installable dashboard (v7 source)

The Mac and iOS projects now contain a separate MonitorBot client alongside their existing independent AI-session/CloudKit/widget/helper workflows. On iOS, open MonitorBot in the dashboard toolbar. On Mac, use Window → MonitorBot. The Mac executable also accepts `--monitorbot` to run only the operator window, without starting CloudKit or hardware helpers.

Connections are either an HTTPS MonitorBot backend with a scoped token, or a read-only static cState JSON page without credentials. HTTP is accepted only for loopback development. URLs reject embedded credentials/query/fragment. Connection name/URL/type are local UserDefaults metadata; API tokens use non-synchronizing, this-device-only Keychain items. Tokens never enter CloudKit, links, widgets or public site data. Changing the backend URL requires entering its token again. Removing a connection removes its local Keychain item.

The typed client uses an ephemeral URLSession without cookies, disk cache or automatic redirects. Operator actions carry bearer authentication and the API's revision/idempotency fields. Static connections never attach Authorization and reject mutations. Capability-based screens show monitor health/history, incidents/records, pages, upcoming shifts and covers; permitted users can control checks, publish/update/resolve incidents, acknowledge/resolve pages and request/accept cover. Server-side roles remain authoritative. Access failures clear loaded data and show a useful expired/denied state. Foreground refresh runs only while the view is active.

Notification source accepts a validated `recordId`. The iOS notification/deep-link path opens the corresponding record in the MonitorBot area; `cstate-companion://monitorbot?recordId=slug` carries no credentials. A simulated payload validates routing data. Real background APNs delivery, device entitlement/CloudKit registration, certificates and App Store/TestFlight are separate operator work and have not been exercised.

## Local checks

From either native repository:

```sh
Tests/MonitorBot/run.sh
```

This compiles the shared Swift client and starts the companion MonitorBot fixture. It performs actual loopback read → enable/run → history → create/update/resolve incident → acknowledge/resolve page → request/accept cover. The fixture independently checks stored results, rejects a viewer/expired token, proves static requests carry no credential, validates notification identifiers and creates/reads/removes a fake Keychain item. It delivers no notification and connects to no account.

The iOS simulator app/widgets/share extension and universal Mac app/helpers build locally. Shared client source is kept identical in the two repositories; no unrelated app transport is replaced. Native screen interaction remains unverified in this environment because the computer-use surface could not open Simulator or the Mac app; compilation and HTTP client acceptance are the available proof. Do not present those tests as a signed device, visual/native UI or background-push test.

## Installable dashboard

The optional `/dashboard/` now supplies a web manifest, icon and service worker. It caches only the raw application shell. `/v1/*`, credentials, private API responses and all mutations bypass that cache; there is no offline mutation queue. Offline access can show the shell but needs a live backend for data/actions. Install through the browser's normal install/add-to-home-screen action over HTTPS or localhost. No browser installation or OS service was registered by this change.

The existing responsive operator interface remains independently usable on mobile; team audit/worker rows use compact mobile layouts. Source tests verify the service worker ignores API requests, mutations, query-bearing and cross-origin URLs. Desktop/390px browser proof covers the actual dashboard; native app screen proof is explicitly separate.
