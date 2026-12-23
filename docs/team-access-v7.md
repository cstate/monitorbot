# Team access and separate audiences (v7 source)

MonitorBot authentication is optional. Hugo output stays credential-free. A viewer can read operator data, a responder can coordinate/acknowledge pages, an editor can also publish records and change monitors, and an owner can configure subscribers/schedules/channels and manage accounts. The `agent` role is for AI coding agents and scripts: it creates asks and pages, reads only its own asks, `/v1/status` and the [agent skills](response-v7.md#agent-skills), and can never answer an ask, publish or edit (see [Agent asks and pages](response-v7.md#agent-asks-and-pages)). Every role reads agent skills; only an owner writes them. Existing `read`, `write`, `control` bearer scopes retain their meaning; the `monitors` scope is the part of `control` that changes monitors; `write`/`control` include response actions. Named tokens can use `id`, `name` and a `role` instead of scopes, for example `MONITORBOT_API_TOKENS='[{"id":"claude-code","name":"Claude Code","token":"<32-or-more-random-characters>","role":"agent"}]'`. API requests and service mutations enforce permissions; hiding controls is a convenience.

Stop the daemon for offline account maintenance. From this checkout:

```sh
node bin/monitorbot.mjs user set alex --name Alex --role owner --directory /path/to/operator
node bin/monitorbot.mjs user list --directory /path/to/operator
# Reset locally using the same set command; existing sessions are revoked.
node bin/monitorbot.mjs user disable alex --directory /path/to/operator
```

The CLI prompts without echo. `--password-stdin` supports controlled local provisioning; do not put a password in arguments, public site files or Git. Accounts, scrypt hashes, sealed-session keys, revocations and the bounded mutation audit live in the private state directory. The last active owner cannot be disabled/downgraded until another owner exists. `memberId` links an account to its on-call identity; mapped responders acknowledge/request/accept cover as themselves.

Set `MONITORBOT_LOCAL_SIGNIN=true`. `MONITORBOT_SESSION_SECURE` defaults true and requires HTTPS. Use `false` only for a loopback demo. Cookies are HttpOnly, SameSite Strict and expire after eight hours. Role/password/disabled changes revoke that user's sessions. Browser-origin mutations must come from the same dashboard origin. Bearer tokens remain available for scripts; no browser token storage is introduced.

`MONITORBOT_DEMO_SIGNIN=true npm run demo` provisions four disposable role fixtures in its temporary state. Its printed demo-only password is unrelated to any account. Default demo mode clears inherited sign-in/proxy settings.

## Identity proxy

`examples/access/Caddyfile.oidc` and `oauth2-proxy.cfg` reuse maintained oauth2-proxy for OIDC. Set its issuer/client/cookie configuration yourself; no identity provider is connected by the source code. Use a current patched Caddy release (fixture verified with 2.11.7). Configure MonitorBot:

```env
MONITORBOT_IDENTITY_PROXY_ENABLED=true
MONITORBOT_IDENTITY_PROXY_SECRET=<32-or-more-random-characters>
MONITORBOT_IDENTITY_PROXY_USERS={"fixed-issuer-subject":{"name":"Alex","role":"responder","memberId":"alex"}}
MONITORBOT_IDENTITY_PROXY_ADDRESSES=["127.0.0.1","::1"]
```

Only explicitly mapped `X-Auth-Request-User` identities from the configured peer with the shared proxy key are accepted. Caddy removes incoming identity headers before authentication and supplies the key upstream. Keep MonitorBot unreachable except through that proxy. This is an identity-proxy adapter, not a configured SSO deployment. Sources: [oauth2-proxy Caddy integration](https://oauth2-proxy.github.io/oauth2-proxy/7.14.x/configuration/integrations/caddy/), [Caddy forward_auth](https://caddyserver.com/docs/caddyfile/directives/forward_auth), [Iron implementation](https://github.com/hapijs/iron), [Node scrypt](https://nodejs.org/api/crypto.html#cryptoscryptpassword-salt-keylen-options-callback).

## Private static serving

`examples/access/Caddyfile.private` applies Basic Auth to **every path**, then serves the generated tree. Set host/root/user/hash; generate the hash with `caddy hash-password`. Use a TLS hostname in production, do not expose the output through another public host or unprotected CDN bucket. The loopback fixture verifies anonymous denial and authorized reads for HTML, JSON, RSS, Atom, calendar, SVG, metrics, assets and nested paths. [Caddy basic_auth](https://caddyserver.com/docs/caddyfile/directives/basic_auth) documents the transport and hash requirements.

## Separate audience builds

The companion CLI command builds a temporary filtered copy, leaving the original site unchanged:

```sh
node /path/to/cstate-cli/bin/cstate.js audiences --site /path/to/site --config audiences.yml --output /path/to/empty-output --theme-root /path/to/cstate
```

```yaml
# audiences.yml outside the content/data directories
audiences:
  public: {baseURL: 'https://status.example.test/'}
  staff: {baseURL: 'https://staff.example.test/'}
assets:
  - path: static/staff-handbook.pdf
    audiences: [staff]
```

Records, configured/generated systems, JSON/YAML metric/upstream entries can carry `audiences: [staff]`. Missing audiences means shared; an empty array includes nothing. Records affected by a hidden system are excluded entirely. Private page bundles are removed with their assets. CSV metrics use a pipe-separated `audiences` column. Explicit asset rules exclude designated `static/`/`assets/` paths; **all other assets/prose are shared**, so classify private files explicitly. Hugo then generates all HTML/feeds/search/JSON from that filtered tree. Arbitrary text is not semantically redacted.

The initial command supports one YAML/JSON Hugo config, YAML/JSON frontmatter, JSON/YAML data and explicit asset rules. Config directories/TOML data must be merged/converted first; unsupported content fails the build. Only baseURL/title vary per audience. Each output directory must start empty, outside the source. Serve the staff tree behind the whole-site proxy; audience filtering alone does not authorize visitors.
