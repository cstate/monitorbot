# Explicit agent publication

Validate a draft with the companion CLI's `cstate validate` first. Default request preparation is offline:

```sh
node examples/agents/record.mjs --input /tmp/cstate-draft.json
```

Only `--publish` calls the selected backend. Set `MONITORBOT_API_URL` and a scoped `MONITORBOT_API_TOKEN` privately, then run:

```sh
node examples/agents/record.mjs --input /tmp/cstate-draft.json --publish --request-id docs-review-2026-10-30
# Read the incident's current revision before resolving it:
node examples/agents/record.mjs --resolve incident-id --revision 2 --publish --request-id incident-recovery-2026-10-30
```

Keep the same request id when retrying the same uncertain publication. A changed body needs a new key. Review drafts as public content; never publish model prompts, credentials or private logs. This example runs no generated commands and calls no model service. Git-based static publication remains independent from MonitorBot.
