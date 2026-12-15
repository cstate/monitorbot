---
name: fix-security-finding
description: Fix one security finding from cState Monitor. Use when a person hands you a finding, a finding id or a "Fix this security finding" prompt.
metadata:
  cstate-category: security
---

# Fix a security finding

Every team member's agent follows the same steps.

1. Read the finding: title, severity, file and line, the code excerpt, the trace and the suggested fix. If you have a finding id, read it from `GET /v1/security/findings/{id}`.
2. Open the file. Confirm the problem is still there. If the code changed, say so and stop.
3. Make the smallest change that removes the problem. Do not refactor, rename or touch unrelated code.
   - Injection: use placeholders or an argument array, never string building.
   - Secret: remove it from the code, load it from the environment, and tell the owner to revoke it at the provider. Removing it from the code does not make it safe.
   - Dependency advisory: raise the package to the fixed version, then update the lockfile with the project's own package manager.
4. Run the project's own check for the area you changed. Report the result as it is.
5. Do not dismiss or snooze the finding yourself. A person decides that in the console.
6. Finish with one short note: what you changed, why it removes the problem, and what you did not check.
