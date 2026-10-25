# Run MonitorBot on a Linux server

MonitorBot is already a persistent server-side process. Choose cron mode for ongoing checks, single mode for an external scheduler, or server mode for an API-only process. The API can also run alongside cron checks. No desktop or browser is required.

Use a supported Node.js LTS release, Git for Git publishing, and the system ping utility for ICMP probes. Hugo is required by the publishing/build pipeline, not by every probe. Install the repository and locked dependencies in `/opt/cstate-monitorbot` with `npm ci --omit=dev --ignore-scripts`.

The example unit expects a Unix user/group named `cstate`, readable application code, and `/usr/bin/node`. Adjust the path if Node is installed elsewhere. Place your configured monitor definitions in `config/`, then copy and edit `monitorbot.env.example` as `/etc/cstate/monitorbot.env`. The account needs write access to its selected content checkout and the private state directory created by systemd. Keep that state directory outside the generated/public site.

Install the unit into `/etc/systemd/system/`, then use:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now cstate-monitorbot
sudo systemctl status cstate-monitorbot
sudo journalctl -u cstate-monitorbot -f
```

The supplied environment starts in dry-run mode with the API disabled. Set real probe targets and verify the output paths before choosing `TESTMODE=false`. For the optional API, use the existing token/hook configuration in the main README; a service manager does not replace that configuration. The existing Docker Compose setup is another supported process-management route.

Do not enable both an external cron job and this continuously running unit against the same state directory. The runtime already rejects another owner of that directory. A monitor running on the only server being watched cannot report that server's total failure while it is down; external checks are a separate deployment choice.

These files are deployment examples. Adding them to a checkout does not install or enable a service on this Mac or any production server.
