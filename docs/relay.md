# A cState relay

Two devices connect directly when their networks allow it. When they do not, a relay passes their packets on. The packets are encrypted from end to end, so a relay cannot read them. It sees the address and the public id of both devices, the time and the amount.

Most people need no relay of cState. In one network the devices always connect directly. From another network, [Tailscale](https://tailscale.com) on both devices gives each one an address that works from everywhere. cState finds that address itself, so there is nothing to set. The connection stays encrypted by cState from end to end, inside the encryption of Tailscale.

Without a relay of cState, the devices use the public relays of iroh. Those are enough for monitors, a terminal and actions. They are too slow for the screen: in the test, 17 of 600 pictures arrived at 4 Mbit/s. A relay on an own server carried 40 Mbit/s.

## Who may use it

A relay asks cState Cloud for each device (`POST /api/v1/relay/access`). Only a device of an account with a paid workspace gets in. The apps and `cstate-monitor` take the list of relays from the account (`GET /api/v1/me/direct-devices`, field `relays`).

A browser on **Your computers** in cState Cloud always uses a relay, because a browser cannot send UDP. Its key counts as a device of the account.

A computer moves to the relays of cState only when every device with access to it belongs to the same account, and no invitation is open. Otherwise it stays on the public relays, where every device finds it.

## Set up a relay

You need a small server in the EU with much traffic included, and a host name such as `relay-eu.cstate.app` that points to it. One session of the screen needs 4 to 20 Mbit/s in each direction. The ports 80 and 443 (TCP) and 7842 (UDP) must be open.

1. Install the program of the version that `engine/Cargo.lock` has for `iroh`: `cargo install iroh-relay --version 1.7.0 --features server --locked`. Put it at `/usr/local/bin/iroh-relay`.
2. Make a token: `openssl rand -hex 32`. Set it as `RELAY_TOKEN` in cState Cloud, and in `/etc/cstate-relay/token` as `IROH_RELAY_HTTP_BEARER_TOKEN=<token>` with the mode 600.
3. Write `/etc/cstate-relay/relay.toml`:

```toml
enable_relay = true
enable_quic_addr_discovery = true
http_bind_addr = "[::]:80"
metrics_bind_addr = "127.0.0.1:9090"

[tls]
hostname = "relay-eu.cstate.app"
cert_mode = "LetsEncrypt"
cert_dir = "/var/lib/cstate-relay"
contact = "you@example.com"
prod_tls = true

[access.http]
url = "https://cloud.cstate.app/api/v1/relay/access"

[limits]
accept_conn_limit = 50.0
accept_conn_burst = 200

# 40 Mbit/s for one device.
[limits.client.rx]
bytes_per_second = 5000000
max_burst_bytes = 2000000
```

4. Write `/etc/systemd/system/cstate-relay.service`:

```ini
[Unit]
Description=cState relay
After=network-online.target
Wants=network-online.target

[Service]
EnvironmentFile=/etc/cstate-relay/token
ExecStart=/usr/local/bin/iroh-relay --config-path /etc/cstate-relay/relay.toml
DynamicUser=yes
StateDirectory=cstate-relay
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
ProtectSystem=strict
ProtectHome=yes
NoNewPrivileges=yes
Restart=always
RestartSec=2
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

5. Start it with `systemctl enable --now cstate-relay`. Open `https://relay-eu.cstate.app/ping` to see that it answers.
6. Set `RELAY_URLS=https://relay-eu.cstate.app/` in cState Cloud. More than one address is a list with commas. The computers take the list within five minutes.

To turn it off, empty `RELAY_URLS`. The computers go back to the public relays within five minutes. Stop the server after that, not before.
