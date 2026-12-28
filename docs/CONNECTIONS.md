# Connections: VPN profiles and static proxies

🌐 **Language:** **English** · [Português](CONNECTIONS.pt-BR.md)

Exits can be managed from the **VPN Connections** tab (admin only) without a terminal or manual file editing; CLI scripts
remain available for automation.

## VPN profiles (L3 gateways)

- **WireGuard direct** (e.g. Mullvad or your own VPS): `.conf`/`wg-quick` format. The gateway connects directly (UDP) to
  the provider endpoint; the provider sees your real IP and the target sees the VPN IP. An nftables kill switch remains
  fail-closed if the tunnel drops.
- **OpenVPN over Tor** (IVPN/AirVPN or other providers): `.ovpn` + username/password. The gateway runs OpenVPN TCP 443
  through `tor-core` SOCKS5 (VPN over Tor), so the provider sees a Tor exit. Normalized to TCP 443 when imported.
- **Dashboard flow:** paste or load the provider file, set name, optional country/city/label, save to the library
  (`configs/vpn/active/profiles.json`, chmod 600). Apply a profile to a gateway (`gw-1`, `gw-2`, or extras `gw-3`/`gw-4`
  with `GW-EXTRA` gateways and `GATEWAY_SLOTS=1,2,3,4`). The gateway supervisor watches active files and hot-reloads the
  tunnel in a few seconds; applying/removing a profile puts the gateway in lockdown until a valid profile is active.
- Active files: `configs/vpn/active/gw-N.wg.conf` or `gw-N.ovpn` + `gw-N.auth`, geo metadata `gw-N.geo.yaml`
  (`country`, `city`, `region`, `label`). Secrets are never returned by the API after saving.
- **CLI importers:** `python3 scripts/import_wireguard.py --name gw-1 --input <file.conf>` and
  `python3 scripts/import_ovpn.py --provider ivpn --name gw-2 --input <file.ovpn> --username ... --password ...`.
  Examples/templates live in `configs/vpn/examples/`.

## Static proxies (proxy plane, TCP)

Use your own/client proxy (VPS with Dante, 3proxy, squid, Tinyproxy, etc.) as the exit for proxy sessions.

- Dashboard: **VPN Connections → Static proxies**; fields: name, type `socks5` (default) or `http` (HTTP CONNECT),
  host, port, optional username/password, optional country/city/label. Stored in `configs/static_egress/proxies.yaml`
  (chmod 600, gitignored). Password blank on edit keeps the current value.
- The proxy shows in the session **Egress** selector (`estático (SOCKS5|HTTP) · name`). Country/city metadata enables
  `exit_pref` filtering; rotations cycle only among compatible proxies.
- **Health-check:** every `STATIC_HEALTH_INTERVAL_SECONDS` (default 300 s) or via the **Health check now** button
  (`POST /api/static-egress/health`), the broker tests `EGRESS_CHECK_URL` through each proxy and records `ok`, `status`,
  `latency_ms`, `exit_ip`, `checked_at`, `error`. Proxies with `ok: false` leave rotation and new sessions explicitly
  pointing to them are rejected (HTTP 400).
- **Privacy:** the static proxy sees your real IP; use only trusted servers. Only TCP is supported (use L3 for
  UDP/ICMP/raw).

## Legacy single-gateway files via CLI

`scripts/import_ovpn.py` and `scripts/import_wireguard.py` write directly to `configs/vpn/active/` and normalize configs;
the gateway supervisor reloads changes automatically. See `configs/vpn/examples/` for provider templates and
`docs/EXIT_SELECTION.md` for geo metadata behaviour.
