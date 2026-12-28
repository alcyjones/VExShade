# VExShade — multi-exit egress and OPSEC for authorized pentests

<img src="src/egress/web/static/vexshade-logo.png" alt="VExShade — True Hacking" width="160" align="right">

🌐 **Language:** **English** · [Português](README.pt-BR.md)

> **VExShade** — *Anonymous egress routing and OPSEC anonymization tool for penetration testing and vulnerability research.*
> A Docker-native egress broker with **two planes** — a Tor proxy (TCP) and VPN gateways (WireGuard direct or OpenVPN over Tor,
> all protocols) — plus **mandatory scope allowlist**, rate limit, **hash-chained audit with recorded exit IP**, an **MCP server**
> and a **web console**. Your real IP is never used as a fallback.

> **Technical note (compatibility):** the internal identifier `egress` was kept in Python package names, images, containers,
> Docker Compose project, environment variables, metrics (`egress_*`), report schema (`egress-report/v1`), config filenames and
> the MCP server ID (`egress`) to avoid breaking existing integrations (ARTEX, OpenCode, dashboards). The visible product brand
> is **VExShade**.

> ⚠️ **Ethical and legal use.** Use only against **public targets** for which you have **written authorization** (pentest
> contract, in-scope bug bounty, your own systems). The broker denies everything by default, blocks private/reserved ranges
> and records every connection in the audit log. You are responsible for your use.

> 📜 **License — non-commercial use.** VExShade is **source-available** under the **VExShade Non-Commercial License 1.0**
> ([`LICENSE`](LICENSE)): you may use, study, modify and share it for **non-commercial purposes** (personal, academic,
> research, evaluation). **Commercial use** (paid pentests/consulting, SaaS, commercial products/services, internal business
> use, resale etc.) is **exclusive to the Copyright Holder (TrueHacking)** and requires a separate commercial license — see
> [`COMMERCIAL.md`](COMMERCIAL.md). This is not an OSI-approved open source license.

---

## Contents

- [Screenshots](#screenshots)
- [Architecture](#architecture)
- [Quick start](#quick-start)
- [Web console](#web-console)
- [Plans and exit selection](#plans-and-exit-selection)
- [Connections: VPN profiles and static proxies](#connections-vpn-profiles-and-static-proxies)
- [Engagements and scope](#engagements-and-scope)
- [Audit, reports and history](#audit-reports-and-history)
- [MCP server and ARTEX](#mcp-server-and-artex)
- [Security, privacy and limits](#security-privacy-and-limits)
- [Development and tests](#development-and-tests)
- [Documentation](#documentation)
- [License](#license)

## Screenshots

All screenshots use **synthetic demo data** on an isolated stack — `example.com`, “Demo Engagement — Example”, `demo-*` sessions and a fake demo WireGuard profile — with **no real engagements, client scopes or client traffic**.

![VExShade dashboard — Overview (dark)](docs/screenshots/02-overview-dark.png)

| | |
|---|---|
| <img src="docs/screenshots/01-login-dark.png" alt="Login screen" width="100%"><br>**Login** — English default with EN/PT selector | <img src="docs/screenshots/14-overview-light.png" alt="Overview — light theme" width="100%"><br>**Overview — light theme** |
| <img src="docs/screenshots/03-sessions-dark.png" alt="Sessions" width="100%"><br>**Sessions** — proxy (Tor/static) and L3 gateways with exit location and TTL | <img src="docs/screenshots/04-session-drawer-dark.png" alt="Session drawer" width="100%"><br>**Session drawer** — observed exit, commands and playgrounds |
| <img src="docs/screenshots/05-analytics-dark.png" alt="Analytics" width="100%"><br>**Analytics** — traffic, exits, status codes, coverage and uptime | <img src="docs/screenshots/06-report-dark.png" alt="Report preview" width="100%"><br>**Report preview** — signed report (HMAC-SHA256 + Ed25519) with preview + exports |
| <img src="docs/screenshots/07-scope-dark.png" alt="Scope" width="100%"><br>**Scope** — guided allowlist form (default deny) and policy tester | <img src="docs/screenshots/08-engagements-dark.png" alt="Engagements" width="100%"><br>**Engagements** — scope + validity window with fail-closed expiry |
| <img src="docs/screenshots/09-vpn-connections-dark.png" alt="VPN Connections" width="100%"><br>**VPN Connections** — VPN profile library and static proxies | <img src="docs/screenshots/10-integrations-dark.png" alt="Integrations" width="100%"><br>**Integrations** — live diagnostics, MCP/ARTEX and session commands |
| <img src="docs/screenshots/11-mcp-governance-dark.png" alt="MCP governance" width="100%"><br>**MCP governance** — agent tokens, tool allowlists and human approvals | <img src="docs/screenshots/12-audit-dark.png" alt="Audit" width="100%"><br>**Audit** — hash-chained events, exit IP, filters, verify and export |
| <img src="docs/screenshots/13-documentation-dark.png" alt="Documentation" width="100%"><br>**Documentation** — searchable in-app guide | <img src="docs/screenshots/15-overview-pt-BR.png" alt="Overview — Portuguese" width="100%"><br>**Portuguese console** — same UI via the EN/PT switch |

## Architecture

```
  clients / MCP / ARTEX / browser
        │  SOCKS5 :1080  ·  HTTP proxy :8080  ·  web :8088  ·  MCP HTTP :8765
        ▼
  broker (FastAPI admin over Unix socket + asyncio SOCKS5/HTTP)
   ├─ scope policy (public allowlist, default deny) + rate limit (Redis shared, local fallback)
   ├─ session manager (memory or Redis; TTL; rotation; auto-rotation/burnlist)
   ├─ audit JSONL (SHA-256 hash chain, flock multi-replica, signed reports + checkpoints)
   └─ proxy plane ──► tor-core (IsolateSOCKSAuth per session)  ·  static SOCKS5/HTTP proxy
        └─ L3 plane ──► gw-1/gw-2 (WireGuard direct or OpenVPN TCP 443 over Tor, nftables kill switch)
                              └─ toolbox-N (netns shared: nmap/curl/ping/... allowlist, no shell)
```

- **Proxy plane (TCP):** exits through Tor with per-session circuit isolation (`IsolateSOCKSAuth`), rotating circuit/IP per
  session, or through your own static SOCKS5/HTTP CONNECT proxy.
- **L3 plane (all protocols):** exits through a VPN gateway. WireGuard connects directly to the provider (the provider sees
  your real IP; target sees the VPN IP); OpenVPN runs TCP 443 through Tor (VPN over Tor). An nftables kill switch keeps the
  gateway fail-closed if the tunnel drops. `toolbox-N` shares the gateway network namespace so `run_tool` (or the dashboard
  playground) can run allowlisted tools (`nmap`, `curl`, `ping`, `dig`, `nc`, `openssl`, `whois`, `traceroute`, `jq`).
- **Fail-closed everywhere:** no direct fallback, private/reserved ranges always denied, scope required, gateways lockdown
  without a valid profile, audit hash chain verified periodically.
- **No external UI build:** the dashboard is a single-file vanilla HTML/JS/CSS (EN default + PT) with an SVG/no-CDN design.

## Quick start

Requirements: Docker Engine/Desktop with Compose v2 and internet access to pull images.

```bash
# clone the repository and enter the directory
./scripts/setup.sh
docker compose up -d --build
docker compose ps
```

`scripts/setup.sh` is idempotent and **never overwrites** existing configs: it creates `.env` from `.env.example` with strong
random tokens (`BROKER_TOKEN`, `WEB_TOKEN`, `TOR_CONTROL_PASSWORD`, `REPORT_SIGNING_KEY`, `MCP_AUTH_TOKEN`; chmod 600),
creates `policy/scope.yaml` in **deny-all** mode (fail-closed), creates bind-mount directories and, on **Linux**, fixes
ownership of `policy/`, `configs/vpn/active/` and `configs/static_egress/` to the broker container uid/gid `10001` (Docker
Desktop on macOS/Windows does not need this).

<details>
<summary>Prefer manual setup (without setup.sh)?</summary>

```bash
cp .env.example .env && chmod 600 .env
# replace secrets: BROKER_TOKEN, WEB_TOKEN, TOR_CONTROL_PASSWORD, REPORT_SIGNING_KEY, MCP_AUTH_TOKEN
# e.g. openssl rand -hex 24
cp policy/scope.example.yaml policy/scope.yaml   # or create an empty deny-all scope
mkdir -p configs/vpn/active configs/static_egress
# Linux: sudo chown -R 10001:10001 policy configs/vpn/active configs/static_egress
```

</details>

Open the web console at <http://127.0.0.1:8088>, sign in with `WEB_TOKEN` from `.env`
(`grep '^WEB_TOKEN=' .env`) and create a **proxy** session on the **Sessions** tab. Click **Check now** to see the exit IP
(it should show `"IsTor": true`). The setup-created scope is empty (deny all); add your authorized targets on the **Scope**
tab before testing any real target (format reference: `policy/scope.example.yaml`).

Or directly from the terminal:

```bash
export BROKER_TOKEN=$(grep '^BROKER_TOKEN=' .env | cut -d= -f2)
SID=<SESSION_ID>   # 8 hex chars shown in the web console / MCP

# SOCKS5 (remote DNS via Tor)
curl --socks5-hostname "$SID:$BROKER_TOKEN@127.0.0.1:1080" https://check.torproject.org/api/ip
# {"IsTor":true,"IP":"185.220.x.x"}

# HTTP proxy (CONNECT)
curl -x "http://$SID:$BROKER_TOKEN@127.0.0.1:8080" https://check.torproject.org/api/ip
```

Ports are published only on `127.0.0.1` by default; change `SOCKS_PORT`, `HTTP_PORT`, `WEB_PORT`, `MCP_PORT` in `.env` if needed.
Never expose these ports directly to the internet.

## Web console

- **Graphite Pro visual identity:** Apple-like graphite theme (dark `#111214` / light `#F5F5F7`), orange `#F96A02` only on
  the logo, primary CTA, first KPI and active-nav bar; neutral pills with semantic dots; monochrome charts.
- **Languages:** English is the default; use the **EN / PT** switch (login screen and sidebar) to load the Portuguese console.
  The choice is stored in a `vexshade_lang` cookie. Reports follow the console language (`lang=en|pt`).
- **RBAC:** `WEB_TOKEN` (admin), optional `WEB_OPERATOR_TOKEN` (operator), optional `WEB_VIEWER_TOKEN` (viewer read-only).
  The UI disables what the role cannot do and the backend enforces the same rules. Tokens are compared in constant time and
  the `X-Egress-Actor` header is recorded in the audit log.
- **Tabs:** Overview, Analytics, Report (signed preview + HTML/Markdown/PDF/JSON/ZIP bundle), Sessions (drawer with HTTP/L3
  playgrounds, commands and per-session snippets), Scope (guided form + policy tester + advanced YAML), **Engagements**,
  **VPN Connections** (VPN profile library for WireGuard/OpenVPN + static SOCKS5/HTTP proxies with health-check),
  **Integrations** (live diagnostics, MCP tools, ready-to-use commands, MCP agent governance and human approvals),
  **Audit** (filters, sorting, pagination, verify, export, external checkpoints) and **Documentation** (searchable guide
  in the console language).

## Plans and exit selection

| Plan / exit | How it exits | How to use |
|---|---|---|
| `proxy` · Tor (default) | broker → tor-core with per-session circuit isolation; rotating exit IP | SOCKS5/HTTP with `id:BROKER_TOKEN`; `http_request` over MCP or HTTP Playground |
| `proxy` · static SOCKS5/HTTP | own/client proxy registered in VPN Connections (the proxy sees your real IP) | same as proxy, pick the proxy in the session **Egress** field |
| `l3` · WireGuard direct | direct UDP to provider endpoint (VPN sees your IP; nftables kill switch) | session + `run_tool` over MCP or toolbox |
| `l3` · OpenVPN over Tor | OpenVPN TCP 443 via tor-core SOCKS5 (VPN sees Tor exit; nftables kill switch) | same as l3; requires OpenVPN profile + username/password |

**Exit selection (`exit_pref`):**
- `{"mode":"all"}` (default): any exit.
- `{"mode":"countries","countries":["DE","NL"]}`: one or more countries (ISO 3166-1 alpha-2).
- `{"mode":"region","region":"EU"}`: continent (`AF/AN/AS/EU/NA/OC/SA` or name).
- `{"mode":"city","city":"Berlin","country":"DE"}`: city matched case/accent-insensitively, optional country.

On **Tor**, the exit IP is checked against offline GeoIP (`configs/geoip/GeoLite2-City.mmdb` + `GeoLite2-ASN.mmdb`) and the
circuit rotates up to `EXIT_PREF_MAX_ATTEMPTS` (default 10); if no match is found traffic is blocked (fail-closed). Country and
continent work well; city is best-effort. On **L3**, gateway metadata (`configs/vpn/active/gw-N.geo.yaml`, generated when
applying a profile or manually) filters compatible gateways; without a compatible gateway the API returns HTTP 400 listing the
available ones. For **static proxies**, country/city/continent metadata must match; rotation cycles only between compatible
proxies.

## Connections: VPN profiles and static proxies

Manage exits from **VPN Connections** (admin only; no terminal or file editing needed):

- **VPN profiles:** paste or load a WireGuard `.conf` (full tunnel) or OpenVPN `.ovpn` (+ username/password), set optional
  name/country/city/label and save to the library (`configs/vpn/active/profiles.json`, gitignored). Apply the profile to
  `gw-1`/`gw-2` (or extra `gw-3`/`gw-4` with `--profile gw-extra`) with one click; the gateway supervisor hot-reloads the
  tunnel in a few seconds while keeping the nftables kill switch fail-closed. Removing a profile puts the gateway in lockdown
  until another profile is applied. OpenVPN is forced to TCP 443 via Tor; WireGuard is direct UDP. Keys and passwords are
  never returned by the API after saving; files are chmod 600.
- **Static proxies:** register name, type (`socks5` or `http` HTTP CONNECT), host, port, optional username/password and
  optional country/city/label. The proxy appears in the session **Egress** selector; a blank password on edit keeps the
  current one. Periodic health-check (`STATIC_HEALTH_INTERVAL_SECONDS`, default 300 s, or **Health check now**) measures
  IP/latency via `EGRESS_CHECK_URL`, marks unavailable proxies and removes them from rotation; new sessions using them are
  rejected. `configs/static_egress/proxies.yaml` is chmod 600 and gitignored.
- CLI importers remain available: `scripts/import_wireguard.py`, `scripts/import_ovpn.py`. See
  [`docs/CONNECTIONS.md`](docs/CONNECTIONS.md).

## Engagements and scope

- **Scope policy:** required public allowlist (`domains` exact apex or `*.example.com` wildcard; `cidrs` public global ranges
  only) and per-target token-bucket rate limit (`per_target_rps`, `burst`). `default: deny` is mandatory; private, loopback,
  link-local, CGNAT and reserved ranges are always rejected. The **Scope** tab form builds `policy/scope.yaml` and applies it
  immediately (audited as `policy_update`); the **Scope tester** simulates policy without generating traffic.
- **Engagements** (admin): group name, client, description, start/end window and an allowlist scope
  (`policy/engagements.json`, chmod 600, gitignored). **Activate** backs up the current scope and applies the engagement scope;
  **Deactivate** restores the previous scope (or applies deny-all if you choose not to restore). When `ends_at` passes, the
  health monitor applies an empty scope automatically (fail-closed) and logs `engagement_expire`; the backup remains available
  (`POST /api/engagements/restore`). Sessions created while an engagement is open record `engagement_id`, and reports include
  the `engagement` block. Editing the active engagement syncs the scope immediately.
- **Rate limit and burnlist** are shared through Redis when `REDIS_URL` is set (atomic Lua token bucket `egress:ratelimit:*`
  and `ZSET` burnlist `egress:burnlist`), with local in-memory fallback if Redis is unavailable.
- **Sessions:** idle sessions expire after `SESSION_TTL_SECONDS` (default 7200 s; `0` disables), checked every 60 s and
  audited as `session_expire`. `rotate` increments the generation (new Tor circuit/static proxy, or next compatible L3
  gateway). Reactive auto-rotation burns the exit IP for a target after `AUTO_ROTATE_THRESHOLD` (default 3) blocked statuses
  (`AUTO_ROTATE_STATUSES`, default `403,429`) within `AUTO_ROTATE_WINDOW_SECONDS` (default 300 s); the burn ensures early
  rotation before subsequent traffic. A single static proxy with no alternative logs `auto_rotate_failed` and does not loop.

## Audit, reports and history

- **Audit log:** append-only JSONL at `/var/log/egress/audit.jsonl` (shipped with `flock` across replicas), each event with
  `seq`, `prev_hash` and `hash` (canonical SHA-256 chain) plus observed exit IP on traffic events. The exit IP is observed by
  a check in the same isolation/gateway with a TTL cache (may be `stale` or missing if the check fails); it does not prove
  per-packet attribution. Truncating the tail is not detected by standalone `verify_audit` — anchor the chain head outside
  the container using checkpoints. Direct `docker compose exec toolbox-N` runs are not audited; use `run_tool`/MCP.
- **Reports:** signed engagement report (HMAC-SHA256 + **Ed25519**) with HTML, Markdown, PDF, JSON and a verifiable ZIP
  bundle (`report.json/md/html/pdf` + `audit.jsonl` + signed `manifest.json`). Windows: `1h`, `6h`, `24h`, `7d`. The report
  follows the console language (`GET /api/report?lang=en|pt`; English default). Verify with:

  ```bash
  python3 scripts/verify_report.py --bundle vexshade-report-YYYYMMDD-HHMMSS.zip --key "$REPORT_SIGNING_KEY"
  # Ed25519 public key (from GET /api/config -> report.ed25519_public_key) can be pinned out of band:
  python3 scripts/verify_report.py --report report.json --public-key <base64-public-key>
  ```

- **External checkpoints:** every `AUDIT_CHECKPOINT_INTERVAL_SECONDS` (default 300 s) a signed checkpoint of the audit chain
  head is stored in `/var/log/egress/audit_checkpoints.jsonl` (chmod 600) and optionally POSTed to `AUDIT_CHECKPOINT_URL`.
  See `GET/POST /api/audit/checkpoints`, `GET /api/audit/checkpoints/verify` and the **Audit** tab.
- **SQLite history:** health samples (7d/30d uptime) and hourly audit rollups (30/90/365-day daily series in Analytics) in
  `HISTORY_DB_PATH` (`/var/log/egress/history.db`, default retention 30 days). Restarts preserve history; deleting the file
  resets it.
- **Alerts:** optional webhook and/or Telegram alerts (`ALERT_WEBHOOK_URL`, `ALERT_TELEGRAM_*`) with cooldown and error-spike
  threshold. **Metrics:** Prometheus on `:9109/metrics` (`/api/metrics` also available); `observability/` has Prometheus +
  Grafana dashboard (9 panels).
- **HA (optional):** `--profile ha` adds `broker-2` sharing Redis sessions, flock-protected audit and policy, plus TCP load
  balancer `lb` (`127.0.0.1:1081` SOCKS5, `:8081` HTTP). Use `ADMIN_SOCKETS` for round-robin/failover in web/MCP and
  `LB_*` variables as needed. Redis has no disk persistence; burnlist/exit cache/metrics are per replica.

## MCP server and ARTEX

The MCP server is a thin layer over the broker admin API over Unix socket (with `BrokerPool` failover when `ADMIN_SOCKETS` is
set). It works in **stdio** (OpenCode/Claude Desktop etc.) and **Streamable HTTP** for ARTEX and other containers.

```json
{
  "mcpServers": {
    "egress": {
      "command": "docker",
      "args": ["compose", "-f", "/absolute/path/to/egress/docker-compose.yml",
               "run", "--rm", "-i", "--no-deps", "mcp"]
    }
  }
}
```

```bash
# HTTP (profile mcp-http): requires Authorization: Bearer <MCP_AUTH_TOKEN> when set in .env
docker compose -f docker-compose.yml -f docker-compose.artex.yml --profile mcp-http up -d mcp-http
# local endpoint: http://127.0.0.1:8765/mcp
# ARTEX container: http://egress-mcp:8765/mcp (override docker-compose.artex.yml + alias egress-mcp)
```

**Tools (17):** `session_create`, `session_list`, `session_rotate`, `session_close`, `check_egress`, `http_request`,
`run_tool`, `get_policy`, `get_audit`, `verify_audit`, `get_report`, `get_history`, `get_status`, `get_stats`,
`get_integrations_status`, `get_audit_checkpoints`, `list_egress_options`. Resources: `egress://scope`, `egress://status`.
Prompt: `playbook_sessao_autorizada`. Tool descriptions and instructions are written in English first, followed by Portuguese.

**MCP governance:** create per-agent tokens on the **Integrations** tab (or `POST /api/mcp/agents`) with `allowed_tools` and
`approval_tools`. The agent token (`egress_mcp_…`) is shown once; only its SHA-256 is stored in `/run/egress/mcp_agents.json`
(chmod 600). The MCP HTTP server accepts both agent tokens and the legacy `MCP_AUTH_TOKEN` (full access). Tools listed in
`approval_tools` create a pending request in `/api/approvals` and wait for a human decision (admin/operator) on the
Integrations tab or `POST /api/approvals/{id}/decide`; decisions are audited. OAuth 2.1 per-agent auth and MFA are not
implemented yet — see [`SECURITY.md`](SECURITY.md).

## Security, privacy and limits

- **Authorized use only:** public targets with written authorization. The scope is default deny and always blocks private,
  loopback, link-local, CGNAT and reserved ranges and local names.
- **Privacy by exit:** Tor is strong for TCP (rotating exit); WireGuard direct exposes your IP to the VPN provider and the
  target sees the VPN IP; OpenVPN over Tor hides your IP from the VPN provider (it sees a Tor exit); a static proxy sees your
  real IP. Choose according to your requirement.
- **Fail-closed L3:** a gateway without a valid profile stays in nftables lockdown (loopback only); if the tunnel drops the
  kill switch remains; the broker never falls back to a direct connection.
- **Local ports only:** all ports bind to `127.0.0.1`; never expose them to the internet. The broker admin socket trusts the
  web/MCP headers `X-Egress-Actor` / `X-Egress-Client`; anyone with access to the socket/volume has admin power.
- **Secrets:** tokens, VPN keys and proxy passwords live in `.env` and chmod 600 gitignored files; they are never returned
  by the API after saving. They are not encrypted at rest — use full-disk encryption and host access control (Vault/KMS
  integration is future work).
- **Limits:** Tor only carries TCP; city on Tor is best-effort; network anonymity does not cover fingerprint/SNI/timing or
  authenticated accounts; manual executions inside the toolbox are not audited; `run_tool` target extraction uses heuristics
  and all detected targets must be in scope; only 2 default gateway slots (`gw-1`/`gw-2`; add `--profile gw-extra` for
  `gw-3`/`gw-4` with `GATEWAY_SLOTS=1,2,3,4`).
- **Docker Desktop on macOS** runs a Linux VM: `/dev/net/tun` and `nftables` work inside containers, but `nmap` must run
  **inside** the toolbox, not on the macOS host.
- Full security policy, reporting channel and known limitations: [`SECURITY.md`](SECURITY.md).

## Development and tests

```bash
# Option A: local virtualenv (installs all deps including fastmcp)
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
python -m pytest -q

# Option B: no host dependencies (Docker)
docker run --rm -v "$PWD":/app -w /app python:3.12-slim-bookworm \
  sh -c "pip install -q pyyaml 'httpx[socks]' pytest cryptography fastapi pydantic && PYTHONPATH=src python -m pytest -q"

# Validate the embedded dashboard JS
node -e "const fs=require('fs');const h=fs.readFileSync('src/egress/web/templates/index.html','utf8');const m=h.match(/<script>([\s\S]*)<\/script>/);fs.writeFileSync('/tmp/egress_web_check.js',m[1]);" \
  && node --check /tmp/egress_web_check.js && rm -f /tmp/egress_web_check.js

# Validate Compose for every profile
BROKER_TOKEN=x WEB_TOKEN=y docker compose -f docker-compose.yml -f docker-compose.artex.yml \
  --profile vpn --profile mcp-http --profile gw-extra --profile ha config -q
```

CI (`.github/workflows/ci.yml`) runs pytest on Python 3.12, JS syntax check, shell syntax check, Compose config for all
profiles, `scripts/setup.sh` on a clean copy (including idempotency and `.env` 600) and builds the application image.

Contributions are welcome — read [`CONTRIBUTING.md`](CONTRIBUTING.md). Security issues must be reported privately according to
[`SECURITY.md`](SECURITY.md). Never commit real VPN profiles, `.env`, client scopes or client logs.

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — components, data flows, trust boundaries
- [`docs/CONNECTIONS.md`](docs/CONNECTIONS.md) — VPN profiles, OpenVPN/WireGuard specifics, static proxies
- [`docs/EXIT_SELECTION.md`](docs/EXIT_SELECTION.md) — `exit_pref` matching and GeoIP behaviour
- [`docs/OBSERVABILITY.md`](docs/OBSERVABILITY.md) — metrics, Prometheus/Grafana, health and alerts
- [`docs/PHASE3.md`](docs/PHASE3.md) — RBAC, signed reports, SQLite history, HA, static egress
- [`docs/PHASE4A.md`](docs/PHASE4A.md) — engagements, MCP governance, Ed25519, checkpoints, shared rate limit/burnlist

Portuguese versions: [`README.pt-BR.md`](README.pt-BR.md) and `docs/*.pt-BR.md`; root policies also have
[`SECURITY.pt-BR.md`](SECURITY.pt-BR.md), [`CONTRIBUTING.pt-BR.md`](CONTRIBUTING.pt-BR.md) and
[`COMMERCIAL.pt-BR.md`](COMMERCIAL.pt-BR.md).

## License

**VExShade Non-Commercial License 1.0** — see [`LICENSE`](LICENSE) (English, authoritative).

- **Non-commercial use** (personal, study, research, evaluation, non-profit projects): free, including modifying and sharing
  under the same terms.
- **Commercial use is exclusive to the Copyright Holder (TrueHacking):** paid pentests/consulting, SaaS, managed services,
  commercial products, internal business use, resale etc. require a **separate commercial license** — see
  [`COMMERCIAL.md`](COMMERCIAL.md).
- This is a **source-available, non-OSI** license. Tor, WireGuard, OpenVPN, libraries and other third-party components remain
  under their own licenses.

> Português: [`README.pt-BR.md`](README.pt-BR.md) · [`LICENSE`](LICENSE) · [`COMMERCIAL.pt-BR.md`](COMMERCIAL.pt-BR.md)
