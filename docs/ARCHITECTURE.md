# Architecture

🌐 **Language:** **English** · [Português](ARCHITECTURE.pt-BR.md)

VExShade (internal package `egress`) is a Docker Compose stack that provides a fail-closed, auditable egress broker for
authorized security testing. It exposes two independent egress planes behind one policy/audit layer.

## Components

| Service | Image / build | Role |
|---|---|---|
| `tor-core` | `images/tor` | Alpine + Tor with `IsolateSOCKSAuth`; SOCKS5 `9050` for per-session circuit isolation; ControlPort for circuit rotation |
| `redis` | `redis:7-alpine` | Shared sessions, shared rate-limit buckets (Lua) and burnlist (ZSET); no disk persistence |
| `broker` | `images/app` | Asyncio SOCKS5 (`1080`) and HTTP proxy (`8080`), admin API on Unix socket (`/run/egress/admin.sock`), metrics (`9109`) |
| `web` | `images/app` | FastAPI web console + RBAC proxy to the broker admin socket; single-file HTML templates EN (default) / PT |
| `mcp` / `mcp-http` | `images/app` | FastMCP server (stdio or Streamable HTTP `8765`) thin over the admin API, with `BrokerPool` failover |
| `gw-1`, `gw-2` (+ `gw-3`, `gw-4` in profile `gw-extra`) | `images/gateway` | L3 gateways: WireGuard direct or OpenVPN TCP 443 over Tor, nftables kill switch, supervisor hot reload |
| `toolbox-1..N` | `images/toolbox` | Allowlisted command runner sharing the gateway network namespace (`network_mode: service:gw-N`) |
| `broker-2` + `lb` (profile `ha`) | `images/app` | Second broker replica and TCP load balancer (`1081` SOCKS5, `8081` HTTP) with health checks |
| `prometheus` / `grafana` (profile `observability`) | upstream images | Metrics scraping and 9-panel Grafana dashboard |

## Data flow

1. Client (SOCKS5/HTTP, MCP tool, web playground or ARTEX) authenticates with a session id (`proxy` plane) or uses the
   broker API (admin socket) to reach an `l3` session.
2. The broker resolves the target through scope policy (`Scope.check`), applies the per-target token bucket and decides.
3. Proxy plane: opens an upstream TCP tunnel to `tor-core` with per-session credentials (circuit isolation) or to a
   configured static SOCKS5/HTTP proxy. L3 plane: proxies to `gw-N` / executes in `toolbox-N` inside the gateway netns.
4. Every decision and traffic event is appended to `audit.jsonl` with sequence/hash chain, actor/client attribution and
   the observed exit IP (cached per session generation/gateway).
5. Auto-rotation/burnlist may rotate the exit and log `auto_rotate`/`auto_rotate_failed`; rejections log `connect_deny`,
   `exec_deny`, `rate_limited`, etc.
6. Reports and bundles are generated under an audit snapshot, signed with HMAC-SHA256 + Ed25519 and verifiable offline.

## Trust boundaries

- **Network:** broker/web/tor-core have an `edge` network; gateways also join `edge` for direct WireGuard egress; internal
  networks isolate toolboxes. Only ports bound to `127.0.0.1` are published by default.
- **Admin socket:** the broker trusts `X-Egress-Actor`/`X-Egress-Client` headers from web/MCP over the Unix socket
  (`egress_run` volume). Access to the socket/volume is equivalent to admin.
- **Secrets:** `.env`, VPN profiles/proxies, `policy/engagements.json`, `mcp_agents.json`, MMDB files and logs are
  gitignored and (where applicable) chmod 600. They are not encrypted at rest.
- **Fail-closed:** no direct fallback; missing/invalid scope denies; gateways without a valid profile stay in nftables
  lockdown; Redis failures degrade to local memory rather than bypassing limits.

## State and persistence

- Sessions: memory or Redis (`egress:session:*`, TTL `SESSION_TTL_SECONDS`).
- Policy: `policy/scope.yaml` (mounted rw from `./policy`), engagements in `policy/engagements.json`.
- VPN profiles/bookmarks and active gateway files: `configs/vpn/active/` (rw from host).
- Static proxies: `configs/static_egress/proxies.yaml` (rw).
- Audit/history/checkpoints: named volume `egress_logs` (`/var/log/egress/audit.jsonl`, `history.db`,
  `audit_checkpoints.jsonl`).
- Runtime bridge files: named volume `egress_run` (`admin.sock`, `toolbox-N.sock`, `gateway-gw-N.json`, `mcp_agents.json`).

See [CONNECTIONS.md](CONNECTIONS.md), [EXIT_SELECTION.md](EXIT_SELECTION.md), [OBSERVABILITY.md](OBSERVABILITY.md),
[PHASE3.md](PHASE3.md) and [PHASE4A.md](PHASE4A.md) for details.
