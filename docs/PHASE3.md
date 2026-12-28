# Phase 3 — RBAC, signed reports, SQLite history, HA and static egress

🌐 **Language:** **English** · [Português](PHASE3.pt-BR.md)

## RBAC

- Roles are configured via `WEB_TOKEN` (admin, required), `WEB_OPERATOR_TOKEN` (operator, optional) and
  `WEB_VIEWER_TOKEN` (viewer, optional); tokens are compared in constant time by the web proxy, which forwards
  `X-Egress-Client: web` and `X-Egress-Actor: <role>` to the broker admin API.
- **Admin** can do everything (policy, alerts, VPN/proxy connections, engagements, MCP agents, audit export/bundle).
- **Operator** can read everything, manage sessions/playgrounds, export audit/bundle and decide approvals; editing
  scope/alerts/connections/engagements/MCP agents requires admin.
- **Viewer** is read-only (GET), without audit export or bundle download.
- The UI disables controls the role cannot use and the broker/web enforce the same rules; audit records the actor.

## Signed engagement reports

- `GET /api/report?window=1h|6h|24h|7d&format=json|md|html|pdf&lang=en|pt` and `GET /api/report/bundle?window=...&lang=...`.
- JSON schema `egress-report/v1`: scope, statistics, exit IPs, auto-rotation/burnlist, sessions, recent blocked events,
  audit chain head, engagement block, checkpoint head, signature (`HMAC-SHA256` + `Ed25519` nested).
- PDF is generated without external dependencies (Helvetica/Courier, selectable text); bundle ZIP contains
  `report.json/md/html/pdf`, `audit.jsonl` and signed `manifest.json`.
- `scripts/verify_report.py --bundle <zip> --key <key>` verifies file hashes, HMAC manifest/report and audit chain.
  `--public-key <b64>` additionally verifies Ed25519 (report-only verification with public key is supported).
- Report language follows the console language by default (`lang=en` default, `lang=pt` Portuguese).

## SQLite history

- `history.db` stores health samples and hourly audit rollups (`HISTORY_DB_PATH`, `HISTORY_RETENTION_DAYS`).
- `GET /api/health/history?window=1h|6h|24h|7d` (uptime peaks/averages) and `GET /api/history/events?days=N` (daily series).
- Restarts preserve history; deleting `history.db` resets it. SQLite failures degrade to memory.

## HA (profile `ha`)

- `broker-2` shares Redis sessions (last-write-wins by `last_used_at`/`generation`, sync-on-get), audit file with `flock`,
  and policy via the shared mount.
- `lb` exposes `127.0.0.1:1081` (SOCKS5) and `127.0.0.1:8081` (HTTP) and health-checks broker backends; configure
  `ADMIN_SOCKETS=/run/egress/admin.sock,/run/egress/admin-2.sock` for web/MCP failover (`BrokerPool`).
- Rate limit/burnlist are shared via Redis (Phase 4A); exit cache and metrics remain per replica.

## Static egress

- Register SOCKS5/HTTP proxies in `configs/static_egress/proxies.yaml` (or via dashboard); sessions with `upstream` use
  the static proxy instead of Tor (proxy plane, TCP only). See [CONNECTIONS.md](CONNECTIONS.md) and [PHASE4A.md](PHASE4A.md)
  for type `http` and health-checks.
