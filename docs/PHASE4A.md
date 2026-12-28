# Phase 4A — engagements, MCP governance, Ed25519, checkpoints and shared Redis

🌐 **Language:** **English** · [Português](PHASE4A.pt-BR.md)

## 1. Engagements (scope + window per client)

- Storage: `policy/engagements.json` (`ENGAGEMENTS_FILE`, chmod 600, gitignored).
- Structure: `id`, `name`, `client`, `description`, `starts_at`, `ends_at`, `scope` (`domains`, `cidrs`, `rate_limit`),
  `window_status` (`upcoming`/`open`/`expired`).
- **Activate**: validates the window, saves the current `scope.yaml` in a backup (`scope_backup` in the JSON) and applies
  the engagement scope via `BrokerState.set_policy` (public default-deny validation). Sessions created while open receive
  `engagement_id`; reports include the `engagement` block. Editing the active engagement syncs the scope immediately.
- **Deactivate** (`{"restore_previous": true|false}`): restores the backup scope by default; `false` applies an empty
  (deny-all) scope. Without backup, applies deny-all. `POST /api/engagements/restore` restores the backup manually.
- **Expiry**: the health monitor checks every cycle; after `ends_at` it deactivates, applies deny-all (fail-closed), logs
  `engagement_expire` and notifies. The backup remains available for restore.
- Mutation endpoints are **admin-only** in RBAC.

## 2. Static proxy health-check, HTTP CONNECT and extra gateway slots

- `StaticProxy.kind`: `socks5` (default) or `http` (HTTP CONNECT with optional Basic auth). YAML accepts `type: http`
  or `url: http://user:pass@host:port`; the dashboard exposes the type selector.
- `open_upstream` uses `http_connect` or `socks5_connect` accordingly; endpoints export `http://` or `socks5h://`.
- Health-check (`POST /api/static-egress/health`, automatic every `STATIC_HEALTH_INTERVAL_SECONDS`): tests
  `EGRESS_CHECK_URL` through the proxy and records `ok`, `status`, `latency_ms`, `exit_ip`, `checked_at`, `error`.
  Proxies with `ok: false` leave rotation (`SessionManager.upstream_health`), are excluded from `exit_pref` pools
  (`healthy_names`) and new explicit sessions using them are rejected (HTTP 400). `static_proxy_down`/`static_proxy_up`
  alerts are emitted. Static egress management is admin-only.
- Extra slots: `gw-3`/`toolbox-3` and `gw-4`/`toolbox-4` in compose profile `gw-extra`; set `GATEWAY_SLOTS=1,2,3,4` to
  manage their VPN profiles in the dashboard. The default `vpn` profile keeps `gw-1`/`gw-2`.

## 3. MCP governance

- `McpAgentStore` (`/run/egress/mcp_agents.json`, chmod 600): `id`, `name`, `allowed_tools`, `approval_tools`,
  `token_hash` (SHA-256), timestamps. The clear token (`egress_mcp_…`) is shown only on create/rotate.
- `AgentTokenVerifier` (FastMCP `TokenVerifier`): accepts legacy `MCP_AUTH_TOKEN` (full access) and agent tokens
  (reloads JSON on mtime/size), returning `allowed_tools`/`approval_tools` in claims.
- `_governance(tool, ...)` on every tool denies tools outside `allowed_tools`; tools in `approval_tools` create a request in
  `POST /api/approvals`, poll until human approval (up to `MCP_APPROVAL_WAIT_SECONDS`, default 120 s) and only execute when
  approved by admin/operator via `POST /api/approvals/{id}/decide`.
- Read-only tools added: `get_stats`, `get_integrations_status`, `get_audit_checkpoints`, `list_egress_options`.
  Resources: `egress://scope`, `egress://status`. Prompt: `playbook_sessao_autorizada` (17 tools total).
- Audit events: `mcp_agent_create/update/rotate/delete`, `approval_request`, `approval_decide`. MCP instructions and tool
  descriptions are English first, Portuguese second.

## 4. Ed25519 signatures and external checkpoints

- Deterministic Ed25519 key derived from `sha256("egress-report-ed25519:" + report_key)` (no extra key file; `cryptography`
  is a dependency). `signature` keeps `alg: HMAC-SHA256` for compatibility and adds
  `ed25519: {alg, key_id, public_key, signed_at, payload_sha256, signature}`.
- `verify_report_ed25519(report, public_key_b64=None)` and `verify_bundle(zip, key, public_key_b64=None)`; CLI
  `scripts/verify_report.py --public-key` (or `REPORT_ED25519_PUBLIC_KEY`) verifies a `report.json` with only the public key.
- `CheckpointStore` writes append-only JSONL at `AUDIT_CHECKPOINT_FILE` (`/var/log/egress/audit_checkpoints.jsonl`, 600)
  with `payload` (`id`, `created_at`, `last_seq`, `last_hash`, `entries`, `hashed`, `legacy`, `audit_ok`,
  `prev_checkpoint`) and `signature` (HMAC + Ed25519). Created on the initial cycle and every
  `AUDIT_CHECKPOINT_INTERVAL_SECONDS`; if `AUDIT_CHECKPOINT_URL` is set they are POSTed as
  `{type: "egress-audit-checkpoint/v1", checkpoint: ...}` and delivery is recorded. Reports include `checkpoint_head`.
- Endpoints: `GET/POST /api/audit/checkpoints`, `GET /api/audit/checkpoints/verify`.

## 5. Shared rate limit and burnlist in Redis

- `RedisSessionStore.rate_limit_allow`: atomic Lua token bucket (`egress:ratelimit:<key>`) with TTL proportional to
  `burst/rate`; burnlist is a `ZSET` (`egress:burnlist`) with `<host>|<exit_ip>` members and expiry scores.
- `RateLimiter(shared=store)` uses Redis when available and increments `shared_hits`/`fallback_hits`; on Redis errors/None
  it falls back to the local in-memory bucket. `BrokerState.burn_exit/is_burned/burned_count` use the shared store with
  local fallback, so replicas (`broker`/`broker-2`) enforce the same limit and burnlist.

## New environment variables

| Variable | Default | Description |
|---|---|---|
| `ENGAGEMENTS_FILE` | `/etc/egress/engagements.json` | engagements file (`policy` volume) |
| `MCP_AGENTS_FILE` | `/run/egress/mcp_agents.json` | MCP agents (broker writes, mcp-http reads; `egress_run` volume) |
| `APPROVAL_TTL_SECONDS` | `180` | approval request validity |
| `MCP_APPROVAL_WAIT_SECONDS` | `120` | max time MCP waits for human decision |
| `STATIC_HEALTH_INTERVAL_SECONDS` | `300` | static proxy health-check interval |
| `AUDIT_CHECKPOINT_URL` | empty | external webhook for checkpoint POSTs |
| `AUDIT_CHECKPOINT_INTERVAL_SECONDS` | `300` | checkpoint creation interval |
| `AUDIT_CHECKPOINT_FILE` | `/var/log/egress/audit_checkpoints.jsonl` | local checkpoint file |
| `REPORT_ED25519_PUBLIC_KEY` | — | used only by `verify_report.py` (public-key-only verification) |
