# Observability: metrics, Grafana, health, alerts and history

🌐 **Language:** **English** · [Português](OBSERVABILITY.pt-BR.md)

## Prometheus metrics

- `GET http://127.0.0.1:9109/metrics` (broker) and `GET /api/metrics` (admin API). Metric prefix `egress_*`:
  broker up/start time, planes (proxy/L3), active sessions, gateways (slot/agent/gateway state), Tor latency,
  policy error flag, burnlist active count, audit verify ok, Redis connected, counters of sessions/events/HTTP status/
  auto-rotations and process metrics.
- HA: primary broker exposes `:9109`; `broker-2` uses internal `:9110`. Scrape both or use the primary.
- `observability/prometheus.yml` and `observability/grafana-dashboard.json` provide a ready Prometheus scrape config and a
  9-panel Grafana dashboard. Run the optional observability profile (`--profile observability`) or point your existing
  Prometheus/Grafana at the broker.

## Health monitor and uptime history

- Every `HEALTH_SAMPLE_SECONDS` (default 30 s) the broker samples Tor reachability/latency, L3 gateway availability and
  policy state; transitions emit alerts (`tor_down`, `l3_down`, `policy_error`, `audit_integrity`, `error_spike`,
  engagement expiry, static proxy up/down).
- Samples are stored in memory (`health_history_max`) and in SQLite `history.db` (`/var/log/egress/history.db`, retention
  `HISTORY_RETENTION_DAYS`, default 30). Hourly rollups feed the daily series (30/90/365 days) in Analytics and
  `GET /api/history/events?days=N`.
- Every `AUDIT_VERIFY_INTERVAL_SECONDS` (default 300 s) the audit chain is verified and the result exposed in
  `/api/health`/config (`last_audit_verify_ok` / audit verify endpoint).

## Alerts

- Generic webhook `ALERT_WEBHOOK_URL` and/or Telegram (`ALERT_TELEGRAM_BOT_TOKEN`, `ALERT_TELEGRAM_CHAT_ID`) with
  `ALERT_COOLDOWN_SECONDS` (default 300) and optional error spike (`ALERT_ERROR_SPIKE_THRESHOLD` events in
  `ALERT_ERROR_SPIKE_WINDOW_SECONDS`).
- `POST /api/alerts/test` (admin) sends a test notification; the UI shows a button on Overview when alerts are enabled.

## Audit log and reports

- `audit.jsonl` is append-only with hash chain (`seq`, `prev_hash`, `hash`) and `flock` across broker replicas;
  `GET /api/audit`, `/api/audit/verify`, `/api/audit/export`.
- Signed reports and ZIP bundles (`GET /api/report`, `/api/report/bundle`, `?lang=en|pt`), verify with
  `scripts/verify_report.py` (HMAC + optional Ed25519 public key) or the web Report tab.
- External checkpoints (`/api/audit/checkpoints`, `AUDIT_CHECKPOINT_URL`) anchor the chain head outside the container.

## Troubleshooting quick checks

```bash
docker compose ps
docker compose logs broker web gw-1 tor-core redis
curl -s http://127.0.0.1:9109/metrics | head
curl -s -H "X-Admin-Token: $WEB_TOKEN" http://127.0.0.1:8088/api/health
```
