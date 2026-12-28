from __future__ import annotations

import asyncio
import time

from egress.broker.core import BrokerSettings, BrokerState
from egress.history import HistoryStore

POLICY = """\
version: 1
default: deny
allow:
  domains: [example.com]
rate_limit:
  per_target_rps: 5
  burst: 10
"""


def make_state(tmp_path, **overrides) -> BrokerState:
    tmp_path.mkdir(parents=True, exist_ok=True)
    policy = tmp_path / "scope.yaml"
    policy.write_text(POLICY)
    kw = dict(
        token="tok",
        policy_file=str(policy),
        audit_file=str(tmp_path / "audit.jsonl"),
        run_dir=str(tmp_path / "run"),
        gateway_slots=[1],
        check_url="http://127.0.0.1:9/",
        geoip_city_db=str(tmp_path / "no-city.mmdb"),
        geoip_asn_db=str(tmp_path / "no-asn.mmdb"),
        history_db_path=str(tmp_path / "history.db"),
        history_retention_days=30.0,
        static_egress_file=str(tmp_path / "no-static.yaml"),
    )
    kw.update(overrides)
    return BrokerState(BrokerSettings(**kw))


def test_history_store_health_samples_retention(tmp_path):
    db = tmp_path / "history.db"
    store = HistoryStore(str(db), retention_days=1.0)
    assert store.available is True and store.info()["enabled"] is True
    now = time.time()
    store.save_health_sample({"t": now - 3 * 86400, "tor": True, "tor_ms": 5.0, "l3": False, "gateways": 0, "policy": True})
    store.save_health_sample({"t": now - 60, "tor": True, "tor_ms": 10.0, "l3": True, "gateways": 2, "policy": True})
    # amostra antiga além da retenção (1 dia) foi removida no save
    rows = store.health_samples(now - 7 * 86400, now + 10)
    assert len(rows) == 1 and rows[0]["gateways"] == 2 and rows[0]["tor_ms"] == 10.0
    st = store.stats()
    assert st["samples"] == 1 and st["samples_newest"] is not None
    info = store.info()
    assert info["connected"] is True and info["samples"] == 1
    store.close()
    assert store.available is False
    # caminho inválido (diretório) não explode e vira indisponível
    bad = HistoryStore(str(tmp_path), retention_days=1.0)
    assert bad.available is False and bad.last_error
    assert bad.info()["connected"] is False
    assert bad.health_samples(0) == [] and bad.replace_rollups([]) == 0 and bad.daily_event_counts(7)


def test_rollups_daily_counts_and_state_endpoints(tmp_path):
    state = make_state(tmp_path)
    assert state.history is not None and state.history.available
    s = state.manager.create("proxy", "hist")
    state._audit("connect_allow", **state._ctx(s), target="example.com:443")
    state._audit("http_request", **state._ctx(s), target="example.com:443", status=200)
    state._audit("connect_deny", **state._ctx(s), target="evil.example", detail="fora")
    state._audit("rate_limited", **state._ctx(s), target="example.com")
    state._audit("http_error", **state._ctx(s), target="example.com", detail="timeout")
    state._audit("auto_rotate", **state._ctx(s), target="example.com", reason="burned_exit")
    state._audit("egress_check", **state._ctx(s), target="example.com")
    n = state.refresh_rollups()
    assert n >= 5  # (hora, evento) distintos
    payload = state.history_events_payload(7)
    assert payload["enabled"] is True and payload["days"] == 7
    assert len(payload["daily"]) == 7
    today = payload["daily"][-1]
    assert today["events"] >= 7
    assert today["allow"] == 1 and today["http"] == 1 and today["deny"] == 2 and today["error"] == 1
    assert today["auto_rotations"] == 1
    assert payload["summary"]["events"] == sum(d["events"] for d in payload["daily"])
    # dias limitados a 1..365
    assert state.history_events_payload(0)["days"] == 1 and state.history_events_payload(999)["days"] == 365
    cfg = state.config_summary()
    assert cfg["history"]["connected"] is True and cfg["history"]["samples"] == 0


def test_health_history_persists_and_serves_long_windows(tmp_path):
    state = make_state(tmp_path)

    async def fake_probe():
        return True, 8.5

    state._tor_probe = fake_probe  # type: ignore[method-assign]
    for _ in range(3):
        asyncio.run(state.sample_health())
    for window in ("15m", "1h", "6h", "24h", "7d", "30d"):
        p = state.health_history_payload(window)
        assert p["summary"]["samples"] == 3 and p["summary"]["tor_uptime_pct"] == 100.0
        assert p["source"] == "sqlite"
        assert p["summary"]["avg_tor_ms"] == 8.5
    # uma nova instância do broker (restart) lê as amostras persistidas do SQLite
    state2 = make_state(tmp_path)
    p2 = state2.health_history_payload("7d")
    assert p2["summary"]["samples"] == 3 and p2["source"] == "sqlite"
    # sem histórico habilitado → apenas memória
    state3 = make_state(tmp_path / "nomem", history_db_path="")
    assert state3.history is None
    assert state3.config_summary()["history"]["enabled"] is False
    assert state3.history_events_payload(7)["enabled"] is False
    asyncio.run(state3.sample_health())
    assert state3.health_history_payload("1h")["summary"]["samples"] == 1
    assert state3.health_history_payload("1h")["source"] == "memory"
