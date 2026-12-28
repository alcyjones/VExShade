from __future__ import annotations

import asyncio
import time

from egress.broker.alerts import AlertDispatcher
from egress.broker.core import (
    BrokerSettings,
    BrokerState,
    audit_client,
    sanitize_client,
    set_audit_client,
)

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
    policy = tmp_path / "scope.yaml"
    policy.write_text(POLICY)
    kwargs = dict(
        token="tok",
        policy_file=str(policy),
        audit_file=str(tmp_path / "audit.jsonl"),
        run_dir=str(tmp_path / "run"),
        gateway_slots=[1],
        check_url="http://127.0.0.1:9/",
        geoip_city_db=str(tmp_path / "no-city.mmdb"),
        geoip_asn_db=str(tmp_path / "no-asn.mmdb"),
    )
    kwargs.update(overrides)
    return BrokerState(BrokerSettings(**kwargs))


def test_sanitize_client_and_contextvar():
    assert sanitize_client("web") == "web"
    assert sanitize_client("MCP-HTTP") == "mcp-http"
    assert sanitize_client(None, "admin") == "admin"
    assert sanitize_client("   ", "broker") == "broker"
    assert sanitize_client("bad value!") == "unknown"
    assert sanitize_client("a" * 40) == "unknown"
    assert sanitize_client("x" * 32) == "x" * 32
    try:
        assert audit_client() == "broker"
        assert set_audit_client("mcp-stdio") == "mcp-stdio"
        assert audit_client() == "mcp-stdio"
        set_audit_client(None, "web")
        assert audit_client() == "web"
        set_audit_client("bad value")
        assert audit_client() == "unknown"
    finally:
        set_audit_client("broker", "broker")
    assert audit_client() == "broker"


def test_audit_client_attribution_and_filter(tmp_path):
    state = make_state(tmp_path)
    set_audit_client("web")
    state._audit("session_create", session="s1", plane="proxy")
    set_audit_client("mcp-http")
    state._audit("session_create", session="s2", plane="proxy")
    set_audit_client("socks5")
    state._audit("connect_allow", session="s1", plane="proxy", target="example.com:443")
    set_audit_client("broker", "broker")
    assert state.audit.tail(10, client="web")[0]["session"] == "s1"
    assert state.audit.tail(10, client="mcp-http")[0]["session"] == "s2"
    assert len(state.audit.tail(10, client="web,mcp-http")) == 2
    assert state.audit.tail(10, client="socks5")[0]["event"] == "connect_allow"
    assert len(state.audit.tail(10)) == 3
    assert state.audit.verify()["ok"] is True


def test_alerts_test_flow_and_audit(tmp_path):
    state = make_state(tmp_path)
    # sem canais configurados
    res = asyncio.run(state.send_test_alert())
    assert res["enabled"] is False and res["sent"] is False and res["targets"] == []
    # com webhook fake injetado
    calls: list = []

    async def fake_sender(url, payload):
        calls.append((url, payload))

    state.alerts = AlertDispatcher(webhook_url="https://hooks.example/x", sender=fake_sender, cooldown_seconds=0)
    res = asyncio.run(state.send_test_alert())
    assert res == {"enabled": True, "sent": True, "targets": ["webhook"], "detail": None}
    assert calls and calls[0][1]["event"] == "test" and calls[0][1]["text"] == "Alerta de teste do egress"
    ev = state.audit.tail(5, event="alert_test")[0]
    assert ev["detail"] == "status=sent" and ev["client"] == "broker"
    assert state.audit.verify()["ok"] is True


def test_policy_update_notifies_and_error_alert(tmp_path):
    state = make_state(tmp_path)
    calls: list = []

    async def fake_sender(url, payload):
        calls.append(payload)

    async def scenario():
        state.alerts = AlertDispatcher(webhook_url="https://hooks.example/x", sender=fake_sender, cooldown_seconds=0)
        state.set_policy(POLICY.replace("example.com", "example.org"))
        await asyncio.sleep(0.05)
        # arquivo inválido → policy_error + alerta
        (tmp_path / "scope.yaml").write_text("allow:\n  cidrs: ['10.0.0.0/8']\n")
        state.get_policy()  # recarrega e registra policy_error
        await asyncio.sleep(0.05)
        return state.policy_error

    err = asyncio.run(scenario())
    assert err and "não público" in err
    events = [c["event"] for c in calls]
    assert "policy_update" in events and "policy_error" in events
    pe = [c for c in calls if c["event"] == "policy_error"][0]
    assert pe["severity"] == "critical" and "não público" in pe["text"]
    assert any(e.get("event") == "alert_sent" for e in state.audit.tail(10))


def test_health_sampling_and_history(tmp_path):
    state = make_state(tmp_path)

    async def fake_probe():
        return True, 12.5

    state._tor_probe = fake_probe  # type: ignore[method-assign]
    sample = asyncio.run(state.sample_health())
    assert sample["tor"] is True and sample["tor_ms"] == 12.5
    assert sample["l3"] is False and sample["policy"] is True and "t" in sample
    payload = state.health_history_payload("1h")
    s = payload["summary"]
    assert s["samples"] == 1 and s["tor_uptime_pct"] == 100.0 and s["l3_uptime_pct"] == 0.0
    assert s["avg_tor_ms"] == 12.5 and s["max_tor_ms"] == 12.5 and s["policy_uptime_pct"] == 100.0
    assert payload["sample_interval"] == 30.0
    # Tor falhando → 50% de uptime
    async def fake_probe_down():
        return False, None

    state._tor_probe = fake_probe_down  # type: ignore[method-assign]
    asyncio.run(state.sample_health())
    s2 = state.health_history_payload("1h")["summary"]
    assert s2["samples"] == 2 and s2["tor_uptime_pct"] == 50.0 and s2["avg_tor_ms"] == 12.5
    try:
        state.health_history_payload("2h")
        raise AssertionError("deveria rejeitar janela")
    except Exception as exc:
        assert "janela inválida" in str(exc)


def test_count_recent_errors_and_config_summary(tmp_path):
    state = make_state(tmp_path, alert_error_spike_threshold=3)
    state._audit("connect_deny", session="s", plane="proxy", target="x.example", detail="fora")
    state._audit("http_error", session="s", plane="proxy", target="x.example")
    state._audit("connect_allow", session="s", plane="proxy", target="example.com:443")
    assert state.count_recent_errors(300) == 2
    assert state.count_recent_errors(1) == 2  # connect_allow não entra na contagem
    cfg = state.config_summary()
    assert cfg["geo"]["enabled"] is False
    assert cfg["alerts"]["enabled"] is False
    assert cfg["toolbox_allowed_bins"][0] == "nmap" and "nmap" in cfg["toolbox_allowed_bins"]
    assert cfg["health_sample_seconds"] == 30.0
    assert cfg["alert_error_spike_threshold"] == 3
    assert cfg["session_ttl"] == 7200.0 and cfg["exit_ip_ttl"] == 60.0
