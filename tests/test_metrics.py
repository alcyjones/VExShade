from __future__ import annotations

import time

from egress.broker.core import BrokerSettings, BrokerState
from egress.broker.metrics import render_metrics

POLICY = """\
version: 1
default: deny
allow:
  domains: [example.com]
rate_limit:
  per_target_rps: 5
  burst: 10
"""


def make_state(tmp_path) -> BrokerState:
    policy = tmp_path / "scope.yaml"
    policy.write_text(POLICY)
    return BrokerState(
        BrokerSettings(
            token="tok",
            policy_file=str(policy),
            audit_file=str(tmp_path / "audit.jsonl"),
            run_dir=str(tmp_path / "run"),
            gateway_slots=[1, 2],
            check_url="http://127.0.0.1:9/",
            geoip_city_db=str(tmp_path / "no-city.mmdb"),
            geoip_asn_db=str(tmp_path / "no-asn.mmdb"),
            redis_url="",
        )
    )


def test_render_metrics_exposes_gauges_and_counters(tmp_path):
    state = make_state(tmp_path)
    state.manager.create("proxy", "m1")
    state._audit("connect_allow", session="s", plane="proxy", target="example.com:443")
    state._audit("connect_allow", session="s", plane="proxy", target="example.com:80")
    state.http_status_counts["4xx"] += 2
    state.http_status_counts["2xx"] += 1
    state.auto_rotate_counts["blocked_status"] += 1
    state.burn_exit("example.com", "203.0.113.1")
    state.health_history.append({"t": time.time(), "tor": True, "tor_ms": 7.5, "l3": False, "gateways": 0, "policy": True})
    state.last_audit_verify_ok = True

    text = render_metrics(state)
    assert text.endswith("\n")
    lines = text.splitlines()
    assert '# HELP egress_info' in text and '# TYPE egress_events_total counter' in text
    assert 'egress_info{version="0.1.0"} 1' in lines
    assert any(l.startswith("egress_uptime_seconds ") for l in lines)
    assert 'egress_plane_up{plane="proxy"} 1' in lines
    assert 'egress_plane_up{plane="l3"} 0' in lines
    assert 'egress_sessions_active 1' in lines
    assert 'egress_gateways_up 0' in lines
    assert 'egress_gateways_total 2' in lines
    assert 'egress_tor_latency_ms 7.5' in lines
    assert 'egress_policy_ok 1' in lines
    assert 'egress_burned_exits 1' in lines
    assert 'egress_audit_chain_ok 1' in lines
    assert 'egress_events_total{event="connect_allow"} 2' in lines
    assert 'egress_events_total{event="broker_start"} 0' not in lines  # só eventos ocorridos
    assert 'egress_http_responses_total{class="4xx"} 2' in lines
    assert 'egress_http_responses_total{class="2xx"} 1' in lines
    assert 'egress_auto_rotations_total{reason="blocked_status"} 1' in lines
    assert "egress_session_store_connected" not in text  # sem Redis configurado


def test_render_metrics_without_samples_and_store_gauge(tmp_path):
    state = make_state(tmp_path)
    text = render_metrics(state)
    assert 'egress_plane_up{plane="proxy"} 0' in text
    assert "egress_tor_latency_ms" not in text
    assert "egress_audit_chain_ok" not in text

    class Store:
        available = True

        def info(self):
            return {"enabled": True, "connected": True, "url": "redis://x"}

    state.session_store = Store()
    text2 = state.render_metrics()
    assert "egress_session_store_connected 1" in text2


def test_metrics_policy_ok_zero_on_error(tmp_path):
    state = make_state(tmp_path)
    (tmp_path / "scope.yaml").write_text("allow:\n  cidrs: ['10.0.0.0/8']\n")
    state.get_policy()  # recarrega e marca policy_error
    assert state.policy_error
    assert "egress_policy_ok 0" in state.render_metrics()
