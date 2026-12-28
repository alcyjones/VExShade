from __future__ import annotations

import asyncio
import time

from egress.broker.core import BrokerSettings, BrokerState

POLICY = """\
version: 1
default: deny
allow:
  domains: [example.com, example.org]
rate_limit:
  per_target_rps: 10
  burst: 20
"""


def make_state(tmp_path, **overrides) -> BrokerState:
    policy = tmp_path / "scope.yaml"
    policy.write_text(POLICY)
    kw = dict(
        token="tok",
        policy_file=str(policy),
        audit_file=str(tmp_path / "audit.jsonl"),
        run_dir=str(tmp_path / "run"),
        gateway_slots=[1, 2],
        check_url="http://127.0.0.1:9/",
        geoip_city_db=str(tmp_path / "no-city.mmdb"),
        geoip_asn_db=str(tmp_path / "no-asn.mmdb"),
        auto_rotate_enabled=True,
        auto_rotate_threshold=3,
        auto_rotate_window_seconds=300.0,
        auto_rotate_statuses=[403, 429],
        burn_ttl_seconds=3600.0,
    )
    kw.update(overrides)
    return BrokerState(BrokerSettings(**kw))


def patch_proxy_exit(state: BrokerState):
    async def fake_resolve(session, force=False):
        return {"ok": True, "ip": f"203.0.113.{session.generation}", "is_tor": True, "checked_at": time.time()}

    state.resolve_exit_ip = fake_resolve  # type: ignore[method-assign]


def patch_l3_exit(state: BrokerState):
    async def fake_resolve(session, force=False):
        ip = "198.51.100.1" if session.gateway == "gw-1" else "198.51.100.2"
        return {"ok": True, "ip": ip, "is_tor": False, "checked_at": time.time()}

    state.resolve_exit_ip = fake_resolve  # type: ignore[method-assign]


def test_burn_exit_ttl_and_isolation(tmp_path):
    state = make_state(tmp_path)
    state.burn_exit("Example.COM", "203.0.113.1")
    assert state.is_burned("example.com", "203.0.113.1") is True
    assert state.is_burned("EXAMPLE.com.", "203.0.113.1") is True
    assert state.is_burned("other.com", "203.0.113.1") is False
    assert state.is_burned("example.com", "203.0.113.2") is False
    assert state.is_burned("example.com", None) is False
    assert state.burned_count() == 1
    # expiração
    state._burned[("example.com", "203.0.113.1")] = time.time() - 1
    assert state.is_burned("example.com", "203.0.113.1") is False
    assert state.burned_count() == 0


def test_proxy_proactive_rotation_when_exit_is_burned(tmp_path):
    state = make_state(tmp_path)
    patch_proxy_exit(state)
    session = state.manager.create("proxy", "ar")

    async def scenario():
        first = await state._ensure_unburned_exit(session, "example.com")
        assert first["ip"] == "203.0.113.1" and session.generation == 1
        # exit atual queimado para o alvo → próxima checagem rotaciona antes de usar
        state.burn_exit("example.com", first["ip"])
        second = await state._ensure_unburned_exit(session, "example.com")
        return first, second

    first, second = asyncio.run(scenario())
    assert session.generation == 2 and second["ip"] == "203.0.113.2"
    assert state.auto_rotate_counts["burned_exit"] == 1
    ev = state.audit.tail(10, event="auto_rotate")[0]
    assert ev["reason"] == "burned_exit" and ev["old_exit_ip"] == first["ip"]
    assert ev["target"] == "example.com" and ev["iso_generation"] == 2 and ev["client"] == "broker"
    assert "burnlist" in ev["detail"]
    assert state.is_burned("example.com", first["ip"]) is True
    # outro alvo não é afetado pelo burn
    assert state.is_burned("example.org", first["ip"]) is False
    assert state.audit.verify()["ok"] is True


def test_proactive_rotation_limited_to_three_attempts(tmp_path):
    state = make_state(tmp_path)
    patch_proxy_exit(state)
    session = state.manager.create("proxy", "limite")
    for gen in (1, 2, 3, 4):
        state.burn_exit("example.com", f"203.0.113.{gen}")

    async def scenario():
        return await state._ensure_unburned_exit(session, "example.com")

    info = asyncio.run(scenario())
    assert session.generation == 4  # 3 rotações no máximo
    assert info["ip"] == "203.0.113.4"
    assert state.auto_rotate_counts["burned_exit"] == 3


def test_l3_proactive_rotation_switches_gateway(tmp_path):
    state = make_state(tmp_path)
    patch_l3_exit(state)
    session = state.manager.create("l3", "l3-ar")
    assert session.gateway == "gw-1"

    async def scenario():
        first = await state._ensure_unburned_exit(session, "example.com")
        state.burn_exit("example.com", first["ip"])
        second = await state._ensure_unburned_exit(session, "example.com")
        # se o segundo gateway também estiver queimado, não há mais para onde rotacionar (2 gateways = 1 tentativa):
        # o cache conhece o exit do gw-1 (queimado), então o gateway permanece em gw-2
        state.burn_exit("example.com", second["ip"])
        state._exit_cache["l3:gw-1"] = {"ok": True, "ip": first["ip"], "is_tor": False, "checked_at": time.time()}
        third = await state._ensure_unburned_exit(session, "example.com")
        return first, second, third

    first, second, third = asyncio.run(scenario())
    assert first["ip"] == "198.51.100.1" and first["is_tor"] is False
    assert session.gateway == "gw-2" and session.generation == 2
    assert second["ip"] == "198.51.100.2" and third["ip"] == "198.51.100.2"
    assert state.auto_rotate_counts["burned_exit"] == 1
    ev = state.audit.tail(10, event="auto_rotate")[0]
    assert ev["gateway"] == "gw-2" and ev["reason"] == "burned_exit" and "novo gateway gw-2" in ev["detail"]


def test_reactive_rotation_after_threshold_blocked_statuses(tmp_path):
    state = make_state(tmp_path, auto_rotate_threshold=3, auto_rotate_window_seconds=300.0)
    patch_proxy_exit(state)
    session = state.manager.create("proxy", "reativo")
    exit_info = {"ip": "203.0.113.1", "is_tor": True}

    # status fora da lista não conta
    assert state._maybe_auto_rotate_after_status(session, "example.com", 404, exit_info) is None
    assert state._maybe_auto_rotate_after_status(session, "example.com", 200, exit_info) is None
    assert session.generation == 1
    # 2 de 3 bloqueios → ainda não rotaciona
    assert state._maybe_auto_rotate_after_status(session, "example.com", 403, exit_info) is None
    assert state._maybe_auto_rotate_after_status(session, "example.com", 403, exit_info) is None
    assert session.generation == 1 and state.burned_count() == 0
    # 3º bloqueio dentro da janela → queima exit e rotaciona
    rot = state._maybe_auto_rotate_after_status(session, "example.com", 403, exit_info)
    assert rot is not None and rot["reason"] == "blocked_status" and rot["new_generation"] == 2
    assert rot["old_exit_ip"] == "203.0.113.1" and rot["hits"] == 3
    assert session.generation == 2
    assert state.is_burned("example.com", "203.0.113.1") is True
    assert state.is_burned("example.org", "203.0.113.1") is False
    assert state.auto_rotate_counts["blocked_status"] == 1
    ev = state.audit.tail(10, event="auto_rotate")[0]
    assert ev["reason"] == "blocked_status" and "3× HTTP 403" in ev["detail"] and ev["old_exit_ip"] == "203.0.113.1"
    # contador reiniciado: novo bloqueio isolado não rotaciona de novo
    assert state._maybe_auto_rotate_after_status(session, "example.com", 403, {"ip": "203.0.113.2"}) is None
    assert session.generation == 2


def test_reactive_window_expires_and_mixed_statuses(tmp_path):
    state = make_state(tmp_path, auto_rotate_threshold=2, auto_rotate_window_seconds=60.0)
    patch_proxy_exit(state)
    session = state.manager.create("proxy", "janela")
    exit_info = {"ip": "203.0.113.1", "is_tor": True}
    # 403 antigo (fora da janela) não conta com o 403 novo
    state._block_hits[(session.id, "example.com")] = [time.time() - 120]
    assert state._maybe_auto_rotate_after_status(session, "example.com", 403, exit_info) is None
    assert session.generation == 1
    # 429 + 403 (status diferentes, mesma lista) dentro da janela → rotaciona
    rot = state._maybe_auto_rotate_after_status(session, "example.com", 429, exit_info)
    assert rot is not None and rot["reason"] == "blocked_status" and session.generation == 2


def test_auto_rotate_disabled_does_nothing(tmp_path):
    state = make_state(tmp_path, auto_rotate_enabled=False)
    patch_proxy_exit(state)
    session = state.manager.create("proxy", "off")
    state.burn_exit("example.com", "203.0.113.1")

    async def scenario():
        return await state._ensure_unburned_exit(session, "example.com")

    info = asyncio.run(scenario())
    assert info["ip"] == "203.0.113.1" and session.generation == 1
    for _ in range(5):
        assert state._maybe_auto_rotate_after_status(session, "example.com", 403, info) is None
    assert session.generation == 1 and state.auto_rotate_counts["blocked_status"] == 0
