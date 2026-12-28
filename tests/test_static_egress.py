from __future__ import annotations

import asyncio
import time

import pytest

from egress.broker.core import BrokerSettings, BrokerState
from egress.sessions import SessionError, SessionManager
from egress.static_egress import StaticEgressError, StaticEgressPool, parse_proxy_entry

POLICY = """\
version: 1
default: deny
allow:
  domains: [example.com]
rate_limit:
  per_target_rps: 50
  burst: 100
"""

CHECK_HOST = "check.egress.test"
CHECK_URL = f"http://{CHECK_HOST}/api/ip"
CHECK_BODY = b'{"IP":"198.51.100.77","IsTor":false}'


def test_parse_proxy_entries_and_pool(tmp_path):
    p = parse_proxy_entry({"name": "Cliente-A", "host": "203.0.113.10", "port": 1080, "username": "u", "password": "p"})
    assert p.name == "cliente-a" and p.port == 1080 and p.auth == ("u", "p")
    pub = p.public()
    assert pub["name"] == "cliente-a" and pub["host"] == "203.0.113.10" and pub["port"] == 1080 and pub["auth"] is True
    assert pub["geo"] is None and pub["label"] is None and "password" not in pub
    p2 = parse_proxy_entry({"name": "b", "url": "socks5h://user%40x:p%3Ass@proxy.example.com:1081"}, 1)
    assert p2.host == "proxy.example.com" and p2.port == 1081 and p2.username == "user@x" and p2.password == "p:ss"
    p3 = parse_proxy_entry({"name": "noauth", "url": "socks5://[2001:db8::1]:9050"}, 2)
    assert p3.auth is None and p3.host == "2001:db8::1" and p3.port == 9050
    for bad in (
        {"name": "X Y", "host": "h", "port": 1},
        {"name": "a", "host": "", "port": 1},
        {"name": "a", "host": "h", "port": 0},
        {"name": "a", "host": "h", "port": 70000},
        {"name": "a", "url": "ftp://h:1080"},
        {"name": "a", "url": "socks5://:1080"},
        "not-a-dict",
    ):
        with pytest.raises(StaticEgressError):
            parse_proxy_entry(bad, 0)

    # arquivo ausente = desabilitado, sem erro
    pool = StaticEgressPool(tmp_path / "missing.yaml")
    assert pool.enabled is False and pool.error is None and pool.names() == [] and pool.get("x") is None
    cfg = tmp_path / "proxies.yaml"
    cfg.write_text(
        "version: 1\nproxies:\n"
        "  - {name: p1, host: 127.0.0.1, port: 1080, username: u1, password: s1}\n"
        "  - {name: p2, host: 127.0.0.1, port: 1080, username: u2, password: s2}\n"
    )
    pool = StaticEgressPool(cfg)
    assert pool.enabled and pool.names() == ["p1", "p2"] and pool.error is None
    assert pool.get("P1").password == "s1"
    assert pool.next_name("p1") == "p2" and pool.next_name("p2") == "p1" and pool.next_name(None) == "p1"
    info = pool.info()
    assert info["count"] == 2 and info["names"] == ["p1", "p2"]
    assert all("password" not in x for x in info["proxies"])
    # duplicado / inválido → pool desabilitado com erro
    cfg.write_text("version: 1\nproxies:\n  - {name: p1, host: h, port: 1}\n  - {name: p1, host: h2, port: 2}\n")
    pool.refresh()
    assert pool.enabled is False and "duplicado" in (pool.error or "")
    cfg.write_text("version: 2\nproxies: []\n")
    pool.refresh()
    assert pool.enabled is False and "version" in (pool.error or "")


def test_manager_static_upstream_validation_and_rotation():
    mgr = SessionManager([], static_upstreams=["p1", "p2"])
    s = mgr.create("proxy", label="static", upstream="p1")
    assert s.upstream == "p1" and s.generation == 1 and s.to_dict()["upstream"] == "p1"
    s2 = mgr.rotate(s.id)
    assert s2.upstream == "p2" and s2.generation == 2
    s3 = mgr.rotate(s.id)
    assert s3.upstream == "p1" and s3.generation == 3
    with pytest.raises(SessionError):
        mgr.create("proxy", upstream="nao-existe")
    with pytest.raises(SessionError):
        mgr.create("l3", upstream="p1")
    # to_dict não vaza credenciais do proxy; estado completo preserva upstream (Redis)
    assert "password" not in s3.to_dict()
    restored = type(s3).from_state(s3.to_state())
    assert restored.upstream == "p1" and restored == s3


def test_static_upstream_open_upstream_and_exit_check(tmp_path):
    asyncio.run(_run_static_flow(tmp_path))


async def _run_static_flow(tmp_path):
    policy = tmp_path / "scope.yaml"
    policy.write_text(POLICY)
    creds: list[tuple[str, str]] = []
    targets: list[tuple[str, int]] = []

    async def fake_static(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            ver, nmethods = await reader.readexactly(2)
            await reader.readexactly(nmethods)
            writer.write(b"\x05\x02")  # exige usuário/senha
            await writer.drain()
            ver, ulen = await reader.readexactly(2)
            user = (await reader.readexactly(ulen)).decode()
            plen = (await reader.readexactly(1))[0]
            password = (await reader.readexactly(plen)).decode()
            creds.append((user, password))
            ok = (user, password) in {("u1", "s1"), ("u2", "s2")}
            writer.write(b"\x01\x00" if ok else b"\x01\x01")
            await writer.drain()
            if not ok:
                return
            ver, cmd, rsv, atyp = await reader.readexactly(4)
            if atyp == 3:
                length = (await reader.readexactly(1))[0]
                host = (await reader.readexactly(length)).decode()
            elif atyp == 1:
                host = ".".join(str(b) for b in await reader.readexactly(4))
            else:
                host = "?"
            port = int.from_bytes(await reader.readexactly(2), "big")
            writer.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            await writer.drain()
            if host == CHECK_HOST:
                await reader.read(4096)
                resp = (
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                    + str(len(CHECK_BODY)).encode()
                    + b"\r\nConnection: close\r\n\r\n"
                    + CHECK_BODY
                )
                writer.write(resp)
                await writer.drain()
            else:
                targets.append((host, port))
                data = await reader.read(4096)
                writer.write(b"STATIC " + data)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(fake_static, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    cfg = tmp_path / "proxies.yaml"
    cfg.write_text(
        "version: 1\nproxies:\n"
        f"  - {{name: p1, host: 127.0.0.1, port: {port}, username: u1, password: s1}}\n"
        f"  - {{name: p2, host: 127.0.0.1, port: {port}, username: u2, password: s2}}\n"
    )
    settings = BrokerSettings(
        token="tok",
        tor_host="127.0.0.1",
        tor_port=1,  # Tor propositalmente inválido: saída estática não pode cair para o Tor
        policy_file=str(policy),
        audit_file=str(tmp_path / "audit.jsonl"),
        run_dir=str(tmp_path / "run"),
        gateway_slots=[1],
        check_url=CHECK_URL,
        exit_ip_ttl=60.0,
        history_db_path=str(tmp_path / "history.db"),
        static_egress_file=str(cfg),
    )
    state = BrokerState(settings)
    try:
        s = state.manager.create("proxy", "via-vps", upstream="p1")
        # resolve exit IP pelo proxy estático (não usa Tor em 127.0.0.1:1)
        info = await state.resolve_exit_ip(s, force=True)
        assert info["ok"] is True and info["ip"] == "198.51.100.77" and info["is_tor"] is False
        assert creds[-1] == ("u1", "s1")

        reader, writer = await state.open_upstream(s, "example.com", 80)
        writer.write(b"hello")
        await writer.drain()
        assert await asyncio.wait_for(reader.readexactly(12), 5) == b"STATIC hello"
        writer.close()
        await writer.wait_closed()
        assert targets[-1] == ("example.com", 80)
        ev = state.audit.tail(10, event="connect_allow")[0]
        assert ev["upstream"] == "p1" and ev["exit_ip"] == "198.51.100.77" and ev["exit_is_tor"] is False

        # rotate cicla para o p2 e usa as credenciais dele
        state.manager.rotate(s.id)
        assert s.upstream == "p2" and s.generation == 2
        reader, writer = await state.open_upstream(s, "example.com", 80)
        writer.write(b"again")
        await writer.drain()
        assert await asyncio.wait_for(reader.readexactly(12), 5) == b"STATIC again"
        writer.close()
        await writer.wait_closed()
        assert creds[-1] == ("u2", "s2")
        ev2 = state.audit.tail(10, event="connect_allow")[0]
        assert ev2["upstream"] == "p2" and ev2["iso_generation"] == 2
        cfg_info = state.config_summary()["static_egress"]
        assert cfg_info["enabled"] is True and cfg_info["names"] == ["p1", "p2"]
    finally:
        server.close()
        await server.wait_closed()


def test_single_static_upstream_does_not_loop_auto_rotate(tmp_path):
    (tmp_path / "scope.yaml").write_text(POLICY)
    (tmp_path / "proxies.yaml").write_text("version: 1\nproxies:\n  - {name: only, host: 127.0.0.1, port: 9}\n")
    state = BrokerState(BrokerSettings(
        token="tok",
        tor_host="127.0.0.1",
        tor_port=1,
        policy_file=str(tmp_path / "scope.yaml"),
        audit_file=str(tmp_path / "audit.jsonl"),
        run_dir=str(tmp_path / "run"),
        gateway_slots=[1],
        check_url="http://127.0.0.1:9/",
        geoip_city_db=str(tmp_path / "no-city.mmdb"),
        geoip_asn_db=str(tmp_path / "no-asn.mmdb"),
        history_db_path=str(tmp_path / "history.db"),
        auto_rotate_enabled=True,
        auto_rotate_threshold=1,
        static_egress_file=str(tmp_path / "proxies.yaml"),
    ))
    s = state.manager.create("proxy", upstream="only")
    exit_info = {"ok": True, "ip": "203.0.113.9", "is_tor": False, "checked_at": time.time()}
    rot = state._maybe_auto_rotate_after_status(s, "example.com", 403, exit_info)
    assert rot is None
    assert s.generation == 1 and s.upstream == "only"
    assert state.burned_count() == 0
    ev = state.audit.tail(10, event="auto_rotate_failed")[0]
    assert "único egress estático" in ev["detail"]

    # e a burnlist proativa não rotaciona em loop (mesmo se o exit estiver queimado)
    async def fake_exit(_session, force=False):
        return exit_info

    state.resolve_exit_ip = fake_exit  # type: ignore[method-assign]
    state.burn_exit("example.com", "203.0.113.9")
    info = asyncio.run(state._ensure_unburned_exit(s, "example.com"))
    assert info["ip"] == "203.0.113.9"
    assert s.generation == 1 and s.upstream == "only"
    assert not state.audit.tail(20, event="auto_rotate")
