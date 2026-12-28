from __future__ import annotations

import asyncio
import time

import pytest

from egress.broker.core import BrokerSettings, BrokerState
from egress.broker.socks5 import handle_socks
from egress.upstream import SocksConnectError, SocksError, decode_domain, socks5_connect

POLICY = """\
version: 1
default: deny
allow:
  domains: [example.com, "*.example.com"]
rate_limit:
  per_target_rps: 100
  burst: 100
"""

CHECK_HOST = "check.egress.test"
CHECK_URL = f"http://{CHECK_HOST}/api/ip"
CHECK_BODY = b'{"IP":"203.0.113.5","IsTor":true}'


def test_decode_domain_tolerates_bad_bytes():
    assert decode_domain(b"example.com") == "example.com"
    assert decode_domain(b"xn--bcher-kva.example").endswith(".example")
    # bytes que não são IDNA válido não podem derrubar o handler
    assert isinstance(decode_domain(b"\xff\xfe\x00bad"), str)


def test_upstream_connect_and_policy_denial(tmp_path):
    asyncio.run(_run(tmp_path))


async def _run(tmp_path):
    policy = tmp_path / "scope.yaml"
    policy.write_text(POLICY)
    creds: list[tuple[str, str]] = []
    targets: list[tuple[str, int]] = []
    check_hits = {"n": 0}

    async def fake_tor(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            ver, nmethods = await reader.readexactly(2)
            await reader.readexactly(nmethods)
            writer.write(b"\x05\x02")
            await writer.drain()
            ver, ulen = await reader.readexactly(2)
            user = (await reader.readexactly(ulen)).decode()
            plen = (await reader.readexactly(1))[0]
            password = (await reader.readexactly(plen)).decode()
            creds.append((user, password))
            writer.write(b"\x01\x00")
            await writer.drain()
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
            data = await reader.read(4096)
            if host == CHECK_HOST:
                check_hits["n"] += 1
                resp = (
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                    + str(len(CHECK_BODY)).encode()
                    + b"\r\nConnection: close\r\n\r\n"
                    + CHECK_BODY
                )
                writer.write(resp)
            else:
                targets.append((host, port))
                writer.write(b"ECHO " + data)
            await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()

    tor_server = await asyncio.start_server(fake_tor, "127.0.0.1", 0)
    tor_port = tor_server.sockets[0].getsockname()[1]
    settings = BrokerSettings(
        token="tok",
        tor_host="127.0.0.1",
        tor_port=tor_port,
        policy_file=str(policy),
        audit_file=str(tmp_path / "audit.jsonl"),
        run_dir=str(tmp_path / "run"),
        gateway_slots=[1],
        check_url=CHECK_URL,
        exit_ip_ttl=60.0,
    )
    state = BrokerState(settings)
    broker_server = await asyncio.start_server(
        lambda r, w: handle_socks(r, w, state), "127.0.0.1", 0, limit=256 * 1024
    )
    broker_port = broker_server.sockets[0].getsockname()[1]
    session = state.manager.create("proxy", "test")
    try:
        # 1) domínio permitido: broker resolve via Tor (DNS remoto), repassa o domínio e
        #    registra no audit o exit IP observado na mesma sessão/isolamento
        r, w = await socks5_connect(
            "127.0.0.1", broker_port, "example.com", 80, username=session.id, password="tok"
        )
        w.write(b"hello")
        await w.drain()
        assert await asyncio.wait_for(r.readexactly(10), 5) == b"ECHO hello"
        w.close()
        await w.wait_closed()
        assert targets[-1] == ("example.com", 80)
        first_creds = creds[-1]
        assert session.id in first_creds[0]
        assert check_hits["n"] == 1

        allow1 = state.audit.tail(10, event="connect_allow")[0]
        assert allow1["target"] == "example.com:80"
        assert allow1["exit_ip"] == "203.0.113.5"
        assert allow1["exit_is_tor"] is True
        assert allow1["exit_checked_at"]
        assert allow1["iso_generation"] == 1
        assert allow1["label"] == "test"
        assert allow1["client"] == "socks5"
        assert isinstance(allow1["seq"], int) and len(allow1["hash"]) == 64

        # 2) mesma sessão/geração dentro do TTL: cache evita novo check de exit IP
        r, w = await socks5_connect(
            "127.0.0.1", broker_port, "www.example.com", 80, username=session.id, password="tok"
        )
        w.write(b"y")
        await w.drain()
        assert await asyncio.wait_for(r.readexactly(6), 5) == b"ECHO y"
        w.close()
        await w.wait_closed()
        assert check_hits["n"] == 1
        assert state.audit.tail(10, event="connect_allow")[0]["exit_ip"] == "203.0.113.5"

        # 3) rotação: novo par de credenciais SOCKS (novo circuito Tor) -> novo check de exit IP
        state.manager.rotate(session.id)
        r, w = await socks5_connect(
            "127.0.0.1", broker_port, "sub.example.com", 443, username=session.id, password="tok"
        )
        w.write(b"x")
        await w.drain()
        assert await asyncio.wait_for(r.readexactly(6), 5) == b"ECHO x"
        w.close()
        await w.wait_closed()
        assert creds[-1] != first_creds
        assert targets[-1] == ("sub.example.com", 443)
        assert check_hits["n"] == 2
        allow2 = state.audit.tail(10, event="connect_allow")[0]
        assert allow2["iso_generation"] == 2 and allow2["exit_ip"] == "203.0.113.5"

        # 4) check_egress explícito (force) retorna e audita o exit IP
        chk = await state.check_egress(session)
        assert chk["ok"] is True and chk["ip"] == "203.0.113.5" and chk["is_tor"] is True
        assert check_hits["n"] == 3
        ev = state.audit.tail(10, event="egress_check")[0]
        assert ev["exit_ip"] == "203.0.113.5" and ev["exit_is_tor"] is True and ev["ok"] is True
        assert session.last_exit["ip"] == "203.0.113.5"

        # 5) domínio fora do escopo: reply 0x02 (not allowed by ruleset)
        with pytest.raises(SocksConnectError) as exc:
            await socks5_connect(
                "127.0.0.1", broker_port, "example.org", 80, username=session.id, password="tok"
            )
        assert exc.value.rep == 0x02
        deny_ev = state.audit.tail(10, event="connect_deny")[0]
        assert deny_ev["client"] == "socks5" and deny_ev["target"] == "example.org:80"

        # 6) IP privado: sempre negado
        with pytest.raises(SocksConnectError) as exc2:
            await socks5_connect(
                "127.0.0.1", broker_port, "127.0.0.1", 80, username=session.id, password="tok"
            )
        assert exc2.value.rep == 0x02

        # 7) token errado / sessão inexistente: autenticação SOCKS recusada
        with pytest.raises(SocksError):
            await socks5_connect(
                "127.0.0.1", broker_port, "example.com", 80, username=session.id, password="errado"
            )
        with pytest.raises(SocksError):
            await socks5_connect(
                "127.0.0.1", broker_port, "example.com", 80, username="deadbeef", password="tok"
            )

        # 8) auditoria: allow/deny/auth, cadeia íntegra e nenhum dial novo após negações
        events = [e["event"] for e in state.audit.tail(100)]
        assert "connect_allow" in events and "connect_deny" in events and "socks_auth_failed" in events
        assert targets[-1] == ("sub.example.com", 443)
        verify = state.audit.verify()
        assert verify["ok"] is True and verify["hashed"] == verify["entries"]
        assert verify["last_seq"] == max(e["seq"] for e in state.audit.tail(100))
    finally:
        broker_server.close()
        tor_server.close()
        await broker_server.wait_closed()
        await tor_server.wait_closed()


def test_expire_idle_sessions_audited(tmp_path):
    policy = tmp_path / "scope.yaml"
    policy.write_text(POLICY)
    settings = BrokerSettings(
        token="tok",
        policy_file=str(policy),
        audit_file=str(tmp_path / "audit.jsonl"),
        run_dir=str(tmp_path / "run"),
        gateway_slots=[1],
        check_url=CHECK_URL,
        exit_ip_ttl=60.0,
        session_ttl=600.0,
    )
    state = BrokerState(settings)
    session = state.manager.create("proxy", "ttl-test")
    assert state.expire_idle_sessions() == []  # recém-criada, ainda não expira
    assert state.config_summary()["session_ttl"] == 600.0

    session.last_used_at = time.time() - 1000
    expired = state.expire_idle_sessions()
    assert [x.id for x in expired] == [session.id]
    assert state.manager.get(session.id) is None

    ev = state.audit.tail(5, event="session_expire")[0]
    assert ev["session"] == session.id and ev["label"] == "ttl-test" and ev["plane"] == "proxy"
    assert "600" in ev["detail"] and "seq" in ev and len(ev["hash"]) == 64
    assert state.audit.verify()["ok"] is True

    # com ttl=0 a expiração automática fica desativada
    state.settings.session_ttl = 0
    other = state.manager.create("proxy", "sem-ttl")
    other.last_used_at = 0
    assert state.expire_idle_sessions() == []
    assert state.manager.get(other.id) is other
