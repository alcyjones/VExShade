from __future__ import annotations

import asyncio
import json

from egress.lb import Backend, BackendPool, _handle_client, load_config, probe_pool


def test_lb_load_config_and_pool_pick():
    cfg = load_config({
        "LB_ADMIN_SOCKETS": "unix:///run/egress/a.sock,/run/egress/b.sock",
        "LB_SOCKS_BACKENDS": "broker:1080, broker-2:1081",
        "LB_HTTP_BACKENDS": "broker:8080",
        "LB_SOCKS_LISTEN_PORT": "2080",
        "LB_HTTP_LISTEN_PORT": "2081",
        "LB_PROBE_INTERVAL_SECONDS": "2",
    })
    assert cfg["admin_sockets"] == ["/run/egress/a.sock", "/run/egress/b.sock"]
    assert cfg["socks_listen_port"] == 2080 and cfg["http_listen_port"] == 2081
    assert cfg["probe_interval"] == 2.0
    pool = BackendPool.from_config("socks", cfg["socks_backends"], cfg["admin_sockets"])
    assert [(b.host, b.port, b.admin_socket) for b in pool.backends] == [
        ("broker", 1080, "/run/egress/a.sock"),
        ("broker-2", 1081, "/run/egress/b.sock"),
    ]
    # nenhum saudável ainda: round-robin tenta todos
    assert pool.pick()[0] == 0
    pool.mark(0, True)
    pool.mark(1, True)
    picks = [pool.pick()[0] for _ in range(4)]
    assert picks == [1, 0, 1, 0]
    pool.mark(0, False, "down")
    assert pool.pick()[0] == 1
    assert pool.pick(tried={1})[0] == 0  # fallback: sem saudáveis não testados, tenta o que sobrou
    assert pool.pick(tried={0, 1}) is None
    snap = pool.snapshot()
    assert snap["healthy"] == 1 and snap["total"] == 2
    b = pool.backends[0]
    assert b.ok is False and b.last_error == "down" and b.failures == 1
    pool.mark(0, True)
    assert pool.backends[0].last_error is None
    # backend sem host:porta é rejeitado
    try:
        BackendPool.from_config("x", "sem-porta", [])
        raise AssertionError("deveria rejeitar")
    except ValueError:
        pass
    # probe TCP (sem admin socket) contra backend real
    async def tcp_probe():
        async def echo(r, w):
            w.close()

        srv = await asyncio.start_server(echo, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        p = BackendPool.from_config("tcp", f"127.0.0.1:{port},127.0.0.1:1", [])
        await probe_pool(p, timeout=0.5)
        assert [b.ok for b in p.backends] == [True, False]
        srv.close()
        await srv.wait_closed()

    asyncio.run(tcp_probe())


def test_lb_probe_admin_socket(tmp_path):
    async def scenario():
        sock = str(tmp_path / "admin.sock")

        async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                await reader.readuntil(b"\r\n\r\n")
                body = json.dumps({"ok": True}).encode()
                writer.write(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                    + str(len(body)).encode()
                    + b"\r\nConnection: close\r\n\r\n"
                    + body
                )
                await writer.drain()
            finally:
                writer.close()

        srv = await asyncio.start_unix_server(handle, sock)
        pool = BackendPool.from_config("http", "broker:1,broker-2:2", [sock, str(tmp_path / "missing.sock")])
        await probe_pool(pool, timeout=1.0)
        assert pool.backends[0].ok is True and pool.backends[1].ok is False
        assert "admin.sock" not in (pool.backends[0].last_error or "")
        assert pool.backends[1].last_error and ("missing.sock" in pool.backends[1].last_error or "Errno 2" in pool.backends[1].last_error)
        srv.close()
        await srv.wait_closed()

    asyncio.run(scenario())


def test_lb_tcp_relay_failover_and_round_robin():
    async def scenario():
        async def echo(label: bytes):
            async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                data = await reader.read(1024)
                writer.write(label + data)
                await writer.drain()
                writer.close()

            srv = await asyncio.start_server(handle, "127.0.0.1", 0)
            return srv, srv.sockets[0].getsockname()[1]

        srv1, port1 = await echo(b"A:")
        srv2, port2 = await echo(b"B:")
        # backend 0 = porta fechada; backend 1 = echo A; backend 2 = echo B
        closed_srv = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
        closed_port = closed_srv.sockets[0].getsockname()[1]
        closed_srv.close()
        await closed_srv.wait_closed()
        pool = BackendPool.from_config("socks", f"127.0.0.1:{closed_port},127.0.0.1:{port1},127.0.0.1:{port2}", [])
        # todos marcados saudáveis: primeira conexão tenta o fechado, falha e cai para o próximo
        for i in range(3):
            pool.mark(i, True)
        server = await asyncio.start_server(
            lambda r, w: _handle_client(r, w, pool, connect_timeout=1.0, idle_timeout=5.0), "127.0.0.1", 0
        )
        lb_port = server.sockets[0].getsockname()[1]
        try:
            labels: list[str] = []
            for i in range(3):
                r, w = await asyncio.open_connection("127.0.0.1", lb_port)
                w.write(b"ping")
                await w.drain()
                reply = await asyncio.wait_for(r.read(64), 5)
                labels.append(reply.decode())
                w.close()
                await w.wait_closed()
            # 1ª conexão: closed (down) → backend A; depois B; depois A (round-robin, closed fica fora)
            assert labels == ["A:ping", "B:ping", "A:ping"]
            assert pool.backends[0].ok is False
            snap = pool.snapshot()
            assert snap["healthy"] == 2 and snap["backends"][0]["failures"] >= 1
        finally:
            server.close()
            await server.wait_closed()
            srv1.close()
            srv2.close()
            await srv1.wait_closed()
            await srv2.wait_closed()

    asyncio.run(scenario())
