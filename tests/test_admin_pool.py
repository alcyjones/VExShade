from __future__ import annotations

import asyncio
import json

import httpx

from egress.admin_pool import BrokerPool, parse_admin_endpoints


def test_parse_admin_endpoints():
    env = {"ADMIN_SOCKETS": "/run/egress/admin.sock, /run/egress/admin-2.sock,/run/egress/admin.sock"}
    assert parse_admin_endpoints(env) == ["/run/egress/admin.sock", "/run/egress/admin-2.sock"]
    assert parse_admin_endpoints({"ADMIN_SOCKETS": "unix:///tmp/a.sock,unix:///tmp/b.sock"}) == ["/tmp/a.sock", "/tmp/b.sock"]
    assert parse_admin_endpoints({"ADMIN_SOCKET": "/x/admin.sock", "EGRESS_RUN_DIR": "/ignored"}) == ["/x/admin.sock"]
    assert parse_admin_endpoints({"EGRESS_RUN_DIR": "/run/egress"}) == ["/run/egress/admin.sock"]
    assert parse_admin_endpoints({"ADMIN_SOCKETS": " , "}) == ["/run/egress/admin.sock"]
    assert parse_admin_endpoints({"ADMIN_SOCKETS": "/a.sock", "ADMIN_SOCKET": "/b.sock"}) == ["/a.sock"]


async def _unix_server(path: str, name: str, hits: list[str]):
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            request_line = await reader.readline()
            parts = request_line.decode().split()
            method, target = (parts[0], parts[1]) if len(parts) >= 2 else ("?", "?")
            headers = {}
            while True:
                line = await reader.readline()
                if not line or line in (b"\r\n", b"\n"):
                    break
                k, _, v = line.decode().partition(":")
                headers[k.strip().lower()] = v.strip()
            length = int(headers.get("content-length") or 0)
            body = await reader.readexactly(length) if length else b""
            hits.append(f"{name}:{method}:{target}")
            if "/api/health" in target:
                payload = {"ok": True, "replica": name, "name": name}
            elif "/api/echo-raw" in target:
                payload = {"raw": body.decode(), "ctype": headers.get("content-type")}
            else:
                payload = {"name": name, "method": method, "target": target, "client": headers.get("x-egress-client")}
            raw = json.dumps(payload).encode()
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                + str(len(raw)).encode()
                + b"\r\nConnection: close\r\n\r\n"
                + raw
            )
            await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()

    return await asyncio.start_unix_server(handle, path)


def test_pool_round_robin_and_probe(tmp_path):
    async def scenario():
        hits: list[str] = []
        a = str(tmp_path / "a.sock")
        b = str(tmp_path / "b.sock")
        srv_a = await _unix_server(a, "a", hits)
        srv_b = await _unix_server(b, "b", hits)
        pool = BrokerPool([a, b], probe_interval=5.0)
        try:
            probe = await pool.probe_all()
            assert probe == {a: True, b: True}
            snap = pool.snapshot()
            assert snap["count"] == 2 and snap["healthy"] == 2 and snap["down"] == 0
            names = []
            for _ in range(4):
                r = await pool.request("GET", "/api/sessions", headers={"X-Egress-Client": "web"})
                names.append(r.json()["name"])
            assert names == ["a", "b", "a", "b"]
            # corpo bruto preservado (YAML do escopo, por exemplo)
            r = await pool.request("PUT", "/api/echo-raw", content=b"version: 1\ndefault: deny\n", headers={"content-type": "application/x-yaml"})
            data = r.json()
            assert data["raw"].startswith("version: 1") and data["ctype"] == "application/x-yaml"
            # parâmetros de query
            r = await pool.request("GET", "/api/audit", params={"limit": 5})
            assert "limit=5" in r.json()["target"]
        finally:
            await pool.close()
            srv_a.close()
            srv_b.close()
            await srv_a.wait_closed()
            await srv_b.wait_closed()

    asyncio.run(scenario())


def test_pool_failover_and_all_down(tmp_path):
    async def scenario():
        hits: list[str] = []
        missing = str(tmp_path / "missing.sock")
        good = str(tmp_path / "good.sock")
        srv = await _unix_server(good, "good", hits)
        pool = BrokerPool([missing, good], probe_interval=0.0)
        try:
            r = await pool.request("GET", "/api/health")
            assert r.json()["name"] == "good"
            snap = pool.snapshot()
            by_ep = {x["endpoint"]: x for x in snap["replicas"]}
            assert by_ep[missing]["ok"] is False and by_ep[good]["ok"] is True
            assert "Errno 2" in by_ep[missing]["last_error"] or "No such file" in by_ep[missing]["last_error"]
            # requisições seguintes preferem a réplica saudável (não ficam tentando a quebrada a cada request)
            before = len([h for h in hits if "good" in h])
            for _ in range(3):
                r = await pool.request("GET", "/api/health")
                assert r.json()["name"] == "good"
            assert len([h for h in hits if "good" in h]) == before + 3
            # se a boa cai, marca down e a próxima tentativa tenta a missing (falha) → erro
            srv.close()
            await srv.wait_closed()
            try:
                await pool.request("GET", "/api/health", timeout=2.0)
                raise AssertionError("deveria falhar sem réplicas")
            except httpx.TransportError:
                pass
            snap2 = pool.snapshot()
            assert snap2["healthy"] == 0 and snap2["down"] == 2
        finally:
            await pool.close()

    asyncio.run(scenario())


def test_pool_probe_background_task(tmp_path):
    async def scenario():
        hits: list[str] = []
        a = str(tmp_path / "a.sock")
        srv = await _unix_server(a, "a", hits)
        pool = BrokerPool([a], probe_interval=0.5)
        try:
            pool.start()
            await asyncio.sleep(0.15)
            assert pool.snapshot()["healthy"] == 1
            await asyncio.sleep(0.6)
            assert len([h for h in hits if h.startswith("a:GET:/api/health")]) >= 2
        finally:
            await pool.close()
            srv.close()
            await srv.wait_closed()

    asyncio.run(scenario())
