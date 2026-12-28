"""Load balancer TCP opcional (perfil ``ha``) para os proxies SOCKS5/HTTP de réplicas do broker.

Cada conexão TCP de cliente é encaminhada a uma réplica saudável do broker (round-robin); como as
sessões ficam compartilhadas no Redis, qualquer réplica atende qualquer sessão (inclusive credenciais
de isolamento SOCKS). Health-check ativo consulta ``GET /api/health`` pelo Unix socket admin de cada
réplica (``LB_ADMIN_SOCKETS``); se não houver socket mapeado, usa um connect TCP ao backend.

Não inspeciona o tráfego (é um proxy TCP transparente): SOCKS5/HTTP continuam sendo terminados no
broker, que aplica escopo, rate limit e auditoria. Se todas as réplicas estiverem fora, a conexão é
fechada (fail-closed, sem fallback direto).
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import time
from dataclasses import dataclass, field
from typing import Any

import httpx

from .admin_pool import _clean_endpoint
from .upstream import relay

log = logging.getLogger("egress.lb")


@dataclass
class Backend:
    host: str
    port: int
    admin_socket: str | None = None
    ok: bool | None = None
    last_error: str | None = None
    last_check: float = 0.0
    checks: int = 0
    failures: int = 0


@dataclass
class BackendPool:
    name: str
    backends: list[Backend] = field(default_factory=list)
    _cursor: int = 0

    @classmethod
    def from_config(cls, name: str, backends_spec: str, admin_sockets: list[str]) -> "BackendPool":
        backends: list[Backend] = []
        for idx, raw in enumerate([b.strip() for b in backends_spec.split(",") if b.strip()]):
            if ":" not in raw:
                raise ValueError(f"backend inválido em {name}: {raw!r} (use host:porta)")
            host, port_s = raw.rsplit(":", 1)
            host = host.strip().strip("[]")
            port = int(port_s)
            admin = admin_sockets[idx] if idx < len(admin_sockets) else None
            backends.append(Backend(host=host, port=port, admin_socket=admin))
        if not backends:
            raise ValueError(f"nenhum backend configurado para {name}")
        return cls(name=name, backends=backends)

    def snapshot(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "healthy": sum(1 for b in self.backends if b.ok is True),
            "total": len(self.backends),
            "backends": [
                {
                    "address": f"{b.host}:{b.port}",
                    "ok": b.ok,
                    "last_error": b.last_error,
                    "last_check": b.last_check or None,
                    "checks": b.checks,
                    "failures": b.failures,
                }
                for b in self.backends
            ],
        }

    def pick(self, tried: set[int] | None = None) -> tuple[int, Backend] | None:
        """Escolhe o próximo backend saudável em round-robin; sem saudáveis, tenta qualquer um não testado."""
        tried = tried or set()
        n = len(self.backends)
        for offset in range(n):
            idx = (self._cursor + offset) % n
            if idx in tried:
                continue
            if self.backends[idx].ok is True:
                self._cursor = (idx + 1) % n
                return idx, self.backends[idx]
        for offset in range(n):
            idx = (self._cursor + offset) % n
            if idx not in tried:
                self._cursor = (idx + 1) % n
                return idx, self.backends[idx]
        return None

    def mark(self, idx: int, ok: bool, error: str | None = None) -> None:
        b = self.backends[idx]
        prev = b.ok
        b.ok = ok
        b.last_check = time.time()
        b.checks += 1
        if ok:
            b.last_error = None
        else:
            b.failures += 1
            b.last_error = (error or "falha")[:240]
        if prev != ok and prev is not None:
            log.warning(
                "lb %s: backend %s:%d %s%s",
                self.name,
                b.host,
                b.port,
                "ONLINE" if ok else "OFFLINE",
                "" if ok else f" ({b.last_error})",
            )


async def probe_backend(backend: Backend, timeout: float = 2.5) -> bool:
    """Health-check: /api/health via Unix socket admin (preferencial) ou connect TCP."""
    if backend.admin_socket:
        try:
            transport = httpx.AsyncHTTPTransport(uds=backend.admin_socket)
            async with httpx.AsyncClient(transport=transport, base_url="http://egress", timeout=timeout) as client:
                resp = await client.get("/api/health")
            if resp.status_code == 200:
                data = resp.json()
                if isinstance(data, dict) and data.get("ok"):
                    return True
                return False
            return False
        except Exception as exc:
            backend.last_error = f"{exc.__class__.__name__}: {exc}"[:240]
            return False
    try:
        _reader, writer = await asyncio.wait_for(asyncio.open_connection(backend.host, backend.port), timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception as exc:
        backend.last_error = f"{exc.__class__.__name__}: {exc}"[:240]
        return False


async def probe_pool(pool: BackendPool, timeout: float = 2.5) -> None:
    results = await asyncio.gather(*(probe_backend(b, timeout) for b in pool.backends))
    for idx, (backend, ok) in enumerate(zip(pool.backends, results)):
        err = backend.last_error if not ok else None
        pool.mark(idx, bool(ok), err)


async def _handle_client(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    pool: BackendPool,
    *,
    connect_timeout: float = 5.0,
    idle_timeout: float = 3600.0,
) -> None:
    tried: set[int] = set()
    try:
        while True:
            picked = pool.pick(tried)
            if picked is None:
                return
            idx, backend = picked
            tried.add(idx)
            try:
                remote_reader, remote_writer = await asyncio.wait_for(
                    asyncio.open_connection(backend.host, backend.port, limit=256 * 1024),
                    connect_timeout,
                )
            except (OSError, asyncio.TimeoutError) as exc:
                pool.mark(idx, False, f"connect: {exc.__class__.__name__}: {exc}")
                continue
            pool.mark(idx, True)
            try:
                await relay(
                    client_reader,
                    client_writer,
                    remote_reader,
                    remote_writer,
                    idle_timeout=idle_timeout,
                    half_close_grace=5.0,
                )
            finally:
                remote_writer.close()
                with contextlib.suppress(Exception):
                    await remote_writer.wait_closed()
            return
    except (ConnectionError, asyncio.CancelledError):
        pass
    finally:
        with contextlib.suppress(Exception):
            if not client_writer.is_closing():
                client_writer.close()
                await client_writer.wait_closed()


def load_config(env: dict[str, str] | None = None) -> dict[str, Any]:
    source = os.environ if env is None else env
    admin_raw = (source.get("LB_ADMIN_SOCKETS") or source.get("ADMIN_SOCKETS") or "").strip()
    admin_sockets = [_clean_endpoint(p) for p in admin_raw.split(",") if _clean_endpoint(p)]
    return {
        "listen_host": source.get("LB_LISTEN_HOST", "0.0.0.0"),
        "socks_listen_port": int(source.get("LB_SOCKS_LISTEN_PORT", "1080")),
        "http_listen_port": int(source.get("LB_HTTP_LISTEN_PORT", "8080")),
        "socks_backends": source.get("LB_SOCKS_BACKENDS", "broker:1080,broker-2:1080"),
        "http_backends": source.get("LB_HTTP_BACKENDS", "broker:8080,broker-2:8080"),
        "admin_sockets": admin_sockets,
        "probe_interval": max(0.5, float(source.get("LB_PROBE_INTERVAL_SECONDS", "5"))),
        "connect_timeout": max(0.5, float(source.get("LB_CONNECT_TIMEOUT_SECONDS", "5"))),
        "idle_timeout": max(30.0, float(source.get("LB_IDLE_TIMEOUT_SECONDS", "3600"))),
    }


async def _health_loop(pools: list[BackendPool], interval: float) -> None:
    while True:
        await asyncio.gather(*(probe_pool(p) for p in pools))
        await asyncio.sleep(interval)


async def _amain(config: dict[str, Any]) -> None:
    admin_sockets = config["admin_sockets"]
    pools = [
        BackendPool.from_config("socks", config["socks_backends"], admin_sockets),
        BackendPool.from_config("http", config["http_backends"], admin_sockets),
    ]
    socks_pool, http_pool = pools
    await asyncio.gather(*(probe_pool(p) for p in pools))
    servers = [
        await asyncio.start_server(
            lambda r, w: _handle_client(r, w, socks_pool, connect_timeout=config["connect_timeout"], idle_timeout=config["idle_timeout"]),
            config["listen_host"],
            config["socks_listen_port"],
            limit=256 * 1024,
        ),
        await asyncio.start_server(
            lambda r, w: _handle_client(r, w, http_pool, connect_timeout=config["connect_timeout"], idle_timeout=config["idle_timeout"]),
            config["listen_host"],
            config["http_listen_port"],
            limit=64 * 1024,
        ),
    ]
    monitor = asyncio.create_task(_health_loop(pools, config["probe_interval"]))
    log.info(
        "egress lb | SOCKS5 :%d -> %s | HTTP :%d -> %s | probe=%.1fs | health=%s",
        config["socks_listen_port"],
        config["socks_backends"],
        config["http_listen_port"],
        config["http_backends"],
        config["probe_interval"],
        {p.name: [(f"{b.host}:{b.port}", b.ok) for b in p.backends] for p in pools},
    )
    try:
        async with contextlib.AsyncExitStack() as stack:
            for srv in servers:
                await stack.enter_async_context(srv)
            await asyncio.Event().wait()
    finally:
        monitor.cancel()
        await asyncio.gather(monitor, return_exceptions=True)


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    # probes de /api/health a cada 5s não devem poluir o log (só transições ONLINE/OFFLINE)
    logging.getLogger("httpx").setLevel("WARNING")
    logging.getLogger("httpcore").setLevel("WARNING")
    try:
        asyncio.run(_amain(load_config()))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
