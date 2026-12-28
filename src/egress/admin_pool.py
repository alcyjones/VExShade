"""Pool de réplicas do broker com health-check e failover para clientes da API admin.

Web e MCP falam com o broker por Unix socket (``ADMIN_SOCKET``). Para operar com mais de uma
réplica (perfil ``ha`` do compose, sessões compartilhadas via Redis), defina ``ADMIN_SOCKETS``
com uma lista separada por vírgula, por exemplo::

    ADMIN_SOCKETS=/run/egress/admin.sock,/run/egress/admin-2.sock

O pool:
- distribui requisições em round-robin entre réplicas saudáveis;
- faz probe periódico de ``GET /api/health`` em cada réplica (e marca falhas também em erros de
  conexão observados nas requisições);
- em falha de conexão, tenta a próxima réplica (a requisição não chegou a ser processada);
- sem ``ADMIN_SOCKETS``, usa ``ADMIN_SOCKET``/``EGRESS_RUN_DIR/admin.sock`` como antes.
"""

from __future__ import annotations

import asyncio
import os
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any, Mapping

import httpx


def _clean_endpoint(value: str) -> str:
    ep = (value or "").strip()
    if ep.startswith("unix://"):
        ep = ep[len("unix://") :]
    return ep


def parse_admin_endpoints(env: Mapping[str, str] | None = None) -> list[str]:
    """Lista de sockets admin a partir de ``ADMIN_SOCKETS`` (CSV) ou ``ADMIN_SOCKET``/run_dir."""
    source = os.environ if env is None else env
    raw = (source.get("ADMIN_SOCKETS") or "").strip()
    endpoints: list[str] = []
    if raw:
        endpoints = [_clean_endpoint(p) for p in raw.split(",") if _clean_endpoint(p)]
    if not endpoints:
        single = (source.get("ADMIN_SOCKET") or "").strip()
        if not single:
            single = str(Path(source.get("EGRESS_RUN_DIR", "/run/egress")) / "admin.sock")
        single = _clean_endpoint(single)
        if single:
            endpoints = [single]
    # remove duplicados mantendo a ordem
    seen: set[str] = set()
    out: list[str] = []
    for ep in endpoints:
        if ep not in seen:
            seen.add(ep)
            out.append(ep)
    return out


class BrokerPool:
    """Cliente round-robin/failover para um ou mais sockets admin do broker."""

    def __init__(
        self,
        endpoints: list[str],
        *,
        probe_interval: float = 5.0,
        probe_timeout: float = 2.5,
    ) -> None:
        if not endpoints:
            raise ValueError("BrokerPool precisa de ao menos um endpoint admin")
        self.endpoints: list[str] = list(endpoints)
        self.probe_interval = max(0.5, float(probe_interval))
        self.probe_timeout = max(0.2, float(probe_timeout))
        self._cursor = 0
        self._health: "OrderedDict[str, dict[str, Any]]" = OrderedDict(
            (ep, {"ok": None, "last_check": 0.0, "last_error": None, "latency_ms": None, "next_retry": 0.0})
            for ep in self.endpoints
        )
        self._task: asyncio.Task | None = None

    # ------------------------------------------------------------- health
    def _mark_ok(self, endpoint: str, latency_ms: float | None = None) -> None:
        h = self._health[endpoint]
        h["ok"] = True
        h["last_check"] = time.time()
        h["last_error"] = None
        h["next_retry"] = 0.0
        if latency_ms is not None:
            h["latency_ms"] = round(latency_ms, 1)

    def _mark_down(self, endpoint: str, error: str) -> None:
        h = self._health[endpoint]
        h["ok"] = False
        h["last_check"] = time.time()
        h["last_error"] = error[:240]
        h["next_retry"] = time.time() + self.probe_interval

    def snapshot(self) -> dict[str, Any]:
        replicas = []
        for ep in self.endpoints:
            h = self._health[ep]
            replicas.append(
                {
                    "endpoint": ep,
                    "ok": h["ok"],
                    "healthy": h["ok"] is not False,
                    "last_check": h["last_check"] or None,
                    "latency_ms": h["latency_ms"],
                    "last_error": h["last_error"],
                }
            )
        return {
            "count": len(replicas),
            "healthy": sum(1 for r in replicas if r["ok"] is True),
            "unknown": sum(1 for r in replicas if r["ok"] is None),
            "down": sum(1 for r in replicas if r["ok"] is False),
            "replicas": replicas,
            "probe_interval_seconds": self.probe_interval,
        }

    async def _one(
        self,
        endpoint: str,
        method: str,
        path: str,
        *,
        json_body: Any = None,
        content: bytes | None = None,
        params: Any = None,
        headers: dict[str, str] | None = None,
        timeout: float = 200.0,
    ) -> httpx.Response:
        transport = httpx.AsyncHTTPTransport(uds=endpoint)
        async with httpx.AsyncClient(transport=transport, base_url="http://egress", timeout=timeout) as client:
            if content is not None:
                return await client.request(method, path, content=content, params=params, headers=headers)
            return await client.request(method, path, json=json_body, params=params, headers=headers)

    async def probe_one(self, endpoint: str) -> bool:
        started = time.perf_counter()
        try:
            resp = await self._one(endpoint, "GET", "/api/health", timeout=self.probe_timeout)
            elapsed = (time.perf_counter() - started) * 1000.0
            if resp.status_code == 200:
                self._mark_ok(endpoint, elapsed)
                return True
            self._mark_down(endpoint, f"HTTP {resp.status_code}")
            return False
        except Exception as exc:  # conexão recusada, socket ausente, timeout...
            self._mark_down(endpoint, f"{exc.__class__.__name__}: {exc}")
            return False

    async def probe_all(self) -> dict[str, bool]:
        results = await asyncio.gather(*(self.probe_one(ep) for ep in self.endpoints))
        return dict(zip(self.endpoints, results))

    async def _probe_loop(self) -> None:
        try:
            while True:
                await self.probe_all()
                await asyncio.sleep(self.probe_interval)
        except asyncio.CancelledError:
            raise

    def start(self) -> None:
        """Inicia o probe periódico em background (idempotente; requer event loop em execução)."""
        if self.probe_interval <= 0:
            return
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._probe_loop(), name="egress-broker-pool-probe")

    async def close(self) -> None:
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except (asyncio.CancelledError, Exception):
                pass
            self._task = None

    # ------------------------------------------------------------ requests
    def _ordered_endpoints(self) -> list[str]:
        n = len(self.endpoints)
        start = self._cursor % n
        order = [self.endpoints[(start + i) % n] for i in range(n)]
        now = time.time()

        def rank(ep: str) -> int:
            h = self._health[ep]
            if h["ok"] is True:
                return 0
            if h["ok"] is None:
                return 1
            if now >= float(h["next_retry"] or 0.0):
                return 2  # vale tentar de novo (janela de retry venceu)
            return 3  # sabidamente fora do ar agora; só tenta se não houver outra opção

        # sort estável preserva o round-robin dentro de cada classe
        indexed = list(enumerate(order))
        indexed.sort(key=lambda pair: (rank(pair[1]), pair[0]))
        return [ep for _, ep in indexed]

    async def request(
        self,
        method: str,
        path: str,
        *,
        json_body: Any = None,
        content: bytes | None = None,
        params: Any = None,
        headers: dict[str, str] | None = None,
        timeout: float = 200.0,
    ) -> httpx.Response:
        order = self._ordered_endpoints()
        last_exc: Exception | None = None
        for attempt, endpoint in enumerate(order):
            started = time.perf_counter()
            try:
                resp = await self._one(
                    endpoint,
                    method,
                    path,
                    json_body=json_body,
                    content=content,
                    params=params,
                    headers=headers,
                    timeout=timeout,
                )
            except (httpx.TransportError, OSError) as exc:
                # falha antes de obter resposta: a requisição não foi processada; tenta a próxima réplica
                self._mark_down(endpoint, f"{exc.__class__.__name__}: {exc}")
                last_exc = exc
                continue
            elapsed = (time.perf_counter() - started) * 1000.0
            self._mark_ok(endpoint, elapsed)
            # avança o cursor para a próxima réplica após um sucesso
            self._cursor = (self.endpoints.index(endpoint) + 1) % len(self.endpoints)
            return resp
        if last_exc is None:  # pragma: no cover - endpoints nunca vazio
            last_exc = httpx.ConnectError("nenhuma réplica disponível")
        raise last_exc

    # ------------------------------------------------------------ helpers
    async def request_json(
        self,
        method: str,
        path: str,
        *,
        json_body: Any = None,
        params: Any = None,
        headers: dict[str, str] | None = None,
        timeout: float = 200.0,
    ) -> tuple[int, Any]:
        resp = await self.request(
            method, path, json_body=json_body, params=params, headers=headers, timeout=timeout
        )
        try:
            data = resp.json()
        except ValueError:
            data = resp.text
        return resp.status_code, data
