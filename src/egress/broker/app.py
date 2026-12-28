"""Entrypoint do broker: sobe SOCKS5, proxy HTTP e API admin (Unix socket)."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
from pathlib import Path

from .. import __version__
from .core import BrokerSettings, BrokerState
from .http_proxy import handle_http
from .socks5 import handle_socks

log = logging.getLogger("egress.broker")


async def _run_admin(state: BrokerState, sock_path: Path) -> None:
    import uvicorn

    from .admin import create_admin_app

    app = create_admin_app(state)
    config = uvicorn.Config(
        app, uds=str(sock_path), log_level="warning", access_log=False, lifespan="off"
    )
    server = uvicorn.Server(config)

    async def _chmod_when_ready() -> None:
        for _ in range(100):
            if sock_path.exists():
                try:
                    os.chmod(sock_path, 0o660)
                except OSError:
                    pass
                return
            await asyncio.sleep(0.05)

    asyncio.create_task(_chmod_when_ready())
    await server.serve()


async def _metrics_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, state: BrokerState) -> None:
    """Servidor HTTP mínimo para GET /metrics (texto Prometheus) na porta METRICS_PORT."""
    try:
        raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5.0)
        first = raw.split(b"\r\n", 1)[0].decode("latin-1", "replace")
        parts = first.split(" ")
        path = parts[1].split("?")[0] if len(parts) > 1 else "/"
        if path in ("/metrics", "/"):
            body = state.render_metrics().encode("utf-8")
            status = b"200 OK"
            ctype = b"text/plain; version=0.0.4; charset=utf-8"
        else:
            body = b"not found\n"
            status = b"404 Not Found"
            ctype = b"text/plain; charset=utf-8"
        writer.write(
            b"HTTP/1.1 " + status + b"\r\nContent-Type: " + ctype
            + b"\r\nContent-Length: " + str(len(body)).encode()
            + b"\r\nConnection: close\r\n\r\n" + body
        )
        await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


async def _session_reaper(state: BrokerState) -> None:
    """Expira sessões inativas a cada 60s (SESSION_TTL_SECONDS; 0 desativa)."""
    ttl = state.settings.session_ttl
    if ttl <= 0:
        return
    while True:
        await asyncio.sleep(60)
        try:
            expired = state.expire_idle_sessions()
            if expired:
                log.info(
                    "sessões expiradas por inatividade (>%ds): %s",
                    int(ttl),
                    ",".join(s.id for s in expired),
                )
        except Exception:  # pragma: no cover - o reaper nunca derruba o broker
            log.exception("erro no reaper de sessões")


async def _health_monitor(state: BrokerState) -> None:
    """Amostra saúde (Tor/latência/L3/política), alerta em transições/pico de erro e verifica o audit."""
    interval = max(5.0, float(state.settings.health_sample_seconds))
    verify_every = max(1, int(float(state.settings.audit_verify_interval_seconds) // interval))
    rollup_every = max(1, int(300.0 // interval))
    static_every = max(1, int(float(state.settings.static_health_interval_seconds) // interval))
    checkpoint_every = max(1, int(float(state.settings.audit_checkpoint_interval_seconds) // interval))
    prev: dict | None = None
    prev_verify_bad = False
    ticks = 0
    while True:
        try:
            cur = await state.sample_health()
            if prev is None:
                if not cur["tor"]:
                    state.notify("health_tor", "Tor indisponível no start do broker", "critical", key="tor_down")
            else:
                if prev["tor"] and not cur["tor"]:
                    state.notify("health_tor", "Tor ficou indisponível", "critical", key="tor_down")
                elif not prev["tor"] and cur["tor"]:
                    state.notify("health_tor", "Tor voltou ao normal", "info", key="tor_up")
                if prev["l3"] and not cur["l3"]:
                    state.notify("health_l3", "Plano L3 ficou indisponível (gateway/toolbox caiu)", "critical", key="l3_down")
                elif not prev["l3"] and cur["l3"]:
                    state.notify("health_l3", "Plano L3 voltou ao normal", "info", key="l3_up")
            prev = cur
            threshold = int(state.settings.alert_error_spike_threshold)
            if threshold > 0:
                n = state.count_recent_errors(state.settings.alert_error_spike_window_seconds)
                if n >= threshold:
                    state.notify(
                        "error_spike",
                        f"{n} eventos de erro/negação nos últimos {int(state.settings.alert_error_spike_window_seconds)}s (limite {threshold})",
                        "warning",
                        key="error_spike",
                    )
            ticks += 1
            if ticks == 1 or ticks % verify_every == 0:
                v = state.audit.verify()
                bad = not bool(v.get("ok"))
                state.last_audit_verify_ok = not bad
                if bad:
                    state.notify(
                        "audit_integrity",
                        f"verify da auditoria falhou: {v.get('error')}",
                        "critical",
                        key="audit_integrity",
                    )
                elif prev_verify_bad:
                    state.notify("audit_integrity", "Cadeia de auditoria voltou a verificar íntegra", "info", key="audit_integrity_ok")
                prev_verify_bad = bad
            if ticks == 1 or ticks % rollup_every == 0:
                state.refresh_rollups()
            # Fase 4A: expiração fail-closed de engajamento, saúde de proxies estáticos e checkpoints
            try:
                expired = state.enforce_engagement_expiry()
                if expired:
                    log.warning("engajamento expirado: %s (%s)", expired.get("name"), expired.get("id"))
            except Exception:
                log.exception("erro ao verificar expiração de engajamento")
            if state.static_egress.names() and (ticks == 1 or ticks % static_every == 0):
                try:
                    await state.check_static_proxies()
                except Exception:
                    log.exception("erro no health-check dos proxies estáticos")
            if state.settings.audit_checkpoint_file and (ticks == 1 or ticks % checkpoint_every == 0):
                try:
                    await state.create_audit_checkpoint(deliver=True)
                except Exception:
                    log.exception("erro ao criar checkpoint da auditoria")
        except Exception:  # pragma: no cover - o monitor nunca derruba o broker
            log.exception("erro no health monitor")
        await asyncio.sleep(interval)


async def _amain() -> None:
    settings = BrokerSettings.from_env()
    state = BrokerState(settings)

    run_dir = Path(settings.run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)
    sock_path = Path(settings.admin_socket)
    sock_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        sock_path.unlink()
    except FileNotFoundError:
        pass

    socks_server = await asyncio.start_server(
        lambda r, w: handle_socks(r, w, state),
        "0.0.0.0",
        settings.socks_port,
        limit=256 * 1024,
    )
    http_server = await asyncio.start_server(
        lambda r, w: handle_http(r, w, state),
        "0.0.0.0",
        settings.http_port,
        limit=64 * 1024,
    )

    metrics_server = None
    if settings.metrics_enabled:
        metrics_server = await asyncio.start_server(
            lambda r, w: _metrics_client(r, w, state), "0.0.0.0", settings.metrics_port, limit=16 * 1024
        )

    if state.session_store is not None:
        store_info = state.session_store.info()
        log.info(
            "store de sessões: redis=%s (%s)",
            "conectado" if store_info.get("connected") else "INDISPONÍVEL (seguindo em memória)",
            store_info.get("url"),
        )

    state._audit(
        "broker_start", version=__version__, gateways=state.gateways, policy_file=settings.policy_file
    )
    log.info(
        "egress broker %s | SOCKS5 :%d | HTTP :%d | admin %s | tor %s:%d | gateways=%s | "
        "session_ttl=%ss | exit_ip_ttl=%ss | geo=%s | alerts=%s | health_sample=%ss | metrics=%s | "
        "auto_rotate=%s(%sx/%ss) | redis=%s",
        __version__,
        settings.socks_port,
        settings.http_port,
        sock_path,
        settings.tor_host,
        settings.tor_port,
        ",".join(state.gateways),
        int(settings.session_ttl),
        int(settings.exit_ip_ttl),
        "on" if state.geo.enabled else "off",
        ",".join(state.alerts.targets) or "off",
        int(settings.health_sample_seconds),
        (f":{settings.metrics_port}" if settings.metrics_enabled else "off"),
        "on" if settings.auto_rotate_enabled else "off",
        settings.auto_rotate_threshold,
        int(settings.auto_rotate_window_seconds),
        "on" if state.session_store is not None and state.session_store.available else "off",
    )

    reaper = asyncio.create_task(_session_reaper(state))
    monitor = asyncio.create_task(_health_monitor(state))
    servers = [socks_server, http_server] + ([metrics_server] if metrics_server is not None else [])
    try:
        async with contextlib.AsyncExitStack() as stack:
            for srv in servers:
                await stack.enter_async_context(srv)
            await _run_admin(state, sock_path)
    finally:
        for task in (reaper, monitor):
            task.cancel()
        await asyncio.gather(reaper, monitor, return_exceptions=True)


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    # o httpx loga cada requisição (URL/caminho completo) em INFO; isso polui o docker logs
    # e expõe URLs de alvos. Mantemos só WARNING+ (ajustável por HTTPX_LOG_LEVEL se precisar depurar).
    logging.getLogger("httpx").setLevel(os.environ.get("HTTPX_LOG_LEVEL", "WARNING").upper())
    logging.getLogger("httpcore").setLevel("WARNING")
    try:
        asyncio.run(_amain())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
