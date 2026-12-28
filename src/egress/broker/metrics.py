"""Métricas no formato texto do Prometheus (exposition format 0.0.4), sem dependências externas.

Exportadas em ``GET /api/metrics`` (admin/web) e em ``GET /metrics`` na porta METRICS_PORT (padrão 9109,
publicada apenas em 127.0.0.1). Contadores são por processo (zeram no restart); gauges refletem o estado atual.
"""

from __future__ import annotations

import time
from typing import Any

from .. import __version__


def _esc(value: Any) -> str:
    return str(value).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _metric(lines: list[str], name: str, mtype: str, help_text: str, samples: list[tuple[dict[str, Any], Any]]) -> None:
    if not samples:
        return
    lines.append(f"# HELP {name} {help_text}")
    lines.append(f"# TYPE {name} {mtype}")
    for labels, value in samples:
        if labels:
            lab = ",".join(f'{k}="{_esc(v)}"' for k, v in labels.items())
            lines.append(f"{name}{{{lab}}} {value}")
        else:
            lines.append(f"{name} {value}")


def render_metrics(state: Any) -> str:
    lines: list[str] = []
    history = getattr(state, "health_history", None) or []
    latest = history[-1] if history else None
    gws = state.gateways_info() if hasattr(state, "gateways_info") else []
    active_gw = sum(1 for g in gws if state._gateway_active(g))
    tor_ok = bool(latest.get("tor")) if latest else False

    _metric(lines, "egress_info", "gauge", "Informacoes da build do egress.", [({"version": __version__}, 1)])
    _metric(
        lines,
        "egress_uptime_seconds",
        "gauge",
        "Segundos desde o start do processo broker.",
        [({}, round(max(0.0, time.time() - float(getattr(state, "started_at", time.time()))), 3))],
    )
    _metric(
        lines,
        "egress_plane_up",
        "gauge",
        "Plano de saida operacional (1=sim, 0=nao).",
        [({"plane": "proxy"}, 1 if tor_ok else 0), ({"plane": "l3"}, 1 if active_gw > 0 else 0)],
    )
    try:
        sessions_active = len(state.manager.list())
    except Exception:
        sessions_active = len(getattr(state.manager, "_sessions", {}))
    _metric(lines, "egress_sessions_active", "gauge", "Sessoes ativas.", [({}, sessions_active)])
    _metric(lines, "egress_gateways_up", "gauge", "Gateways L3 ativos (toolbox no ar e tunel up).", [({}, active_gw)])
    _metric(lines, "egress_gateways_total", "gauge", "Slots de gateway L3 configurados.", [({}, len(gws))])
    if latest is not None and latest.get("tor_ms") is not None:
        _metric(
            lines,
            "egress_tor_latency_ms",
            "gauge",
            "Latencia TCP ate o tor-core na ultima amostra (ms).",
            [({}, latest.get("tor_ms"))],
        )
    _metric(lines, "egress_policy_ok", "gauge", "Escopo valido e carregado (1=sim).", [({}, 0 if state.policy_error else 1)])
    _metric(
        lines,
        "egress_burned_exits",
        "gauge",
        "Pares (alvo, exit IP) marcados como queimados e ainda ativos.",
        [({}, state.burned_count())],
    )
    _metric(
        lines,
        "egress_exit_cache_entries",
        "gauge",
        "Entradas no cache de exit IP.",
        [({}, len(getattr(state, "_exit_cache", {})))],
    )
    verify_ok = getattr(state, "last_audit_verify_ok", None)
    if verify_ok is not None:
        _metric(
            lines,
            "egress_audit_chain_ok",
            "gauge",
            "Resultado do ultimo verify periodico da cadeia de auditoria (1=integral).",
            [({}, 1 if verify_ok else 0)],
        )
    store = getattr(state, "session_store", None)
    if store is not None:
        _metric(
            lines,
            "egress_session_store_connected",
            "gauge",
            "Store de sessoes (Redis) conectado (1=sim).",
            [({}, 1 if getattr(store, "available", False) else 0)],
        )

    event_counts = getattr(state, "event_counts", {}) or {}
    _metric(
        lines,
        "egress_events_total",
        "counter",
        "Total de eventos de auditoria por tipo desde o start do broker.",
        [({"event": k}, v) for k, v in sorted(event_counts.items())],
    )
    status_counts = getattr(state, "http_status_counts", {}) or {}
    _metric(
        lines,
        "egress_http_responses_total",
        "counter",
        "Total de respostas HTTP obtidas via http_request por classe de status.",
        [({"class": k}, v) for k, v in sorted(status_counts.items())],
    )
    rotate_counts = getattr(state, "auto_rotate_counts", {}) or {}
    _metric(
        lines,
        "egress_auto_rotations_total",
        "counter",
        "Total de rotacoes automaticas por motivo (blocked_status, burned_exit).",
        [({"reason": k}, v) for k, v in sorted(rotate_counts.items())],
    )
    return "\n".join(lines) + "\n"
