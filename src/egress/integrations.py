"""Diagnóstico de integrações (MCP HTTP/ARTEX) e catálogo das ferramentas MCP expostas.

Usado pelo endpoint admin ``GET /api/integrations/status`` e pela aba **Integrações** do dashboard.
Nenhum token/segredo é retornado: o probe só verifica se o endpoint MCP responde (qualquer status
HTTP indica processo vivo; 401/403 indica que autenticação Bearer está sendo exigida).
"""

from __future__ import annotations

import time
from typing import Any

import httpx

# Mantenha em sincronia com src/egress/mcp_server.py. Nomes/descrições públicos (sem segredos).
MCP_TOOLS: list[dict[str, str]] = [
    {"name": "session_create", "description": "Create a proxy session (Tor or static SOCKS5/HTTP proxy via upstream) or l3 (gateway) with optional exit_pref by country/continent/city. / PT: Cria sessão proxy (Tor ou proxy estático via upstream) ou l3 (gateway) com exit_pref opcional por país/continente/cidade."},
    {"name": "session_list", "description": "List active sessions (id, plane, gateway/upstream, generation, preferred exit, last exit). / PT: Lista sessões ativas (id, plano, gateway/upstream, geração, saída preferida, último exit)."},
    {"name": "session_rotate", "description": "Rotate the exit: new Tor circuit (or next compatible static proxy) / next compatible L3 gateway. / PT: Rotaciona a saída: novo circuito Tor (ou próximo proxy estático compatível) / próximo gateway L3 compatível."},
    {"name": "session_close", "description": "Close a session. / PT: Encerra uma sessão."},
    {"name": "check_egress", "description": "Forced lookup of the observed exit IP (ip, is_tor, geo, ok, error); on Tor sessions with exit_pref it rotates until matching. / PT: Consulta forçada do exit IP observado (ip, is_tor, geo, ok, erro); em sessões Tor com exit_pref rotaciona até casar."},
    {"name": "http_request", "description": "HTTP(S) through a proxy session with scope, rate limit, audit, exit IP and auto-rotation. / PT: HTTP(S) por sessão proxy com escopo, rate limit, auditoria, exit IP e auto-rotação."},
    {"name": "run_tool", "description": "Run an allowlisted binary inside the L3 gateway netns (nmap/curl/ping/...), no shell, targets validated against scope. / PT: Executa binário allowlist no netns do gateway L3 (nmap/curl/ping/...), sem shell, com alvos validados no escopo."},
    {"name": "get_policy", "description": "Show the active scope (public domains/CIDRs allowlist and rate limit). / PT: Mostra o escopo ativo (allowlist de domínios/CIDRs públicos e rate limit)."},
    {"name": "get_audit", "description": "Recent audit entries (optional filters by event/session). / PT: Entradas recentes da auditoria (filtros opcionais por evento/sessão)."},
    {"name": "verify_audit", "description": "Verify the integrity of the audit hash chain. / PT: Verifica a integridade da cadeia de hashes da auditoria."},
    {"name": "get_report", "description": "Generate the signed engagement report (HMAC-SHA256 + Ed25519) for the 1h/6h/24h/7d window. / PT: Gera o relatório de engajamento assinado (HMAC-SHA256 + Ed25519) da janela 1h/6h/24h/7d."},
    {"name": "get_history", "description": "Daily event series from rollups in SQLite (1..365 days). / PT: Série diária de eventos dos rollups no SQLite (1..365 dias)."},
    {"name": "get_status", "description": "Broker/Tor/gateway health, configuration summary and replica pool state. / PT: Saúde do broker/Tor/gateways, configuração resumida e estado do pool de réplicas."},
    {"name": "get_stats", "description": "Aggregated window statistics (1h/6h/24h/7d): connections, HTTP, blocks, by client/actor. / PT: Estatísticas agregadas da janela (1h/6h/24h/7d): conexões, HTTP, bloqueios, por cliente/ator."},
    {"name": "get_integrations_status", "description": "Integration diagnostics: broker/planes, MCP HTTP probes, 24h clients and governance. / PT: Diagnóstico das integrações: broker/planos, probes MCP HTTP, clientes 24h e governança."},
    {"name": "get_audit_checkpoints", "description": "External signed checkpoints (HMAC + Ed25519) of the audit chain head. / PT: Checkpoints externos assinados (HMAC + Ed25519) do cabeçalho da cadeia de auditoria."},
    {"name": "list_egress_options", "description": "Catalog of countries/continents and exit preferences accepted in exit_pref (offline). / PT: Catálogo de países/continentes e preferências de saída aceitas em exit_pref (sem rede)."},
]



async def probe_mcp_endpoint(url: str, timeout: float = 2.5) -> dict[str, Any]:
    """Probe leve de um endpoint MCP HTTP; nunca envia token nem lança exceção."""
    url = (url or "").strip()
    result: dict[str, Any] = {
        "url": url,
        "reachable": False,
        "http_status": None,
        "auth_required": None,
        "latency_ms": None,
        "error": None,
    }
    if not url:
        result["error"] = "URL vazia"
        return result
    started = time.perf_counter()
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
            resp = await client.get(url, headers={"Accept": "application/json, text/event-stream"})
        result["reachable"] = True
        result["http_status"] = resp.status_code
        result["auth_required"] = resp.status_code in (401, 403)
        result["latency_ms"] = round((time.perf_counter() - started) * 1000.0, 1)
    except httpx.HTTPError as exc:
        result["error"] = f"{exc.__class__.__name__}: {str(exc)[:180]}"
        result["latency_ms"] = round((time.perf_counter() - started) * 1000.0, 1)
    except Exception as exc:  # pragma: no cover - defesa
        result["error"] = f"{exc.__class__.__name__}: {str(exc)[:180]}"
    return result
