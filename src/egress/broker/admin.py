"""API admin do broker (HTTP sobre Unix socket; usada por MCP e página web)."""

from __future__ import annotations

import asyncio
import time
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, Response
from pydantic import BaseModel, Field

from .. import __version__
from ..approvals import ApprovalError
from ..engagements import EngagementError, scope_to_yaml
from ..geo_options import normalize_exit_pref, pref_label, pref_summary, public_options
from ..integrations import MCP_TOOLS, probe_mcp_endpoint
from ..mcp_agents import McpAgentError
from ..static_egress import StaticEgressError
from ..vpn_profiles import VpnProfileError
from ..policy import ScopeError
from ..sessions import SessionError
from .core import (
    BrokerState,
    ConnectDenied,
    ExecError,
    ExecUnavailable,
    PolicyError,
    set_audit_actor,
    set_audit_client,
)
from .report import HAVE_ED25519, build_bundle, generate_report, render_html, render_markdown, render_pdf


class SessionCreateIn(BaseModel):
    plane: str = Field(default="proxy", description="'proxy' (Tor) ou 'l3' (VPN sobre Tor)")
    label: str = ""
    gateway: str | None = None
    upstream: str | None = Field(
        default=None,
        description="opcional (proxy): nome de um proxy SOCKS5 estático configurado em STATIC_EGRESS_FILE",
    )
    exit_pref: dict[str, Any] | None = Field(
        default=None,
        description=(
            "preferência de localização da saída: null/{mode:'all'} (tudo), "
            "{mode:'countries', countries:['DE','FR']}, {mode:'region', region:'EU'} ou "
            "{mode:'city', city:'Berlin', country:'DE'}"
        ),
    )


class HttpIn(BaseModel):
    method: str = "GET"
    url: str
    headers: dict[str, str] | None = None
    body: str | None = None
    timeout: float = 30.0


class ExecIn(BaseModel):
    argv: list[str]
    timeout: float = 120.0


class PolicyIn(BaseModel):
    yaml: str


class VpnProfileIn(BaseModel):
    name: str | None = None
    type: str | None = Field(default=None, description="'wireguard' ou 'openvpn'")
    config: str | None = Field(default=None, description="conteúdo do .wg.conf (WireGuard) ou .ovpn (OpenVPN)")
    username: str | None = None
    password: str | None = None
    country: str | None = Field(default=None, description="país ISO 3166-1 alpha-2 (opcional)")
    city: str | None = None
    region: str | None = Field(default=None, description="continente (opcional; derivado do país)")
    label: str | None = None


class VpnApplyIn(BaseModel):
    profile_id: str


class StaticProxyIn(BaseModel):
    name: str | None = None
    host: str | None = None
    port: int | None = None
    url: str | None = Field(default=None, description="alternativa: socks5h://usuario:senha@host:porta ou http://...")
    type: str | None = Field(default=None, description="'socks5' (padrão) ou 'http' (HTTP CONNECT)")
    username: str | None = None
    password: str | None = Field(default=None, description="vazio/omitido em edição mantém a senha atual")
    country: str | None = None
    city: str | None = None
    region: str | None = None
    label: str | None = None


class EngagementIn(BaseModel):
    name: str | None = None
    client: str | None = None
    description: str | None = None
    starts_at: str | None = Field(default=None, description="ISO 8601 (ex.: 2026-12-28T09:00) ou vazio")
    ends_at: str | None = Field(default=None, description="ISO 8601; após esse instante o escopo vira nega-tudo")
    scope: dict[str, Any] | None = Field(default=None, description="{domains:[], cidrs:[], rate_limit:{per_target_rps, burst}}")
    restore_previous: bool | None = Field(default=None, description="usado em POST /api/engagements/deactivate")


class McpAgentIn(BaseModel):
    name: str | None = None
    allowed_tools: list[str] | None = None
    approval_tools: list[str] | None = None


class ApprovalCreateIn(BaseModel):
    agent: str = "mcp"
    tool: str = ""
    session_id: str | None = None
    summary: dict[str, Any] | None = None
    ttl: float | None = None


class ApprovalDecideIn(BaseModel):
    approve: bool
    note: str = ""


def create_admin_app(state: BrokerState) -> FastAPI:
    app = FastAPI(title="egress admin", version=__version__, docs_url=None, redoc_url=None)

    @app.middleware("http")
    async def _client_attribution(request: Request, call_next):
        # web/mcp enviam X-Egress-Client (web, mcp-stdio, mcp-http); chamadas diretas viram "admin"
        set_audit_client(request.headers.get("x-egress-client"), default="admin")
        set_audit_actor(request.headers.get("x-egress-actor"), default="admin")
        return await call_next(request)

    def _require(session_id: str):
        try:
            return state.manager.require(session_id)
        except SessionError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    def _session_out(session) -> dict[str, Any]:
        data = session.to_dict()
        ip = (session.last_exit or {}).get("ip")
        data["last_exit_geo"] = state.geo.lookup(ip) if ip else None
        return data

    # ------------------------------------------------------------------ meta
    @app.get("/api/health")
    async def health() -> dict[str, Any]:
        return await state.health()

    @app.get("/api/config")
    async def config() -> dict[str, Any]:
        return state.config_summary()

    @app.get("/api/geo/options")
    async def geo_options(lang: str = Query(default="en", description="en (padrão) ou pt")) -> dict[str, Any]:
        """Catálogo de países/continentes para os seletores de saída (sem rede; nomes EN padrão, PT via lang=pt)."""
        return public_options(lang="pt" if (lang or "").strip().lower().startswith("pt") else "en")

    @app.get("/api/metrics")
    async def metrics() -> PlainTextResponse:
        """Métricas no formato texto do Prometheus (mesmo conteúdo da porta METRICS_PORT)."""
        return PlainTextResponse(
            state.render_metrics(), media_type="text/plain; version=0.0.4; charset=utf-8"
        )

    @app.get("/api/integrations/status")
    async def integrations_status() -> dict[str, Any]:
        """Diagnóstico das integrações: broker/planos, probes MCP HTTP (local/ARTEX), clientes 24h e tools."""
        probes = await asyncio.gather(*(probe_mcp_endpoint(u) for u in state.settings.mcp_probe_urls)) if state.settings.mcp_probe_urls else []
        health = await state.health()
        try:
            stats = state.stats.compute("24h")
        except Exception:  # pragma: no cover - diagnóstico nunca derruba a API
            stats = {}
        return {
            "broker": {
                "ok": True,
                "version": __version__,
                "planes": health.get("planes"),
                "sessions": health.get("sessions"),
                "gateways": [
                    {
                        "name": g.get("name"),
                        "gateway_up": g.get("gateway_up"),
                        "agent_ready": g.get("agent_ready"),
                        "mode": g.get("mode"),
                        "geo": g.get("geo"),
                    }
                    for g in health.get("gateways", [])
                ],
            },
            "clients_24h": stats.get("by_client", {}),
            "http_requests_24h": (stats.get("totals") or {}).get("http_requests", 0),
            "mcp": {
                "endpoints": probes,
                "tools": MCP_TOOLS,
                "local_url": "http://127.0.0.1:8765/mcp",
                "auth_hint": "Authorization: Bearer <MCP_AUTH_TOKEN> (quando MCP_AUTH_TOKEN está definido no .env)",
                "probe_urls": state.settings.mcp_probe_urls,
            },
            "static_egress": {"enabled": state.static_egress.enabled, "count": len(state.static_egress.names())},
            "vpn_profiles": {"count": len(state.vpn_profiles.list_public())},
            "governance": {
                "mcp_agents": len(state.mcp_agents.list_public()),
                "approvals_pending": state.approvals.pending_count(),
                "active_engagement": (state.engagements.active() or {}).get("id"),
                "checkpoints": state.checkpoints.info().get("count", 0),
                "ed25519": bool(HAVE_ED25519),
            },
        }

    # ------------------------------------- Fase 5: VPN/proxies pelo dashboard
    @app.get("/api/vpn/profiles")
    async def vpn_profiles() -> dict[str, Any]:
        """Lista perfis VPN (sem config/chaves/senhas) e o perfil ativo de cada gateway."""
        state.vpn_profiles.last_error = None
        return {
            "profiles": state.vpn_profiles.list_public(),
            "gateways": [state.vpn_profiles.slot_info(g) for g in state.gateways],
            "error": state.vpn_profiles.last_error,
        }

    @app.post("/api/vpn/profiles", status_code=201)
    async def vpn_profile_create(body: VpnProfileIn) -> dict[str, Any]:
        payload = body.model_dump(exclude_unset=True)
        try:
            out = state.vpn_profiles.create(payload)
        except VpnProfileError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except OSError as exc:
            raise HTTPException(status_code=500, detail=f"não foi possível gravar o perfil VPN: {exc}") from exc
        state._audit("vpn_profile_create", profile_id=out["id"], name=out["name"], type=out["type"])
        return out

    @app.put("/api/vpn/profiles/{profile_id}")
    async def vpn_profile_update(profile_id: str, body: VpnProfileIn) -> dict[str, Any]:
        payload = body.model_dump(exclude_unset=True)
        try:
            out = state.vpn_profiles.update(profile_id, payload)
        except VpnProfileError as exc:
            status = 404 if "não encontrado" in str(exc) else 400
            raise HTTPException(status_code=status, detail=str(exc)) from exc
        except OSError as exc:
            raise HTTPException(status_code=500, detail=f"não foi possível gravar o perfil VPN: {exc}") from exc
        state._audit("vpn_profile_update", profile_id=out["id"], name=out["name"], type=out["type"])
        return out

    @app.delete("/api/vpn/profiles/{profile_id}")
    async def vpn_profile_delete(profile_id: str) -> dict[str, Any]:
        profile = state.vpn_profiles.get(profile_id)
        try:
            state.vpn_profiles.delete(profile_id)
        except VpnProfileError as exc:
            status = 404 if "não encontrado" in str(exc) else 400
            raise HTTPException(status_code=status, detail=str(exc)) from exc
        except OSError as exc:
            raise HTTPException(status_code=500, detail=f"não foi possível gravar perfis VPN: {exc}") from exc
        state._audit("vpn_profile_delete", profile_id=profile_id, name=(profile or {}).get("name"))
        return {"deleted": True, "profile_id": profile_id}

    @app.put("/api/vpn/gateways/{gateway}/profile")
    async def vpn_gateway_apply(gateway: str, body: VpnApplyIn) -> dict[str, Any]:
        """Aplica um perfil da biblioteca no gateway (grava arquivos; supervisor recarrega o túnel)."""
        try:
            out = state.vpn_profiles.apply_to_gateway(body.profile_id, gateway)
        except VpnProfileError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except OSError as exc:
            raise HTTPException(status_code=500, detail=f"não foi possível aplicar o perfil VPN: {exc}") from exc
        prof = out["profile"]
        state._audit(
            "vpn_profile_apply",
            gateway=gateway,
            profile_id=prof["id"],
            name=prof["name"],
            mode=prof["type"],
            detail="perfil aplicado; gateway recarrega o túnel automaticamente",
        )
        return {**out, "reload": "gateway recarrega em ~1-3s (kill switch permanece fail-closed)"}

    @app.delete("/api/vpn/gateways/{gateway}/profile")
    async def vpn_gateway_detach(gateway: str) -> dict[str, Any]:
        """Remove o perfil ativo do gateway (ele entra em lockdown fail-closed até novo perfil)."""
        try:
            out = state.vpn_profiles.detach_gateway(gateway)
        except VpnProfileError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except OSError as exc:
            raise HTTPException(status_code=500, detail=f"não foi possível remover o perfil VPN: {exc}") from exc
        state._audit("vpn_profile_detach", gateway=gateway, detail="gateway em lockdown até aplicar novo perfil")
        return out

    @app.get("/api/static-egress")
    async def static_egress_list() -> dict[str, Any]:
        state.static_egress.refresh()
        return {
            "enabled": state.static_egress.enabled,
            "error": state.static_egress.error,
            "file": str(state.static_egress.path) if state.static_egress.path else None,
            "proxies": state.static_egress.admin_list(),
            "health_last": state.static_health_last,
            "health_interval_seconds": state.settings.static_health_interval_seconds,
        }

    @app.post("/api/static-egress/health")
    async def static_egress_health() -> dict[str, Any]:
        """Roda health-check agora (IP/latência via proxy) e marca proxies unhealthy p/ rotação."""
        summary = await state.check_static_proxies()
        state._audit(
            "static_egress_health",
            checked=summary.get("checked"),
            healthy=summary.get("healthy"),
            unhealthy=summary.get("unhealthy"),
        )
        return {**summary, "proxies": state.static_egress.admin_list()}

    @app.put("/api/static-egress/proxies/{name}")
    async def static_egress_upsert(name: str, body: StaticProxyIn) -> dict[str, Any]:
        """Cria/atualiza um proxy SOCKS5 estático no YAML (sem expor a senha nas listagens)."""
        payload = body.model_dump(exclude_unset=True)
        payload.pop("name", None)
        try:
            proxy = state.static_egress.upsert(payload, name=name)
        except StaticEgressError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except OSError as exc:
            raise HTTPException(status_code=500, detail=f"não foi possível gravar proxies.yaml: {exc}") from exc
        state.static_upstream_names()
        state._audit(
            "static_egress_update",
            target=proxy["name"],
            detail=f"SOCKS5 {proxy['host']}:{proxy['port']} (geo={proxy.get('geo') and proxy['geo'].get('country')})",
        )
        return {"proxy": proxy, "proxies": state.static_egress.admin_list(), "static_egress": state.static_egress.info()}

    @app.delete("/api/static-egress/proxies/{name}")
    async def static_egress_delete(name: str) -> dict[str, Any]:
        try:
            removed = state.static_egress.delete(name)
        except StaticEgressError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except OSError as exc:
            raise HTTPException(status_code=500, detail=f"não foi possível gravar proxies.yaml: {exc}") from exc
        if not removed:
            raise HTTPException(status_code=404, detail=f"proxy estático não encontrado: {name!r}")
        state.static_upstream_names()
        state._audit("static_egress_delete", target=name, detail="proxy SOCKS5 estático removido")
        return {"deleted": True, "name": name, "proxies": state.static_egress.admin_list()}

    @app.get("/api/report")
    async def report(
        window: str = Query(default="24h", description="1h, 6h, 24h ou 7d"),
        format: str = Query(default="json", description="json, md, html ou pdf"),
        lang: str = Query(default="en", description="en (padrão) ou pt"),
    ) -> Any:
        """Relatório de engajamento assinado (HMAC-SHA256) em JSON, Markdown, HTML ou PDF (EN padrão; PT via lang=pt)."""
        fmt = (format or "json").strip().lower()
        rlang = "pt" if (lang or "").strip().lower().startswith("pt") else "en"
        if fmt not in ("json", "md", "html", "pdf"):
            raise HTTPException(status_code=400, detail="format deve ser json, md, html ou pdf")
        try:
            # snapshot do audit: cabeçalho da cadeia, eventos recentes e estatísticas do mesmo instante
            with state.audit.snapshot():
                data = generate_report(state, window)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        stem = f"vexshade-report-{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}"
        if fmt == "md":
            return PlainTextResponse(
                render_markdown(data, rlang),
                media_type="text/markdown; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="{stem}.md"'},
            )
        if fmt == "html":
            return HTMLResponse(render_html(data, rlang))
        if fmt == "pdf":
            return Response(
                content=render_pdf(data, rlang),
                media_type="application/pdf",
                headers={"Content-Disposition": f'attachment; filename="{stem}.pdf"'},
            )
        return data

    @app.get("/api/report/bundle")
    async def report_bundle(
        window: str = Query(default="24h", description="1h, 6h, 24h ou 7d"),
        lang: str = Query(default="en", description="en (padrão) ou pt"),
    ) -> Response:
        """Bundle ZIP: report.json/md/html + audit.jsonl + manifest.json assinado (para evidência/verificação)."""
        rlang = "pt" if (lang or "").strip().lower().startswith("pt") else "en"
        try:
            # relatório e audit.jsonl do bundle são capturados sob o mesmo snapshot (sem escritas no meio)
            with state.audit.snapshot():
                data = generate_report(state, window)
                blob = build_bundle(state, data, rlang)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        filename = f"vexshade-report-{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}.zip"
        return Response(
            content=blob,
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    @app.get("/api/history/events")
    async def history_events(days: int = Query(default=30, ge=1, le=365)) -> dict[str, Any]:
        """Série diária de eventos a partir dos rollups horários no SQLite (histórico de longo prazo)."""
        return state.history_events_payload(days)

    @app.get("/api/stats")
    async def stats(window: str = Query(default="24h", description="1h, 6h, 24h ou 7d")) -> dict[str, Any]:
        try:
            return state.stats.compute(window)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/health/history")
    async def health_history(
        window: str = Query(default="1h", description="15m, 1h, 6h, 24h, 7d ou 30d (SQLite)"),
    ) -> dict[str, Any]:
        try:
            return state.health_history_payload(window)
        except PolicyError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/alerts/test")
    async def alerts_test() -> dict[str, Any]:
        return await state.send_test_alert()

    @app.get("/api/audit")
    async def audit(
        limit: int = Query(default=100, ge=1, le=1000),
        event: str | None = Query(default=None, description="evento ou lista separada por vírgula"),
        session: str | None = Query(default=None, description="filtrar por id de sessão"),
        client: str | None = Query(default=None, description="cliente ou lista separada por vírgula"),
    ) -> dict[str, Any]:
        entries = state.audit.tail(limit=limit, event=event, session=session, client=client)
        if state.geo.enabled:
            enriched: list[dict[str, Any]] = []
            for e in entries:
                ip = e.get("exit_ip")
                if ip:
                    g = state.geo.lookup(ip)
                    if g:
                        e = {**e, "exit_geo": g}
                enriched.append(e)
            entries = enriched
        return {"entries": entries, "count": len(entries)}

    @app.get("/api/audit/verify")
    async def audit_verify() -> dict[str, Any]:
        return state.audit.verify()

    @app.get("/api/audit/export")
    async def audit_export() -> PlainTextResponse:
        return PlainTextResponse(
            state.audit.export_text(),
            media_type="application/x-ndjson",
            headers={"Content-Disposition": 'attachment; filename="egress-audit.jsonl"'},
        )

    # -------------------------------------------------------------- sessions
    @app.get("/api/sessions")
    async def list_sessions() -> dict[str, Any]:
        return {"sessions": [_session_out(s) for s in state.manager.list()]}

    @app.post("/api/sessions", status_code=201)
    async def create_session(body: SessionCreateIn) -> dict[str, Any]:
        try:
            pref = normalize_exit_pref(body.exit_pref)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        upstream = (body.upstream or "").strip().lower() or None
        gateway = body.gateway
        gateway_pool: list[str] | None = None
        upstream_pool: list[str] | None = None
        if body.plane == "proxy":
            if upstream:
                names = state.static_upstream_names()
                if upstream not in names:
                    raise HTTPException(
                        status_code=400,
                        detail=f"egress estático desconhecido: {upstream!r} (disponíveis: {', '.join(names) or 'nenhum'})",
                    )
                proxy = state.static_egress.get(upstream)
                if proxy is not None and (state.static_egress.health_of(proxy.name) or {}).get("ok") is False:
                    raise HTTPException(
                        status_code=400,
                        detail=(
                            f"egress estático {upstream!r} está marcado como indisponível pelo último "
                            "health-check; rode o health-check ou aguarde recuperar"
                        ),
                    )
                if pref and proxy is not None:
                    if not proxy.matches(pref):
                        raise HTTPException(
                            status_code=400,
                            detail=(
                                f"egress estático {upstream!r} "
                                f"({proxy.geo_label() or 'sem metadados geográficos'}) não corresponde à saída "
                                f"escolhida ({pref_label(pref)})"
                            ),
                        )
                    upstream_pool = state.static_egress.healthy_names(pref) or [upstream]
            elif pref and not state.geo.enabled:
                raise HTTPException(
                    status_code=400,
                    detail=(
                        "preferência geográfica no Tor exige GeoIP configurado "
                        "(configs/geoip/GeoLite2-City.mmdb e/ou GeoLite2-ASN.mmdb)"
                    ),
                )
        else:
            if upstream:
                raise HTTPException(status_code=400, detail="upstream SOCKS5 estático só é suportado em sessões proxy")
            if pref:
                eligible = state.gateways_matching(pref)
                if not eligible:
                    avail = ", ".join(
                        f"{g['name']} ({state._geo_brief(g.get('geo'))})" for g in state.gateways_info()
                    ) or "nenhum gateway configurado"
                    raise HTTPException(
                        status_code=400,
                        detail=f"nenhum gateway L3 compatível com {pref_label(pref)}; disponíveis: {avail}",
                    )
                if gateway and gateway not in eligible:
                    raise HTTPException(
                        status_code=400,
                        detail=f"gateway {gateway!r} não corresponde à saída escolhida ({pref_label(pref)})",
                    )
                gateway = gateway or eligible[0]
                gateway_pool = eligible
        active_eng = state.engagements.active()
        engagement_id = active_eng.get("id") if active_eng and active_eng.get("window_status") == "open" else None
        try:
            session = state.manager.create(
                plane=body.plane,
                label=body.label,
                gateway=gateway,
                upstream=upstream,
                exit_pref=pref,
                gateway_pool=gateway_pool,
                upstream_pool=upstream_pool,
                engagement_id=engagement_id,
            )
        except SessionError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        state._audit(
            "session_create",
            session=session.id,
            plane=session.plane,
            gateway=session.gateway,
            upstream=session.upstream,
            exit_pref=pref_summary(pref) if pref else None,
            label=session.label or None,
            engagement=session.engagement_id,
        )
        return _session_out(session)

    @app.post("/api/sessions/{session_id}/rotate")
    async def rotate_session(session_id: str) -> dict[str, Any]:
        try:
            session = state.manager.rotate(session_id)
        except SessionError as exc:
            status = 404 if "não encontrada" in str(exc) else 400
            raise HTTPException(status_code=status, detail=str(exc)) from exc
        state._audit(
            "session_rotate",
            session=session.id,
            plane=session.plane,
            gateway=session.gateway,
            upstream=session.upstream,
            exit_pref=pref_summary(session.exit_pref) if session.exit_pref else None,
            iso_generation=session.generation,
            label=session.label or None,
        )
        return _session_out(session)

    @app.delete("/api/sessions/{session_id}")
    async def close_session(session_id: str) -> dict[str, Any]:
        session = state.manager.get(session_id)
        if session is None or not state.manager.close(session_id):
            raise HTTPException(status_code=404, detail=f"sessão não encontrada: {session_id!r}")
        state._audit("session_close", **state._ctx(session))
        return {"closed": True, "session": session_id}

    @app.post("/api/sessions/{session_id}/check")
    async def check_session(session_id: str) -> dict[str, Any]:
        session = _require(session_id)
        result = await state.check_egress(session)
        if result.get("ip"):
            result["geo"] = state.geo.lookup(result.get("ip"))
        return result

    @app.post("/api/sessions/{session_id}/http")
    async def http_request(session_id: str, body: HttpIn) -> dict[str, Any]:
        session = _require(session_id)
        try:
            return await state.http_request(
                session,
                method=body.method,
                url=body.url,
                headers=body.headers,
                body=body.body,
                timeout=body.timeout,
            )
        except PolicyError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except ConnectDenied as exc:
            raise HTTPException(status_code=exc.http_status, detail=exc.reason) from exc

    @app.post("/api/sessions/{session_id}/exec")
    async def exec_tool(session_id: str, body: ExecIn) -> dict[str, Any]:
        session = _require(session_id)
        try:
            return await state.exec_session(session, argv=body.argv, timeout=body.timeout)
        except PolicyError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except ExecUnavailable as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        except ExecError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    # --------------------------------------- Fase 4A: engajamentos (escopo + janela)
    @app.get("/api/engagements")
    async def engagements_list() -> dict[str, Any]:
        return state.engagements_info()

    @app.post("/api/engagements", status_code=201)
    async def engagement_create(body: EngagementIn) -> dict[str, Any]:
        payload = body.model_dump(exclude_unset=True)
        payload.pop("restore_previous", None)
        try:
            eng = state.engagements.create(payload)
        except EngagementError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except OSError as exc:
            raise HTTPException(status_code=500, detail=f"não foi possível gravar engagements.json: {exc}") from exc
        state._audit(
            "engagement_create",
            engagement=eng["id"],
            name=eng["name"],
            client=eng.get("client") or None,
            domains=len((eng.get("scope") or {}).get("domains") or []),
            cidrs=len((eng.get("scope") or {}).get("cidrs") or []),
            ends_at=eng.get("ends_at"),
        )
        return {"engagement": eng, **state.engagements_info()}

    @app.put("/api/engagements/{engagement_id}")
    async def engagement_update(engagement_id: str, body: EngagementIn) -> dict[str, Any]:
        payload = body.model_dump(exclude_unset=True)
        payload.pop("restore_previous", None)
        try:
            eng = state.engagements.update(engagement_id, payload)
        except EngagementError as exc:
            status = 404 if "não encontrado" in str(exc) else 400
            raise HTTPException(status_code=status, detail=str(exc)) from exc
        active = state.engagements.active()
        if active and active.get("id") == engagement_id:
            # espelha imediatamente o escopo editado no scope.yaml ativo
            state.set_policy(
                scope_to_yaml(
                    eng.get("scope") or {},
                    header_lines=[
                        f"# Engajamento ativo: {eng['id']} — {eng['name']} (escopo sincronizado pelo dashboard)"
                    ],
                )
            )
            state._audit("engagement_scope_sync", engagement=eng["id"], name=eng["name"])
        state._audit("engagement_update", engagement=eng["id"], name=eng["name"])
        return {"engagement": eng, **state.engagements_info()}

    @app.delete("/api/engagements/{engagement_id}")
    async def engagement_delete(engagement_id: str) -> dict[str, Any]:
        try:
            state.engagements.delete(engagement_id)
        except EngagementError as exc:
            status = 404 if "não encontrado" in str(exc) else 400
            raise HTTPException(status_code=status, detail=str(exc)) from exc
        state._audit("engagement_delete", engagement=engagement_id)
        return {"deleted": True, "engagement": engagement_id, **state.engagements_info()}

    @app.post("/api/engagements/{engagement_id}/activate")
    async def engagement_activate(engagement_id: str) -> dict[str, Any]:
        try:
            eng = state.activate_engagement(engagement_id)
        except EngagementError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"active": eng, **state.engagements_info()}

    @app.post("/api/engagements/restore")
    async def engagement_restore() -> dict[str, Any]:
        try:
            out = state.restore_scope_backup()
        except EngagementError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return out

    @app.post("/api/engagements/deactivate")
    async def engagement_deactivate(body: EngagementIn | None = None) -> dict[str, Any]:
        restore = True if body is None or body.restore_previous is None else bool(body.restore_previous)
        try:
            out = state.deactivate_engagement(restore_previous=restore)
        except EngagementError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return out

    # --------------------------------------- Fase 4A: governança MCP (agentes/aprovações)
    @app.get("/api/mcp/agents")
    async def mcp_agents_list() -> dict[str, Any]:
        return {
            "agents": state.mcp_agents.list_public(),
            "tools": MCP_TOOLS,
            "file": state.settings.mcp_agents_file,
            "error": state.mcp_agents.last_error,
            "legacy_token_enabled": True,
        }

    @app.post("/api/mcp/agents", status_code=201)
    async def mcp_agent_create(body: McpAgentIn) -> dict[str, Any]:
        payload = body.model_dump(exclude_unset=True)
        try:
            out = state.mcp_agents.create(payload)
        except McpAgentError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except OSError as exc:
            raise HTTPException(status_code=500, detail=f"não foi possível gravar mcp_agents.json: {exc}") from exc
        state._audit(
            "mcp_agent_create",
            agent=out["id"],
            name=out["name"],
            allowed_tools=out.get("allowed_tools"),
            approval_tools=out.get("approval_tools"),
            detail="token exibido uma única vez",
        )
        return {"agent": out, "token": out["token"], "agents": state.mcp_agents.list_public()}

    @app.put("/api/mcp/agents/{agent_id}")
    async def mcp_agent_update(agent_id: str, body: McpAgentIn) -> dict[str, Any]:
        payload = body.model_dump(exclude_unset=True)
        try:
            out = state.mcp_agents.update(agent_id, payload)
        except McpAgentError as exc:
            status = 404 if "não encontrado" in str(exc) else 400
            raise HTTPException(status_code=status, detail=str(exc)) from exc
        state._audit("mcp_agent_update", agent=out["id"], name=out["name"])
        return {"agent": out, "agents": state.mcp_agents.list_public()}

    @app.post("/api/mcp/agents/{agent_id}/rotate")
    async def mcp_agent_rotate(agent_id: str) -> dict[str, Any]:
        try:
            out = state.mcp_agents.rotate_token(agent_id)
        except McpAgentError as exc:
            status = 404 if "não encontrado" in str(exc) else 400
            raise HTTPException(status_code=status, detail=str(exc)) from exc
        state._audit("mcp_agent_rotate", agent=out["id"], name=out["name"], detail="token rotacionado")
        return {"agent": out, "token": out["token"], "agents": state.mcp_agents.list_public()}

    @app.delete("/api/mcp/agents/{agent_id}")
    async def mcp_agent_delete(agent_id: str) -> dict[str, Any]:
        try:
            state.mcp_agents.delete(agent_id)
        except McpAgentError as exc:
            status = 404 if "não encontrado" in str(exc) else 400
            raise HTTPException(status_code=status, detail=str(exc)) from exc
        state._audit("mcp_agent_delete", agent=agent_id)
        return {"deleted": True, "agent": agent_id, "agents": state.mcp_agents.list_public()}

    @app.get("/api/approvals")
    async def approvals_list(status: str | None = None) -> dict[str, Any]:
        return {"approvals": state.approvals.list(status=status or None), "pending": state.approvals.pending_count()}

    @app.post("/api/approvals", status_code=201)
    async def approval_create(body: ApprovalCreateIn) -> dict[str, Any]:
        """Criado pelo servidor MCP quando uma tool marcada como sensível exige aprovação humana."""
        item = state.approvals.create(
            agent=body.agent,
            tool=body.tool,
            session_id=body.session_id,
            summary=body.summary,
            ttl=body.ttl,
        )
        state._audit(
            "approval_request",
            approval=item["id"],
            agent=item["agent"],
            tool=item["tool"],
            session=item["session_id"],
            expires_at=item["expires_at"],
        )
        return item

    @app.get("/api/approvals/{approval_id}")
    async def approval_get(approval_id: str) -> dict[str, Any]:
        item = state.approvals.get(approval_id)
        if item is None:
            raise HTTPException(status_code=404, detail="aprovação não encontrada")
        return item

    @app.post("/api/approvals/{approval_id}/decide")
    async def approval_decide(approval_id: str, body: ApprovalDecideIn, request: Request) -> dict[str, Any]:
        decided_by = (request.headers.get("x-egress-actor") or "admin").strip() or "admin"
        try:
            item = state.approvals.decide(approval_id, approve=body.approve, decided_by=decided_by, note=body.note)
        except ApprovalError as exc:
            status = 404 if "não encontrada" in str(exc) else 409
            raise HTTPException(status_code=status, detail=str(exc)) from exc
        state._audit(
            "approval_decide",
            approval=item["id"],
            agent=item["agent"],
            tool=item["tool"],
            session=item["session_id"],
            decision=item["status"],
            decided_by=decided_by,
            note=item.get("note") or None,
        )
        return item

    # --------------------------------------- Fase 4A: checkpoints externos da auditoria
    @app.get("/api/audit/checkpoints")
    async def audit_checkpoints_list(limit: int = Query(default=50, ge=1, le=200)) -> dict[str, Any]:
        return {
            "enabled": bool(state.settings.audit_checkpoint_file),
            "url_configured": bool(state.settings.audit_checkpoint_url),
            "interval_seconds": state.settings.audit_checkpoint_interval_seconds,
            "checkpoints": state.checkpoints.list(limit),
            "info": state.checkpoints.info(),
            "chain": state.checkpoints.verify_chain(),
        }

    @app.post("/api/audit/checkpoints", status_code=201)
    async def audit_checkpoint_create() -> dict[str, Any]:
        entry = await state.create_audit_checkpoint(deliver=True)
        state._audit(
            "audit_checkpoint_create",
            checkpoint=(entry.get("payload") or {}).get("id"),
            last_seq=(entry.get("payload") or {}).get("last_seq"),
            delivered=bool((entry.get("delivery") or {}).get("ok")),
        )
        return {"checkpoint": entry, "info": state.checkpoints.info()}

    @app.get("/api/audit/checkpoints/verify")
    async def audit_checkpoints_verify() -> dict[str, Any]:
        chain = state.checkpoints.verify_chain()
        audit = state.audit.verify()
        last = (state.checkpoints.list(limit=1) or [None])[0]
        last_payload = (last or {}).get("payload") or {}
        matches = None
        if last_payload:
            matches = (
                int(last_payload.get("last_seq") or 0) <= int(audit.get("last_seq") or 0)
                and isinstance(audit.get("last_hash"), str)
            )
        return {
            "ok": bool(chain.get("ok")) and bool(audit.get("ok")),
            "checkpoints": chain,
            "audit": {
                "ok": audit.get("ok"),
                "entries": audit.get("entries"),
                "last_seq": audit.get("last_seq"),
                "last_hash": audit.get("last_hash"),
            },
            "checkpoint_matches_audit_prefix": matches,
            "last_checkpoint": last_payload or None,
        }

    # ---------------------------------------------------------------- policy
    @app.get("/api/policy/check")
    async def policy_check(
        host: str = Query(..., min_length=1, max_length=512, description="domínio, IP, URL, host:porta ou CIDR"),
    ) -> dict[str, Any]:
        """Simula a política ativa para um alvo (usado pelo testador de escopo do dashboard)."""
        policy = state.get_policy()
        ok, reason = policy.check(host)
        return {"host": host.strip(), "allowed": ok, "reason": reason}

    @app.get("/api/policy")
    async def get_policy() -> dict[str, Any]:
        policy = state.get_policy()
        return {
            "yaml": state.policy_yaml(),
            "parsed": policy.to_dict(),
            "error": state.policy_error,
        }

    @app.put("/api/policy")
    async def put_policy(body: PolicyIn) -> dict[str, Any]:
        try:
            policy = state.set_policy(body.yaml)
        except ScopeError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            "yaml": state.policy_yaml(),
            "parsed": policy.to_dict(),
            "error": None,
        }

    return app
