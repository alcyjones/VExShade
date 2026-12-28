"""Servidor MCP (FastMCP) do egress — camada fina sobre a API admin do broker."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import time
from pathlib import Path
from typing import Any

import httpx
from fastmcp import FastMCP
from fastmcp.server.auth import AccessToken, TokenVerifier

from .admin_pool import BrokerPool, parse_admin_endpoints

INSTRUCTIONS = (
    "VExShade (egress) — multi-exit IP egress and OPSEC for AUTHORIZED pentests. Create sessions "
    "(plane='proxy' for TCP via Tor; plane='l3' for all protocols via VPN-over-Tor). Every connection goes "
    "through scope policy (public allowlist, default deny), rate limit and hash-chained audit "
    "(seq/prev_hash/hash) with the observed exit IP (exit_ip/exit_is_tor) on traffic events. Targets outside "
    "scope are denied. Use run_tool only on l3 sessions and http_request only on proxy sessions. "
    "verify_audit checks the audit chain integrity.\n\n"
    "PT: VExShade (egress) — saída multi-IP e OPSEC para pentests AUTORIZADOS. Crie sessões (plane='proxy' "
    "para TCP via Tor; plane='l3' para todos os protocolos via VPN-sobre-Tor). Toda conexão passa por política "
    "de escopo (allowlist pública, default deny), rate limit e auditoria encadeada por hash "
    "(seq/prev_hash/hash) com o exit IP observado (exit_ip/exit_is_tor) nos eventos de tráfego. Alvos fora do "
    "escopo são negados. Use run_tool apenas em sessões l3 e http_request apenas em sessões proxy. "
    "verify_audit confere a cadeia."
)


def _agents_file() -> Path:
    explicit = os.environ.get("MCP_AGENTS_FILE", "").strip()
    if explicit:
        return Path(explicit)
    return Path(os.environ.get("EGRESS_RUN_DIR", "/run/egress")) / "mcp_agents.json"


class AgentTokenVerifier(TokenVerifier):
    """Autentica o MCP_AUTH_TOKEN legado (acesso total) e tokens de agentes (mcp_agents.json).

    Os agentes são criados/rotacionados no dashboard/API admin; o arquivo guarda apenas SHA-256
    do token. Cada agente carrega ``allowed_tools`` e ``approval_tools`` nos claims do AccessToken.
    """

    def __init__(self, legacy_token: str, agents_file: Path) -> None:
        super().__init__(base_url=None, required_scopes=None)
        self.legacy_token = (legacy_token or "").strip()
        self.agents_file = Path(agents_file)
        self._sig: tuple[int, int] | None = None
        self._by_hash: dict[str, dict[str, Any]] = {}

    def _refresh(self) -> None:
        try:
            st = self.agents_file.stat()
            sig: tuple[int, int] | None = (st.st_mtime_ns, st.st_size)
        except OSError:
            sig = None
        if sig == self._sig:
            return
        self._sig = sig
        if sig is None:
            self._by_hash = {}
            return
        try:
            data = json.loads(self.agents_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self._by_hash = {}
            return
        mapping: dict[str, dict[str, Any]] = {}
        if isinstance(data, dict) and isinstance(data.get("agents"), list):
            for agent in data["agents"]:
                if isinstance(agent, dict) and isinstance(agent.get("token_hash"), str):
                    mapping[agent["token_hash"]] = agent
        self._by_hash = mapping

    async def verify_token(self, token: str) -> AccessToken | None:
        token = (token or "").strip()
        if not token:
            return None
        if self.legacy_token and hmac.compare_digest(token.encode(), self.legacy_token.encode()):
            return AccessToken(
                token=token,
                client_id="egress-mcp-client",
                scopes=["egress"],
                claims={"legacy": True, "allowed_tools": ["*"], "approval_tools": []},
            )
        self._refresh()
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        agent = self._by_hash.get(digest)
        if not agent:
            return None
        return AccessToken(
            token=token,
            client_id=str(agent.get("name") or agent.get("id") or "agent"),
            scopes=["egress"],
            claims={
                "legacy": False,
                "agent_id": agent.get("id"),
                "agent_name": agent.get("name"),
                "allowed_tools": list(agent.get("allowed_tools") or []),
                "approval_tools": list(agent.get("approval_tools") or []),
            },
        )


def _build_server() -> FastMCP:
    """Cria o servidor MCP.

    No transporte HTTP (ou quando ``MCP_AUTH_TOKEN`` está definido) exige
    ``Authorization: Bearer <token>``: aceita o ``MCP_AUTH_TOKEN`` legado (acesso total) e os
    tokens por agente (``mcp_agents.json``, com allowlist/aprovação). Sem auth (stdio local), o
    comportamento é o mesmo de antes.
    """
    auth_token = os.environ.get("MCP_AUTH_TOKEN", "").strip()
    transport = os.environ.get("MCP_TRANSPORT", "stdio").strip().lower()
    is_http = transport in ("http", "streamable-http", "sse")
    if not auth_token and not is_http:
        return FastMCP("egress", instructions=INSTRUCTIONS)
    auth = AgentTokenVerifier(auth_token, _agents_file())
    return FastMCP("egress", instructions=INSTRUCTIONS, auth=auth)


mcp = _build_server()


def _token_claims() -> dict[str, Any]:
    """Claims do AccessToken autenticado (ou agente legado/local quando não há auth)."""
    try:
        from fastmcp.server.dependencies import get_access_token

        tok = get_access_token()
    except Exception:
        tok = None
    if tok is None:
        return {"legacy": True, "allowed_tools": ["*"], "approval_tools": []}
    claims = getattr(tok, "claims", None)
    if not isinstance(claims, dict) or not claims:
        return {"legacy": True, "allowed_tools": ["*"], "approval_tools": []}
    return claims


async def _governance(tool: str, *, session_id: str | None = None, summary: dict[str, Any] | None = None) -> None:
    """Aplica allowlist do agente e, se a tool exigir aprovação humana, aguarda decisão no broker."""
    claims = _token_claims()
    if claims.get("legacy", True):
        return
    allowed = list(claims.get("allowed_tools") or [])
    if "*" not in allowed and tool not in allowed:
        raise RuntimeError(
            f"tool '{tool}' is not allowed for agent '{claims.get('agent_name') or claims.get('agent_id')}' "
            f"(allowlist: {', '.join(allowed) or 'none'}) / ferramenta não permitida para o agente "
            f"(allowlist: {', '.join(allowed) or 'nenhuma'})"
        )
    approval_tools = list(claims.get("approval_tools") or [])
    if tool not in approval_tools:
        return
    created = await _call(
        "POST",
        "/api/approvals",
        json_body={
            "agent": claims.get("agent_name") or claims.get("agent_id") or "mcp",
            "tool": tool,
            "session_id": session_id,
            "summary": summary or {},
        },
        timeout=30.0,
    )
    approval_id = created.get("id")
    try:
        wait_s = float(os.environ.get("MCP_APPROVAL_WAIT_SECONDS", "120") or "120")
    except ValueError:
        wait_s = 120.0
    deadline = time.monotonic() + max(5.0, wait_s)
    while time.monotonic() < deadline:
        await asyncio.sleep(1.5)
        item = await _call("GET", f"/api/approvals/{approval_id}", timeout=15.0)
        status = item.get("status")
        if status == "approved":
            return
        if status in ("denied", "expired"):
            raise RuntimeError(
                f"action '{tool}' {status} in the approval queue (id {approval_id}, decided by {item.get('decided_by')})"
                f" / ação {status} na fila de aprovação (id {approval_id}, decidido por {item.get('decided_by')})"
            )
    raise RuntimeError(
        f"timed out waiting for human approval for '{tool}' (id {approval_id}); "
        "approve it in the dashboard (Integrations tab) or via API / tempo esgotado aguardando aprovação "
        "humana; aprove no dashboard (aba Integrações) ou via API"
    )


MCP_CLIENT = (
    "mcp-http"
    if os.environ.get("MCP_TRANSPORT", "stdio").strip().lower() in ("http", "streamable-http", "sse")
    else "mcp-stdio"
)


def _socket_path() -> str:
    return os.environ.get("ADMIN_SOCKET", "").strip() or str(
        Path(os.environ.get("EGRESS_RUN_DIR", "/run/egress")) / "admin.sock"
    )


_pool: BrokerPool | None = None


def _get_pool() -> BrokerPool:
    """Pool de réplicas admin (ADMIN_SOCKETS ou ADMIN_SOCKET único), com health-check/failover."""
    global _pool
    endpoints = parse_admin_endpoints()
    if _pool is None or _pool.endpoints != endpoints:
        try:
            interval = float(os.environ.get("ADMIN_POOL_PROBE_SECONDS", "5") or "5")
        except ValueError:
            interval = 5.0
        _pool = BrokerPool(endpoints, probe_interval=interval)
        _pool.start()
    return _pool


def _pool_snapshot() -> dict[str, Any]:
    if _pool is not None:
        return _pool.snapshot()
    return {"count": len(parse_admin_endpoints()), "replicas": [], "note": "pool ainda não inicializado"}


async def _call(
    method: str,
    path: str,
    *,
    json_body: Any = None,
    params: dict[str, Any] | None = None,
    timeout: float = 200.0,
) -> Any:
    pool = _get_pool()
    try:
        # atribuição de cliente na auditoria (mcp-stdio x mcp-http x web x socks5...)
        resp = await pool.request(
            method,
            path,
            json_body=json_body,
            params=params,
            headers={"X-Egress-Client": MCP_CLIENT, "X-Egress-Actor": "mcp"},
            timeout=timeout,
        )
    except httpx.HTTPError as exc:
        raise RuntimeError(
            f"broker indisponível em {','.join(pool.endpoints)}: {exc.__class__.__name__}: {exc}"
        ) from exc
    try:
        data = resp.json()
    except ValueError:
        data = {"detail": resp.text}
    if resp.status_code >= 400:
        detail = data.get("detail") if isinstance(data, dict) else data
        raise RuntimeError(f"egress admin erro {resp.status_code}: {detail}")
    return data


@mcp.tool
async def session_create(
    plane: str = "proxy",
    label: str = "",
    gateway: str | None = None,
    upstream: str | None = None,
    exit_pref: dict[str, Any] | None = None,
) -> dict:
    """Create an egress session and return {id, plane, gateway, upstream, exit_pref, ...}.

    plane='proxy': exits through Tor exit nodes (TCP only) or, if upstream is given, through a configured
      static proxy (SOCKS5/HTTP; STATIC_EGRESS_FILE). Use id as SOCKS5/HTTP username
      (password = BROKER_TOKEN) on 127.0.0.1:1080/8080, or http_request over MCP.
    plane='l3': exits through a VPN gateway (TCP/UDP/ICMP/raw). gateway optional: gw-1, gw-2.
      Use run_tool over MCP or `docker compose exec toolbox-N ...`.

    exit_pref (optional): exit location preference:
      None / {"mode":"all"} -> any exit;
      {"mode":"countries","countries":["DE","FR"]} -> one or more countries (ISO 3166-1 alpha-2);
      {"mode":"region","region":"EU"} -> continent (AF/AN/AS/EU/NA/OC/SA or name);
      {"mode":"city","city":"Berlin","country":"DE"} -> city (country optional).
    On Tor the preference is verified via GeoIP and the circuit rotates until it matches (up to
    EXIT_PREF_MAX_ATTEMPTS; city is best-effort); on L3/static the gateway/proxy metadata must match
    (otherwise creation returns an error listing available options).

    PT: Cria uma sessão de egress e retorna {id, plane, gateway, upstream, exit_pref, ...}.
    plane='proxy' sai por exit nodes Tor (somente TCP) ou por proxy estático SOCKS5/HTTP configurado
    (STATIC_EGRESS_FILE); use o id como usuário e BROKER_TOKEN como senha. plane='l3' sai por gateway
    VPN (todos os protocolos; use run_tool). exit_pref escolhe localização (all/countries/region/city);
    no Tor é verificado via GeoIP com rotação até casar; no L3/estático os metadados precisam ser compatíveis.
    """
    await _governance("session_create", summary={"plane": plane, "label": label, "gateway": gateway, "upstream": upstream, "exit_pref": exit_pref})
    return await _call(
        "POST",
        "/api/sessions",
        json_body={
            "plane": plane,
            "label": label,
            "gateway": gateway,
            "upstream": upstream,
            "exit_pref": exit_pref,
        },
        timeout=30.0,
    )


@mcp.tool
async def session_list() -> dict:
    """List active sessions (id, plane, gateway, isolation generation, last exit).

    PT: Lista sessões ativas (id, plano, gateway, geração de isolamento, último exit).
    """
    await _governance("session_list")
    return await _call("GET", "/api/sessions", timeout=30.0)


@mcp.tool
async def session_rotate(session_id: str) -> dict:
    """Rotate the session exit.

    proxy: new Tor circuit/exit (new SOCKS isolation generation) or next compatible static proxy.
    l3: switches to the next compatible gateway in the pool (requires two configured gateways).

    PT: Rotaciona a saída da sessão. proxy: novo circuito/exit Tor (nova geração de isolamento SOCKS)
    ou próximo proxy estático compatível. l3: alterna para o próximo gateway compatível do pool
    (exige pelo menos dois gateways configurados).
    """
    await _governance("session_rotate", session_id=session_id, summary={"session_id": session_id})
    return await _call("POST", f"/api/sessions/{session_id}/rotate", timeout=30.0)


@mcp.tool
async def session_close(session_id: str) -> dict:
    """Close a session.

    PT: Encerra uma sessão.
    """
    await _governance("session_close", session_id=session_id, summary={"session_id": session_id})
    return await _call("DELETE", f"/api/sessions/{session_id}", timeout=30.0)


@mcp.tool
async def check_egress(session_id: str) -> dict:
    """Check the session's real exit IP via the check endpoint (returns ip, is_tor, ok).

    PT: Verifica o IP de saída real da sessão via endpoint de checagem (retorna ip, is_tor, ok).
    """
    await _governance("check_egress", session_id=session_id, summary={"session_id": session_id})
    return await _call("POST", f"/api/sessions/{session_id}/check", timeout=70.0)


@mcp.tool
async def http_request(
    session_id: str,
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: str | None = None,
    timeout: float = 30.0,
) -> dict:
    """Make an HTTP(S) request through a proxy session (Tor/TCP or static proxy).

    Checks scope, rate limit and audits. Returns status, headers, body (up to 256 KiB) and elapsed_ms.
    For l3 sessions (UDP/ICMP/raw/nmap), use run_tool.

    PT: Faz uma requisição HTTP(S) através de uma sessão proxy (Tor/TCP ou proxy estático).
    Checa escopo, rate limit e audita; retorna status, headers, body (até 256 KiB) e elapsed_ms.
    Para sessões l3 (UDP/ICMP/raw/nmap), use run_tool.
    """
    await _governance(
        "http_request",
        session_id=session_id,
        summary={"session_id": session_id, "method": method, "url": str(url)[:300], "body_bytes": len(body or "")},
    )
    return await _call(
        "POST",
        f"/api/sessions/{session_id}/http",
        json_body={"method": method, "url": url, "headers": headers, "body": body, "timeout": timeout},
        timeout=max(30.0, float(timeout) + 20.0),
    )


@mcp.tool
async def run_tool(session_id: str, argv: list[str], timeout: float = 120.0) -> dict:
    """Run a tool inside the session's L3 gateway netns (all protocols).

    argv is executed without a shell inside the session toolbox (allowlisted binaries: nmap, curl, ping,
    dig, nc, openssl, whois, traceroute, jq, ...). Every target detected in argv must be in scope;
    otherwise execution is denied. E.g. ["nmap","-sS","-Pn","-p","443","example.com"].
    Returns exit_code, stdout, stderr, timed_out, duration_ms.

    PT: Executa uma ferramenta no netns do gateway L3 da sessão (todos os protocolos). argv roda sem shell
    no toolbox (binários allowlist: nmap, curl, ping, dig, nc, openssl, whois, traceroute, jq, ...).
    Todos os alvos detectados em argv precisam estar no escopo; senão a execução é negada.
    Retorna exit_code, stdout, stderr, timed_out, duration_ms.
    """
    await _governance("run_tool", session_id=session_id, summary={"session_id": session_id, "argv": list(argv)[:30], "timeout": timeout})
    return await _call(
        "POST",
        f"/api/sessions/{session_id}/exec",
        json_body={"argv": argv, "timeout": timeout},
        timeout=max(30.0, float(timeout) + 30.0),
    )


@mcp.tool
async def get_policy() -> dict:
    """Show the current scope (public domains/CIDRs allowlist, rate limit). Read-only.

    PT: Mostra o escopo atual (allowlist de domínios/CIDRs públicos, rate limit). Somente leitura.
    """
    await _governance("get_policy")
    return await _call("GET", "/api/policy", timeout=30.0)


@mcp.tool
async def get_audit(limit: int = 30, event: str | None = None, session: str | None = None) -> dict:
    """Return recent audit log entries (newest first).

    Each entry carries the hash chain (seq, prev_hash, hash) and, on traffic events, the observed
    exit IP (exit_ip, exit_is_tor, exit_checked_at). Optional filters: event
    (e.g. "connect_allow" or "http_request,http_error") and session (session id).

    PT: Retorna entradas recentes do log de auditoria (mais novas primeiro). Cada entrada tem a cadeia
    (seq, prev_hash, hash) e, nos eventos de tráfego, o exit IP observado. Filtros opcionais: event e session.
    """
    await _governance("get_audit", summary={"limit": limit, "event": event, "session": session})
    limit = max(1, min(int(limit), 500))
    params: dict[str, Any] = {"limit": limit}
    if event:
        params["event"] = event
    if session:
        params["session"] = session
    return await _call("GET", "/api/audit", params=params, timeout=30.0)


@mcp.tool
async def verify_audit() -> dict:
    """Verify the audit hash chain integrity (detects modified/removed lines).

    Returns ok, entries, hashed, legacy, last_seq, last_hash, last_ts and error (if broken).

    PT: Verifica a integridade da cadeia de hashes da auditoria (detecta alteração/remoção de linhas).
    Retorna ok, entries, hashed, legacy, last_seq, last_hash, last_ts e error (se quebrada).
    """
    await _governance("verify_audit")
    return await _call("GET", "/api/audit/verify", timeout=60.0)


@mcp.tool
async def get_report(window: str = "24h") -> dict:
    """Generate the signed engagement report (HMAC-SHA256 + Ed25519) for the window (1h, 6h, 24h or 7d).

    Includes scope, statistics, exits used, auto-rotation/burnlist, active sessions, recent block
    events, audit chain head and signature (payload_sha256/signature). PDF/HTML/bundle versions are
    available on the web page (Report tab) or GET /api/report* (add lang=pt for Portuguese; default EN).

    PT: Gera o relatório de engajamento assinado (HMAC-SHA256 + Ed25519) da janela (1h, 6h, 24h ou 7d).
    Inclui escopo, estatísticas, exits usados, auto-rotação/burnlist, sessões ativas, eventos de bloqueio
    recentes, cabeçalho da cadeia de auditoria e assinatura. PDF/HTML/bundle na aba Relatório ou
    GET /api/report* (lang=pt para português; padrão em inglês).
    """
    await _governance("get_report", summary={"window": window})
    return await _call("GET", "/api/report", params={"window": window}, timeout=60.0)


@mcp.tool
async def get_history(days: int = 30) -> dict:
    """Daily (UTC) event series from hourly rollups in SQLite history (1..365 days).

    PT: Série diária (UTC) de eventos a partir dos rollups horários no histórico SQLite (1..365 dias).
    """
    await _governance("get_history", summary={"days": days})
    days = max(1, min(int(days), 365))
    return await _call("GET", "/api/history/events", params={"days": days}, timeout=30.0)


@mcp.tool
async def get_status() -> dict:
    """Health of the broker, Tor, L3 gateways, replica pool and configuration summary.

    PT: Saúde do broker, Tor, gateways L3, pool de réplicas e resumo da configuração.
    """
    await _governance("get_status")
    health = await _call("GET", "/api/health", timeout=30.0)
    config = await _call("GET", "/api/config", timeout=30.0)
    return {"health": health, "config": config, "pool": _pool_snapshot()}


@mcp.tool
async def get_stats(window: str = "24h") -> dict:
    """Aggregated window statistics (1h, 6h, 24h or 7d): connections, HTTP, blocks, by client/actor. Read-only.

    PT: Estatísticas agregadas da janela (1h, 6h, 24h ou 7d): conexões, HTTP, bloqueios, por cliente/ator. Somente leitura.
    """
    await _governance("get_stats", summary={"window": window})
    return await _call("GET", "/api/stats", params={"window": window}, timeout=30.0)


@mcp.tool
async def get_integrations_status() -> dict:
    """Integration diagnostics: broker/planes health, MCP HTTP probes, 24h clients and governance.

    PT: Diagnóstico das integrações: saúde do broker/planos, probes MCP HTTP, clientes 24h e governança.
    """
    await _governance("get_integrations_status")
    return await _call("GET", "/api/integrations/status", timeout=60.0)


@mcp.tool
async def get_audit_checkpoints(limit: int = 20) -> dict:
    """Signed external checkpoints (HMAC + Ed25519) of the audit chain head.

    PT: Checkpoints externos assinados (HMAC + Ed25519) do cabeçalho da cadeia de auditoria.
    """
    await _governance("get_audit_checkpoints", summary={"limit": limit})
    limit = max(1, min(int(limit), 100))
    return await _call("GET", "/api/audit/checkpoints", params={"limit": limit}, timeout=30.0)


@mcp.tool
async def list_egress_options() -> dict:
    """Catalog of countries/continents and exit preferences accepted in exit_pref (offline).

    PT: Catálogo de países/continentes e preferências de saída aceitas em exit_pref (sem rede).
    """
    await _governance("list_egress_options")
    return await _call("GET", "/api/geo/options", timeout=30.0)


@mcp.resource("egress://scope")
async def resource_scope() -> str:
    """Current authorized scope (allowlist and rate limit) as JSON.

    PT: Escopo autorizado atual (allowlist e rate limit) em JSON.
    """
    data = await _call("GET", "/api/policy", timeout=30.0)
    return json.dumps({"parsed": data.get("parsed"), "error": data.get("error")}, ensure_ascii=False)


@mcp.resource("egress://status")
async def resource_status() -> str:
    """Health of the broker, Tor and L3 gateways as JSON.

    PT: Saúde do broker, Tor e gateways L3 em JSON.
    """
    data = await _call("GET", "/api/health", timeout=30.0)
    return json.dumps(data, ensure_ascii=False)


@mcp.prompt
def playbook_sessao_autorizada(plano: str = "proxy", alvo: str = "example.com") -> str:
    """Playbook to create an authorized session, validate scope and record evidence.

    PT: Playbook para abrir uma sessão autorizada, validar o escopo e registrar evidências.
    """
    return (
        f"Você vai testar {alvo} usando o VExShade (plano={plano}).\n"
        "1. Chame get_policy e confirme que o alvo está na allowlist e que o engajamento está ativo.\n"
        "2. Crie a sessão com session_create (use exit_pref se precisar de país/continente/cidade).\n"
        "3. Valide o exit IP com check_egress.\n"
        "4. Faça requisições com http_request (proxy) ou comandos com run_tool (l3).\n"
        "5. Ao final, gere o relatório com get_report, verifique a auditoria com verify_audit e feche a sessão com session_close.\n"
        "Alvos fora do escopo serão negados (default deny); não tente contornar a política."
    )


def main() -> None:
    transport = os.environ.get("MCP_TRANSPORT", "stdio").strip().lower()
    if transport in ("", "stdio"):
        mcp.run()
        return
    host = os.environ.get("MCP_HOST", "0.0.0.0")
    port = int(os.environ.get("MCP_PORT", "8765"))
    try:
        mcp.run(transport=transport, host=host, port=port)
    except (ValueError, TypeError):
        # compatibilidade com versões antigas do FastMCP
        mcp.run(transport="streamable-http", host=host, port=port)


if __name__ == "__main__":
    main()
