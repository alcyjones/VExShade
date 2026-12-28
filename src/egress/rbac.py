"""RBAC da página web do egress (Fase 3): papéis admin, operator e viewer.

- admin    : WEB_TOKEN — tudo, inclusive editar escopo e testar alertas;
- operator : WEB_OPERATOR_TOKEN — gerencia sessões/playgrounds e exporta auditoria/bundle,
             sem editar escopo nem testar alertas;
- viewer   : WEB_VIEWER_TOKEN — somente leitura (GET), sem exportar auditoria/bundle.

A autorização é aplicada no proxy da web (que valida o token e envia X-Egress-Actor ao broker).
Os tokens são comparados em tempo constante; módulo sem dependências de FastAPI para testes.
"""

from __future__ import annotations

import hmac

# rotas GET que só admin/operator podem usar (dados sensíveis/exportação)
OPERATOR_ONLY_GET = ("audit/export", "report/bundle")


def build_roles(web_token: str, operator_token: str, viewer_token: str) -> list[tuple[str, str]]:
    roles: list[tuple[str, str]] = []
    if web_token:
        roles.append((web_token, "admin"))
    if operator_token:
        roles.append((operator_token, "operator"))
    if viewer_token:
        roles.append((viewer_token, "viewer"))
    return roles


def resolve_role(token: str | None, roles: list[tuple[str, str]]) -> str | None:
    if not token:
        return None
    for configured, role in roles:
        if configured and hmac.compare_digest(token.encode(), configured.encode()):
            return role
    return None


def role_allows(role: str, method: str, rest: str) -> bool:
    """Política de autorização por papel para a API proxyada (/api/<rest>)."""
    method = (method or "GET").upper()
    r = (rest or "").lstrip("/")
    if role == "admin":
        return True
    if role == "operator":
        if method == "GET":
            return True
        if r == "policy" or r.startswith("policy/"):
            return False  # editar escopo é só admin
        if r.startswith("alerts"):
            return False  # testar alerta é só admin
        if r.startswith("vpn") or r.startswith("static-egress"):
            return False  # gerenciar VPN/proxies (chaves/credenciais) é só admin
        if r.startswith("engagements"):
            return False  # engajamentos alteram o escopo ativo (política) — só admin
        if r.startswith("mcp/agents"):
            return False  # governança MCP (tokens/allowlist) é só admin
        return True
    if role == "viewer":
        if method != "GET":
            return False
        if r.startswith(OPERATOR_ONLY_GET):
            return False
        return True
    return False


def role_capabilities(role: str) -> dict[str, bool]:
    return {
        "read": True,
        "write": role in ("admin", "operator"),
        "manage_policy": role == "admin",
        "manage_alerts": role == "admin",
        "manage_connections": role == "admin",
        "export": role in ("admin", "operator"),
    }
