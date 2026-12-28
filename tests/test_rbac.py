from __future__ import annotations

from egress.rbac import build_roles, resolve_role, role_allows, role_capabilities


def test_roles_resolution():
    roles = build_roles("adm", "op", "view")
    assert roles == [("adm", "admin"), ("op", "operator"), ("view", "viewer")]
    assert resolve_role("adm", roles) == "admin"
    assert resolve_role("op", roles) == "operator"
    assert resolve_role("view", roles) == "viewer"
    assert resolve_role("nope", roles) is None
    assert resolve_role("", roles) is None and resolve_role(None, roles) is None
    # apenas admin quando os opcionais estão vazios
    assert build_roles("adm", "", "") == [("adm", "admin")]
    assert resolve_role("op", build_roles("adm", "", "")) is None


def test_role_permissions():
    # admin pode tudo
    for method in ("GET", "POST", "PUT", "DELETE"):
        for rest in ("sessions", "policy", "alerts/test", "report/bundle", "audit/export"):
            assert role_allows("admin", method, rest) is True
    # operator: lê tudo, escreve sessões/playground, NÃO edita escopo nem alertas
    assert role_allows("operator", "GET", "policy") is True
    assert role_allows("operator", "GET", "report/bundle") is True
    assert role_allows("operator", "GET", "audit/export") is True
    assert role_allows("operator", "POST", "sessions") is True
    assert role_allows("operator", "POST", "sessions/abc/http") is True
    assert role_allows("operator", "POST", "sessions/abc/exec") is True
    assert role_allows("operator", "DELETE", "sessions/abc") is True
    assert role_allows("operator", "PUT", "policy") is False
    assert role_allows("operator", "POST", "policy/check") is False
    assert role_allows("operator", "POST", "alerts/test") is False
    assert role_allows("operator", "DELETE", "alerts") is False
    assert role_allows("operator", "GET", "vpn/profiles") is True
    assert role_allows("operator", "GET", "static-egress") is True
    assert role_allows("operator", "POST", "vpn/profiles") is False
    assert role_allows("operator", "PUT", "vpn/gateways/gw-1/profile") is False
    assert role_allows("operator", "PUT", "static-egress/proxies/x") is False
    assert role_allows("operator", "DELETE", "static-egress/proxies/x") is False
    # viewer: só GET, sem exportações
    assert role_allows("viewer", "GET", "health") is True
    assert role_allows("viewer", "GET", "sessions") is True
    assert role_allows("viewer", "GET", "report") is True
    assert role_allows("viewer", "GET", "audit") is True
    assert role_allows("viewer", "GET", "vpn/profiles") is True
    assert role_allows("viewer", "GET", "static-egress") is True
    assert role_allows("viewer", "POST", "vpn/profiles") is False
    assert role_allows("viewer", "POST", "sessions") is False
    assert role_allows("viewer", "PUT", "policy") is False
    assert role_allows("viewer", "GET", "audit/export") is False
    assert role_allows("viewer", "GET", "report/bundle") is False
    # papel desconhecido nega
    assert role_allows("root", "GET", "health") is False


def test_role_capabilities():
    a = role_capabilities("admin")
    assert a == {"read": True, "write": True, "manage_policy": True, "manage_alerts": True, "manage_connections": True, "export": True}
    o = role_capabilities("operator")
    assert o["write"] is True and o["manage_policy"] is False and o["manage_alerts"] is False and o["manage_connections"] is False and o["export"] is True
    v = role_capabilities("viewer")
    assert v["read"] is True and v["write"] is False and v["export"] is False and v["manage_connections"] is False
