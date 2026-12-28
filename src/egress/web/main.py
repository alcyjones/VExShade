"""Web UI do egress: autenticação por papéis (RBAC) e proxy para a API admin do broker.

Papéis (tokens no .env):
  - admin    : WEB_TOKEN (obrigatório) — tudo, inclusive editar escopo e testar alertas;
  - operator : WEB_OPERATOR_TOKEN (opcional) — gerencia sessões/playgrounds, exporta auditoria e bundle;
  - viewer   : WEB_VIEWER_TOKEN (opcional) — somente leitura (GET), sem exportar auditoria/bundle.

O broker admin roda em Unix socket interno e confia no header X-Egress-Actor enviado pela web
(usado na auditoria como `actor`). MCP local é tratado como ator `mcp`.
Com ``ADMIN_SOCKETS`` (lista separada por vírgula), a web usa um pool com health-check e failover
entre réplicas do broker (perfil ``ha`` do compose).
"""

from __future__ import annotations

import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import uvicorn
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles

from ..admin_pool import BrokerPool, parse_admin_endpoints
from ..rbac import build_roles, resolve_role, role_allows, role_capabilities

TEMPLATE = Path(__file__).parent / "templates" / "index.html"
TEMPLATE_PT = Path(__file__).parent / "templates" / "index.pt.html"
STATIC_DIR = Path(__file__).parent / "static"
PROXY_METHODS = ["GET", "POST", "PUT", "DELETE"]
# rotas GET que só admin/operator podem usar (contêm dados sensíveis/exportação)
_OPERATOR_ONLY_GET = ("audit/export", "report/bundle")


def create_app() -> FastAPI:
    web_token = os.environ.get("WEB_TOKEN", "").strip()
    if not web_token:
        raise SystemExit("WEB_TOKEN não definido (copie .env.example para .env e ajuste)")
    operator_token = os.environ.get("WEB_OPERATOR_TOKEN", "").strip()
    viewer_token = os.environ.get("WEB_VIEWER_TOKEN", "").strip()
    roles = build_roles(web_token, operator_token, viewer_token)

    endpoints = parse_admin_endpoints()
    try:
        probe_interval = float(os.environ.get("ADMIN_POOL_PROBE_SECONDS", "5") or "5")
    except ValueError:
        probe_interval = 5.0
    pool = BrokerPool(endpoints, probe_interval=probe_interval)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        pool.start()
        try:
            yield
        finally:
            await pool.close()

    app = FastAPI(title="VExShade web", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    # exposto para testes/inspeção
    app.state.broker_pool = pool

    def _require_role(x_admin_token: str | None) -> str:
        role = resolve_role(x_admin_token, roles)
        if role is None:
            raise HTTPException(status_code=401, detail="token da página web inválido")
        return role

    @app.get("/", response_class=HTMLResponse)
    async def index(request: Request, lang: str | None = None) -> Response:
        """Serve o dashboard em inglês (padrão) ou português (cookie `vexshade_lang`).

        ``/?lang=en|pt`` grava o cookie e redireciona para ``/`` (o seletor de idioma do
        dashboard aponta para essa rota; o token de sessão em sessionStorage é preservado).
        """
        chosen = (lang or "").strip().lower()
        if chosen in ("en", "pt"):
            resp: Response = RedirectResponse(url="/", status_code=303)
            resp.set_cookie(
                "vexshade_lang",
                chosen,
                max_age=365 * 24 * 3600,
                samesite="lax",
                httponly=False,
            )
            return resp
        pt = (request.cookies.get("vexshade_lang") or "").strip().lower() == "pt"
        template = TEMPLATE_PT if pt and TEMPLATE_PT.is_file() else TEMPLATE
        return HTMLResponse(template.read_text(encoding="utf-8"))

    @app.get("/healthz")
    async def healthz() -> dict:
        return {"ok": True}

    @app.get("/api/whoami")
    async def whoami(x_admin_token: str | None = Header(default=None)) -> dict:
        role = _require_role(x_admin_token)
        return {
            "role": role,
            "user": role,
            "roles_enabled": [r for _, r in roles],
            "capabilities": role_capabilities(role),
            "pool": pool.snapshot(),
        }

    @app.get("/api/pool")
    async def admin_pool(x_admin_token: str | None = Header(default=None)) -> dict[str, Any]:
        _require_role(x_admin_token)
        return pool.snapshot()

    @app.api_route("/api/{rest:path}", methods=PROXY_METHODS)
    async def proxy_api(
        rest: str,
        request: Request,
        x_admin_token: str | None = Header(default=None),
    ) -> Response:
        role = _require_role(x_admin_token)
        if not role_allows(role, request.method, rest):
            raise HTTPException(
                status_code=403,
                detail=f"permissão insuficiente para o papel '{role}' nesta operação",
            )
        body = await request.body()
        headers: dict[str, str] = {"X-Egress-Client": "web", "X-Egress-Actor": role}
        ctype = request.headers.get("content-type")
        if ctype:
            headers["content-type"] = ctype
        try:
            resp = await pool.request(
                request.method,
                f"/api/{rest}",
                content=body or None,
                params=request.query_params,
                headers=headers,
                timeout=240.0,
            )
        except httpx.HTTPError as exc:
            raise HTTPException(status_code=503, detail=f"broker indisponível: {exc}") from exc
        out_headers = {}
        if resp.headers.get("content-disposition"):
            out_headers["Content-Disposition"] = resp.headers["content-disposition"]
        return Response(
            content=resp.content,
            status_code=resp.status_code,
            media_type=resp.headers.get("content-type", "application/json"),
            headers=out_headers or None,
        )

    return app


def main() -> None:
    import logging

    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO").upper())
    # probes periódicos do pool admin (httpx) não precisam aparecer no log da web
    logging.getLogger("httpx").setLevel(os.environ.get("HTTPX_LOG_LEVEL", "WARNING").upper())
    logging.getLogger("httpcore").setLevel("WARNING")
    app = create_app()
    port = int(os.environ.get("WEB_PORT", "8088"))
    uvicorn.run(app, host="0.0.0.0", port=port, log_level="info", access_log=False)


if __name__ == "__main__":
    main()
