from __future__ import annotations

import asyncio
import base64
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from egress.approvals import ApprovalError, ApprovalStore
from egress.broker.admin import create_admin_app
from egress.broker.core import BrokerSettings, BrokerState
from egress.broker.report import (
    HAVE_ED25519,
    build_bundle,
    ed25519_public_key_b64,
    generate_report,
    verify_bundle,
    verify_report,
    verify_report_ed25519,
)
from egress.checkpoints import verify_checkpoint
from egress.engagements import EngagementError
from egress.mcp_agents import McpAgentError, McpAgentStore
from egress.policy import RateLimiter
from egress.static_egress import StaticEgressError, parse_proxy_entry
from egress.upstream import SocksError, http_connect

POLICY = """\
version: 1
default: deny
allow:
  domains: [example.com]
rate_limit:
  per_target_rps: 5
  burst: 10
"""


def make_state(tmp_path, **overrides) -> BrokerState:
    tmp_path.mkdir(parents=True, exist_ok=True)
    policy = tmp_path / "scope.yaml"
    policy.write_text(POLICY)
    kw = dict(
        token="tok",
        policy_file=str(policy),
        audit_file=str(tmp_path / "audit.jsonl"),
        run_dir=str(tmp_path / "run"),
        gateway_slots=[1],
        check_url="http://127.0.0.1:9/",
        geoip_city_db=str(tmp_path / "no-city.mmdb"),
        geoip_asn_db=str(tmp_path / "no-asn.mmdb"),
        history_db_path=str(tmp_path / "history.db"),
        static_egress_file=str(tmp_path / "no-static.yaml"),
        engagements_file=str(tmp_path / "engagements.json"),
        mcp_agents_file=str(tmp_path / "mcp_agents.json"),
        audit_checkpoint_file=str(tmp_path / "audit_checkpoints.jsonl"),
    )
    kw.update(overrides)
    return BrokerState(BrokerSettings(**kw))


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


def test_engagements_lifecycle_activate_deactivate_and_expiry(tmp_path):
    state = make_state(tmp_path)
    client = TestClient(create_admin_app(state))
    now = datetime.now(timezone.utc)
    payload = {
        "name": "Cliente A — pentest web",
        "client": "Cliente A",
        "description": "janela autorizada",
        "starts_at": _iso(now - timedelta(hours=1)),
        "ends_at": _iso(now + timedelta(hours=3)),
        "scope": {"domains": ["eng.example"], "cidrs": ["1.1.1.0/24"], "rate_limit": {"per_target_rps": 1, "burst": 2}},
    }
    r = client.post("/api/engagements", json=payload)
    assert r.status_code == 201, r.text
    eng = r.json()["engagement"]
    assert eng["id"].startswith("eng-") and eng["window_status"] == "open"
    assert r.json()["active"] is None

    # ativar aplica o escopo do engajamento e guarda backup do escopo anterior
    r = client.post(f"/api/engagements/{eng['id']}/activate")
    assert r.status_code == 200, r.text
    assert r.json()["active_id"] == eng["id"]
    assert state.get_policy().allow_domains == ["eng.example"]
    assert [str(n) for n in state.get_policy().allow_cidrs] == ["1.1.1.0/24"]
    assert "Engajamento ativo" in state.policy_yaml()

    # sessão criada durante o engajamento fica vinculada a ele
    rs = client.post("/api/sessions", json={"plane": "proxy", "label": "eng-session"})
    assert rs.status_code == 201, rs.text
    sid = rs.json()["id"]
    assert rs.json()["engagement_id"] == eng["id"]
    client.delete(f"/api/sessions/{sid}")

    # relatório inclui o engajamento ativo
    report = generate_report(state, "24h")
    assert report["engagement"]["id"] == eng["id"] and report["engagement"]["client"] == "Cliente A"

    # desativar restaura o escopo anterior
    r = client.post("/api/engagements/deactivate", json={"restore_previous": True})
    assert r.status_code == 200, r.text
    assert r.json()["restored_previous"] is True
    assert state.get_policy().allow_domains == ["example.com"]
    assert client.get("/api/engagements").json()["active"] is None

    # reativar e simular expiração → fail-closed (escopo vazio) até restaurar
    client.post(f"/api/engagements/{eng['id']}/activate")
    assert state.get_policy().allow_domains == ["eng.example"]
    data = json.loads((tmp_path / "engagements.json").read_text())
    data["engagements"][0]["ends_at"] = _iso(now - timedelta(seconds=5))
    (tmp_path / "engagements.json").write_text(json.dumps(data))
    expired = state.enforce_engagement_expiry()
    assert expired and expired["id"] == eng["id"]
    assert state.get_policy().allow_domains == [] and list(state.get_policy().allow_cidrs) == []
    assert client.get("/api/engagements").json()["active"] is None
    # backup permanece e pode ser restaurado manualmente (POST /restore)
    r = client.post("/api/engagements/restore")
    assert r.status_code == 200 and r.json()["restored"] is True
    assert state.get_policy().allow_domains == ["example.com"]
    assert client.post("/api/engagements/restore").status_code == 400
    # e também via ativar/desativar um novo engajamento
    r = client.post("/api/engagements", json={**payload, "name": "Cliente B"})
    eng2 = r.json()["engagement"]
    # expirado não pode ser ativado
    r = client.post(f"/api/engagements/{eng['id']}/activate")
    assert r.status_code == 400
    client.post(f"/api/engagements/{eng2['id']}/activate")
    r = client.post("/api/engagements/deactivate", json={"restore_previous": True})
    assert r.json()["restored_previous"] is True
    assert state.get_policy().allow_domains == ["example.com"]
    # auditou eventos
    events = [e["event"] for e in state.audit.tail(50)]
    assert "engagement_activate" in events and "engagement_expire" in events and "engagement_deactivate" in events


def test_engagements_validation_and_upcoming(tmp_path):
    state = make_state(tmp_path)
    client = TestClient(create_admin_app(state))
    future = datetime.now(timezone.utc) + timedelta(days=2)
    r = client.post(
        "/api/engagements",
        json={"name": "Futuro", "starts_at": _iso(future), "ends_at": _iso(future + timedelta(hours=1)), "scope": {"domains": ["a.example"]}},
    )
    assert r.status_code == 201
    eng = r.json()["engagement"]
    assert eng["window_status"] == "upcoming"
    assert client.post(f"/api/engagements/{eng['id']}/activate").status_code == 400
    # fim anterior ao início e alvo privado no escopo são rejeitados
    bad = client.post("/api/engagements", json={"name": "X", "starts_at": _iso(future), "ends_at": _iso(future - timedelta(hours=1))})
    assert bad.status_code == 400
    priv = client.post("/api/engagements", json={"name": "Y", "scope": {"domains": [], "cidrs": ["127.0.0.0/8"]}})
    assert priv.status_code == 400
    # excluir ativo é bloqueado
    now = datetime.now(timezone.utc)
    r = client.post("/api/engagements", json={"name": "Ativo", "scope": {"domains": ["ok.example"]}})
    eng_ok = r.json()["engagement"]
    client.post(f"/api/engagements/{eng_ok['id']}/activate")
    assert client.delete(f"/api/engagements/{eng_ok['id']}").status_code == 400
    # editar o ativo sincroniza o scope.yaml
    r = client.put(f"/api/engagements/{eng_ok['id']}", json={"scope": {"domains": ["novo.example"]}})
    assert r.status_code == 200
    assert state.get_policy().allow_domains == ["novo.example"]
    # desativar sem restaurar aplica nega tudo
    r = client.post("/api/engagements/deactivate", json={"restore_previous": False})
    assert r.json()["restored_previous"] is False and state.get_policy().allow_domains == []
    # sem ativo, desativar falha
    assert client.post("/api/engagements/deactivate", json={}).status_code == 400
    assert now.timestamp() < future.timestamp()


def test_mcp_agents_crud_and_approvals(tmp_path):
    state = make_state(tmp_path)
    client = TestClient(create_admin_app(state))
    r = client.post(
        "/api/mcp/agents",
        json={"name": "ARTEX", "allowed_tools": ["session_create", "http_request", "get_policy"], "approval_tools": ["http_request"]},
    )
    assert r.status_code == 201, r.text
    agent = r.json()["agent"]
    token = r.json()["token"]
    assert token.startswith("egress_mcp_") and agent["has_token"] is True and agent["id"].startswith("agent-")
    raw = json.loads((tmp_path / "mcp_agents.json").read_text())
    assert token not in json.dumps(raw) and raw["agents"][0]["token_hash"]  # só hash
    assert oct(os.stat(tmp_path / "mcp_agents.json").st_mode & 0o777) == "0o600"
    # listagem não expõe token/hash
    listing = client.get("/api/mcp/agents").json()
    assert listing["agents"][0]["name"] == "ARTEX" and "token" not in listing["agents"][0] and "token_hash" not in listing["agents"][0]
    # allowlist inválida
    bad = client.put(f"/api/mcp/agents/{agent['id']}", json={"allowed_tools": ["get_policy"], "approval_tools": ["http_request"]})
    assert bad.status_code == 400
    # ferramenta desconhecida
    assert client.post("/api/mcp/agents", json={"name": "X", "allowed_tools": ["nope"]}).status_code == 400
    # rotação devolve novo token e invalida o hash antigo
    r = client.post(f"/api/mcp/agents/{agent['id']}/rotate")
    assert r.status_code == 200 and r.json()["token"] != token
    assert client.delete(f"/api/mcp/agents/{agent['id']}").status_code == 200
    assert client.get("/api/mcp/agents").json()["agents"] == []

    # aprovações: criação (MCP) -> decisão humana (dashboard/API)
    ap = client.post("/api/approvals", json={"agent": "ARTEX", "tool": "run_tool", "session_id": "abc", "summary": {"argv": ["nmap", "example.com"]}})
    assert ap.status_code == 201, ap.text
    aid = ap.json()["id"]
    assert client.get("/api/approvals").json()["pending"] == 1
    assert client.get(f"/api/approvals/{aid}").json()["status"] == "pending"
    dec = client.post(f"/api/approvals/{aid}/decide", json={"approve": True, "note": "ok"}, headers={"X-Egress-Actor": "operator"})
    assert dec.status_code == 200 and dec.json()["status"] == "approved" and dec.json()["decided_by"] == "operator"
    assert client.post(f"/api/approvals/{aid}/decide", json={"approve": False}).status_code == 409
    assert client.get("/api/approvals").json()["pending"] == 0

    # store: expiração e decisão inválida
    store = ApprovalStore(default_ttl=10)
    item = store.create(agent="a", tool="run_tool")
    store._items[item["id"]]["expires_at"] = time.time() - 1  # simula TTL vencido
    assert store.get(item["id"])["status"] == "expired"
    with pytest.raises(ApprovalError):
        store.decide(item["id"], approve=True, decided_by="x")


def test_mcp_agent_store_rotation_and_verifier(tmp_path):
    store = McpAgentStore(tmp_path / "agents.json")
    out = store.create({"name": "agente", "allowed_tools": ["get_policy", "run_tool"], "approval_tools": ["run_tool"]})
    assert out["token"].startswith("egress_mcp_")
    with pytest.raises(McpAgentError):
        store.create({"name": ""})
    # verifier do MCP (precisa de fastmcp instalado no ambiente de teste)
    pytest.importorskip("fastmcp")
    from egress.mcp_server import AgentTokenVerifier

    verifier = AgentTokenVerifier("legacy-token", tmp_path / "agents.json")
    legacy = asyncio.run(verifier.verify_token("legacy-token"))
    assert legacy is not None and legacy.claims["legacy"] is True and legacy.claims["allowed_tools"] == ["*"]
    agent_tok = asyncio.run(verifier.verify_token(out["token"]))
    assert agent_tok is not None and agent_tok.claims["legacy"] is False
    assert agent_tok.claims["agent_name"] == "agente" and agent_tok.claims["approval_tools"] == ["run_tool"]
    assert asyncio.run(verifier.verify_token("errado")) is None
    # rotação invalida token antigo e aceita o novo (recarrega por mtime/tamanho)
    rotated = store.rotate_token(out["id"])
    assert rotated["token"] != out["token"]
    assert asyncio.run(verifier.verify_token(out["token"])) is None
    fresh = asyncio.run(verifier.verify_token(rotated["token"]))
    assert fresh is not None and fresh.claims["agent_id"] == out["id"]


def test_audit_checkpoints_chained_and_tamper(tmp_path):
    state = make_state(tmp_path)
    state._audit("session_create", session="s1", plane="proxy")
    state._audit("connect_deny", session="s1", target="evil.example", detail="fora do escopo")
    first = asyncio.run(state.create_audit_checkpoint(deliver=False))
    assert first["payload"]["last_seq"] == 2 and first["payload"]["audit_ok"] is True
    assert first["delivery"]["attempted"] is False and first["delivery"]["ok"] is None
    cpath = tmp_path / "audit_checkpoints.jsonl"
    assert cpath.is_file() and oct(os.stat(cpath).st_mode & 0o777) == "0o600"
    ok, err = verify_checkpoint(first)
    assert ok is True and err is None
    second = asyncio.run(state.create_audit_checkpoint(deliver=False))
    assert second["payload"]["prev_checkpoint"] == first["payload"]["id"]
    chain = state.checkpoints.verify_chain()
    assert chain["ok"] is True and chain["count"] == 2 and chain["last_id"] == second["payload"]["id"]
    # adulterar o conteúdo quebra a verificação
    tampered = json.loads(json.dumps(first))
    tampered["payload"]["last_seq"] = 999
    ok2, err2 = verify_checkpoint(tampered)
    assert ok2 is False and "payload_sha256" in (err2 or "")
    # relatório carrega o cabeçalho do último checkpoint
    report = generate_report(state, "24h")
    assert report["checkpoint_head"]["id"] == second["payload"]["id"]
    # API de verificação
    client = TestClient(create_admin_app(state))
    r = client.get("/api/audit/checkpoints/verify")
    assert r.status_code == 200 and r.json()["ok"] is True
    assert r.json()["checkpoints"]["count"] == 2
    # arquivo corrompido → verify_chain falso
    lines = cpath.read_text().splitlines()
    bad = json.loads(lines[0])
    bad["payload"]["entries"] = 123456
    lines[0] = json.dumps(bad)
    cpath.write_text("\n".join(lines) + "\n")
    state2 = make_state(tmp_path)
    assert state2.checkpoints.verify_chain()["ok"] is False


def test_report_ed25519_signature_and_bundle(tmp_path):
    if not HAVE_ED25519:
        pytest.skip("cryptography indisponível")
    state = make_state(tmp_path)
    state._audit("session_create", session="s1", plane="proxy")
    report = generate_report(state, "24h")
    ed = report["signature"]["ed25519"]
    assert ed["alg"] == "Ed25519" and ed["public_key"] == ed25519_public_key_b64(state.report_key)
    assert verify_report(report, state.report_key)[0] is True  # HMAC continua compatível
    ok, err = verify_report_ed25519(report)
    assert ok is True and err is None
    # verificação só com a chave pública (confiança fora de banda)
    ok_pub, _ = verify_report_ed25519(report, ed["public_key"])
    assert ok_pub is True
    other = make_state(tmp_path / "outro", token="outro-token")
    ok_other, err_other = verify_report_ed25519(report, ed25519_public_key_b64(other.report_key))
    assert ok_other is False and "chave pública" in (err_other or "")
    # adulterar o relatório quebra a Ed25519
    tampered = json.loads(json.dumps(report))
    tampered["scope"]["allow"]["domains"].append("evil.example")
    assert verify_report_ed25519(tampered)[0] is False
    # bundle valida HMAC + Ed25519; chave pública errada reprova
    blob = build_bundle(state, report)
    res = verify_bundle(blob, state.report_key)
    assert res["ok"] is True, res
    assert res["checks"]["report_ed25519"] is True and res["checks"]["manifest_ed25519"] is True
    res_wrong = verify_bundle(blob, state.report_key, public_key_b64=ed25519_public_key_b64(other.report_key))
    assert res_wrong["ok"] is False
    assert res_wrong["checks"]["report_ed25519"] is False and res_wrong["checks"]["manifest_ed25519"] is False
    # config expõe a chave pública (sem segredo)
    cfg = state.config_summary()
    assert cfg["report"]["ed25519_enabled"] is True
    assert cfg["report"]["ed25519_public_key"] == ed["public_key"]
    assert "ed25519_private" not in json.dumps(cfg["report"]).lower()


class _FakeShared:
    def __init__(self) -> None:
        self.rate_calls: list[tuple[str, float, int]] = []
        self.rate_result: bool | None = True
        self.burned: dict[str, float] = {}

    def rate_limit_allow(self, key: str, rate_rps: float, burst: int) -> bool | None:
        self.rate_calls.append((key, rate_rps, burst))
        return self.rate_result

    def burn_exit(self, host: str, exit_ip: str, ttl: float) -> bool:
        self.burned[f"{host}|{exit_ip}"] = time.time() + ttl
        return True

    def is_burned(self, host: str, exit_ip: str) -> bool | None:
        return self.burned.get(f"{host}|{exit_ip}", 0) > time.time()

    def burned_count(self) -> int | None:
        return len(self.burned)


def test_shared_rate_limiter_and_burnlist(tmp_path):
    fake = _FakeShared()
    limiter = RateLimiter(shared=fake)
    assert limiter.allow("s1|example.com", 2.0, 5) is True
    assert fake.rate_calls == [("s1|example.com", 2.0, 5)] and limiter.shared_hits == 1
    fake.rate_result = False
    assert limiter.allow("s1|example.com", 2.0, 5) is False and limiter.fallback_hits == 0
    fake.rate_result = None  # Redis indisponível → cai para o token bucket local
    assert limiter.allow("s2|example.com", 100.0, 1) is True
    assert limiter.fallback_hits == 1 and limiter.allow("s2|example.com", 0.0001, 1) is False

    state = make_state(tmp_path)
    state.session_store = fake
    state.burn_exit("Example.COM.", "203.0.113.9")
    assert "example.com|203.0.113.9" in fake.burned
    assert state.is_burned("example.com", "203.0.113.9") is True
    assert state.burned_count() == 1
    fake.burned.clear()
    assert state.is_burned("example.com", "203.0.113.9") is False and state.burned_count() == 0


def test_http_connect_proxy_and_parse(tmp_path):
    p = parse_proxy_entry({"name": "http-proxy", "host": "198.51.100.7", "port": 3128, "type": "http", "username": "u", "password": "p"})
    assert p.kind == "http" and p.public()["type"] == "http"
    p_url = parse_proxy_entry({"name": "via-url", "url": "http://user:pass@198.51.100.8:8080"})
    assert p_url.kind == "http" and p_url.port == 8080 and p_url.auth == ("user", "pass")
    with pytest.raises(StaticEgressError):
        parse_proxy_entry({"name": "bad", "url": "http://198.51.100.8:8080", "type": "socks5"})

    async def scenario():
        seen: dict[str, str] = {}
        mode = {"status": "200 Connection established"}

        async def proxy(reader, writer):
            head = await reader.readuntil(b"\r\n\r\n")
            text = head.decode("latin-1")
            for line in text.split("\r\n"):
                if ":" in line:
                    k, _, v = line.partition(":")
                    seen[k.strip().lower()] = v.strip()
            writer.write(f"HTTP/1.1 {mode['status']}\r\n\r\n".encode())
            if mode["status"].startswith("200"):
                writer.write(b"hello-through-connect")
            await writer.drain()
            writer.close()

        srv = await asyncio.start_server(proxy, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        try:
            reader, writer = await http_connect("127.0.0.1", port, "example.com", 443, username="user", password="s3nha", timeout=3.0)
            data = await reader.readexactly(len(b"hello-through-connect"))
            assert data == b"hello-through-connect"
            assert seen.get("host") == "example.com:443"
            expected = "Basic " + base64.b64encode(b"user:s3nha").decode()
            assert seen.get("proxy-authorization") == expected
            writer.close()
            mode["status"] = "407 Proxy Authentication Required"
            with pytest.raises(SocksError) as err:
                await http_connect("127.0.0.1", port, "example.com", 443, timeout=3.0)
            assert "407" in str(err.value)
        finally:
            srv.close()
            await srv.wait_closed()

    asyncio.run(scenario())


def test_static_proxy_health_and_rotation_filter(tmp_path):
    proxies = tmp_path / "proxies.yaml"
    proxies.write_text(
        """version: 1
proxies:
  - name: p1
    host: 127.0.0.1
    port: 1
  - name: p2
    host: 127.0.0.1
    port: 2
    type: http
""",
        encoding="utf-8",
    )
    state = make_state(tmp_path, static_egress_file=str(proxies))
    assert state.static_egress.names() == ["p1", "p2"]
    summary = asyncio.run(state.check_static_proxies(timeout=0.4))
    assert summary["checked"] == 2 and summary["healthy"] == 0 and summary["unhealthy"] == 2
    h = state.static_egress.health_of("p1")
    assert h["ok"] is False and h["checked_at"] > 0 and h["error"]
    assert state._healthy_upstream_filter(["p1", "p2"]) == []
    listing = TestClient(create_admin_app(state)).get("/api/static-egress").json()
    assert listing["proxies"][0]["health"]["ok"] is False
    assert listing["proxies"][0]["type"] == "socks5" and listing["proxies"][1]["type"] == "http"
    # criação de sessão com proxy marcado unhealthy é rejeitada com explicação
    client = TestClient(create_admin_app(state))
    r = client.post("/api/sessions", json={"plane": "proxy", "upstream": "p1"})
    assert r.status_code == 400 and "indisponível" in r.json()["detail"]
    # sessão já existente não rotaciona para proxy unhealthy
    session = state.manager.create("proxy", "legacy", upstream="p1")
    with pytest.raises(Exception) as err:
        state.manager.rotate(session.id)
    assert "saudável" in str(err.value)
    # rotação explícita troca upstream mas mantém geração (health-check manual via API)
    r = client.post("/api/static-egress/health")
    assert r.status_code == 200 and r.json()["unhealthy"] == 2
    events = [e["event"] for e in state.audit.tail(20)]
    assert "static_egress_health" in events


def test_verify_report_cli_public_key_only(tmp_path):
    if not HAVE_ED25519:
        pytest.skip("cryptography indisponível")
    state = make_state(tmp_path)
    state._audit("session_create", session="s1", plane="proxy")
    report = generate_report(state, "24h")
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(report), encoding="utf-8")
    script = Path(__file__).resolve().parent.parent / "scripts" / "verify_report.py"
    pub = report["signature"]["ed25519"]["public_key"]
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    r = subprocess.run(
        [sys.executable, str(script), "--report", str(report_path), "--public-key", pub, "--json"],
        capture_output=True, text=True, env=env,
    )
    assert r.returncode == 0, r.stderr + r.stdout
    out = json.loads(r.stdout)
    assert out["ok"] is True and out["checks"] == {"report_ed25519": True} and out["mode"] == "report"
    other = make_state(tmp_path / "outro", token="outro-token")
    wrong_pub = ed25519_public_key_b64(other.report_key)
    r2 = subprocess.run(
        [sys.executable, str(script), "--report", str(report_path), "--public-key", wrong_pub],
        capture_output=True, text=True, env=env,
    )
    assert r2.returncode == 1 and "FALHOU" in r2.stdout
    # bundle exige --key (HMAC) mesmo com chave pública
    r3 = subprocess.run(
        [sys.executable, str(script), "--report", str(report_path), "--json"],
        capture_output=True, text=True, env=env,
    )
    assert r3.returncode == 2
