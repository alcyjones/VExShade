from __future__ import annotations

import io
import json
import subprocess
import sys
import zipfile
from pathlib import Path

from egress.broker.core import BrokerSettings, BrokerState, set_audit_actor
from egress.broker.report import (
    build_bundle,
    derive_signing_key,
    generate_report,
    render_html,
    render_markdown,
    render_pdf,
    report_key_id,
    verify_bundle,
    verify_report,
)

POLICY = """\
version: 1
default: deny
allow:
  domains: [example.com]
rate_limit:
  per_target_rps: 5
  burst: 10
"""


def make_state(tmp_path: Path, **overrides) -> BrokerState:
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
    )
    kw.update(overrides)
    return BrokerState(BrokerSettings(**kw))


def test_report_signature_verify_and_tamper(tmp_path):
    state = make_state(tmp_path)
    s = state.manager.create("proxy", "cliente-x")
    set_audit_actor("operator")
    state._audit("http_request", **state._ctx(s), target="example.com:443", status=200, exit_ip="203.0.113.7", exit_is_tor=True)
    state._audit("connect_deny", **state._ctx(s), target="evil.example", detail="fora do escopo")
    set_audit_actor("system")
    state._audit("session_close", **state._ctx(s))
    report = generate_report(state, "24h")
    assert report["schema"] == "egress-report/v1"
    assert report["scope"]["allow"]["domains"] == ["example.com"]
    assert report["stats"]["totals"]["http_requests"] == 1
    assert report["signature"]["alg"] == "HMAC-SHA256"
    assert report["signature"]["key_id"] == report_key_id(state.report_key)
    assert report["audit_chain"]["ok"] is True and report["audit_chain"]["entries"] == 3
    # ator/usuário aparece nos eventos do relatório e na auditoria
    blocked = [e for e in report["recent_blocked"] if e["event"] == "connect_deny"]
    assert len(blocked) == 1 and blocked[0]["actor"] == "operator"
    assert state.audit.tail(5)[0]["actor"] == "system" and state.audit.tail(5)[0]["event"] == "session_close"
    assert state.audit.tail(5)[1]["actor"] == "operator" and state.audit.tail(5)[1]["event"] == "connect_deny"
    assert state.audit.tail(5)[2]["actor"] == "operator" and state.audit.tail(5)[2]["event"] == "http_request"

    ok, err = verify_report(report, state.report_key)
    assert ok is True and err is None
    # chave errada
    ok2, err2 = verify_report(report, derive_signing_key("outra", ""))
    assert ok2 is False and "key_id" in (err2 or "")
    # alteração do payload invalida a assinatura
    tampered = json.loads(json.dumps(report))
    tampered["scope"]["allow"]["domains"].append("evil.example")
    ok3, err3 = verify_report(tampered, state.report_key)
    assert ok3 is False and "payload_sha256" in (err3 or "")
    # remover assinatura
    tampered.pop("signature")
    ok4, err4 = verify_report(tampered, state.report_key)
    assert ok4 is False and err4


def test_report_signing_key_from_env_overrides_broker_token(tmp_path):
    state = make_state(tmp_path, report_signing_key="chave-dedicada")
    report = generate_report(state, "1h")
    assert verify_report(report, derive_signing_key("chave-dedicada", ""))[0] is True
    assert verify_report(report, derive_signing_key("tok", ""))[0] is False
    cfg = state.config_summary()
    assert cfg["report"]["key_source"] == "REPORT_SIGNING_KEY"
    assert cfg["report"]["key_id"] == report_key_id(state.report_key)
    state_default = make_state(tmp_path / "d2")
    assert state_default.config_summary()["report"]["key_source"] == "BROKER_TOKEN"


def test_report_markdown_html_pdf(tmp_path):
    state = make_state(tmp_path)
    report = generate_report(state, "24h")
    md = render_markdown(report)
    assert md.startswith("# VExShade — Engagement report")
    assert "example.com" in md and "HMAC-SHA256" in md and report["signature"]["signature"][:16] in md
    html = render_html(report)
    assert "<!doctype html>" in html and "example.com" in html and "Signature" in html
    # conteúdo dinâmico é escapado
    state.audit.verify = lambda: {"ok": True, "entries": 1, "hashed": 1, "legacy": 0, "last_seq": 1, "last_hash": "<script>", "last_ts": None, "error": None}  # type: ignore[method-assign]
    report2 = generate_report(state, "24h")
    html2 = render_html(report2)
    assert "<script>" not in html2 and "&lt;script&gt;" in html2
    pdf = render_pdf(report)
    assert isinstance(pdf, bytes) and pdf.startswith(b"%PDF-1.4") and pdf.rstrip().endswith(b"%%EOF")
    assert b"VExShade - Engagement report" in pdf
    assert report["signature"]["payload_sha256"].encode() in pdf
    # português continua disponível via lang=pt
    md_pt = render_markdown(report, "pt")
    assert md_pt.startswith("# VExShade — Relatório de engajamento")
    assert "Assinatura" in render_html(report, "pt")
    assert b"VExShade - Relatorio de engajamento" in render_pdf(report, "pt")


def test_bundle_verify_and_tamper(tmp_path):
    state = make_state(tmp_path)
    s = state.manager.create("l3", "l3-report")
    del s
    state._audit("connect_deny", session="x", plane="proxy", target="evil.example", detail="fora do escopo")
    report = generate_report(state, "24h")
    blob = build_bundle(state, report)
    with zipfile.ZipFile(io.BytesIO(blob)) as zf:
        names = set(zf.namelist())
        assert {"report.json", "report.md", "report.html", "report.pdf", "audit.jsonl", "manifest.json"} <= names
        manifest = json.loads(zf.read("manifest.json"))
        assert manifest["bundle"] == "egress-bundle/v1"
        assert manifest["files"]["report.pdf"]["size"] > 100
        assert zf.read("report.pdf").startswith(b"%PDF-1.4")
        assert len(zf.read("audit.jsonl")) > 50
    res = verify_bundle(blob, state.report_key)
    assert res["ok"] is True, res
    assert all(res["checks"].values()) and res["errors"] == []

    # 1) alterar report.json mantendo hashes antigos → falha hash + assinatura
    buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(blob)) as zin, zipfile.ZipFile(buf, "w") as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == "report.json":
                obj = json.loads(data)
                obj["scope"]["allow"]["domains"].append("tampered.example")
                data = json.dumps(obj).encode()
            zout.writestr(item, data)
    bad = verify_bundle(buf.getvalue(), state.report_key)
    assert bad["ok"] is False and bad["checks"]["files"] is False and bad["checks"]["report_signature"] is False

    # 2) chave errada → assinaturas não conferem
    bad_key = verify_bundle(blob, derive_signing_key("outra-chave", ""))
    assert bad_key["ok"] is False
    assert bad_key["checks"]["manifest_signature"] is False and bad_key["checks"]["report_signature"] is False

    # 3) audit.jsonl adulterado (uma linha modificada) → cadeia quebrada
    buf2 = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(blob)) as zin, zipfile.ZipFile(buf2, "w") as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == "audit.jsonl":
                lines = data.decode().splitlines()
                lines[0] = lines[0].replace("fora do escopo", "detalhe alterado")
                data = ("\n".join(lines) + "\n").encode()
            zout.writestr(item, data)
    bad_chain = verify_bundle(buf2.getvalue(), state.report_key)
    assert bad_chain["ok"] is False
    assert bad_chain["checks"]["files"] is False
    assert bad_chain["checks"]["audit_chain"] is False
    assert bad_chain["checks"]["report_signature"] is True


def test_verify_report_script_cli(tmp_path):
    state = make_state(tmp_path)
    state._audit("session_create", session="s1", plane="proxy")
    report = generate_report(state, "24h")
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(report), encoding="utf-8")
    bundle_path = tmp_path / "bundle.zip"
    bundle_path.write_bytes(build_bundle(state, report))
    script = Path(__file__).resolve().parent.parent / "scripts" / "verify_report.py"

    r1 = subprocess.run([sys.executable, str(script), "--report", str(report_path), "--key", "tok", "--json"], capture_output=True, text=True)
    assert r1.returncode == 0, r1.stderr
    out = json.loads(r1.stdout)
    assert out["ok"] is True and out["mode"] == "report" and out["checks"]["report_signature"] is True

    r2 = subprocess.run([sys.executable, str(script), "--bundle", str(bundle_path), "--key", "tok"], capture_output=True, text=True)
    assert r2.returncode == 0, r2.stderr
    assert "[OK] bundle" in r2.stdout and "auditoria: íntegra" in r2.stdout

    r3 = subprocess.run([sys.executable, str(script), "--report", str(report_path), "--key", "errada"], capture_output=True, text=True)
    assert r3.returncode == 1 and "FALHOU" in r3.stdout

    # chave via ambiente
    r4 = subprocess.run([sys.executable, str(script), "--bundle", str(bundle_path)], capture_output=True, text=True, env={"REPORT_SIGNING_KEY": "tok", "PATH": "/usr/bin:/bin"})
    assert r4.returncode == 0, r4.stderr
