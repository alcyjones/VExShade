"""Relatório de engajamento assinado (Fase 3) + bundle de evidências verificável.

Assinatura: HMAC-SHA256 sobre o SHA-256 do JSON canônico do relatório (sem o campo ``signature``).
Chave: ``REPORT_SIGNING_KEY`` (recomendado) ou, na falta, derivada de ``BROKER_TOKEN``
(``sha256("egress-report-key:" + chave)``). O bundle ZIP inclui ``report.json``, ``report.md``,
``report.html``, ``report.pdf``, ``audit.jsonl`` e ``manifest.json`` (hashes dos arquivos + assinatura do
manifesto). O PDF é gerado sem dependências externas (fontes padrão Helvetica/Courier, texto selecionável).
A verificação é feita por ``verify_bundle`` / ``scripts/verify_report.py``.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import io
import json
import time
import zipfile
from datetime import datetime, timezone
from typing import Any

from .. import __version__
from ..geo_options import pref_label
from ..audit import GENESIS_HASH, entry_hash
from .stats import WINDOWS, iso_utc, parse_ts

try:  # Ed25519 (Fase 4A): assinatura assimétrica verificável com a chave pública
    from cryptography.hazmat.primitives import serialization as _serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

    HAVE_ED25519 = True
except Exception:  # pragma: no cover - imagem instala cryptography; fallback degrada só p/ HMAC
    _serialization = None  # type: ignore[assignment]
    Ed25519PrivateKey = None  # type: ignore[assignment]
    Ed25519PublicKey = None  # type: ignore[assignment]
    HAVE_ED25519 = False


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def derive_signing_key(report_signing_key: str, broker_token: str) -> bytes:
    """Chave HMAC de 32 bytes: usa REPORT_SIGNING_KEY se definido; senão deriva do BROKER_TOKEN."""
    material = (report_signing_key or "").strip() or (broker_token or "").strip()
    return hashlib.sha256(b"egress-report-key:" + material.encode("utf-8")).digest()


def report_key_id(key: bytes) -> str:
    return hashlib.sha256(b"key-id:" + key).hexdigest()[:12]


def report_key_source(report_signing_key: str) -> str:
    return "REPORT_SIGNING_KEY" if (report_signing_key or "").strip() else "BROKER_TOKEN"


def ed25519_private_key(key: bytes):
    """Chave Ed25519 determinística derivada do material de assinatura (sem arquivo extra)."""
    if not HAVE_ED25519:
        return None
    seed = hashlib.sha256(b"egress-report-ed25519:" + key).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


def ed25519_public_key_b64(key: bytes) -> str | None:
    priv = ed25519_private_key(key)
    if priv is None:
        return None
    raw = priv.public_key().public_bytes(_serialization.Encoding.Raw, _serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode("ascii")


def ed25519_key_id(public_key_b64: str) -> str:
    try:
        raw = base64.b64decode(public_key_b64)
    except Exception:
        raw = b""
    return hashlib.sha256(b"egress-ed25519-key-id:" + raw).hexdigest()[:16]


def sign_ed25519_bytes(message: bytes, key: bytes) -> str | None:
    priv = ed25519_private_key(key)
    if priv is None:
        return None
    return base64.b64encode(priv.sign(message)).decode("ascii")


def verify_ed25519_bytes(message: bytes, signature_b64: str, public_key_b64: str) -> bool:
    if not HAVE_ED25519:
        return False
    try:
        pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64))
        pub.verify(base64.b64decode(signature_b64), message)
        return True
    except Exception:
        return False


def _ed25519_sig(payload: dict[str, Any], key: bytes) -> dict[str, Any] | None:
    if not HAVE_ED25519:
        return None
    pub = ed25519_public_key_b64(key)
    if not pub:
        return None
    digest = _sha256_hex(_canonical(payload))
    sig = sign_ed25519_bytes(bytes.fromhex(digest), key)
    if not sig:
        return None
    return {
        "alg": "Ed25519",
        "key_id": ed25519_key_id(pub),
        "public_key": pub,
        "signed_at": iso_utc(time.time()),
        "payload_sha256": digest,
        "signature": sig,
    }


def _sign_payload(payload: dict[str, Any], key: bytes) -> dict[str, Any]:
    digest = _sha256_hex(_canonical(payload))
    sig = hmac.new(key, digest.encode("ascii"), hashlib.sha256).hexdigest()
    out: dict[str, Any] = {
        "alg": "HMAC-SHA256",
        "key_id": report_key_id(key),
        "signed_at": iso_utc(time.time()),
        "payload_sha256": digest,
        "signature": sig,
    }
    ed = _ed25519_sig(payload, key)
    if ed:
        out["ed25519"] = ed
    return out


def verify_report_ed25519(
    report: dict[str, Any], public_key_b64: str | None = None
) -> tuple[bool, str | None]:
    """Verifica a assinatura Ed25519 embutida no relatório.

    Sem ``public_key_b64`` confere a consistência com a chave pública embutida (integridade);
    com a chave pública fixada fora de banda (``REPORT_ED25519_PUBLIC_KEY``/``--public-key``)
    confere também a autenticidade. Retorna (ok, erro) ou (False, motivo) se ausente.
    """
    if not isinstance(report, dict):
        return False, "relatório não é um objeto"
    sig = report.get("signature")
    ed = sig.get("ed25519") if isinstance(sig, dict) else None
    if not isinstance(ed, dict):
        return False, "relatório sem assinatura Ed25519"
    if ed.get("alg") != "Ed25519":
        return False, f"algoritmo Ed25519 inválido: {ed.get('alg')!r}"
    embedded = str(ed.get("public_key") or "")
    if not embedded:
        return False, "assinatura Ed25519 sem public_key"
    if public_key_b64 and not hmac.compare_digest(embedded.strip(), public_key_b64.strip()):
        return False, "chave pública Ed25519 não corresponde à esperada"
    payload = {k: v for k, v in report.items() if k != "signature"}
    digest = _sha256_hex(_canonical(payload))
    if not hmac.compare_digest(str(ed.get("payload_sha256", "")), digest):
        return False, "payload_sha256 Ed25519 não confere (relatório alterado)"
    if not verify_ed25519_bytes(bytes.fromhex(digest), str(ed.get("signature", "")), embedded):
        return False, "assinatura Ed25519 inválida"
    return True, None


def sign_report(report: dict[str, Any], key: bytes) -> dict[str, Any]:
    payload = {k: v for k, v in report.items() if k != "signature"}
    return _sign_payload(payload, key)


def verify_report(report: dict[str, Any], key: bytes) -> tuple[bool, str | None]:
    if not isinstance(report, dict):
        return False, "relatório não é um objeto"
    sig = report.get("signature")
    if not isinstance(sig, dict):
        return False, "relatório sem assinatura"
    if sig.get("alg") != "HMAC-SHA256":
        return False, f"algoritmo de assinatura não suportado: {sig.get('alg')!r}"
    if sig.get("key_id") != report_key_id(key):
        return False, "key_id da assinatura não corresponde à chave informada"
    payload = {k: v for k, v in report.items() if k != "signature"}
    digest = _sha256_hex(_canonical(payload))
    if not hmac.compare_digest(str(sig.get("payload_sha256", "")), digest):
        return False, "payload_sha256 não confere (relatório alterado)"
    expected = hmac.new(key, digest.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(str(sig.get("signature", "")), expected):
        return False, "assinatura HMAC não confere"
    return True, None


def build_report_data(state: Any, window: str = "24h") -> dict[str, Any]:
    """Monta o conteúdo do relatório (sem assinatura) a partir do estado atual do broker."""
    if window not in WINDOWS:
        raise ValueError(f"janela inválida: {window!r} (use {', '.join(WINDOWS)})")
    now = time.time()
    policy = state.get_policy()
    stats = state.stats.compute(window, now=now)
    chain = state.audit.verify()
    sessions = [
        {
            "id": s.id, "plane": s.plane, "label": s.label, "gateway": s.gateway,
            "generation": s.generation, "requests": s.requests,
            "exit_pref": s.exit_pref, "exit_label": pref_label(s.exit_pref) if s.exit_pref else None,
            "created_at": s.created_at, "last_used_at": s.last_used_at, "last_exit": s.last_exit,
            "engagement_id": getattr(s, "engagement_id", None),
        }
        for s in state.manager.list()
    ]
    cutoff = now - WINDOWS[window][0]
    blocked_events = {
        "connect_deny", "exec_deny", "rate_limited", "http_error", "connect_error",
        "auto_rotate", "auto_rotate_failed",
    }
    recent_blocked: list[dict[str, Any]] = []
    for e in state.audit.tail(1000):
        if e.get("event") not in blocked_events:
            continue
        ts = parse_ts(e.get("ts"))
        if ts is None or ts < cutoff:
            continue
        item = {k: e.get(k) for k in ("ts", "event", "session", "plane", "target", "detail", "reason", "status", "old_exit_ip", "exit_ip", "actor", "client") if e.get(k) is not None}
        recent_blocked.append(item)
        if len(recent_blocked) >= 40:
            break
    settings = state.settings
    active_eng = state.engagements.active(now=now) if getattr(state, "engagements", None) is not None else None
    engagement_block: dict[str, Any] | None = None
    if active_eng:
        engagement_block = {
            "id": active_eng.get("id"),
            "name": active_eng.get("name"),
            "client": active_eng.get("client"),
            "starts_at": active_eng.get("starts_at"),
            "ends_at": active_eng.get("ends_at"),
            "window_status": active_eng.get("window_status"),
        }
    checkpoint_head = None
    if getattr(state, "checkpoints", None) is not None:
        cps = state.checkpoints.list(limit=1)
        if cps:
            cp = cps[0].get("payload") if isinstance(cps[0].get("payload"), dict) else cps[0]
            checkpoint_head = {
                "id": cp.get("id"),
                "last_seq": cp.get("last_seq"),
                "last_hash": cp.get("last_hash"),
                "created_at": cp.get("created_at"),
            }
    data: dict[str, Any] = {
        "schema": "egress-report/v1",
        "generated_at": iso_utc(now),
        "window": window,
        "window_seconds": WINDOWS[window][0],
        "engagement": engagement_block,
        "system": {"version": __version__, "gateways": state.gateways_info()},
        "scope": {
            "default": "deny",
            "allow": {
                "domains": list(policy.allow_domains),
                "cidrs": [str(n) for n in policy.allow_cidrs],
            },
            "rate_limit": {
                "per_target_rps": policy.rate_limit.per_target_rps,
                "burst": policy.rate_limit.burst,
            },
        },
        "stats": stats,
        "auto_rotate": {
            "enabled": settings.auto_rotate_enabled,
            "threshold": settings.auto_rotate_threshold,
            "window_seconds": settings.auto_rotate_window_seconds,
            "statuses": list(settings.auto_rotate_statuses),
            "burn_ttl_seconds": settings.burn_ttl_seconds,
            "burned_exits_active": state.burned_count(),
            "total_in_window": stats.get("totals", {}).get("auto_rotations", 0),
        },
        "sessions": sessions,
        "recent_blocked": recent_blocked,
        "checkpoint_head": checkpoint_head,
        "audit_chain": {
            "ok": chain.get("ok"), "entries": chain.get("entries"), "hashed": chain.get("hashed"),
            "legacy": chain.get("legacy"), "last_seq": chain.get("last_seq"),
            "last_hash": chain.get("last_hash"), "last_ts": chain.get("last_ts"), "error": chain.get("error"),
        },
    }
    return data


def generate_report(state: Any, window: str = "24h") -> dict[str, Any]:
    data = build_report_data(state, window=window)
    report = dict(data)
    report["signature"] = sign_report(data, state.report_key)
    return report


def verify_audit_jsonl(raw: str | bytes) -> dict[str, Any]:
    """Verifica a cadeia de hashes de um audit.jsonl em memória (mesmas regras de AuditLog.verify)."""
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", errors="replace")
    result: dict[str, Any] = {"ok": True, "entries": 0, "hashed": 0, "legacy": 0, "last_seq": 0, "last_hash": GENESIS_HASH, "error": None}
    chain_started = False
    prev_hash = GENESIS_HASH
    expected_seq = 1
    for lineno, line in enumerate(raw.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        result["entries"] += 1
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            return {**result, "ok": False, "error": f"linha {lineno}: JSON inválido"}
        if not isinstance(entry, dict):
            return {**result, "ok": False, "error": f"linha {lineno}: entrada não é objeto"}
        if "hash" not in entry:
            if chain_started:
                return {**result, "ok": False, "error": f"linha {lineno}: entrada sem hash após início da cadeia"}
            result["legacy"] += 1
            continue
        chain_started = True
        if entry.get("seq") != expected_seq:
            return {**result, "ok": False, "error": f"linha {lineno}: seq {entry.get('seq')!r} != esperado {expected_seq}"}
        if entry.get("prev_hash") != prev_hash:
            return {**result, "ok": False, "error": f"linha {lineno}: prev_hash não encadeia"}
        if entry_hash(entry) != entry.get("hash"):
            return {**result, "ok": False, "error": f"linha {lineno}: hash não confere"}
        prev_hash = entry["hash"]
        result["hashed"] += 1
        result["last_seq"] = entry["seq"]
        result["last_hash"] = entry["hash"]
        expected_seq += 1
    return result


# ------------------------------------------------------------------ render (EN default, PT optional)
_MD_EN = [
    ("# VExShade — Relatório de engajamento", "# VExShade — Engagement report"),
    ("**Gerado em:**", "**Generated at:**"),
    ("**Janela de análise:**", "**Analysis window:**"),
    ("**Versão do VExShade:**", "**VExShade version:**"),
    ("**Assinatura:**", "**Signature:**"),
    ("**Assinatura Ed25519:**", "**Ed25519 signature:**"),
    ("**Engajamento ativo:**", "**Active engagement:**"),
    ("· cliente ", "· client "),
    ("## Escopo autorizado (allowlist)", "## Authorized scope (allowlist)"),
    ("- Domínios: ", "- Domains: "),
    ("(nenhum)", "(none)"),
    ("- Rate limit por alvo: ", "- Rate limit per target: "),
    ("## Estatísticas da janela", "## Window statistics"),
    ("| Métrica | Valor |", "| Metric | Value |"),
    ("### Top alvos", "### Top targets"),
    ("| Alvo | Eventos |", "| Target | Events |"),
    ("(sem alvos na janela)", "(no targets in the window)"),
    ("### Exit IPs usados", "### Exit IPs used"),
    ("| Exit IP | Tipo | País | ASN | Eventos |", "| Exit IP | Type | Country | ASN | Events |"),
    ("(sem exit IPs registrados na janela)", "(no exit IPs recorded in the window)"),
    ("## Auto-rotação / burnlist", "## Auto-rotation / burnlist"),
    ("Rotação automática: ativa", "Automatic rotation: enabled"),
    ("Rotação automática: desligada", "Automatic rotation: disabled"),
    (" em ", " in "),
    ("Auto-rotações na janela: ", "Auto-rotations in window: "),
    ("exits queimados ativos: ", "active burned exits: "),
    ("## Sessões ativas no momento da geração", "## Active sessions at generation time"),
    ("| Sessão | Plano | Rótulo | Gateway | Geração | Requisições | Último exit |", "| Session | Plane | Label | Gateway | Generation | Requests | Last exit |"),
    ("(nenhuma sessão ativa)", "(no active sessions)"),
    ("## Eventos de bloqueio / erro / auto-rotação recentes", "## Recent block / error / auto-rotation events"),
    ("| Quando | Evento | Sessão | Alvo | Detalhe |", "| When | Event | Session | Target | Detail |"),
    ("(nenhum evento de bloqueio/erro na janela)", "(no block/error events in the window)"),
    ("## Cadeia de auditoria", "## Audit chain"),
    ("· entradas: ", "· entries: "),
    ("· com hash: ", "· hashed: "),
    ("· legado: ", "· legacy: "),
    ("· último seq: ", "· last seq: "),
    ("- erro: ", "- error: "),
    ("## Assinatura", "## Signature"),
    ("Verifique o bundle com: `python3 scripts/verify_report.py --bundle <arquivo.zip> --key <chave>`.", "Verify the bundle with: `python3 scripts/verify_report.py --bundle <file.zip> --key <key>`."),
]
_HTML_EN = [
    ('<html lang="pt-BR">', '<html lang="en">'),
    ("<title>VExShade — Relatório de engajamento</title>", "<title>VExShade — Engagement report</title>"),
    ("<h1>VExShade — Relatório de engajamento</h1>", "<h1>VExShade — Engagement report</h1>"),
    ("Gerado em ", "Generated at "),
    (" · janela ", " · window "),
    ("<h2>Escopo autorizado (allowlist)</h2>", "<h2>Authorized scope (allowlist)</h2>"),
    ("<strong>Domínios:</strong>", "<strong>Domains:</strong>"),
    ("<strong>Rate limit por alvo:</strong>", "<strong>Rate limit per target:</strong>"),
    ("(nenhum)", "(none)"),
    ("<h2>Estatísticas da janela</h2>", "<h2>Window statistics</h2>"),
    ("<th>Métrica</th><th>Valor</th>", "<th>Metric</th><th>Value</th>"),
    ("<h2>Top alvos</h2>", "<h2>Top targets</h2>"),
    ("<th>Alvo</th><th>Eventos</th>", "<th>Target</th><th>Events</th>"),
    ("<h2>Exit IPs usados</h2>", "<h2>Exit IPs used</h2>"),
    ("<th>Exit IP</th><th>Tipo</th><th>País</th><th>ASN</th><th>Eventos</th>", "<th>Exit IP</th><th>Type</th><th>Country</th><th>ASN</th><th>Events</th>"),
    ("(sem registros)", "(no records)"),
    ("<h2>Auto-rotação / burnlist</h2>", "<h2>Auto-rotation / burnlist</h2>"),
    ("Rotação automática: ativa", "Automatic rotation: enabled"),
    ("Rotação automática: desligada", "Automatic rotation: disabled"),
    (" em ", " in "),
    ("Auto-rotações na janela: ", "Auto-rotations in window: "),
    ("exits queimados ativos: ", "active burned exits: "),
    ("<h2>Sessões ativas no momento da geração</h2>", "<h2>Active sessions at generation time</h2>"),
    ("<th>Sessão</th><th>Plano</th><th>Rótulo</th><th>Gateway</th><th>Geração</th><th>Requisições</th><th>Último exit</th>", "<th>Session</th><th>Plane</th><th>Label</th><th>Gateway</th><th>Generation</th><th>Requests</th><th>Last exit</th>"),
    ("<h2>Eventos de bloqueio / erro / auto-rotação recentes</h2>", "<h2>Recent block / error / auto-rotation events</h2>"),
    ("<th>Quando</th><th>Evento</th><th>Sessão</th><th>Alvo</th><th>Detalhe</th>", "<th>When</th><th>Event</th><th>Session</th><th>Target</th><th>Detail</th>"),
    ("<h2>Cadeia de auditoria</h2>", "<h2>Audit chain</h2>"),
    ("entradas: ", "entries: "),
    ("com hash: ", "hashed: "),
    ("legado: ", "legacy: "),
    ("último seq: ", "last seq: "),
    (">FALHOU<", ">FAILED<"),
    ("<h2>Assinatura</h2>", "<h2>Signature</h2>"),
    ('Verifique o bundle com <span class="mono">python3 scripts/verify_report.py --bundle &lt;arquivo.zip&gt; --key &lt;chave&gt;</span>.', 'Verify the bundle with <span class="mono">python3 scripts/verify_report.py --bundle &lt;file.zip&gt; --key &lt;key&gt;</span>.'),
]
_PDF_EN = [
    ("VExShade - relatorio de engajamento - pagina ", "VExShade - Engagement report - page "),
    ("VExShade - Relatorio de engajamento", "VExShade - Engagement report"),
    ("Gerado em ", "Generated at "),
    (" | janela ", " | window "),
    ("Escopo autorizado (allowlist)", "Authorized scope (allowlist)"),
    ("Dominios: ", "Domains: "),
    ("(nenhum)", "(none)"),
    ("Rate limit por alvo: ", "Rate limit per target: "),
    ("Estatisticas da janela", "Window statistics"),
    ("eventos na janela", "events in window"),
    ("conexoes permitidas", "allowed connections"),
    ("requisicoes HTTP", "HTTP requests"),
    ("auto-rotacoes", "auto-rotations"),
    ("exit IPs distintos", "distinct exit IPs"),
    ("sessoes criadas", "sessions created"),
    ("sessoes fechadas", "sessions closed"),
    ("sessoes expiradas", "sessions expired"),
    ("execucoes L3", "L3 executions"),
    ("checks de saida", "exit checks"),
    ("Status HTTP: ", "HTTP status: "),
    ("Top alvos", "Top targets"),
    ("evento(s)", "event(s)"),
    ("(sem alvos na janela)", "(no targets in the window)"),
    ("Exit IPs usados", "Exit IPs used"),
    ("(sem exit IPs registrados na janela)", "(no exit IPs recorded in the window)"),
    ("Auto-rotacao / burnlist", "Auto-rotation / burnlist"),
    ("Rotacao automatica: ativa", "Automatic rotation: enabled"),
    ("Rotacao automatica: desligada", "Automatic rotation: disabled"),
    (" em ", " in "),
    ("Auto-rotacoes na janela: ", "Auto-rotations in window: "),
    ("exits queimados ativos: ", "active burned exits: "),
    ("Sessoes ativas no momento da geracao", "Active sessions at generation time"),
    ("(nenhuma sessao ativa)", "(no active sessions)"),
    ("Eventos de bloqueio / erro / auto-rotacao recentes", "Recent block / error / auto-rotation events"),
    (" | sessao ", " | session "),
    (" | alvo ", " | target "),
    ("(nenhum evento de bloqueio/erro na janela)", "(no block/error events in the window)"),
    ("Cadeia de auditoria", "Audit chain"),
    ("entradas: ", "entries: "),
    ("com hash: ", "hashed: "),
    ("legado: ", "legacy: "),
    ("ultimo seq: ", "last seq: "),
    ("FALHOU", "FAILED"),
    ("erro: ", "error: "),
    ("Assinatura", "Signature"),
    ("Verifique o bundle com: python3 scripts/verify_report.py --bundle <arquivo.zip> --key <chave>", "Verify the bundle with: python3 scripts/verify_report.py --bundle <file.zip> --key <key>"),
]


def _is_pt(lang: str | None) -> bool:
    return str(lang or "").lower().startswith("pt")


def _localize(text: str, pairs: list[tuple[str, str]]) -> str:
    for old, new in pairs:
        if old in text:
            text = text.replace(old, new)
    return text


def _localize_md(text: str, lang: str = "en") -> str:
    return text if _is_pt(lang) else _localize(text, _MD_EN)


def _localize_html(text: str, lang: str = "en") -> str:
    return text if _is_pt(lang) else _localize(text, _HTML_EN)


def _localize_pdf_text(text: str, lang: str = "en") -> str:
    return text if _is_pt(lang) else _localize(text, _PDF_EN)


# ------------------------------------------------------------------ render
def _fmt_ts(value: Any) -> str:
    if value is None:
        return "—"
    if isinstance(value, (int, float)):
        return iso_utc(float(value))
    return str(value)


def render_markdown(report: dict[str, Any], lang: str = "en") -> str:
    t = report.get("stats", {}).get("totals", {})
    sig = report.get("signature", {})
    chain = report.get("audit_chain", {})
    scope = report.get("scope", {})
    allow = scope.get("allow", {})
    lines: list[str] = []
    lines.append("# VExShade — Relatório de engajamento")
    lines.append("")
    lines.append(f"- **Gerado em:** {report.get('generated_at')} (UTC)")
    lines.append(f"- **Janela de análise:** {report.get('window')} ({report.get('window_seconds')} s)")
    lines.append(f"- **Versão do VExShade:** {report.get('system', {}).get('version')}")
    lines.append(f"- **Assinatura:** HMAC-SHA256 · key_id `{sig.get('key_id')}` · payload_sha256 `{sig.get('payload_sha256')}`")
    ed = sig.get("ed25519") if isinstance(sig, dict) else None
    if isinstance(ed, dict):
        lines.append(f"- **Assinatura Ed25519:** key_id `{ed.get('key_id')}` · public_key `{ed.get('public_key')}`")
    if report.get("engagement"):
        eng = report["engagement"]
        lines.append(f"- **Engajamento ativo:** {eng.get('name')} (`{eng.get('id')}`) · cliente {eng.get('client') or '—'}")
    lines.append("")
    lines.append("## Escopo autorizado (allowlist)")
    lines.append("")
    lines.append(f"- Domínios: {', '.join(allow.get('domains', [])) or '(nenhum)'}")
    lines.append(f"- CIDRs: {', '.join(allow.get('cidrs', [])) or '(nenhum)'}")
    rl = scope.get("rate_limit", {})
    lines.append(f"- Rate limit por alvo: {rl.get('per_target_rps')} req/s · burst {rl.get('burst')} (default: deny)")
    lines.append("")
    lines.append("## Estatísticas da janela")
    lines.append("")
    lines.append("| Métrica | Valor |")
    lines.append("|---|---|")
    for key in (
        "events", "allowed", "http_requests", "denied", "errors", "auto_rotations",
        "exit_ips_distinct", "sessions_created", "sessions_closed", "sessions_expired",
        "exec_allowed", "egress_checks",
    ):
        lines.append(f"| {key} | {t.get(key, 0)} |")
    hs = report.get("stats", {}).get("http_status", {})
    lines.append(f"| http_status | 2xx={hs.get('2xx', 0)} 3xx={hs.get('3xx', 0)} 4xx={hs.get('4xx', 0)} 5xx={hs.get('5xx', 0)} |")
    lines.append("")
    lines.append("### Top alvos")
    lines.append("")
    tops = report.get("stats", {}).get("top_targets", [])
    if tops:
        lines.append("| Alvo | Eventos |")
        lines.append("|---|---|")
        for x in tops:
            lines.append(f"| {x.get('target')} | {x.get('count')} |")
    else:
        lines.append("(sem alvos na janela)")
    lines.append("")
    lines.append("### Exit IPs usados")
    lines.append("")
    exits = report.get("stats", {}).get("exit_ips", [])
    if exits:
        lines.append("| Exit IP | Tipo | País | ASN | Eventos |")
        lines.append("|---|---|---|---|---|")
        for x in exits:
            lines.append(
                f"| {x.get('ip')} | {'tor' if x.get('is_tor') else ('vpn' if x.get('is_tor') is False else '?')} | "
                f"{x.get('country', '—')} | {x.get('asn', '—')} | {x.get('count')} |"
            )
    else:
        lines.append("(sem exit IPs registrados na janela)")
    lines.append("")
    ar = report.get("auto_rotate", {})
    lines.append("## Auto-rotação / burnlist")
    lines.append("")
    lines.append(f"- Rotação automática: {'ativa' if ar.get('enabled') else 'desligada'} · {ar.get('threshold')}× status {ar.get('statuses')} em {ar.get('window_seconds')}s")
    lines.append(f"- Auto-rotações na janela: {ar.get('total_in_window')} · exits queimados ativos: {ar.get('burned_exits_active')} · TTL burnlist: {ar.get('burn_ttl_seconds')}s")
    lines.append("")
    lines.append("## Sessões ativas no momento da geração")
    lines.append("")
    sessions = report.get("sessions", [])
    if sessions:
        lines.append("| Sessão | Plano | Rótulo | Gateway | Geração | Requisições | Último exit |")
        lines.append("|---|---|---|---|---|---|---|")
        for s in sessions:
            le = s.get("last_exit") or {}
            lines.append(
                f"| {s.get('id')} | {s.get('plane')} | {s.get('label') or '—'} | {s.get('gateway') or '—'} | "
                f"{s.get('generation')} | {s.get('requests')} | {le.get('ip', '—')} |"
            )
    else:
        lines.append("(nenhuma sessão ativa)")
    lines.append("")
    lines.append("## Eventos de bloqueio / erro / auto-rotação recentes")
    lines.append("")
    blocked = report.get("recent_blocked", [])
    if blocked:
        lines.append("| Quando | Evento | Sessão | Alvo | Detalhe |")
        lines.append("|---|---|---|---|---|")
        for e in blocked[:30]:
            detail = str(e.get("detail") or "").replace("|", "\\|")[:120]
            lines.append(f"| {e.get('ts')} | {e.get('event')} | {e.get('session') or '—'} | {e.get('target') or '—'} | {detail} |")
    else:
        lines.append("(nenhum evento de bloqueio/erro na janela)")
    lines.append("")
    lines.append("## Cadeia de auditoria")
    lines.append("")
    lines.append(f"- verify: {'OK' if chain.get('ok') else 'FALHOU'} · entradas: {chain.get('entries')} · com hash: {chain.get('hashed')} · legado: {chain.get('legacy')}")
    lines.append(f"- último seq: {chain.get('last_seq')} · last_hash: `{chain.get('last_hash')}`")
    if chain.get("error"):
        lines.append(f"- erro: {chain.get('error')}")
    lines.append("")
    lines.append("## Assinatura")
    lines.append("")
    lines.append(f"- alg: {sig.get('alg')}")
    lines.append(f"- key_id: `{sig.get('key_id')}`")
    lines.append(f"- payload_sha256: `{sig.get('payload_sha256')}`")
    lines.append(f"- signature (HMAC-SHA256): `{sig.get('signature')}`")
    ed = sig.get("ed25519")
    if isinstance(ed, dict):
        lines.append(f"- alg (Ed25519): {ed.get('alg')} · key_id: `{ed.get('key_id')}`")
        lines.append(f"- public_key (Ed25519): `{ed.get('public_key')}`")
        lines.append(f"- signature (Ed25519): `{ed.get('signature')}`")
    lines.append("")
    lines.append("Verifique o bundle com: `python3 scripts/verify_report.py --bundle <arquivo.zip> --key <chave>`.")
    lines.append("")
    return _localize_md("\n".join(lines), lang)


def _h(value: Any) -> str:
    return html.escape(str(value if value is not None else "—"), quote=True)


def _table(headers: list[str], rows: list[list[Any]]) -> str:
    if not rows:
        return '<p class="muted">(sem registros)</p>'
    out = ["<table><thead><tr>"]
    out += [f"<th>{_h(x)}</th>" for x in headers]
    out.append("</tr></thead><tbody>")
    for row in rows:
        out.append("<tr>" + "".join(f"<td>{_h(c)}</td>" for c in row) + "</tr>")
    out.append("</tbody></table>")
    return "".join(out)


def render_html(report: dict[str, Any], lang: str = "en") -> str:
    t = report.get("stats", {}).get("totals", {})
    sig = report.get("signature", {})
    ed = sig.get("ed25519") if isinstance(sig, dict) else None
    chain = report.get("audit_chain", {})
    scope = report.get("scope", {})
    allow = scope.get("allow", {})
    ar = report.get("auto_rotate", {})
    hs = report.get("stats", {}).get("http_status", {})
    stat_rows = [[k, t.get(k, 0)] for k in (
        "events", "allowed", "http_requests", "denied", "errors", "auto_rotations",
        "exit_ips_distinct", "sessions_created", "sessions_closed", "sessions_expired",
        "exec_allowed", "egress_checks",
    )]
    stat_rows.append(["http_status", f"2xx={hs.get('2xx', 0)} 3xx={hs.get('3xx', 0)} 4xx={hs.get('4xx', 0)} 5xx={hs.get('5xx', 0)}"])
    tops = [[x.get("target"), x.get("count")] for x in report.get("stats", {}).get("top_targets", [])]
    exits = [[x.get("ip"), ("tor" if x.get("is_tor") else ("vpn" if x.get("is_tor") is False else "?")),
              x.get("country", "—"), x.get("asn", "—"), x.get("count")]
             for x in report.get("stats", {}).get("exit_ips", [])]
    sessions = [[s.get("id"), s.get("plane"), s.get("label") or "—", s.get("gateway") or "—",
                 s.get("generation"), s.get("requests"), (s.get("last_exit") or {}).get("ip", "—")]
                for s in report.get("sessions", [])]
    blocked = [[e.get("ts"), e.get("event"), e.get("session") or "—", e.get("target") or "—",
                str(e.get("detail") or "")[:140]] for e in report.get("recent_blocked", [])[:30]]
    html_out = f"""<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8"><title>VExShade — Relatório de engajamento</title>
<style>
 body {{ font: 13px/1.55 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; color: #1d1d1f; background: #ffffff; max-width: 980px; margin: 24px auto; padding: 0 18px; }}
 h1 {{ font-size: 22px; margin-bottom: 4px; }} h2 {{ font-size: 16px; margin-top: 26px; border-bottom: 1px solid #e3e4e8; padding-bottom: 4px; color: #1d1d1f; }}
 table {{ border-collapse: collapse; width: 100%; margin: 8px 0 14px; font-size: 12px; }}
 th, td {{ border: 1px solid #e3e4e8; padding: 5px 7px; text-align: left; vertical-align: top; word-break: break-word; }}
 th {{ background: #f5f5f7; color: #6e6e73; }} code, .mono {{ font-family: ui-monospace, Menlo, Consolas, monospace; font-size: 11.5px; word-break: break-all; }}
 .muted {{ color: #6e6e73; }} .sig {{ background: #f5f5f7; border: 1px solid #e3e4e8; border-radius: 6px; padding: 10px 12px; word-break: break-all; }}
 .ok {{ color: #1d1d1f; font-weight: 600; }} .bad {{ color: #d70015; font-weight: 600; }}
 @media print {{ body {{ margin: 0; max-width: none; font-size: 11px; }} h2 {{ page-break-after: avoid; }} table {{ page-break-inside: auto; }} tr {{ page-break-inside: avoid; }} }}
</style></head><body>
<h1>VExShade — Relatório de engajamento</h1>
<p class="muted">Gerado em {_h(report.get('generated_at'))} (UTC) · janela {_h(report.get('window'))} ({_h(report.get('window_seconds'))} s) · VExShade v{_h(report.get('system', {}).get('version'))}</p>
<h2>Escopo autorizado (allowlist)</h2>
<p><strong>Domínios:</strong> {_h(', '.join(allow.get('domains', [])) or '(nenhum)')}<br>
<strong>CIDRs:</strong> {_h(', '.join(allow.get('cidrs', [])) or '(nenhum)')}<br>
<strong>Rate limit por alvo:</strong> {_h(scope.get('rate_limit', {}).get('per_target_rps'))} req/s · burst {_h(scope.get('rate_limit', {}).get('burst'))} · default: deny</p>
<h2>Estatísticas da janela</h2>
{_table(['Métrica', 'Valor'], stat_rows)}
<h2>Top alvos</h2>
{_table(['Alvo', 'Eventos'], tops)}
<h2>Exit IPs usados</h2>
{_table(['Exit IP', 'Tipo', 'País', 'ASN', 'Eventos'], exits)}
<h2>Auto-rotação / burnlist</h2>
<p>Rotação automática: {'ativa' if ar.get('enabled') else 'desligada'} · {_h(ar.get('threshold'))}× status {_h(ar.get('statuses'))} em {_h(ar.get('window_seconds'))}s<br>
Auto-rotações na janela: {_h(ar.get('total_in_window'))} · exits queimados ativos: {_h(ar.get('burned_exits_active'))} · TTL burnlist: {_h(ar.get('burn_ttl_seconds'))}s</p>
<h2>Sessões ativas no momento da geração</h2>
{_table(['Sessão', 'Plano', 'Rótulo', 'Gateway', 'Geração', 'Requisições', 'Último exit'], sessions)}
<h2>Eventos de bloqueio / erro / auto-rotação recentes</h2>
{_table(['Quando', 'Evento', 'Sessão', 'Alvo', 'Detalhe'], blocked)}
<h2>Cadeia de auditoria</h2>
<p>verify: <span class="{'ok' if chain.get('ok') else 'bad'}">{'OK' if chain.get('ok') else 'FALHOU'}</span> · entradas: {_h(chain.get('entries'))} · com hash: {_h(chain.get('hashed'))} · legado: {_h(chain.get('legacy'))}<br>
último seq: {_h(chain.get('last_seq'))} · last_hash: <span class="mono">{_h(chain.get('last_hash'))}</span></p>
<h2>Assinatura</h2>
<div class="sig mono">alg: {_h(sig.get('alg'))}<br>key_id: {_h(sig.get('key_id'))}<br>payload_sha256: {_h(sig.get('payload_sha256'))}<br>signature: {_h(sig.get('signature'))}{(("<br><br>alg: " + _h(ed.get("alg")) + "<br>key_id: " + _h(ed.get("key_id")) + "<br>public_key: " + _h(ed.get("public_key")) + "<br>signature: " + _h(ed.get("signature"))) if isinstance(ed, dict) else "")}</div>
<p class="muted">Verifique o bundle com <span class="mono">python3 scripts/verify_report.py --bundle &lt;arquivo.zip&gt; --key &lt;chave&gt;</span>.</p>
</body></html>"""
    return _localize_html(html_out, lang)


# ------------------------------------------------------------------ PDF (puro Python)
def _pdf_escape(text: Any) -> str:
    """Sanitiza para WinAnsi/cp1252 e escapa parênteses/barra para string literal PDF."""
    raw = str(text if text is not None else "—")
    safe = raw.encode("cp1252", errors="replace").decode("cp1252")
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _pdf_wrap(text: Any, width: int) -> list[str]:
    """Quebra texto em linhas de até ``width`` caracteres (palavra a palavra quando possível)."""
    s = str(text if text is not None else "")
    if not s:
        return [""]
    out: list[str] = []
    for raw_line in s.replace("\r", "").split("\n"):
        line = raw_line
        while len(line) > width:
            cut = line.rfind(" ", 0, width + 1)
            if cut <= width // 3:
                cut = width
            out.append(line[:cut].rstrip())
            line = line[cut:].lstrip()
        out.append(line)
    return out or [""]


class _PdfBuilder:
    """Gerador mínimo de PDF A4 com texto (sem dependências): Helvetica, negrito e Courier."""

    PAGE_W = 595.28
    PAGE_H = 841.89
    MARGIN_X = 42.0
    TOP = 54.0
    BOTTOM = 48.0

    def __init__(self, translate=None) -> None:
        self.pages: list[list[str]] = []
        self.ops: list[str] = []
        self.y = 0.0
        self.translate = translate
        self._new_page()

    def _new_page(self) -> None:
        if self.pages:
            self._footer()
        self.ops = []
        self.pages.append(self.ops)
        self.y = self.PAGE_H - self.TOP

    def _footer(self) -> None:
        n = len(self.pages)
        footer = f"VExShade - relatorio de engajamento - pagina {n}"
        if self.translate:
            footer = self.translate(footer)
        self.ops.append(
            f"BT /F1 7.5 Tf 0.45 0.50 0.56 rg {self.MARGIN_X:.2f} 26 Td "
            f"({_pdf_escape(footer)}) Tj ET"
        )

    def _ensure(self, needed: float) -> None:
        if self.y - needed < self.BOTTOM:
            self._new_page()

    def space(self, amount: float = 5.0) -> None:
        self.y -= amount

    def line(self, text: Any, size: float = 9.0, font: str = "F1", color: tuple[float, float, float] = (0.10, 0.13, 0.17), indent: float = 0.0) -> None:
        if self.translate and text is not None:
            text = self.translate(str(text))
        font_width = 0.60 if font == "F3" else 0.52
        max_chars = max(20, int((self.PAGE_W - 2 * self.MARGIN_X - indent) / (size * font_width)))
        for part in _pdf_wrap(text, max_chars):
            self._ensure(size + 3.0)
            r, g, b = color
            self.ops.append(
                f"BT /{font} {size:.1f} Tf {r:.3f} {g:.3f} {b:.3f} rg "
                f"{self.MARGIN_X + indent:.2f} {self.y:.2f} Td ({_pdf_escape(part)}) Tj ET"
            )
            self.y -= size + 2.6

    def heading(self, text: Any) -> None:
        self.space(6.0)
        self.line(text, size=11.5, font="F2", color=(0.11, 0.11, 0.12))
        self.ops.append(
            f"0.84 0.85 0.87 RG 0.6 w {self.MARGIN_X:.2f} {self.y + 2.0:.2f} m "
            f"{self.PAGE_W - self.MARGIN_X:.2f} {self.y + 2.0:.2f} l S"
        )
        self.space(2.0)

    def mono(self, text: Any) -> None:
        self.line(text, size=7.6, font="F3", color=(0.15, 0.19, 0.24), indent=6.0)

    def build(self) -> bytes:
        self._footer()
        objects: list[bytes] = []
        # 1 catalog, 2 pages, 3-5 fontes
        objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
        page_ids: list[tuple[int, int]] = []
        # ids: pages = 3 + 2*i, contents = 4 + 2*i (catalog=1, pages=2, fonts=3,4,5? vamos calcular)
        # Na verdade: 1 Catalog, 2 Pages, 3 F1, 4 F2, 5 F3, 6.. Page/Contents
        n_pages = len(self.pages)
        first_page_id = 6
        page_ids = [(first_page_id + 2 * i, first_page_id + 2 * i + 1) for i in range(n_pages)]
        kids = " ".join(f"{pid} 0 R" for pid, _ in page_ids)
        objects.append(f"<< /Type /Pages /Count {n_pages} /Kids [{kids}] >>".encode("ascii"))
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")
        for (pid, cid), ops in zip(page_ids, self.pages):
            content = ("\n".join(ops) + "\n").encode("latin-1", errors="replace")
            objects.append(
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {self.PAGE_W:.2f} {self.PAGE_H:.2f}] "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents {cid} 0 R >>".encode("ascii")
            )
            objects.append(
                f"<< /Length {len(content)} >>\nstream\n".encode("ascii") + content + b"endstream"
            )
        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets: list[int] = [0]
        for idx, obj in enumerate(objects, start=1):
            offsets.append(len(out))
            out.extend(f"{idx} 0 obj\n".encode("ascii"))
            out.extend(obj)
            out.extend(b"\nendobj\n")
        xref_pos = len(out)
        out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
        out.extend(b"0000000000 65535 f \n")
        for off in offsets[1:]:
            out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
        out.extend(
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
        )
        return bytes(out)


def render_pdf(report: dict[str, Any], lang: str = "en") -> bytes:
    """Gera o relatório assinado em PDF (texto selecionável, sem dependências externas)."""
    pdf = _PdfBuilder(translate=(lambda t: _localize_pdf_text(t, lang)) if not _is_pt(lang) else None)
    t = report.get("stats", {}).get("totals", {})
    sig = report.get("signature") or {}
    chain = report.get("audit_chain") or {}
    scope = report.get("scope") or {}
    allow = scope.get("allow") or {}
    ar = report.get("auto_rotate") or {}
    hs = report.get("stats", {}).get("http_status", {})

    pdf.line("VExShade - Relatorio de engajamento", size=18.0, font="F2", color=(0.09, 0.07, 0.06))
    pdf.line(f"Gerado em {report.get('generated_at')} (UTC) | janela {report.get('window')} ({report.get('window_seconds')} s) | VExShade v{report.get('system', {}).get('version')}", size=8.5, color=(0.35, 0.40, 0.46))
    pdf.line(f"Assinatura HMAC-SHA256 | key_id {sig.get('key_id')} | payload_sha256 {sig.get('payload_sha256')}", size=7.6, font="F3", color=(0.30, 0.34, 0.40))

    pdf.heading("Escopo autorizado (allowlist)")
    pdf.line("Dominios: " + (", ".join(allow.get("domains", [])) or "(nenhum)"))
    pdf.line("CIDRs: " + (", ".join(allow.get("cidrs", [])) or "(nenhum)"))
    rl = scope.get("rate_limit", {})
    pdf.line(f"Rate limit por alvo: {rl.get('per_target_rps')} req/s | burst {rl.get('burst')} | default: deny")

    pdf.heading("Estatisticas da janela")
    stat_rows = [
        ("events", "eventos na janela"), ("allowed", "conexoes permitidas"), ("http_requests", "requisicoes HTTP"),
        ("denied", "negadas"), ("errors", "erros"), ("auto_rotations", "auto-rotacoes"),
        ("exit_ips_distinct", "exit IPs distintos"), ("sessions_created", "sessoes criadas"),
        ("sessions_closed", "sessoes fechadas"), ("sessions_expired", "sessoes expiradas"),
        ("exec_allowed", "execucoes L3"), ("egress_checks", "checks de saida"),
    ]
    for key, label in stat_rows:
        pdf.line(f"{label}: {t.get(key, 0)}", size=8.6)
    pdf.line(f"Status HTTP: 2xx={hs.get('2xx', 0)}  3xx={hs.get('3xx', 0)}  4xx={hs.get('4xx', 0)}  5xx={hs.get('5xx', 0)}", size=8.6)

    pdf.heading("Top alvos")
    tops = report.get("stats", {}).get("top_targets", [])
    if tops:
        for x in tops:
            pdf.line(f"- {x.get('target')}: {x.get('count')} evento(s)", size=8.6)
    else:
        pdf.line("(sem alvos na janela)", size=8.6, color=(0.45, 0.50, 0.56))

    pdf.heading("Exit IPs usados")
    exits = report.get("stats", {}).get("exit_ips", [])
    if exits:
        for x in exits:
            kind = "tor" if x.get("is_tor") else ("vpn" if x.get("is_tor") is False else "?")
            extra = " | ".join(str(v) for v in (x.get("country"), x.get("asn"), x.get("org")) if v)
            pdf.line(f"- {x.get('ip')} [{kind}] {extra} - {x.get('count')} evento(s)".replace("  ", " "), size=8.6)
    else:
        pdf.line("(sem exit IPs registrados na janela)", size=8.6, color=(0.45, 0.50, 0.56))

    pdf.heading("Auto-rotacao / burnlist")
    pdf.line(
        f"Rotacao automatica: {'ativa' if ar.get('enabled') else 'desligada'} | "
        f"{ar.get('threshold')}x status {ar.get('statuses')} em {ar.get('window_seconds')}s"
    )
    pdf.line(
        f"Auto-rotacoes na janela: {ar.get('total_in_window')} | exits queimados ativos: "
        f"{ar.get('burned_exits_active')} | TTL burnlist: {ar.get('burn_ttl_seconds')}s"
    )

    pdf.heading("Sessoes ativas no momento da geracao")
    sessions = report.get("sessions", [])
    if sessions:
        for s in sessions:
            le = (s.get("last_exit") or {}).get("ip", "-")
            pdf.line(
                f"- {s.get('id')} | {s.get('plane')} | {s.get('label') or '-'} | gw {s.get('gateway') or '-'} | "
                f"g{s.get('generation')} | {s.get('requests')} req | exit {le}",
                size=8.3,
            )
    else:
        pdf.line("(nenhuma sessao ativa)", size=8.6, color=(0.45, 0.50, 0.56))

    pdf.heading("Eventos de bloqueio / erro / auto-rotacao recentes")
    blocked = report.get("recent_blocked", [])
    if blocked:
        for e in blocked[:40]:
            detail = str(e.get("detail") or "")[:130]
            pdf.line(
                f"- {e.get('ts')} | {e.get('event')} | sessao {e.get('session') or '-'} | alvo {e.get('target') or '-'} | {detail}",
                size=7.9,
            )
    else:
        pdf.line("(nenhum evento de bloqueio/erro na janela)", size=8.6, color=(0.45, 0.50, 0.56))

    pdf.heading("Cadeia de auditoria")
    pdf.line(
        f"verify: {'OK' if chain.get('ok') else 'FALHOU'} | entradas: {chain.get('entries')} | "
        f"com hash: {chain.get('hashed')} | legado: {chain.get('legacy')} | ultimo seq: {chain.get('last_seq')}"
    )
    pdf.mono(f"last_hash: {chain.get('last_hash')}")
    if chain.get("error"):
        pdf.line(f"erro: {chain.get('error')}", color=(0.72, 0.15, 0.15))

    pdf.heading("Assinatura")
    pdf.mono(f"alg: {sig.get('alg')}")
    pdf.mono(f"key_id: {sig.get('key_id')}")
    pdf.mono(f"payload_sha256: {sig.get('payload_sha256')}")
    pdf.mono(f"signature: {sig.get('signature')}")
    ed = sig.get("ed25519")
    if isinstance(ed, dict):
        pdf.space(3.0)
        pdf.mono(f"alg: {ed.get('alg')} | key_id: {ed.get('key_id')}")
        pdf.mono(f"public_key: {ed.get('public_key')}")
        pdf.mono(f"signature: {ed.get('signature')}")
    pdf.space(4.0)
    pdf.line("Verifique o bundle com: python3 scripts/verify_report.py --bundle <arquivo.zip> --key <chave>", size=8.0, color=(0.35, 0.40, 0.46))
    return pdf.build()


# ------------------------------------------------------------------ bundle
def build_bundle(state: Any, report: dict[str, Any], lang: str = "en") -> bytes:
    """ZIP com relatório (json/md/html), audit.jsonl completo e manifest.json assinado."""
    files: dict[str, bytes] = {
        "report.json": json.dumps(report, ensure_ascii=False, indent=2).encode("utf-8"),
        "report.md": render_markdown(report, lang).encode("utf-8"),
        "report.html": render_html(report, lang).encode("utf-8"),
        "report.pdf": render_pdf(report, lang),
        "audit.jsonl": state.audit.export_text().encode("utf-8"),
    }
    manifest: dict[str, Any] = {
        "bundle": "egress-bundle/v1",
        "generated_at": iso_utc(time.time()),
        "window": report.get("window"),
        "files": {
            name: {"sha256": _sha256_hex(data), "size": len(data)} for name, data in sorted(files.items())
        },
        "report_signature": report.get("signature"),
        "audit_chain": report.get("audit_chain"),
    }
    manifest["signature"] = _sign_payload(manifest, state.report_key)
    files["manifest.json"] = json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name in ("report.json", "report.md", "report.html", "report.pdf", "audit.jsonl", "manifest.json"):
            zf.writestr(name, files[name])
    return buf.getvalue()


def verify_bundle(zip_bytes: bytes, key: bytes, public_key_b64: str | None = None) -> dict[str, Any]:
    """Verifica estrutura, hashes, assinaturas (HMAC + Ed25519) e cadeia do audit.jsonl.

    ``public_key_b64`` opcional fixa a chave pública Ed25519 esperada (verificação assimétrica
    com confiança fora de banda); sem ela, usa a pública derivada de ``key``.
    """
    expected_pub = (public_key_b64 or "").strip() or (ed25519_public_key_b64(key) or "")
    checks: dict[str, Any] = {
        "files": False,
        "manifest_signature": False,
        "report_signature": False,
        "report_ed25519": False,
        "manifest_ed25519": False,
        "audit_chain": False,
    }
    errors: list[str] = []
    try:
        zf = zipfile.ZipFile(io.BytesIO(zip_bytes))
        names = set(zf.namelist())
        required = {"report.json", "report.md", "report.html", "report.pdf", "audit.jsonl", "manifest.json"}
        missing = required - names
        if missing:
            return {"ok": False, "checks": checks, "errors": [f"arquivos ausentes no bundle: {sorted(missing)}"]}
        data = {n: zf.read(n) for n in required}
        manifest = json.loads(data["manifest.json"].decode("utf-8"))
        report = json.loads(data["report.json"].decode("utf-8"))
    except Exception as exc:
        return {"ok": False, "checks": checks, "errors": [f"bundle inválido: {exc}"]}

    # 1) hashes dos arquivos
    files_ok = True
    listed = manifest.get("files") if isinstance(manifest, dict) else None
    for name in ("report.json", "report.md", "report.html", "report.pdf", "audit.jsonl"):
        meta = (listed or {}).get(name) or {}
        if meta.get("sha256") != _sha256_hex(data[name]) or meta.get("size") != len(data[name]):
            files_ok = False
            errors.append(f"hash/tamanho divergente para {name}")
    checks["files"] = files_ok

    # 2) assinatura do manifesto
    msig = manifest.get("signature") if isinstance(manifest, dict) else None
    if isinstance(msig, dict) and msig.get("alg") == "HMAC-SHA256":
        base = {k: v for k, v in manifest.items() if k != "signature"}
        digest = _sha256_hex(_canonical(base))
        expected = hmac.new(key, digest.encode("ascii"), hashlib.sha256).hexdigest()
        ok_m = hmac.compare_digest(str(msig.get("signature", "")), expected) and digest == msig.get("payload_sha256")
        checks["manifest_signature"] = bool(ok_m)
        if not ok_m:
            errors.append("assinatura do manifesto não confere")
    else:
        errors.append("manifesto sem assinatura HMAC-SHA256")

    # 2b) Ed25519 do manifesto (assimétrica)
    if HAVE_ED25519:
        if isinstance(msig, dict) and isinstance(msig.get("ed25519"), dict):
            ed_m = msig["ed25519"]
            base = {k: v for k, v in manifest.items() if k != "signature"}
            digest_m = _sha256_hex(_canonical(base))
            ok_me = (
                bool(expected_pub)
                and hmac.compare_digest(str(ed_m.get("public_key", "")), expected_pub)
                and digest_m == ed_m.get("payload_sha256")
                and verify_ed25519_bytes(bytes.fromhex(digest_m), str(ed_m.get("signature", "")), expected_pub)
            )
            checks["manifest_ed25519"] = bool(ok_me)
            if not ok_me:
                errors.append("assinatura Ed25519 do manifesto não confere")
        else:
            errors.append("manifesto sem assinatura Ed25519")
    else:
        checks["manifest_ed25519"] = True

    # 3) assinatura do relatório
    ok_r, err_r = verify_report(report, key)
    checks["report_signature"] = ok_r
    if not ok_r:
        errors.append(f"assinatura do relatório: {err_r}")
    if HAVE_ED25519:
        ok_re, err_re = verify_report_ed25519(report, expected_pub or None)
        checks["report_ed25519"] = ok_re
        if not ok_re:
            errors.append(f"assinatura Ed25519 do relatório: {err_re}")
    else:
        checks["report_ed25519"] = True

    # 4) cadeia de auditoria do audit.jsonl
    chain = verify_audit_jsonl(data["audit.jsonl"])
    checks["audit_chain"] = bool(chain.get("ok"))
    if not chain.get("ok"):
        errors.append(f"cadeia de auditoria: {chain.get('error')}")
    else:
        # confere o cabeçalho da cadeia declarado no relatório/manifesto
        rep_chain = report.get("audit_chain") or {}
        if rep_chain.get("last_hash") != chain.get("last_hash") or rep_chain.get("last_seq") != chain.get("last_seq"):
            checks["audit_chain"] = False
            errors.append("cabeçalho da cadeia no relatório difere do audit.jsonl do bundle")

    ok = all(checks.values()) and not errors
    return {
        "ok": ok,
        "checks": checks,
        "errors": errors,
        "window": report.get("window"),
        "generated_at": report.get("generated_at"),
        "report_generated_at": report.get("generated_at"),
        "audit_chain": chain,
        "key_id": (report.get("signature") or {}).get("key_id"),
        "ed25519_public_key": expected_pub or None,
        "ed25519_key_id": (ed25519_key_id(expected_pub) if expected_pub else None),
    }
