#!/usr/bin/env python3
"""Verifica um relatório assinado do egress ou um bundle de evidências (ZIP).

Uso:
  python3 scripts/verify_report.py --bundle vexshade-report-20261228-120000.zip --key "$REPORT_SIGNING_KEY"
  python3 scripts/verify_report.py --report report.json --key "$BROKER_TOKEN"
  python3 scripts/verify_report.py --report report.json --public-key "$PUBLIC_KEY_B64"   # só Ed25519

A chave é a mesma usada pelo broker: REPORT_SIGNING_KEY (recomendado) ou BROKER_TOKEN
(quando REPORT_SIGNING_KEY não está definido, o broker deriva a chave do BROKER_TOKEN).
Se --key não for informado, lê REPORT_SIGNING_KEY ou BROKER_TOKEN do ambiente.
Saída: resumo legível (ou JSON com --json); código 0 se válido, 1 se inválido.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from egress.broker.report import (  # noqa: E402
    derive_signing_key,
    report_key_id,
    verify_bundle,
    verify_report,
    verify_report_ed25519,
)


def _read_key(args: argparse.Namespace) -> str:
    key = (args.key or "").strip()
    if not key:
        key = (os.environ.get("REPORT_SIGNING_KEY") or os.environ.get("BROKER_TOKEN") or "").strip()
    return key


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verifica relatório/bundle assinado do egress (HMAC-SHA256 + Ed25519).")
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--bundle", help="arquivo .zip gerado por GET /api/report/bundle")
    src.add_argument("--report", help="arquivo report.json gerado por GET /api/report?format=json")
    parser.add_argument("--key", help="REPORT_SIGNING_KEY (ou BROKER_TOKEN se a chave do relatório for derivada dele)")
    parser.add_argument(
        "--public-key",
        help="chave pública Ed25519 (base64, ex.: REPORT_ED25519_PUBLIC_KEY) para verificação assimétrica",
    )
    parser.add_argument("--json", action="store_true", help="imprime o resultado em JSON")
    args = parser.parse_args(argv)

    material = _read_key(args)
    public_key = (args.public_key or os.environ.get("REPORT_ED25519_PUBLIC_KEY") or "").strip() or None
    if not material and not (public_key and args.report):
        print("erro: informe --key ou defina REPORT_SIGNING_KEY/BROKER_TOKEN no ambiente", file=sys.stderr)
        return 2
    # O broker usa REPORT_SIGNING_KEY quando definido; se só houver BROKER_TOKEN, deriva dele.
    # Como a derivação é sempre sha256("egress-report-key:" + material), o mesmo material produz a mesma chave.
    has_key = bool(material)
    key = derive_signing_key(material, material) if has_key else b""

    if args.bundle:
        path = Path(args.bundle)
        try:
            blob = path.read_bytes()
        except OSError as exc:
            print(f"erro: não foi possível ler {path}: {exc}", file=sys.stderr)
            return 2
        result = verify_bundle(blob, key, public_key_b64=public_key) if has_key else {
            "ok": False, "checks": {}, "errors": ["bundle exige --key (HMAC) além da chave pública"], "mode": "bundle"
        }
        if public_key:
            result = dict(result)
            result["ed25519_public_key"] = public_key
        mode = "bundle"
    else:
        path = Path(args.report)
        try:
            report = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"erro: não foi possível ler {path}: {exc}", file=sys.stderr)
            return 2
        if has_key:
            ok, err = verify_report(report, key)
            checks = {"report_signature": ok}
            errors = [err] if err else []
        else:
            checks, errors = {}, []
        if public_key:
            ok_ed, err_ed = verify_report_ed25519(report, public_key)
            checks["report_ed25519"] = ok_ed
            if not ok_ed:
                errors.append(err_ed or "assinatura Ed25519 inválida")
        ok = bool(checks) and all(checks.values()) and not errors
        result = {
            "ok": ok,
            "checks": checks,
            "errors": errors,
            "window": report.get("window") if isinstance(report, dict) else None,
            "generated_at": report.get("generated_at") if isinstance(report, dict) else None,
            "key_id": (report.get("signature") or {}).get("key_id") if isinstance(report, dict) else None,
        }
        mode = "report"

    result = dict(result)
    result["mode"] = mode
    result["file"] = str(path)
    if has_key:
        result["expected_key_id"] = report_key_id(key)

    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(f"[{'OK' if result.get('ok') else 'FALHOU'}] {mode}: {path}")
        for name, ok in (result.get("checks") or {}).items():
            print(f"  {'✓' if ok else '✗'} {name}")
        if result.get("key_id") and has_key:
            print(f"  key_id: {result.get('key_id')} (esperado: {result.get('expected_key_id')})")
        if result.get("ed25519_key_id"):
            print(f"  ed25519 key_id: {result.get('ed25519_key_id')}")
        if result.get("window"):
            print(f"  janela: {result.get('window')} · gerado em {result.get('generated_at')}")
        chain = result.get("audit_chain") or {}
        if chain:
            print(
                f"  auditoria: {'íntegra' if chain.get('ok') else 'QUEBRADA'} · "
                f"{chain.get('entries')} entradas · último seq {chain.get('last_seq')}"
            )
        for err in result.get("errors") or []:
            print(f"  erro: {err}")
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
