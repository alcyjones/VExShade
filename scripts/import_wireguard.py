#!/usr/bin/env python3
"""Importa um perfil WireGuard (.conf, formato wg-quick) para o gateway L3 direto do egress.

Uso típico com a Mullvad (que desde 15/01/2026 só oferece WireGuard):
  python3 scripts/import_wireguard.py --name gw-1 \\
    --input ~/Downloads/mullvad_wireguard_macos_br_sao/br-sao-wg-201.conf

O script valida o perfil (full-tunnel 0.0.0.0/0, chaves, endpoint), remove PostUp/PreUp/PostDown/
SaveConfig e chaves desconhecidas, e grava configs/vpn/active/<nome>.wg.conf com permissão 600.

Importante (privacidade): no modo WireGuard direto o alvo vê o IP do servidor VPN, mas o provedor
VPN vê o seu IP real (não há salto Tor). Para esconder também do provedor, use um perfil OpenVPN
TCP 443 com scripts/import_ovpn.py (VPN sobre Tor).
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from egress.wireguard_conf import (  # noqa: E402
    WireGuardConfigError,
    normalize_wg_conf,
    parse_wg_conf,
    summarize,
)

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$")


def import_wireguard_file(name: str, input_path: str | Path, out_dir: Path) -> dict:
    if not NAME_RE.match(name):
        raise ValueError("nome do gateway inválido (use ex.: gw-1, letras/números/hífen)")
    src_path = Path(input_path).expanduser()
    try:
        text = src_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise ValueError(f"não foi possível ler o perfil: {exc}") from exc
    iface, peer, removed = parse_wg_conf(text)
    normalized = normalize_wg_conf(iface, peer)
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"{name}.wg.conf"
    out_path.write_text(normalized, encoding="utf-8")
    os.chmod(out_path, 0o600)
    return {"path": str(out_path), "summary": summarize(iface, peer), "removed": removed}


def main(argv: list[str] | None = None) -> int:
    default_out = ROOT / "configs" / "vpn" / "active"
    ap = argparse.ArgumentParser(
        description="Normaliza perfil WireGuard (.conf) para o gateway L3 direto do egress (ex.: Mullvad)."
    )
    ap.add_argument("--name", default="gw-1", help="nome do gateway (gw-1, gw-2, ...)")
    ap.add_argument("--input", required=True, help="arquivo .conf baixado do provedor (formato wg-quick)")
    ap.add_argument("--out-dir", default=str(default_out))
    args = ap.parse_args(argv)

    try:
        result = import_wireguard_file(args.name, args.input, Path(args.out_dir).expanduser())
    except (OSError, ValueError) as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 1

    s = result["summary"]
    print(f"[ok] perfil  : {result['path']} (chmod 600)")
    print(f"     endpoint: {s['endpoint']} (WireGuard UDP — direto, sem Tor)")
    print(f"     address : {', '.join(s['addresses'])}")
    print(f"     DNS     : {', '.join(s['dns']) or '(nenhum no perfil; gateway usa 1.1.1.1/9.9.9.9 pelo túnel)'}")
    print(f"     MTU     : {s['mtu']} · keepalive: {s['persistent_keepalive']}s")
    for item in result["removed"]:
        print(f"[aviso] diretiva removida por segurança: {item}")
    print()
    print("Privacidade: WireGuard direto = o alvo vê o IP da VPN, mas a VPN vê seu IP real (sem salto Tor).")
    print("Próximo passo (suba apenas os gateways configurados, mantendo a rede do ARTEX):")
    slot = args.name.split("-")[-1] or "1"
    print(
        "  docker compose -f docker-compose.yml -f docker-compose.artex.yml "
        f"--profile vpn --profile mcp-http up -d {args.name} toolbox-{slot}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
