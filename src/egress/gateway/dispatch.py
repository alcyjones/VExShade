"""Despacho do gateway L3: escolhe WireGuard direto ou OpenVPN-sobre-Tor conforme o perfil.

GATEWAY_MODE=auto (padrão):
  - se existir <VPN_DIR>/<gateway>.wg.conf  → modo WireGuard direto (ex.: Mullvad);
  - senão, se existir <VPN_DIR>/<gateway>.ovpn → modo OpenVPN sobre Tor (ex.: IVPN/AirVPN);
GATEWAY_MODE=wireguard | openvpn força o modo.
"""

from __future__ import annotations

import logging
import os
import sys
from pathlib import Path

log = logging.getLogger("egress.gateway")


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    mode = os.environ.get("GATEWAY_MODE", "auto").strip().lower() or "auto"
    name = os.environ.get("GATEWAY_NAME", "gw-1").strip() or "gw-1"
    vpn_dir = Path(os.environ.get("VPN_DIR", "/etc/egress/vpn"))

    if mode == "auto":
        if (vpn_dir / f"{name}.wg.conf").is_file():
            mode = "wireguard"
        elif (vpn_dir / f"{name}.ovpn").is_file():
            mode = "openvpn"
        else:
            log.error(
                "gateway %s sem perfil em %s: crie %s.wg.conf (scripts/import_wireguard.py — "
                "WireGuard direto, ex.: Mullvad) ou %s.ovpn+.auth (scripts/import_ovpn.py — "
                "OpenVPN sobre Tor, ex.: IVPN/AirVPN).",
                name,
                vpn_dir,
                name,
                name,
            )
            sys.exit(2)

    if mode == "wireguard":
        from .wireguard import main as wireguard_main
        wireguard_main()
    elif mode == "openvpn":
        from .main import main as openvpn_main
        openvpn_main()
    else:
        log.error("GATEWAY_MODE inválido: %r (use auto, wireguard ou openvpn)", mode)
        sys.exit(2)


if __name__ == "__main__":
    main()
