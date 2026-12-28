"""Healthcheck do gateway: interface do túnel (tun0 no OpenVPN ou wg0 no WireGuard) existe e está UP."""

from __future__ import annotations

import sys
from pathlib import Path


def iface_up(iface: str) -> bool:
    flags_path = Path(f"/sys/class/net/{iface}/flags")
    try:
        flags = int(flags_path.read_text(encoding="utf-8").strip(), 16)
    except (OSError, ValueError):
        return False
    return bool(flags & 0x1)  # IFF_UP


def main() -> None:
    sys.exit(0 if (iface_up("tun0") or iface_up("wg0")) else 1)


if __name__ == "__main__":
    main()
