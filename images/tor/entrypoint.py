#!/usr/bin/env python3
"""Entrypoint do container tor-core: roda como usuário 'tor', gera torrc em /tmp e inicia o Tor.

Não precisa de root nem de capabilities: portas 9050/9051 são > 1024 e /var/lib/tor
já vem com dono 'tor' na imagem.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

TORRC = Path(os.environ.get("TORRC_PATH", "/tmp/torrc"))


def main() -> None:
    control_password = os.environ.get("TOR_CONTROL_PASSWORD", "") or "troque-esta-senha-control"
    dirtiness = os.environ.get("TOR_MAX_CIRCUIT_DIRTINESS", "10 minutes")
    socks_port = os.environ.get("TOR_SOCKS_PORT", "9050")
    control_port = os.environ.get("TOR_CONTROL_PORT", "9051")

    hashed = subprocess.run(
        ["tor", "--quiet", "--hash-password", control_password],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    hash_line = next(
        (line.strip() for line in hashed.splitlines() if line.strip().startswith("16:")),
        None,
    )
    if not hash_line:
        print(f"não foi possível gerar HashedControlPassword: {hashed!r}", file=sys.stderr)
        sys.exit(1)

    torrc = "\n".join(
        [
            "# gerado por entrypoint.py",
            f"SocksPort 0.0.0.0:{socks_port} IsolateSOCKSAuth",
            f"ControlPort 0.0.0.0:{control_port}",
            f"HashedControlPassword {hash_line}",
            "CookieAuthentication 0",
            "DataDirectory /var/lib/tor",
            "Log notice stdout",
            f"MaxCircuitDirtiness {dirtiness}",
            "NewCircuitPeriod 30",
            # nunca resolver nomes localmente (tudo é resolvido no exit)
            "AutomapHostsOnResolve 0",
            "",
        ]
    )
    TORRC.write_text(torrc, encoding="utf-8")
    os.chmod(TORRC, 0o600)

    os.execvp("tor", ["tor", "-f", str(TORRC)])


if __name__ == "__main__":
    main()
