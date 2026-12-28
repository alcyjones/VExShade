"""Hook --up do OpenVPN: publica o DNS empurrado pela VPN para gateway e toolbox."""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path


def parse_pushed_dns(env: dict[str, str]) -> list[str]:
    servers: list[str] = []
    for key in sorted(env):
        if not key.startswith("foreign_option_"):
            continue
        value = (env[key] or "").strip()
        parts = value.split()
        # formato OpenVPN: "dhcp-option DNS 10.64.0.1"
        if len(parts) >= 3 and parts[0].lower() == "dhcp-option" and parts[1].upper() == "DNS":
            candidate = parts[2]
            try:
                ipaddress.ip_address(candidate)
            except ValueError:
                continue
            if candidate not in servers:
                servers.append(candidate)
    return servers


def apply_dns(env: dict[str, str]) -> tuple[list[str], str]:
    name = env.get("EGRESS_GATEWAY_NAME") or env.get("GATEWAY_NAME") or "gw-1"
    run_dir = Path(env.get("EGRESS_RUN_DIR", "/run/egress"))
    servers = parse_pushed_dns(env) or ["1.1.1.1", "9.9.9.9"]
    content = (
        "# gerenciado por egress openvpn-up\n"
        + "".join(f"nameserver {s}\n" for s in servers)
        + "options timeout:2 attempts:2\n"
    )
    try:
        dns_dir = run_dir / "dns"
        dns_dir.mkdir(parents=True, exist_ok=True)
        (dns_dir / name).write_text(content, encoding="utf-8")
    except OSError:
        pass
    try:
        Path("/etc/resolv.conf").write_text(content, encoding="utf-8")
    except OSError:
        pass
    return servers, name


def main() -> None:
    servers, name = apply_dns(dict(os.environ))
    print(f"egress openvpn-up {name}: DNS {', '.join(servers)}", flush=True)


if __name__ == "__main__":
    main()
