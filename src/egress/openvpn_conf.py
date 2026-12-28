"""Normalização compartilhada de perfis OpenVPN (VPN sobre Tor) — usada pelo dashboard e CLI.

Mantém as mesmas regras do ``scripts/import_ovpn.py``: força TCP/443, remove diretivas de
script/plugin/up/down e preserva blocos inline (CA/cert/key/tls-auth).
"""

from __future__ import annotations

import re

HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$")

# diretivas controladas pelo egress (substituídas por valores seguros)
CONTROLLED = {
    "client", "dev", "proto", "remote", "nobind", "persist-key", "persist-tun",
    "remote-cert-tls", "resolv-retry", "verb", "auth-nocache",
}
# diretivas removidas por segurança/compatibilidade
STRIP = {
    "socks-proxy", "auth-user-pass", "up", "down", "up-restart", "route-up", "route-pre-down",
    "script-security", "plugin", "ipchange", "client-connect", "client-disconnect",
    "learn-address", "tls-verify", "auth-user-pass-verify", "iproute", "setenv",
    # opções exclusivas do Windows (OpenVPN no Linux aborta com "Unrecognized option")
    "block-outside-dns", "register-dns", "windows-driver", "win-sys", "ip-win32",
    "route-method", "route-metric", "dhcp-renew", "dhcp-release", "dhcp-pre-release",
}


def normalize_profile(
    text: str,
    host_override: str | None = None,
    port: int = 443,
) -> tuple[str, dict]:
    """Retorna (texto_normalizado, info). Levanta ValueError em perfis inválidos."""
    if not isinstance(port, int) or not (0 < port < 65536):
        raise ValueError("porta inválida")
    lines = text.splitlines()
    provider_directives: list[str] = []
    blocks: list[tuple[str, str]] = []
    remote_host: str | None = None
    remote_port: int | None = None
    protos: list[str] = []
    stripped: list[str] = []
    warnings: list[str] = []

    i = 0
    while i < len(lines):
        raw = lines[i]
        s = raw.strip()
        m = re.match(r"^<([A-Za-z0-9_-]+)>\s*$", s)
        if m:
            tag = m.group(1)
            block = [raw]
            i += 1
            while i < len(lines) and lines[i].strip().lower() != f"</{tag.lower()}>":
                block.append(lines[i])
                i += 1
            if i < len(lines):
                block.append(lines[i])
                i += 1
            else:
                warnings.append(f"bloco <{tag}> sem fechamento")
            blocks.append((tag, "\n".join(block)))
            continue
        i += 1
        line = s
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        parts = line.split()
        key = parts[0].lower()
        args = parts[1:]
        if key in STRIP:
            stripped.append(key)
            continue
        if key == "remote":
            if remote_host is None and args:
                remote_host = args[0]
                if len(args) > 1 and args[1].isdigit():
                    remote_port = int(args[1])
            else:
                warnings.append("diretiva 'remote' extra ignorada (use um servidor por gateway)")
            continue
        if key == "proto":
            protos.append(" ".join(args).lower())
            continue
        if key in CONTROLLED:
            continue
        provider_directives.append(line)

    host = (host_override or remote_host or "").strip()
    if not host:
        raise ValueError("perfil sem 'remote <host>' e sem --host")
    if not HOST_RE.match(host):
        raise ValueError(f"host remoto inválido: {host!r}")
    if remote_host and host_override and remote_host != host_override:
        warnings.append(f"remote original {remote_host!r} substituído por --host {host!r}")

    if protos and not any(p.startswith("tcp") for p in protos):
        warnings.append(f"proto original {protos} substituído por tcp (VPN sobre Tor exige TCP)")
    elif protos and any("tcp6" in p for p in protos):
        warnings.append("proto tcp6 normalizado para tcp")
    if remote_port is not None and remote_port != port:
        warnings.append(f"porta original {remote_port} substituída por {port} (443 TCP recomendada)")
    if "auth-user-pass" in stripped:
        warnings.append("auth-user-pass removido do perfil (credenciais passadas por arquivo no gateway)")
    dangerous = [k for k in stripped if k in {"up", "down", "up-restart", "route-up", "route-pre-down", "plugin", "script-security", "ipchange", "client-connect", "client-disconnect", "learn-address", "tls-verify", "auth-user-pass-verify", "iproute"}]
    if dangerous:
        warnings.append("diretivas de script/plugin removidas por segurança: " + ", ".join(sorted(set(dangerous))))
    windows_only = [k for k in stripped if k in {"block-outside-dns", "register-dns", "windows-driver", "win-sys", "ip-win32", "route-method", "route-metric", "dhcp-renew", "dhcp-release", "dhcp-pre-release"}]
    if windows_only:
        warnings.append("diretivas exclusivas do Windows removidas: " + ", ".join(sorted(set(windows_only))))
    tags = {t.lower() for t, _ in blocks}
    if "ca" not in tags:
        warnings.append("perfil sem bloco <ca>; confirme se o provedor não usa CA do sistema")

    header = [
        "# Normalizado por scripts/import_ovpn.py (egress) — não comite este arquivo.",
        "client",
        "dev tun",
        "proto tcp",
        f"remote {host} {port}",
        "resolv-retry infinite",
        "nobind",
        "persist-key",
        "persist-tun",
        "remote-cert-tls server",
        "verb 3",
        "auth-nocache",
    ]
    parts_out = header + provider_directives + [blk for _, blk in blocks]
    normalized = "\n".join(parts_out).rstrip() + "\n"
    info = {
        "remote_host": host,
        "remote_port": port,
        "original_remote_port": remote_port,
        "protos": protos,
        "stripped": sorted(set(stripped)),
        "warnings": warnings,
        "blocks": sorted(tags),
        "has_inline_ca": "ca" in tags,
        "has_inline_cert": "cert" in tags,
        "has_inline_key": "key" in tags,
    }
    return normalized, info
