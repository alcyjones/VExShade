#!/usr/bin/env python3
"""Importa/normaliza um perfil OpenVPN TCP para o plano L3 (VPN sobre Tor).

O que faz:
  * força proto tcp, porta 443 (obrigatório: o OpenVPN precisa atravessar o SOCKS5 do Tor);
  * remove diretivas perigosas/incompatíveis (up/down/plugin/script-security/socks-proxy/auth-user-pass);
  * mantém os blocos inline do provedor (<ca>, <cert>, <key>, <tls-auth>, ...);
  * grava <gateway>.ovpn e, opcionalmente, <gateway>.auth (usuário/senha da VPN) com permissão 600.

Exemplos:
  python3 scripts/import_ovpn.py --provider mullvad --name gw-1 \\
      --input ~/Downloads/mullvad_xx_ovpn_tcp443.ovpn --username 1234567890123456
  python3 scripts/import_ovpn.py --provider ivpn --name gw-2 \\
      --input ~/Downloads/ivpn_xx_tcp443.ovpn --username USUARIO --password SENHA
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

PROVIDERS = ("mullvad", "ivpn")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$")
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


def _clean_secret(value: str, label: str) -> str:
    if any(ch in value for ch in ("\n", "\r")):
        raise ValueError(f"{label} não pode conter quebra de linha")
    if not value:
        raise ValueError(f"{label} vazio")
    return value


def resolve_credentials(
    provider: str,
    username: str | None,
    password: str | None,
    auth_file: str | None,
) -> tuple[str, str] | None:
    """Retorna (user, pass) ou None se nenhuma credencial foi fornecida."""
    if auth_file:
        path = Path(auth_file).expanduser()
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            raise ValueError(f"não foi possível ler --auth-file: {exc}") from exc
        lines = [l for l in lines if l.strip() != ""]
        if len(lines) < 2:
            raise ValueError("--auth-file deve conter duas linhas: usuário e senha")
        return _clean_secret(lines[0], "usuário"), _clean_secret(lines[1], "senha")
    if username is None and password is None:
        return None
    if username is None:
        raise ValueError("informe --username junto com --password")
    user = _clean_secret(username.strip(), "usuário")
    if password is None:
        if provider == "mullvad":
            password = "m"  # Mullvad: usuário = número da conta, senha = "m"
        else:
            raise ValueError(f"--password é obrigatório para o provedor {provider}")
    return user, _clean_secret(password, "senha")


def write_outputs(
    out_dir: Path,
    name: str,
    normalized: str,
    credentials: tuple[str, str] | None,
    info: dict,
) -> dict:
    if not NAME_RE.match(name):
        raise ValueError("nome do gateway inválido (use ex.: gw-1, letras/números/hífen)")
    out_dir.mkdir(parents=True, exist_ok=True)
    ovpn_path = out_dir / f"{name}.ovpn"
    ovpn_path.write_text(normalized, encoding="utf-8")
    os.chmod(ovpn_path, 0o600)
    auth_path: Path | None = None
    if credentials is not None:
        auth_path = out_dir / f"{name}.auth"
        auth_path.write_text(f"{credentials[0]}\n{credentials[1]}\n", encoding="utf-8")
        os.chmod(auth_path, 0o600)
    return {"ovpn": str(ovpn_path), "auth": str(auth_path) if auth_path else None, **info}


def main(argv: list[str] | None = None) -> int:
    default_out = Path(__file__).resolve().parent.parent / "configs" / "vpn" / "active"
    ap = argparse.ArgumentParser(description="Normaliza perfil OpenVPN para o gateway L3 do egress.")
    ap.add_argument("--provider", required=True, choices=PROVIDERS)
    ap.add_argument("--name", default="gw-1", help="nome do gateway (gw-1, gw-2, ...)")
    ap.add_argument("--input", required=True, help="arquivo .ovpn original baixado do provedor")
    ap.add_argument("--out-dir", default=str(default_out))
    ap.add_argument("--host", default=None, help="sobrescreve o host do 'remote' (ex.: IP do servidor)")
    ap.add_argument("--port", type=int, default=443)
    ap.add_argument("--username", default=None)
    ap.add_argument("--password", default=None)
    ap.add_argument("--auth-file", default=None, help="arquivo com duas linhas: usuário e senha da VPN")
    args = ap.parse_args(argv)

    try:
        src = Path(args.input).expanduser().read_text(encoding="utf-8", errors="replace")
        normalized, info = normalize_profile(src, host_override=args.host, port=args.port)
        creds = resolve_credentials(args.provider, args.username, args.password, args.auth_file)
        result = write_outputs(Path(args.out_dir).expanduser(), args.name, normalized, creds, info)
    except (OSError, ValueError) as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 1

    print(f"[ok] perfil  : {result['ovpn']}")
    print(f"     remote  : {result['remote_host']}:{result['remote_port']} (proto tcp)")
    print(f"     blocos  : {', '.join(result['blocks']) or '(nenhum)'}")
    if result["auth"]:
        print(f"[ok] auth    : {result['auth']} (chmod 600)")
    else:
        print(f"[!] credenciais não fornecidas: crie {Path(args.out_dir) / (args.name + '.auth')} com usuário e senha (2 linhas, chmod 600)")
    for w in result["warnings"]:
        print(f"[aviso] {w}")
    print()
    print("Próximo passo (suba apenas os gateways que você configurou):")
    print(f"  docker compose --profile vpn up -d {args.name} toolbox-{args.name.split('-')[-1]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
