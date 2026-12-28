"""Parser/normalizador de perfis WireGuard (formato wg-quick / .conf) para o gateway L3 direto.

Usado por ``scripts/import_wireguard.py`` (importação) e ``egress.gateway.wireguard`` (runtime).
Nunca inclui PostUp/PreUp/PostDown/SaveConfig no perfil normalizado: o gateway monta a interface
manualmente com ``ip`` + ``wg setconf`` e aplica o próprio kill switch nftables.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from typing import Any

IPInterface = ipaddress.IPv4Interface | ipaddress.IPv6Interface
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

ALLOWED_INTERFACE_KEYS = {"privatekey", "address", "dns", "mtu"}
ALLOWED_PEER_KEYS = {"publickey", "presharedkey", "endpoint", "allowedips", "persistentkeepalive"}
DANGEROUS_KEYS = {"postup", "postdown", "preup", "predown", "saveconfig"}
DEFAULT_KEEPALIVE = "25"

_KEY_RE = re.compile(r"^[a-z0-9_]+$")
_HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,251}[A-Za-z0-9])?$")
_IFACE_RE = re.compile(r"^[a-z0-9_]{1,15}$")
_BASE64_RE = re.compile(r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$")


class WireGuardConfigError(ValueError):
    """Perfil WireGuard inválido/incompleto."""


def _parse_sections(text: str) -> dict[str, dict[str, str]]:
    sections: dict[str, dict[str, str]] = {}
    current: str | None = None
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("["):
            if not line.endswith("]"):
                raise WireGuardConfigError(f"linha {lineno}: seção malformada")
            name = line[1:-1].strip().lower()
            if name not in ("interface", "peer"):
                raise WireGuardConfigError(
                    f"linha {lineno}: seção desconhecida [{line[1:-1]}] (esperado [Interface] e [Peer])"
                )
            if name in sections:
                raise WireGuardConfigError(f"linha {lineno}: seção [{line[1:-1]}] duplicada")
            sections[name] = {}
            current = name
            continue
        if current is None:
            raise WireGuardConfigError(f"linha {lineno}: chave fora de uma seção")
        if "=" not in line:
            raise WireGuardConfigError(f"linha {lineno}: esperado 'Chave = valor'")
        key, value = line.split("=", 1)
        k = key.strip().lower()
        if not _KEY_RE.match(k):
            raise WireGuardConfigError(f"linha {lineno}: nome de chave inválido")
        if k in sections[current]:
            raise WireGuardConfigError(f"linha {lineno}: chave duplicada {key.strip()!r}")
        sections[current][k] = value.strip()
    if "interface" not in sections or "peer" not in sections:
        raise WireGuardConfigError("o perfil precisa conter as seções [Interface] e [Peer]")
    return sections


def _check_key_material(label: str, value: str) -> None:
    if not value or not _BASE64_RE.match(value):
        raise WireGuardConfigError(f"{label} com formato inválido (esperado chave WireGuard base64 de 32 bytes)")


def parse_addresses(value: str) -> list[IPInterface]:
    out: list[IPInterface] = []
    for part in (value or "").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            out.append(ipaddress.ip_interface(part))
        except ValueError as exc:
            raise WireGuardConfigError(f"[Interface] Address inválido: {part!r}") from exc
    if not out:
        raise WireGuardConfigError("[Interface] Address vazio")
    return out


def parse_dns(value: str) -> list[str]:
    out: list[str] = []
    for part in (value or "").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            out.append(str(ipaddress.ip_address(part)))
        except ValueError as exc:
            raise WireGuardConfigError(f"[Interface] DNS inválido: {part!r}") from exc
    return out


def parse_allowed_ips(value: str) -> list[IPNetwork]:
    out: list[IPNetwork] = []
    for part in (value or "").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            out.append(ipaddress.ip_network(part, strict=False))
        except ValueError as exc:
            raise WireGuardConfigError(f"[Peer] AllowedIPs inválido: {part!r}") from exc
    if not out:
        raise WireGuardConfigError("[Peer] AllowedIPs vazio")
    return out


def parse_endpoint(value: str) -> tuple[str, int]:
    """Aceita 'host:porta', 'ipv4:porta' ou '[ipv6]:porta'. Retorna (host, porta)."""
    endpoint = (value or "").strip()
    if not endpoint:
        raise WireGuardConfigError("[Peer] Endpoint vazio")
    host: str
    port_str: str
    if endpoint.startswith("["):
        end = endpoint.find("]")
        if end <= 1 or end + 1 >= len(endpoint) or endpoint[end + 1] != ":":
            raise WireGuardConfigError(f"[Peer] Endpoint inválido: {endpoint!r}")
        host = endpoint[1:end]
        port_str = endpoint[end + 2 :]
    else:
        if endpoint.count(":") != 1:
            raise WireGuardConfigError(
                f"[Peer] Endpoint inválido: {endpoint!r} (use host:porta ou [ipv6]:porta)"
            )
        host, port_str = endpoint.rsplit(":", 1)
        host = host.strip().strip("[]")
    if not port_str.isdigit() or not (0 < int(port_str) < 65536):
        raise WireGuardConfigError(f"[Peer] porta inválida no Endpoint: {endpoint!r}")
    if not host:
        raise WireGuardConfigError(f"[Peer] Endpoint sem host: {endpoint!r}")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not _HOST_RE.match(host):
            raise WireGuardConfigError(f"[Peer] host inválido no Endpoint: {host!r}")
    return host, int(port_str)


def resolve_endpoint_ip(host: str, port: int, timeout: float = 60.0) -> str:
    """Resolve o Endpoint para um IP (usado para a regra do kill switch)."""
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    deadline = None if timeout <= 0 else __import__("time").monotonic() + timeout
    last_err: Exception | None = None
    while True:
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)
            v4 = [i for i in infos if i[0] == socket.AF_INET]
            chosen = (v4 or infos)[0]
            return str(ipaddress.ip_address(chosen[4][0]))
        except OSError as exc:
            last_err = exc
            if deadline is not None and __import__("time").monotonic() >= deadline:
                break
            __import__("time").sleep(2.0)
    raise WireGuardConfigError(f"não foi possível resolver o Endpoint {host!r}: {last_err}")


def parse_wg_conf(text: str) -> tuple[dict[str, str], dict[str, str], list[str]]:
    """Valida e retorna (interface, peer, chaves_removidas). Chaves são normalizadas para minúsculas."""
    sections = _parse_sections(text)
    iface = dict(sections["interface"])
    peer = dict(sections["peer"])
    removed: list[str] = []
    for key in list(iface):
        if key not in ALLOWED_INTERFACE_KEYS:
            if key in DANGEROUS_KEYS:
                removed.append(f"[Interface] {key}")
            iface.pop(key)
    for key in list(peer):
        if key not in ALLOWED_PEER_KEYS:
            if key in DANGEROUS_KEYS:
                removed.append(f"[Peer] {key}")
            peer.pop(key)

    labels = {
        "privatekey": "PrivateKey", "address": "Address", "publickey": "PublicKey",
        "endpoint": "Endpoint", "allowedips": "AllowedIPs", "presharedkey": "PresharedKey",
    }
    for key in ("privatekey", "address"):
        if not iface.get(key):
            raise WireGuardConfigError(f"[Interface] sem {labels[key]}")
    for key in ("publickey", "endpoint", "allowedips"):
        if not peer.get(key):
            raise WireGuardConfigError(f"[Peer] sem {labels[key]}")

    _check_key_material("[Interface] PrivateKey", iface["privatekey"])
    _check_key_material("[Peer] PublicKey", peer["publickey"])
    if peer.get("presharedkey"):
        _check_key_material("[Peer] PresharedKey", peer["presharedkey"])

    addrs = parse_addresses(iface["address"])
    if not any(a.version == 4 for a in addrs):
        raise WireGuardConfigError("[Interface] Address precisa de um endereço IPv4 (ex.: 10.x.x.x/32)")
    if iface.get("dns"):
        parse_dns(iface["dns"])
    if iface.get("mtu"):
        if not iface["mtu"].isdigit() or not (576 <= int(iface["mtu"]) <= 1500):
            raise WireGuardConfigError("[Interface] MTU inválido (use 576..1500)")

    allowed = parse_allowed_ips(peer["allowedips"])
    if not any(net.version == 4 and net.prefixlen == 0 for net in allowed):
        raise WireGuardConfigError(
            "[Peer] AllowedIPs precisa incluir 0.0.0.0/0 (túnel full-tunnel para o gateway L3)"
        )
    parse_endpoint(peer["endpoint"])
    if peer.get("persistentkeepalive"):
        if not peer["persistentkeepalive"].isdigit() or int(peer["persistentkeepalive"]) > 65535:
            raise WireGuardConfigError("[Peer] PersistentKeepalive inválido")
    return iface, peer, sorted(set(removed))


def summarize(iface: dict[str, str], peer: dict[str, str]) -> dict[str, Any]:
    """Resumo seguro (sem chaves) para logs/CLI."""
    host, port = parse_endpoint(peer["endpoint"])
    return {
        "endpoint": f"{host}:{port}",
        "endpoint_host": host,
        "endpoint_port": port,
        "addresses": [str(a) for a in parse_addresses(iface["address"])],
        "dns": parse_dns(iface["dns"]) if iface.get("dns") else [],
        "mtu": int(iface["mtu"]) if iface.get("mtu") else 1420,
        "allowed_ips": [str(n) for n in parse_allowed_ips(peer["allowedips"])],
        "persistent_keepalive": peer.get("persistentkeepalive") or DEFAULT_KEEPALIVE,
        "has_preshared_key": bool(peer.get("presharedkey")),
    }


WG_FWMARK = "51820"
WG_TABLE = "51820"


def render_wg_setconf(iface: dict[str, str], peer: dict[str, str], endpoint_override: str | None = None) -> str:
    """Gera o arquivo para 'wg setconf' (somente chaves de criptografia/peer; sem Address/DNS/PostUp).

    Fwmark = 51820 marca o UDP do próprio WireGuard para a política de roteamento (policy routing)
    que envia o tráfego encapsulado pela eth0 e o restante pelo wg0.
    """
    lines = ["[Interface]", f"PrivateKey = {iface['privatekey']}", f"Fwmark = {WG_FWMARK}", "", "[Peer]"]
    lines.append(f"PublicKey = {peer['publickey']}")
    if peer.get("presharedkey"):
        lines.append(f"PresharedKey = {peer['presharedkey']}")
    lines.append(f"Endpoint = {endpoint_override or peer['endpoint']}")
    lines.append(f"AllowedIPs = {peer['allowedips']}")
    lines.append(f"PersistentKeepalive = {peer.get('persistentkeepalive') or DEFAULT_KEEPALIVE}")
    return "\n".join(lines) + "\n"


def normalize_wg_conf(iface: dict[str, str], peer: dict[str, str]) -> str:
    """Perfil .wg.conf normalizado para guardar em configs/vpn/active/<nome>.wg.conf (chmod 600)."""
    lines = ["# Normalizado por scripts/import_wireguard.py (egress) — não comite este arquivo.", "[Interface]"]
    lines.append(f"PrivateKey = {iface['privatekey']}")
    lines.append(f"Address = {iface['address']}")
    if iface.get("dns"):
        lines.append(f"DNS = {iface['dns']}")
    if iface.get("mtu"):
        lines.append(f"MTU = {iface['mtu']}")
    lines += ["", "[Peer]", f"PublicKey = {peer['publickey']}"]
    if peer.get("presharedkey"):
        lines.append(f"PresharedKey = {peer['presharedkey']}")
    lines.append(f"Endpoint = {peer['endpoint']}")
    lines.append(f"AllowedIPs = {peer['allowedips']}")
    lines.append(f"PersistentKeepalive = {peer.get('persistentkeepalive') or DEFAULT_KEEPALIVE}")
    return "\n".join(lines) + "\n"


def killswitch_rules(endpoint_ip: str, endpoint_port: int, iface: str = "wg0") -> str:
    """Regras nftables fail-closed do modo WireGuard direto.

    policy drop; permite apenas loopback, UDP ao Endpoint do provedor e a interface WireGuard.
    """
    if not _IFACE_RE.match(iface):
        raise WireGuardConfigError(f"nome de interface inválido para o kill switch: {iface!r}")
    try:
        addr = ipaddress.ip_address(endpoint_ip)
    except ValueError as exc:
        raise WireGuardConfigError(f"IP de Endpoint inválido para o kill switch: {endpoint_ip!r}") from exc
    if not (0 < int(endpoint_port) < 65536):
        raise WireGuardConfigError("porta de Endpoint inválida para o kill switch")
    family = "ip" if addr.version == 4 else "ip6"
    return (
        "table inet egress {\n"
        "  chain output {\n"
        "    type filter hook output priority 0; policy drop;\n"
        '    oifname "lo" accept\n'
        f"    {family} daddr {addr} udp dport {int(endpoint_port)} accept\n"
        f'    oifname "{iface}" accept\n'
        "  }\n"
        "}\n"
    )
