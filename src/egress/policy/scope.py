"""Escopo de engajamento: allowlist pública obrigatória, default deny.

Regras:
  - Domínios: ``example.com`` (apex) ou ``*.example.com`` (subdomínios, sem apex).
  - CIDRs: somente faixas públicas globais; privadas/reservadas são rejeitadas.
  - Qualquer alvo fora da allowlist é negado.
  - Alvos privados/reservados/link-local/loopback são SEMPRE negados, mesmo com allowlist vazia.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

BUILTIN_DENY_V4 = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "255.255.255.255/32",
]
BUILTIN_DENY_V6 = [
    "::/128",
    "::1/128",
    "::ffff:0:0/96",
    "64:ff9b::/96",
    "100::/64",
    "2001:db8::/32",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
]

_BUILTIN_NETS: list[IPNetwork] = [
    ipaddress.ip_network(c) for c in BUILTIN_DENY_V4 + BUILTIN_DENY_V6
]

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
}
BLOCKED_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
    ".home.arpa",
    ".lan",
    ".intranet",
    ".corp",
)

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_ALLOWED_HOST_RE = re.compile(r"^[a-z0-9._-]+$")


class ScopeError(ValueError):
    """Erro de validação do arquivo de escopo."""


def _norm_host(raw: str) -> str:
    host = (raw or "").strip().lower().rstrip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host


def _is_valid_fqdn(host: str) -> bool:
    if not host or len(host) > 253 or "." not in host:
        return False
    labels = host.split(".")
    if any(not _LABEL_RE.match(label) for label in labels):
        return False
    # TLD não pode ser só numérico (evita confundir com IP)
    return not labels[-1].isdigit()


def _is_blocked_name(host: str) -> bool:
    if host in BLOCKED_HOSTNAMES:
        return True
    return any(host == s[1:] or host.endswith(s) for s in BLOCKED_SUFFIXES)


def _validate_hostname(pattern: str) -> str:
    """Valida um padrão de domínio da allowlist (apex ou wildcard de subdomínio)."""
    if not isinstance(pattern, str):
        raise ScopeError(f"domínio inválido (esperado string): {pattern!r}")
    p = _norm_host(pattern)
    if not p:
        raise ScopeError("domínio vazio na allowlist")
    if p.startswith("*."):
        base = p[2:]
        if "*" in base:
            raise ScopeError(f"wildcard inválido: {pattern!r}")
        if not _is_valid_fqdn(base):
            raise ScopeError(f"wildcard inválido (use *.dominio.tld): {pattern!r}")
        if _is_blocked_name(base):
            raise ScopeError(f"domínio local/privado não é permitido no escopo: {pattern!r}")
        return "*." + base
    if "*" in p:
        raise ScopeError(f"wildcard deve ser do tipo *.dominio.tld: {pattern!r}")
    if not _is_valid_fqdn(p) or _is_blocked_name(p):
        raise ScopeError(f"domínio inválido ou não público no escopo: {pattern!r}")
    return p


def _is_public_ip(ip: IPAddress) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if not ip.is_global:
        return False
    if any(ip.version == n.version and ip in n for n in _BUILTIN_NETS):
        return False
    return True


def _is_public_network(net: IPNetwork) -> bool:
    if isinstance(net, ipaddress.IPv6Network) and net.prefixlen >= 96:
        mapped = net.network_address.ipv4_mapped
        if mapped is not None:
            return False
    if not net.is_global:
        return False
    # rede não pode tocar nenhuma faixa reservada embutida
    for n in _BUILTIN_NETS:
        if n.version != net.version:
            continue
        if net.overlaps(n):
            return False
    return True


def _match_domain(pattern: str, host: str) -> bool:
    if pattern.startswith("*."):
        suffix = pattern[1:]  # ".example.com"
        return host.endswith(suffix) and len(host) > len(suffix)
    return host == pattern


@dataclass(frozen=True)
class RateLimitConfig:
    per_target_rps: float = 2.0
    burst: int = 5


@dataclass
class Scope:
    allow_domains: list[str] = field(default_factory=list)
    allow_cidrs: list[IPNetwork] = field(default_factory=list)
    deny_cidrs: list[IPNetwork] = field(default_factory=list)
    rate_limit: RateLimitConfig = field(default_factory=RateLimitConfig)
    raw: str = ""

    # ------------------------------------------------------------------ load
    @classmethod
    def from_yaml(cls, text: str) -> "Scope":
        if not isinstance(text, str) or not text.strip():
            raise ScopeError("escopo vazio: defina allow.domains ou allow.cidrs")
        try:
            root = yaml.safe_load(text)
        except yaml.YAMLError as exc:  # pragma: no cover - mensagem do PyYAML
            raise ScopeError(f"YAML inválido: {exc}") from exc
        if not isinstance(root, dict):
            raise ScopeError("o escopo deve ser um mapa YAML")

        unknown = set(root) - {"version", "default", "allow", "rate_limit"}
        if unknown:
            raise ScopeError(f"chaves desconhecidas no escopo: {sorted(unknown)}")

        version = root.get("version", 1)
        if version != 1:
            raise ScopeError(f"versão de escopo não suportada: {version!r} (use version: 1)")

        default = root.get("default", "deny")
        if default != "deny":
            raise ScopeError("default deve ser 'deny' (allowlist obrigatória)")

        allow = root.get("allow") or {}
        if not isinstance(allow, dict):
            raise ScopeError("allow deve ser um mapa com domains/cidrs")
        unknown_allow = set(allow) - {"domains", "cidrs"}
        if unknown_allow:
            raise ScopeError(f"chaves desconhecidas em allow: {sorted(unknown_allow)}")

        raw_domains = allow.get("domains") or []
        raw_cidrs = allow.get("cidrs") or []
        if not isinstance(raw_domains, list):
            raise ScopeError("allow.domains deve ser uma lista")
        if not isinstance(raw_cidrs, list):
            raise ScopeError("allow.cidrs deve ser uma lista")

        domains: list[str] = []
        for d in raw_domains:
            norm = _validate_hostname(d)
            if norm not in domains:
                domains.append(norm)

        cidrs: list[IPNetwork] = []
        for c in raw_cidrs:
            if not isinstance(c, str):
                raise ScopeError(f"CIDR inválido (esperado string): {c!r}")
            try:
                net = ipaddress.ip_network(c.strip(), strict=False)
            except ValueError as exc:
                raise ScopeError(f"CIDR inválido: {c!r}") from exc
            if not _is_public_network(net):
                raise ScopeError(
                    f"CIDR não público não é permitido no escopo: {c!r} "
                    "(apenas faixas públicas globais)"
                )
            if net not in cidrs:
                cidrs.append(net)

        rl_raw = root.get("rate_limit") or {}
        if not isinstance(rl_raw, dict):
            raise ScopeError("rate_limit deve ser um mapa")
        unknown_rl = set(rl_raw) - {"per_target_rps", "burst"}
        if unknown_rl:
            raise ScopeError(f"chaves desconhecidas em rate_limit: {sorted(unknown_rl)}")
        try:
            rps = float(rl_raw.get("per_target_rps", 2.0))
            burst = int(rl_raw.get("burst", 5))
        except (TypeError, ValueError) as exc:
            raise ScopeError("rate_limit inválido (per_target_rps/burst numéricos)") from exc
        if not (0 < rps <= 1000):
            raise ScopeError("rate_limit.per_target_rps deve estar entre 0 e 1000")
        if not (1 <= burst <= 10000):
            raise ScopeError("rate_limit.burst deve estar entre 1 e 10000")

        return cls(
            allow_domains=domains,
            allow_cidrs=cidrs,
            rate_limit=RateLimitConfig(per_target_rps=rps, burst=burst),
            raw=text,
        )

    @classmethod
    def load(cls, path: str | Path) -> "Scope":
        return cls.from_yaml(Path(path).read_text(encoding="utf-8"))

    # ----------------------------------------------------------------- check
    def check(self, host: str) -> tuple[bool, str]:
        """Verifica se ``host`` (IP literal, domínio, host:port ou URL) está no escopo."""
        h = _norm_host(host)
        if not h:
            return False, "empty target / alvo vazio"
        if "://" in h:
            # aceita URL por conveniência: extrai o hostname
            from urllib.parse import urlsplit

            h = _norm_host(urlsplit(h).hostname or "")
            if not h:
                return False, "URL without host / URL sem host"
        if "/" in h:
            # CIDR ou host/path
            candidate = h.split("/", 1)[0]
            if "/" in host and _looks_like_cidr(host.strip()):
                return self.check_cidr(host.strip())
            h = candidate
        if h.startswith("[") and "]" in h:
            h = h[1 : h.index("]")]
        elif h.count(":") == 1:
            # host:port (IPv4 ou domínio)
            h = h.split(":", 1)[0]

        try:
            ip = ipaddress.ip_address(h)
        except ValueError:
            ip = None
        if ip is not None:
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
                ip = ip.ipv4_mapped
            if not _is_public_ip(ip):
                return False, f"IP {ip} is not public (blocked by policy) / IP {ip} não é público (bloqueado por política)"
            if any(ip.version == n.version and ip in n for n in self.deny_cidrs):
                return False, f"IP {ip} is in scope deny list / IP {ip} está na deny list do escopo"
            for net in self.allow_cidrs:
                if ip.version == net.version and ip in net:
                    return True, f"IP {ip} in allow.cidrs ({net}) / IP {ip} em allow.cidrs ({net})"
            return False, f"IP {ip} not in scope allowlist / IP {ip} fora da allowlist do escopo"

        hostname = h.rstrip(".")
        if not hostname or not _ALLOWED_HOST_RE.match(hostname):
            return False, "invalid hostname / hostname inválido"
        if _is_blocked_name(hostname):
            return False, f"local/private hostname blocked: {hostname} / hostname local/privado bloqueado: {hostname}"
        if "." not in hostname:
            return False, f"unqualified hostname (FQDN required) not allowed: {hostname} / hostname não qualificado (FQDN) não permitido: {hostname}"
        for pattern in self.allow_domains:
            if _match_domain(pattern, hostname):
                return True, f"domain {hostname} in allow.domains ({pattern}) / domínio {hostname} em allow.domains ({pattern})"
        return False, f"domain {hostname} not in scope allowlist / domínio {hostname} fora da allowlist do escopo"

    def check_cidr(self, cidr: str) -> tuple[bool, str]:
        try:
            net = ipaddress.ip_network(cidr.strip(), strict=False)
        except ValueError:
            return False, f"invalid CIDR: {cidr!r} / CIDR inválido: {cidr!r}"
        if not _is_public_network(net):
            return False, f"CIDR {net} is not public (blocked by policy) / CIDR {net} não é público (bloqueado por política)"
        if any(net.version == d.version and net.overlaps(d) for d in self.deny_cidrs):
            return False, f"CIDR {net} intersects scope deny list / CIDR {net} intersecta a deny list do escopo"
        for allowed in self.allow_cidrs:
            if net.version == allowed.version and net.subnet_of(allowed):
                return True, f"CIDR {net} contained in {allowed} / CIDR {net} contido em {allowed}"
        return False, f"CIDR {net} not in scope allowlist / CIDR {net} fora da allowlist do escopo"

    # ------------------------------------------------------------------ info
    def to_dict(self) -> dict[str, Any]:
        return {
            "version": 1,
            "default": "deny",
            "allow": {
                "domains": list(self.allow_domains),
                "cidrs": [str(n) for n in self.allow_cidrs],
            },
            "rate_limit": {
                "per_target_rps": self.rate_limit.per_target_rps,
                "burst": self.rate_limit.burst,
            },
            "builtin_deny": BUILTIN_DENY_V4 + BUILTIN_DENY_V6,
        }


def _looks_like_cidr(value: str) -> bool:
    try:
        ipaddress.ip_network(value, strict=False)
        return "/" in value
    except ValueError:
        return False
