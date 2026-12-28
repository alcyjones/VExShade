"""Gateway L3: kill switch + OpenVPN TCP sobre o SOCKS5 do tor-core (VPN sobre Tor).

Fluxo:
  1. resolve o IP do tor-core e instala o kill switch nftables (output policy drop;
     só permite loopback, TCP para tor-core:<porta> e a interface tun0);
  2. gera credenciais SOCKS únicas (isolamento de circuito Tor) e sobe o OpenVPN
     com --socks-proxy ... --auth-user-pass ... --redirect-gateway def1;
  3. supervisiona o OpenVPN. Se o túnel cair, o kill switch continua ativo (nada vaza).
"""

from __future__ import annotations

import ipaddress
import logging
import os
import secrets
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

log = logging.getLogger("egress.gateway")

UP_SCRIPT = "/usr/local/bin/egress-openvpn-up"
DNS_FALLBACK = ["1.1.1.1", "9.9.9.9"]


def resolve_tor_ip(host: str, port: int, timeout: float = 120.0) -> str:
    deadline = time.monotonic() + timeout
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            v4 = [info for info in infos if info[0] == socket.AF_INET]
            chosen = (v4 or infos)[0]
            ip = chosen[4][0]
            # confirma que o SOCKS do Tor aceita TCP
            with socket.create_connection((ip, port), timeout=3.0):
                pass
            return ip
        except OSError as exc:
            last_err = exc
            time.sleep(2.0)
    raise SystemExit(f"não foi possível alcançar o tor-core em {host}:{port}: {last_err}")


def _run(cmd: list[str], **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, check=True, capture_output=True, text=True, **kwargs)


def setup_network() -> None:
    try:
        _run(["ip", "link", "set", "lo", "up"])
    except (OSError, subprocess.CalledProcessError) as exc:
        log.warning("não foi possível subir lo: %s", exc)
    # desliga IPv6 no netns (evita qualquer rota v6 fora do túnel)
    for path in (
        "/proc/sys/net/ipv6/conf/all/disable_ipv6",
        "/proc/sys/net/ipv6/conf/default/disable_ipv6",
    ):
        try:
            Path(path).write_text("1\n", encoding="utf-8")
        except OSError:
            pass


def install_killswitch(tor_ip: str, tor_port: int) -> None:
    ip = ipaddress.ip_address(tor_ip)
    if ip.version != 4:
        raise SystemExit(f"tor-core precisa de IPv4 para o kill switch: {tor_ip}")
    nft = f"""table inet egress {{
  chain output {{
    type filter hook output priority 0; policy drop;
    meta nfproto ipv6 drop
    oifname "lo" accept
    ip daddr {ip} tcp dport {tor_port} accept
    oifname "tun0" accept
  }}
}}
"""
    # limpa tabela anterior (se houver) e aplica atomicamente
    subprocess.run(["nft", "delete", "table", "inet", "egress"], capture_output=True, text=True)
    subprocess.run(["nft", "-f", "-"], input=nft, text=True, check=True)


def write_socks_auth(run_dir: Path, name: str) -> Path:
    """Credenciais SOCKS5 arbitrárias: o Tor isola circuitos por (user, pass)."""
    username = f"{name}-{secrets.token_hex(6)}"
    password = secrets.token_hex(12)
    path = run_dir / f"tor-{name}.auth"
    path.write_text(f"{username}\n{password}\n", encoding="utf-8")
    os.chmod(path, 0o600)
    return path


def write_fallback_dns(run_dir: Path, name: str) -> None:
    dns_dir = run_dir / "dns"
    dns_dir.mkdir(parents=True, exist_ok=True)
    (dns_dir / name).write_text(
        "".join(f"nameserver {s}\n" for s in DNS_FALLBACK), encoding="utf-8"
    )


def build_openvpn_cmd(
    name: str,
    profile: Path,
    vpn_auth: Path,
    socks_auth: Path,
    tor_host: str,
    tor_ip: str,
    tor_port: int,
    run_dir: Path,
) -> list[str]:
    cmd = [
        "openvpn",
        "--config",
        str(profile),
        "--cd",
        str(profile.parent),
        "--socks-proxy",
        tor_ip,
        str(tor_port),
        str(socks_auth),
        "--auth-user-pass",
        str(vpn_auth),
        "--auth-nocache",
        "--redirect-gateway",
        "def1",
        "--script-security",
        "2",
        "--setenv",
        "EGRESS_GATEWAY_NAME",
        name,
        "--setenv",
        "EGRESS_RUN_DIR",
        str(run_dir),
    ]
    if os.path.exists(UP_SCRIPT):
        cmd += ["--up", UP_SCRIPT, "--up-restart"]
    else:  # pragma: no cover - imagem gateway sempre tem o console script
        log.warning("up script %s ausente; DNS empurrado pela VPN não será aplicado", UP_SCRIPT)
    if not profile.exists() or not vpn_auth.exists():
        raise FileNotFoundError(f"perfil VPN ausente: {profile} / {vpn_auth}")
    return cmd


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    name = os.environ.get("GATEWAY_NAME", "gw-1").strip() or "gw-1"
    run_dir = Path(os.environ.get("EGRESS_RUN_DIR", "/run/egress"))
    vpn_dir = Path(os.environ.get("VPN_DIR", "/etc/egress/vpn"))
    tor_host = os.environ.get("TOR_SOCKS_HOST", "tor-core")
    tor_port = int(os.environ.get("TOR_SOCKS_PORT", "9050"))

    profile = vpn_dir / f"{name}.ovpn"
    vpn_auth = vpn_dir / f"{name}.auth"
    missing = [str(p) for p in (profile, vpn_auth) if not p.exists()]
    if missing:
        log.error(
            "gateway %s sem perfil VPN (%s). Gere com scripts/import_ovpn.py e suba de novo.",
            name,
            ", ".join(missing),
        )
        sys.exit(2)

    try:
        os.chmod(vpn_auth, 0o600)
    except OSError:
        pass
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "dns").mkdir(parents=True, exist_ok=True)

    tor_ip = resolve_tor_ip(tor_host, tor_port)
    log.info("tor-core resolvido: %s (%s:%d)", tor_ip, tor_host, tor_port)

    setup_network()
    install_killswitch(tor_ip, tor_port)
    log.info("kill switch ativo: apenas lo, tun0 e tcp->%s:%d", tor_ip, tor_port)
    write_fallback_dns(run_dir, name)

    current: subprocess.Popen | None = None
    stopping = False

    def _handle_term(signum, _frame):  # pragma: no cover - sinal
        nonlocal stopping
        stopping = True
        if current is not None and current.poll() is None:
            current.terminate()

    signal.signal(signal.SIGTERM, _handle_term)
    signal.signal(signal.SIGINT, _handle_term)

    backoff = 2
    while not stopping:
        socks_auth = write_socks_auth(run_dir, name)
        try:
            cmd = build_openvpn_cmd(
                name, profile, vpn_auth, socks_auth, tor_host, tor_ip, tor_port, run_dir
            )
        except FileNotFoundError as exc:
            log.error("%s", exc)
            sys.exit(2)
        log.info("iniciando OpenVPN (perfil %s, socks %s:%d)", profile.name, tor_ip, tor_port)
        started = time.monotonic()
        try:
            current = subprocess.Popen(cmd)
        except OSError as exc:
            log.error("falha ao iniciar openvpn: %s", exc)
            current = None
            time.sleep(backoff)
            continue

        while current.poll() is None and not stopping:
            time.sleep(0.5)
        rc = current.poll()
        if stopping:
            try:
                current.wait(timeout=10)
            except subprocess.TimeoutExpired:  # pragma: no cover
                current.kill()
            break

        lifetime = time.monotonic() - started
        log.warning(
            "openvpn saiu (rc=%s) após %.1fs; kill switch permanece ativo; retry em %ss",
            rc,
            lifetime,
            backoff,
        )
        write_fallback_dns(run_dir, name)
        time.sleep(backoff)
        backoff = 2 if lifetime > 30 else min(backoff * 2, 60)

    log.info("gateway %s encerrado", name)


if __name__ == "__main__":
    main()
