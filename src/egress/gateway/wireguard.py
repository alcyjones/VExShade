"""Gateway L3 modo WireGuard direto (sem salto Tor) — ex.: Mullvad WireGuard .conf.

Diferença de privacidade em relação ao modo OpenVPN-sobre-Tor: o alvo vê o IP do servidor VPN,
mas o provedor VPN vê o IP real do host (não há exit Tor no meio). O kill switch nftables continua
fail-closed: só loopback, UDP ao Endpoint do provedor e a interface wg0 são permitidos; se o túnel
cair, nada sai pelo IP real.

Fluxo:
  1. lê <VPN_DIR>/<gateway>.wg.conf (gerado por scripts/import_wireguard.py);
  2. resolve o Endpoint (IP:porta), instala o kill switch e configura DNS do gateway/toolbox;
  3. cria wg0 manualmente (ip link + wg setconf + endereços + rotas default), sem wg-quick/PostUp;
  4. monitora wg0/handshake (PersistentKeepalive) e reergue o túnel com backoff se necessário.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

from ..wireguard_conf import (
    WG_FWMARK,
    WG_TABLE,
    WireGuardConfigError,
    killswitch_rules,
    parse_addresses,
    parse_dns,
    parse_endpoint,
    parse_wg_conf,
    render_wg_setconf,
    resolve_endpoint_ip,
)

log = logging.getLogger("egress.gateway.wireguard")

WG_IFACE = "wg0"
WG_DIR = Path("/etc/wireguard")
WG_SETCONF = WG_DIR / "wg0.setconf"
FALLBACK_DNS = ["1.1.1.1", "9.9.9.9"]
HANDSHAKE_TIMEOUT = 180.0
INITIAL_HANDSHAKE_TIMEOUT = 120.0


def _run(cmd: list[str], input_text: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, input=input_text, text=True, capture_output=True)


def _fmt_endpoint(ip: str, port: int) -> str:
    addr = ipaddress.ip_address(ip)
    return f"[{addr}]:{port}" if addr.version == 6 else f"{addr}:{port}"


def info_path(run_dir: Path, name: str) -> Path:
    return run_dir / f"gateway-{name}.json"


def setup_network() -> None:
    r = _run(["ip", "link", "set", "lo", "up"])
    if r.returncode != 0:
        log.warning("não foi possível subir lo: %s", (r.stderr or "").strip())


def install_killswitch(endpoint_ip: str, endpoint_port: int) -> None:
    rules = killswitch_rules(endpoint_ip, endpoint_port, WG_IFACE)
    _run(["nft", "delete", "table", "inet", "egress"])
    r = _run(["nft", "-f", "-"], input_text=rules)
    if r.returncode != 0:
        raise RuntimeError(f"falha ao aplicar kill switch nftables: {(r.stderr or '').strip()[:300]}")


def write_dns(run_dir: Path, name: str, servers: list[str]) -> list[str]:
    dns_servers = servers or FALLBACK_DNS
    content = (
        "# gerenciado por egress gateway (WireGuard)\n"
        + "".join(f"nameserver {s}\n" for s in dns_servers)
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
    return dns_servers


def iface_exists(iface: str = WG_IFACE) -> bool:
    return _run(["ip", "link", "show", "dev", iface]).returncode == 0


def latest_handshake(iface: str = WG_IFACE) -> float | None:
    """Maior timestamp de handshake (epoch) ou None se a interface não existir; 0.0 se ainda não houve."""
    r = _run(["wg", "show", iface, "latest-handshakes"])
    if r.returncode != 0:
        return None
    best = 0.0
    for line in (r.stdout or "").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1].isdigit():
            best = max(best, float(int(parts[1])))
    return best


def _clean_rules() -> None:
    """Remove regras de policy routing do WireGuard (idempotente)."""
    for fam in ("-4", "-6"):
        for _ in range(4):
            r = _run(["ip", fam, "rule", "del", "not", "fwmark", WG_FWMARK, "table", WG_TABLE])
            if r.returncode != 0:
                break
        for _ in range(4):
            r = _run(["ip", fam, "rule", "del", "table", "main", "suppress_prefixlength", "0"])
            if r.returncode != 0:
                break


def _write_src_valid_mark() -> None:
    # wg-quick faz isso para orp_filter aceitar o fwmark em sockets locais; melhor esforço
    for path in ("/proc/sys/net/ipv4/conf/all/src_valid_mark", "/proc/sys/net/ipv6/conf/all/src_valid_mark"):
        try:
            Path(path).write_text("1", encoding="utf-8")
        except OSError:
            pass


def wg_down() -> None:
    _run(["ip", "link", "del", WG_IFACE])
    _clean_rules()
    try:
        WG_SETCONF.unlink()
    except FileNotFoundError:
        pass
    except OSError:
        pass


def wg_up(iface_cfg: dict[str, str], peer_cfg: dict[str, str], endpoint_ip: str, endpoint_port: int) -> None:
    """Cria e sobe wg0 sem wg-quick: ip link + wg setconf + endereços + rotas default."""
    # limpa interface/arquivo anteriores ANTES de gravar o setconf (wg_down apaga WG_SETCONF)
    wg_down()
    WG_DIR.mkdir(parents=True, exist_ok=True)
    WG_SETCONF.write_text(
        render_wg_setconf(iface_cfg, peer_cfg, endpoint_override=_fmt_endpoint(endpoint_ip, endpoint_port)),
        encoding="utf-8",
    )
    os.chmod(WG_SETCONF, 0o600)

    r = _run(["ip", "link", "add", "dev", WG_IFACE, "type", "wireguard"])
    if r.returncode != 0:
        raise RuntimeError(
            "não foi possível criar wg0 (o kernel do host suporta WireGuard?): "
            + (r.stderr or "").strip()[:200]
        )
    r = _run(["wg", "setconf", WG_IFACE, str(WG_SETCONF)])
    if r.returncode != 0:
        raise RuntimeError("wg setconf falhou: " + (r.stderr or "").strip()[:200])

    addrs = parse_addresses(iface_cfg["address"])
    has_v4 = has_v6 = False
    for addr in addrs:
        cmd = ["ip", "-6" if addr.version == 6 else "-4", "address", "add", str(addr), "dev", WG_IFACE]
        r = _run(cmd)
        if r.returncode == 0:
            if addr.version == 4:
                has_v4 = True
            else:
                has_v6 = True
        else:
            log.warning("não foi possível adicionar %s ao wg0: %s", addr, (r.stderr or "").strip()[:160])
    if not has_v4:
        raise RuntimeError("nenhum endereço IPv4 pôde ser adicionado ao wg0")

    mtu = int(iface_cfg.get("mtu") or 1420)
    for cmd in (
        ["ip", "link", "set", "mtu", str(mtu), "dev", WG_IFACE],
        ["ip", "link", "set", WG_IFACE, "up"],
    ):
        r = _run(cmd)
        if r.returncode != 0:
            raise RuntimeError(f"{' '.join(cmd)} falhou: {(r.stderr or '').strip()[:200]}")

    # Policy routing (mesma ideia do wg-quick): o UDP do WireGuard leva fwmark 51820 e usa a tabela
    # main (eth0 -> internet); o restante do tráfego cai na tabela 51820 (default dev wg0).
    _write_src_valid_mark()
    _clean_rules()
    for fam, enabled in (("-4", True), ("-6", has_v6)):
        if not enabled:
            continue
        for cmd in (
            ["ip", fam, "rule", "add", "not", "fwmark", WG_FWMARK, "table", WG_TABLE],
            ["ip", fam, "rule", "add", "table", "main", "suppress_prefixlength", "0"],
            ["ip", fam, "route", "replace", "default", "dev", WG_IFACE, "table", WG_TABLE],
        ):
            r = _run(cmd)
            if r.returncode != 0 and fam == "-4":
                raise RuntimeError(f"{' '.join(cmd)} falhou: {(r.stderr or '').strip()[:200]}")


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    name = os.environ.get("GATEWAY_NAME", "gw-1").strip() or "gw-1"
    run_dir = Path(os.environ.get("EGRESS_RUN_DIR", "/run/egress"))
    vpn_dir = Path(os.environ.get("VPN_DIR", "/etc/egress/vpn"))
    profile = vpn_dir / f"{name}.wg.conf"

    if not profile.is_file():
        log.error(
            "gateway %s sem perfil WireGuard (%s). Gere com scripts/import_wireguard.py "
            "(--input <arquivo.conf da Mullvad>).",
            name,
            profile,
        )
        sys.exit(2)

    try:
        iface_cfg, peer_cfg, removed = parse_wg_conf(profile.read_text(encoding="utf-8", errors="replace"))
        host, port = parse_endpoint(peer_cfg["endpoint"])
        endpoint_ip = resolve_endpoint_ip(host, port, timeout=60.0)
        dns = parse_dns(iface_cfg["dns"]) if iface_cfg.get("dns") else []
    except WireGuardConfigError as exc:
        log.error("perfil WireGuard inválido (%s): %s", profile, exc)
        sys.exit(2)

    if removed:
        log.warning("diretivas removidas do perfil na importação: %s", ", ".join(removed))
    if peer_cfg.get("allowedips") and "0.0.0.0/0" not in peer_cfg["allowedips"]:
        log.warning("AllowedIPs não inclui 0.0.0.0/0; rotas default serão forçadas pelo gateway")

    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "dns").mkdir(parents=True, exist_ok=True)

    setup_network()
    install_killswitch(endpoint_ip, port)
    log.info(
        "kill switch WireGuard ativo: apenas lo, udp->%s:%d e %s (alvo vê o IP da VPN; a VPN vê seu IP real)",
        endpoint_ip,
        port,
        WG_IFACE,
    )
    dns_servers = write_dns(run_dir, name, dns)

    ipath = info_path(run_dir, name)
    stopped = False
    current_up = [False]

    def _handle_term(signum, _frame):  # pragma: no cover - sinal
        nonlocal stopped
        stopped = True

    signal.signal(signal.SIGTERM, _handle_term)
    signal.signal(signal.SIGINT, _handle_term)

    backoff = 2
    while not stopped:
        started = time.time()
        try:
            wg_up(iface_cfg, peer_cfg, endpoint_ip, port)
            current_up[0] = True
            write_dns(run_dir, name, dns)
            info = {
                "name": name,
                "mode": "wireguard",
                "up": True,
                "interface": WG_IFACE,
                "endpoint": _fmt_endpoint(endpoint_ip, port),
                "endpoint_host": host,
                "dns": dns_servers,
                "started_at": started,
                "updated_at": time.time(),
            }
            tmp = ipath.with_suffix(".tmp")
            tmp.write_text(json.dumps(info), encoding="utf-8")
            os.replace(tmp, ipath)
            log.info("wg0 ativo: endpoint %s:%d (WireGuard direto, sem Tor)", endpoint_ip, port)

            hs = 0.0
            while not stopped:
                time.sleep(2.0)
                if not iface_exists():
                    log.warning("wg0 desapareceu; reerguendo o túnel")
                    break
                cur = latest_handshake()
                if cur:
                    hs = max(hs, cur)
                now = time.time()
                if hs and (now - hs) > HANDSHAKE_TIMEOUT:
                    log.warning("sem handshake WireGuard há >%ds; reiniciando o túnel", int(HANDSHAKE_TIMEOUT))
                    break
                if not hs and (now - started) > INITIAL_HANDSHAKE_TIMEOUT:
                    log.warning("sem handshake inicial em %ds; reiniciando o túnel", int(INITIAL_HANDSHAKE_TIMEOUT))
                    break
        except Exception as exc:
            log.warning("falha no túnel WireGuard: %s", exc)

        if stopped:
            break
        current_up[0] = False
        wg_down()
        try:
            ipath.unlink()
        except OSError:
            pass
        lifetime = time.time() - started
        wait = backoff if lifetime < 30 else 2
        backoff = 2 if lifetime >= 30 else min(60, backoff * 2)
        log.warning(
            "túnel WireGuard encerrado/derrubado (viveu %.1fs); kill switch permanece ativo; retry em %ss",
            lifetime,
            wait,
        )
        end = time.time() + wait
        while not stopped and time.time() < end:
            time.sleep(0.5)

    wg_down()
    try:
        ipath.unlink()
    except OSError:
        pass
    log.info("gateway WireGuard %s encerrado", name)


if __name__ == "__main__":
    main()
