"""Supervisor do gateway L3: recarrega o túnel quando o perfil VPN muda (dashboard/hot reload).

Fica rodando como processo principal do container `gw-N` (``egress-gateway``) e:
- mantém um kill switch **fail-closed** enquanto não há perfil válido (output policy drop, só lo);
- inicia o worker (``python -m egress.gateway.dispatch``: WireGuard direto ou OpenVPN sobre Tor)
  quando existe ``gw-N.wg.conf`` ou ``gw-N.ovpn`` + ``gw-N.auth`` em ``VPN_DIR``;
- observa a assinatura dos arquivos de perfil + marcador ``gw-N.reload`` (tocado pelo dashboard);
  quando muda (novo perfil aplicado/removido, ou edição via CLI), para o worker, reaplica o
  lockdown e sobe o worker de novo com o perfil atual — sem Docker socket nem reiniciar o container.

O worker continua sendo o ``dispatch.main`` existente, com toda a lógica de túnel/kill switch.
"""

from __future__ import annotations

import json
import logging
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

log = logging.getLogger("egress.gateway.supervisor")

POLL_INTERVAL = 0.5
DEBOUNCE_SECONDS = 0.45
LOCKDOWN_NFT = """table inet egress {
  chain output {
    type filter hook output priority 0; policy drop;
    oifname "lo" accept
  }
}
"""


def _run(cmd: list[str], input_text: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, input=input_text, text=True, capture_output=True)


def profile_files(vpn_dir: Path, name: str) -> list[Path]:
    return [vpn_dir / f"{name}.wg.conf", vpn_dir / f"{name}.ovpn", vpn_dir / f"{name}.auth"]


def profile_signature(vpn_dir: Path, name: str) -> tuple:
    """Assinatura dos arquivos de perfil + marcador de reload (mtime_ns/size)."""
    items: list[tuple] = []
    for path in profile_files(vpn_dir, name):
        try:
            st = path.stat()
            items.append((path.name, st.st_mtime_ns, st.st_size))
        except OSError:
            items.append((path.name, None, None))
    marker = vpn_dir / f"{name}.reload"
    try:
        st = marker.stat()
        items.append((marker.name, st.st_mtime_ns, st.st_size))
    except OSError:
        items.append((marker.name, None, None))
    return tuple(items)


def detect_mode(vpn_dir: Path, name: str, forced: str = "auto") -> str | None:
    forced = (forced or "auto").strip().lower() or "auto"
    has_wg = (vpn_dir / f"{name}.wg.conf").is_file()
    has_ovpn = (vpn_dir / f"{name}.ovpn").is_file()
    has_auth = (vpn_dir / f"{name}.auth").is_file()
    if forced == "wireguard":
        return "wireguard" if has_wg else None
    if forced == "openvpn":
        return "openvpn" if has_ovpn and has_auth else None
    if has_wg:
        return "wireguard"
    if has_ovpn and has_auth:
        return "openvpn"
    return None


def _write_info(run_dir: Path, name: str, payload: dict) -> None:
    try:
        run_dir.mkdir(parents=True, exist_ok=True)
        path = run_dir / f"gateway-{name}.json"
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload), encoding="utf-8")
        os.replace(tmp, path)
    except OSError:
        pass


def lockdown(run_dir: Path, name: str, reason: str = "sem perfil VPN") -> None:
    """Fail-closed: remove túnel residual e aplica nftables drop total (só lo)."""
    _run(["ip", "link", "del", "wg0"])
    _run(["nft", "delete", "table", "inet", "egress"])
    r = _run(["nft", "-f", "-"], input_text=LOCKDOWN_NFT)
    if r.returncode != 0:
        log.warning("falha ao aplicar lockdown nftables: %s", (r.stderr or "").strip()[:200])
    now = time.time()
    _write_info(
        run_dir,
        name,
        {
            "name": name,
            "mode": None,
            "up": False,
            "state": "lockdown",
            "detail": reason,
            "updated_at": now,
        },
    )


def _start_worker() -> subprocess.Popen:
    cmd = [sys.executable, "-m", "egress.gateway.dispatch"]
    log.info("supervisor: iniciando worker %s", " ".join(cmd))
    return subprocess.Popen(cmd, stdin=subprocess.DEVNULL)


def _stop_worker(worker: subprocess.Popen | None, timeout: float = 12.0) -> None:
    if worker is None:
        return
    if worker.poll() is None:
        try:
            worker.terminate()
        except OSError:
            pass
        try:
            worker.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            log.warning("worker não encerrou em %.0fs; enviando SIGKILL", timeout)
            try:
                worker.kill()
            except OSError:
                pass
            try:
                worker.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                pass


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    name = os.environ.get("GATEWAY_NAME", "gw-1").strip() or "gw-1"
    run_dir = Path(os.environ.get("EGRESS_RUN_DIR", "/run/egress"))
    vpn_dir = Path(os.environ.get("VPN_DIR", "/etc/egress/vpn"))
    forced = os.environ.get("GATEWAY_MODE", "auto")
    run_dir.mkdir(parents=True, exist_ok=True)

    stopping = False

    def _handle_term(signum, _frame):  # pragma: no cover - sinal
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, _handle_term)
    signal.signal(signal.SIGINT, _handle_term)

    worker: subprocess.Popen | None = None
    last_sig: tuple | None = None
    next_start = 0.0
    backoff = 2.0
    started_at = 0.0
    log.info(
        "supervisor do gateway %s iniciado (vpn_dir=%s, run_dir=%s, modo=%s)",
        name,
        vpn_dir,
        run_dir,
        forced,
    )

    try:
        while not stopping:
            sig = profile_signature(vpn_dir, name)
            changed = sig != last_sig
            if changed:
                if last_sig is not None and worker is not None:
                    log.info("perfil VPN de %s mudou; recarregando gateway", name)
                # debounce: espera escritas atômicas terminarem antes de ler/decidir
                time.sleep(DEBOUNCE_SECONDS)
                sig = profile_signature(vpn_dir, name)
                if sig == last_sig:
                    continue
                _stop_worker(worker)
                worker = None
                lockdown(run_dir, name, "recarregando perfil VPN")
                last_sig = sig
                backoff = 2.0
                next_start = 0.0
                mode = detect_mode(vpn_dir, name, forced)
                if mode is None:
                    log.warning(
                        "gateway %s sem perfil VPN compatível em %s; em lockdown fail-closed "
                        "(aplique um perfil WireGuard/OpenVPN pelo dashboard)",
                        name,
                        vpn_dir,
                    )
                else:
                    worker = _start_worker()
                    started_at = time.time()
                    log.info("worker do gateway %s iniciado (modo=%s)", name, mode)
                if stopping:
                    break
                continue

            if worker is None:
                mode = detect_mode(vpn_dir, name, forced)
                if mode is not None and time.time() >= next_start:
                    worker = _start_worker()
                    started_at = time.time()
                    log.info("worker do gateway %s iniciado (modo=%s)", name, mode)
            elif worker.poll() is not None:
                rc = worker.returncode
                lived = time.time() - started_at
                worker = None
                lockdown(run_dir, name, f"worker saiu (rc={rc})")
                if lived > 10:
                    backoff = 2.0
                next_start = time.time() + backoff
                log.warning(
                    "worker do gateway %s saiu (rc=%s) após %.1fs; lockdown ativo; retry em %.0fs",
                    name,
                    rc,
                    lived,
                    backoff,
                )
                backoff = min(30.0, backoff * 2)

            time.sleep(POLL_INTERVAL)
    finally:
        _stop_worker(worker)
        log.info("supervisor do gateway %s encerrado", name)


if __name__ == "__main__":
    main()
