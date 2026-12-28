"""Agente do toolbox L3: executa binários allowlist no netns do gateway (VPN-sobre-Tor).

Escuta em Unix socket (/run/egress/toolbox-<slot>.sock). Protocolo: uma linha JSON
{"argv": [...], "timeout": segundos} -> uma linha JSON com o resultado.
Sem shell: exec direto, allowlist de binários, timeout com kill do process group,
saída limitada, e /etc/resolv.conf sincronizado com o DNS empurrado pela VPN.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import shutil
import signal
import time
from pathlib import Path

log = logging.getLogger("egress.toolbox")

DEFAULT_ALLOWED = "nmap,curl,ping,dig,host,nslookup,nc,openssl,whois,traceroute,jq"
FALLBACK_DNS = ["1.1.1.1", "9.9.9.9"]
MAX_OUTPUT_BYTES = 1024 * 1024
MAX_ARGV = 96
MAX_ARG_LEN = 8192
MAX_TIMEOUT = 1800.0
LINE_LIMIT = 512 * 1024

SAFE_ENV = {
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "HOME": "/tmp",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "TERM": "dumb",
}


def parse_allowed(raw: str) -> set[str]:
    return {part.strip() for part in (raw or "").split(",") if part.strip()}


def resolve_binary(argv0: str, allowed: set[str]) -> str:
    if "/" in argv0 or "\\" in argv0 or argv0 in (".", ".."):
        raise ValueError("argv[0] deve ser o nome do binário, sem caminho")
    if argv0 not in allowed:
        raise ValueError(f"binário não permitido pelo toolbox: {argv0!r}")
    path = shutil.which(argv0)
    if not path:
        raise ValueError(f"binário não encontrado na imagem: {argv0!r}")
    return path


def sync_resolv(run_dir: Path, slot: int | str) -> None:
    """Copia o DNS empurrado pela VPN (arquivo dns/gw-N) para /etc/resolv.conf do toolbox."""
    dns_file = run_dir / "dns" / f"gw-{slot}"
    servers: list[str] = []
    try:
        for line in dns_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line.startswith("nameserver "):
                servers.append(line.split()[1])
    except OSError:
        pass
    if not servers:
        servers = FALLBACK_DNS
    content = (
        "# gerenciado por egress toolbox-agent (DNS dentro do tunel VPN)\n"
        + "".join(f"nameserver {s}\n" for s in servers)
        + "options timeout:2 attempts:2\n"
    )
    try:
        path = Path("/etc/resolv.conf")
        current = path.read_text(encoding="utf-8") if path.exists() else ""
        if current != content:
            path.write_text(content, encoding="utf-8")
    except OSError:  # pragma: no cover - /etc/resolv.conf pode ser read-only
        pass


def _truncate(data: bytes) -> tuple[str, bool]:
    if len(data) > MAX_OUTPUT_BYTES:
        return (
            data[:MAX_OUTPUT_BYTES].decode("utf-8", errors="replace") + "\n...[saída truncada]",
            True,
        )
    return data.decode("utf-8", errors="replace"), False


async def run_command(
    argv: list[str], timeout: float, allowed: set[str], run_dir: Path, slot: int | str
) -> dict:
    if not isinstance(argv, list) or not argv:
        return {"error": "argv deve ser uma lista não vazia"}
    if len(argv) > MAX_ARGV:
        return {"error": f"argv excede {MAX_ARGV} argumentos"}
    if not all(isinstance(a, str) for a in argv):
        return {"error": "todos os argumentos devem ser strings"}
    if any("\x00" in a for a in argv) or any(len(a) > MAX_ARG_LEN for a in argv):
        return {"error": "argumento inválido (byte nulo ou muito longo)"}
    try:
        timeout = float(timeout)
    except (TypeError, ValueError):
        return {"error": "timeout inválido"}
    timeout = max(1.0, min(timeout, MAX_TIMEOUT))
    try:
        binary = resolve_binary(argv[0], allowed)
    except ValueError as exc:
        return {"error": str(exc)}

    sync_resolv(run_dir, slot)

    started = time.monotonic()
    try:
        proc = await asyncio.create_subprocess_exec(
            binary,
            *argv[1:],
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=SAFE_ENV,
            cwd="/tmp",
            start_new_session=True,
        )
    except OSError as exc:
        return {"error": f"falha ao executar {argv[0]}: {exc}"}

    timed_out = False
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout)
    except asyncio.TimeoutError:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            try:
                proc.kill()
            except ProcessLookupError:
                pass
        try:
            out, err = await asyncio.wait_for(proc.communicate(), 10.0)
        except asyncio.TimeoutError:  # pragma: no cover
            out, err = b"", b""

    stdout, cut_out = _truncate(out or b"")
    stderr, cut_err = _truncate(err or b"")
    return {
        "exit_code": proc.returncode,
        "stdout": stdout,
        "stderr": stderr,
        "timed_out": timed_out,
        "truncated": cut_out or cut_err,
        "duration_ms": round((time.monotonic() - started) * 1000),
    }


async def _handle(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    allowed: set[str],
    run_dir: Path,
    slot: str,
) -> None:
    try:
        try:
            line = await asyncio.wait_for(reader.readline(), 10.0)
        except (asyncio.TimeoutError, asyncio.LimitOverrunError, ValueError):
            line = b""
        if not line:
            return
        try:
            request = json.loads(line)
        except (json.JSONDecodeError, UnicodeDecodeError):
            response: dict = {"error": "JSON inválido"}
        else:
            if not isinstance(request, dict):
                response = {"error": "requisição inválida"}
            else:
                response = await run_command(
                    request.get("argv"),
                    request.get("timeout", 120.0),
                    allowed,
                    run_dir,
                    slot,
                )
        writer.write((json.dumps(response, ensure_ascii=False) + "\n").encode("utf-8"))
        await writer.drain()
    except (ConnectionError, OSError):
        pass
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


async def _amain() -> None:
    slot = os.environ.get("TOOLBOX_SLOT", "1").strip() or "1"
    run_dir = Path(os.environ.get("EGRESS_RUN_DIR", "/run/egress"))
    allowed = parse_allowed(os.environ.get("TOOLBOX_ALLOWED_BINS", DEFAULT_ALLOWED))
    run_dir.mkdir(parents=True, exist_ok=True)
    sock = run_dir / f"toolbox-{slot}.sock"
    try:
        sock.unlink()
    except FileNotFoundError:
        pass
    server = await asyncio.start_unix_server(
        lambda r, w: _handle(r, w, allowed, run_dir, slot), path=str(sock), limit=LINE_LIMIT
    )
    # 0666 porque o broker (uid 10001) conecta neste socket criado pelo toolbox (root);
    # o acesso é restrito ao volume interno egress_run, montado só nos containers do compose.
    os.chmod(sock, 0o666)
    print(
        f"egress toolbox-agent slot={slot} socket={sock} bins={','.join(sorted(allowed))}",
        flush=True,
    )
    async with server:
        await server.serve_forever()


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        asyncio.run(_amain())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
