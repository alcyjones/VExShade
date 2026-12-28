"""Cliente SOCKS5 mínimo (asyncio) usado para falar com o tor-core e com o próprio broker."""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import struct
from typing import Optional

SOCKS_VERSION = 5
CMD_CONNECT = 1
ATYP_IPV4 = 1
ATYP_DOMAIN = 3
ATYP_IPV6 = 4

REPLY_MESSAGES = {
    0x01: "general SOCKS server failure",
    0x02: "connection not allowed by ruleset",
    0x03: "network unreachable",
    0x04: "host unreachable",
    0x05: "connection refused",
    0x06: "TTL expired",
    0x07: "command not supported",
    0x08: "address type not supported",
}


class SocksError(Exception):
    """Falha de protocolo/negociação SOCKS5."""


class SocksConnectError(SocksError):
    def __init__(self, rep: int, message: str | None = None) -> None:
        self.rep = rep
        super().__init__(message or REPLY_MESSAGES.get(rep, f"SOCKS reply 0x{rep:02x}"))


def encode_address(dest_host: str, dest_port: int) -> tuple[int, bytes]:
    """Codifica ATYP + DST.ADDR + DST.PORT. Domínios seguem como domínio (DNS remoto)."""
    host = dest_host.strip().strip("[]")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raw = host.encode("idna")
        if not raw or len(raw) > 255:
            raise SocksError("destino inválido")
        return ATYP_DOMAIN, bytes([len(raw)]) + raw + struct.pack("!H", dest_port)
    if isinstance(ip, ipaddress.IPv4Address):
        return ATYP_IPV4, ip.packed + struct.pack("!H", dest_port)
    return ATYP_IPV6, ip.packed + struct.pack("!H", dest_port)


def decode_domain(raw: bytes) -> str:
    """Decodifica ATYP=DOMAIN (IDNA quando válido; fallback ASCII tolerante)."""
    try:
        return raw.decode("idna")
    except UnicodeError:
        return raw.decode("ascii", errors="replace").lower()


async def _read_addr(reader: asyncio.StreamReader, atyp: int) -> str:
    if atyp == ATYP_IPV4:
        return str(ipaddress.IPv4Address(await reader.readexactly(4)))
    if atyp == ATYP_IPV6:
        return str(ipaddress.IPv6Address(await reader.readexactly(16)))
    if atyp == ATYP_DOMAIN:
        length = (await reader.readexactly(1))[0]
        return decode_domain(await reader.readexactly(length))
    raise SocksError(f"ATYP desconhecido: {atyp}")


async def socks5_connect(
    proxy_host: str,
    proxy_port: int,
    dest_host: str,
    dest_port: int,
    username: Optional[str] = None,
    password: Optional[str] = None,
    timeout: float = 20.0,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Abre uma conexão TCP até dest_host:dest_port através de um proxy SOCKS5."""
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(proxy_host, proxy_port, limit=256 * 1024), timeout
        )
    except (OSError, asyncio.TimeoutError) as exc:
        raise SocksError(f"não foi possível conectar ao proxy SOCKS5 {proxy_host}:{proxy_port}: {exc}") from exc

    try:
        if username is not None:
            writer.write(b"\x05\x02\x00\x02")
        else:
            writer.write(b"\x05\x01\x00")
        await writer.drain()
        ver, method = await asyncio.wait_for(reader.readexactly(2), timeout)
        if ver != SOCKS_VERSION:
            raise SocksError("versão SOCKS inválida")
        if method == 0x02:
            if username is None:
                raise SocksError("proxy exige autenticação usuário/senha")
            u = username.encode("utf-8")
            p = (password or "").encode("utf-8")
            if len(u) > 255 or len(p) > 255:
                raise SocksError("credenciais SOCKS muito longas")
            writer.write(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
            await writer.drain()
            aver, astatus = await asyncio.wait_for(reader.readexactly(2), timeout)
            if aver != 0x01 or astatus != 0x00:
                raise SocksError("autenticação SOCKS recusada")
        elif method != 0x00:
            raise SocksError(f"nenhum método de autenticação SOCKS aceito (0x{method:02x})")

        atyp, addr = encode_address(dest_host, dest_port)
        writer.write(b"\x05\x01\x00" + bytes([atyp]) + addr)
        await writer.drain()

        head = await asyncio.wait_for(reader.readexactly(4), timeout)
        ver, rep, _rsv, ratyp = head
        if ver != SOCKS_VERSION:
            raise SocksError("resposta SOCKS inválida")
        await _read_addr(reader, ratyp)
        await reader.readexactly(2)  # BND.PORT
        if rep != 0x00:
            raise SocksConnectError(rep)
        return reader, writer
    except Exception:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        raise


async def relay(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    remote_reader: asyncio.StreamReader,
    remote_writer: asyncio.StreamWriter,
    idle_timeout: float = 300.0,
    half_close_grace: float = 15.0,
) -> None:
    """Faz pipe bidirecional até ambos os lados fecharem (ou timeout de ociosidade)."""

    async def pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
        try:
            while True:
                data = await src.read(65536)
                if not data:
                    break
                dst.write(data)
                await dst.drain()
        except (ConnectionError, OSError, asyncio.CancelledError):
            pass
        finally:
            try:
                if dst.can_write_eof() and not dst.is_closing():
                    dst.write_eof()
            except (OSError, RuntimeError):
                pass

    tasks = [
        asyncio.create_task(pipe(client_reader, remote_writer)),
        asyncio.create_task(pipe(remote_reader, client_writer)),
    ]
    try:
        done, pending = await asyncio.wait(
            tasks, timeout=idle_timeout, return_when=asyncio.FIRST_COMPLETED
        )
        if pending:
            await asyncio.wait(pending, timeout=half_close_grace)
    finally:
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

async def http_connect(
    proxy_host: str,
    proxy_port: int,
    dest_host: str,
    dest_port: int,
    username: Optional[str] = None,
    password: Optional[str] = None,
    timeout: float = 20.0,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Abre um túnel TCP via proxy HTTP CONNECT (com Basic auth opcional)."""
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(proxy_host, proxy_port, limit=256 * 1024), timeout
        )
    except (OSError, asyncio.TimeoutError) as exc:
        raise SocksError(f"não foi possível conectar ao proxy HTTP {proxy_host}:{proxy_port}: {exc}") from exc
    try:
        host = str(dest_host).strip().strip("[]")
        if ":" in host:
            host = f"[{host}]"
        target = f"{host}:{int(dest_port)}"
        lines = [f"CONNECT {target} HTTP/1.1", f"Host: {target}", "Proxy-Connection: Keep-Alive"]
        if username:
            cred = base64.b64encode(f"{username}:{password or ''}".encode("utf-8")).decode("ascii")
            lines.append(f"Proxy-Authorization: Basic {cred}")
        writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
        await writer.drain()
        raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout)
        head = raw.decode("latin-1", errors="replace").split("\r\n", 1)[0]
        parts = head.split()
        code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
        if code != 200:
            raise SocksError(f"proxy HTTP CONNECT recusou {target}: {head[:120]}")
        return reader, writer
    except Exception as exc:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        if isinstance(exc, SocksError):
            raise
        if isinstance(exc, (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError, OSError, ValueError)):
            raise SocksError(f"falha no CONNECT via proxy HTTP {proxy_host}:{proxy_port}: {exc}") from exc
        raise
