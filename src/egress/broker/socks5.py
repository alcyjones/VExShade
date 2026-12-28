"""Servidor SOCKS5 (no-auth/usuário-senha) do broker. Plano proxy = somente TCP."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import struct

from ..upstream import (
    ATYP_DOMAIN,
    ATYP_IPV4,
    ATYP_IPV6,
    CMD_CONNECT,
    SOCKS_VERSION,
    decode_domain,
    relay,
)
from .core import HANDSHAKE_TIMEOUT, BrokerState, ConnectDenied, set_audit_actor, set_audit_client

log = logging.getLogger("egress.broker.socks5")

IDLE_TIMEOUT = 300.0


async def _read_destination(reader: asyncio.StreamReader) -> tuple[str, int, int]:
    ver, cmd, _rsv, atyp = await reader.readexactly(4)
    if ver != SOCKS_VERSION:
        raise ValueError("versão SOCKS inválida")
    if atyp == ATYP_IPV4:
        host = str(ipaddress.IPv4Address(await reader.readexactly(4)))
    elif atyp == ATYP_IPV6:
        host = str(ipaddress.IPv6Address(await reader.readexactly(16)))
    elif atyp == ATYP_DOMAIN:
        length = (await reader.readexactly(1))[0]
        host = decode_domain(await reader.readexactly(length))
    else:
        raise ValueError(f"ATYP não suportado: {atyp}")
    port = struct.unpack("!H", await reader.readexactly(2))[0]
    return host, port, cmd


async def _handshake(reader, writer, state: BrokerState) -> tuple | None:
    ver, nmethods = await reader.readexactly(2)
    if ver != SOCKS_VERSION:
        return None
    methods = await reader.readexactly(nmethods)
    if 0x02 not in methods:
        writer.write(b"\x05\xff")
        await writer.drain()
        return None
    writer.write(b"\x05\x02")
    await writer.drain()

    aprev, ulen = await reader.readexactly(2)
    if aprev != 0x01:
        writer.write(b"\x01\x01")
        await writer.drain()
        return None
    username = (await reader.readexactly(ulen)).decode("utf-8", errors="replace")
    plen = (await reader.readexactly(1))[0]
    password = (await reader.readexactly(plen)).decode("utf-8", errors="replace")

    session = state.authenticate_proxy(username, password)
    if session is None:
        state.audit.write("socks_auth_failed", session=username[:40])
        writer.write(b"\x01\x01")
        await writer.drain()
        return None
    writer.write(b"\x01\x00")
    await writer.drain()

    host, port, cmd = await _read_destination(reader)
    return session, host, port, cmd


async def _serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, state: BrokerState) -> None:
    try:
        handshake = await asyncio.wait_for(_handshake(reader, writer, state), HANDSHAKE_TIMEOUT)
    except (asyncio.IncompleteReadError, ConnectionError, asyncio.TimeoutError):
        return
    if handshake is None:
        return
    session, host, port, cmd = handshake

    if cmd != CMD_CONNECT:  # UDP ASSOCIATE (0x03) e BIND (0x02) não são suportados no plano Tor
        state.audit.write(
            "socks_cmd_unsupported", session=session.id, target=f"{host}:{port}", detail=f"cmd=0x{cmd:02x}"
        )
        writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
        await writer.drain()
        return

    try:
        remote_reader, remote_writer = await state.open_upstream(session, host, port)
    except ConnectDenied as exc:
        await _send_reply(writer, exc.socks_code)
        return

    try:
        await _send_reply(writer, 0x00)
        await relay(reader, writer, remote_reader, remote_writer, idle_timeout=IDLE_TIMEOUT)
    finally:
        for w in (remote_writer,):
            try:
                w.close()
                await w.wait_closed()
            except Exception:
                pass


async def _send_reply(writer: asyncio.StreamWriter, code: int) -> None:
    try:
        writer.write(b"\x05" + bytes([code]) + b"\x00\x01\x00\x00\x00\x00\x00\x00")
        await writer.drain()
    except (ConnectionError, OSError):
        pass


async def handle_socks(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, state: BrokerState
) -> None:
    peer = writer.get_extra_info("peername")
    set_audit_client("socks5")
    set_audit_actor("client")
    try:
        await _serve(reader, writer, state)
    except (ConnectionError, OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
        pass
    except Exception:  # pragma: no cover - último recurso, nunca derruba o servidor
        log.exception("erro inesperado no SOCKS5 (peer=%s)", peer)
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass
