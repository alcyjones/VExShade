"""Proxy HTTP: CONNECT (HTTPS) e requisições absolutas http:// (sem keep-alive)."""

from __future__ import annotations

import asyncio
import base64
import binascii
import logging
from http import HTTPStatus
from urllib.parse import urlsplit

from ..upstream import relay
from .core import HANDSHAKE_TIMEOUT, BrokerState, ConnectDenied, set_audit_actor, set_audit_client

log = logging.getLogger("egress.broker.http")

MAX_HEAD_BYTES = 64 * 1024
IDLE_TIMEOUT = 300.0

_REASONS = {s.value: s.phrase for s in HTTPStatus}


class BadRequest(Exception):
    pass


def split_host_port(value: str, default_port: int) -> tuple[str, int]:
    value = value.strip()
    if not value:
        raise BadRequest("alvo vazio")
    if value.startswith("["):
        end = value.find("]")
        if end < 0:
            raise BadRequest("IPv6 inválido")
        host = value[1:end]
        rest = value[end + 1 :]
        if rest.startswith(":") and rest[1:].isdigit():
            return host, int(rest[1:])
        return host, default_port
    if value.count(":") == 1:
        host, port_str = value.rsplit(":", 1)
        if port_str.isdigit():
            port = int(port_str)
            if not (0 < port < 65536):
                raise BadRequest("porta inválida")
            return host, port
    if ":" in value:
        # IPv6 sem colchetes e sem porta
        return value, default_port
    return value, default_port


async def _read_head(reader: asyncio.StreamReader) -> tuple[str, list[tuple[str, str]]]:
    try:
        raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), HANDSHAKE_TIMEOUT)
    except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError) as exc:
        raise BadRequest("cabeçalho HTTP inválido ou muito grande") from exc
    if len(raw) > MAX_HEAD_BYTES:
        raise BadRequest("cabeçalho HTTP muito grande")
    try:
        text = raw.decode("iso-8859-1")
    except UnicodeDecodeError as exc:  # pragma: no cover
        raise BadRequest("cabeçalho não decodificável") from exc
    lines = text.split("\r\n")
    if not lines or not lines[0]:
        raise BadRequest("requisição vazia")
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if not line:
            continue
        if ":" not in line:
            raise BadRequest("cabeçalho malformado")
        name, value = line.split(":", 1)
        headers.append((name.strip(), value.strip()))
    return lines[0], headers


async def _respond(
    writer: asyncio.StreamWriter,
    status: int,
    body: str = "",
    extra_headers: list[tuple[str, str]] | None = None,
) -> None:
    body_bytes = body.encode("utf-8")
    headers = [
        f"HTTP/1.1 {status} {_REASONS.get(status, 'Error')}",
        "Content-Type: text/plain; charset=utf-8",
        f"Content-Length: {len(body_bytes)}",
        "Connection: close",
    ]
    for k, v in extra_headers or []:
        headers.append(f"{k}: {v}")
    try:
        writer.write(("\r\n".join(headers) + "\r\n\r\n").encode("utf-8") + body_bytes)
        await writer.drain()
    except (ConnectionError, OSError):
        pass


def _parse_basic_auth(value: str) -> tuple[str, str] | None:
    parts = value.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "basic":
        return None
    try:
        decoded = base64.b64decode(parts[1], validate=True).decode("utf-8", errors="replace")
    except (binascii.Error, ValueError):
        return None
    if ":" not in decoded:
        return None
    sid, token = decoded.split(":", 1)
    return sid, token


async def _serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, state: BrokerState) -> None:
    try:
        request_line, headers = await _read_head(reader)
    except BadRequest as exc:
        await _respond(writer, 400, f"bad request: {exc}\n")
        return
    parts = request_line.split(" ")
    if len(parts) != 3 or not parts[2].startswith("HTTP/"):
        await _respond(writer, 400, "bad request line\n")
        return
    method, target, _version = parts[0].upper(), parts[1], parts[2]

    header_map: dict[str, str] = {}
    for name, value in headers:
        header_map.setdefault(name.lower(), value)

    auth = _parse_basic_auth(header_map.get("proxy-authorization", ""))
    session = None
    if auth:
        session = state.authenticate_proxy(auth[0], auth[1])
    if session is None:
        state.audit.write("http_auth_failed")
        await _respond(
            writer,
            407,
            "proxy authentication required\n",
            [("Proxy-Authenticate", 'Basic realm="egress"')],
        )
        return

    if method == "CONNECT":
        try:
            host, port = split_host_port(target, 443)
        except BadRequest as exc:
            await _respond(writer, 400, f"bad target: {exc}\n")
            return
        try:
            remote_reader, remote_writer = await state.open_upstream(session, host, port)
        except ConnectDenied as exc:
            await _respond(writer, exc.http_status, exc.reason + "\n")
            return
        try:
            writer.write(b"HTTP/1.1 200 Connection established\r\nProxy-Agent: egress\r\n\r\n")
            await writer.drain()
            await relay(reader, writer, remote_reader, remote_writer, idle_timeout=IDLE_TIMEOUT)
        finally:
            try:
                remote_writer.close()
                await remote_writer.wait_closed()
            except Exception:
                pass
        return

    # HTTP absoluto (sem TLS): http://host[:port]/path
    if not target.lower().startswith("http://"):
        await _respond(writer, 400, "use CONNECT para HTTPS ou URL http:// absoluta\n")
        return
    try:
        parsed = urlsplit(target)
        host = parsed.hostname
        port = parsed.port or 80
    except ValueError:
        await _respond(writer, 400, "URL inválida\n")
        return
    if not host:
        await _respond(writer, 400, "URL sem host\n")
        return
    try:
        remote_reader, remote_writer = await state.open_upstream(session, host, port)
    except ConnectDenied as exc:
        await _respond(writer, exc.http_status, exc.reason + "\n")
        return

    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    out_headers: list[tuple[str, str]] = []
    has_host = False
    for name, value in headers:
        lname = name.lower()
        if lname in ("proxy-authorization", "proxy-connection", "connection", "keep-alive"):
            continue
        if lname == "host":
            has_host = True
        out_headers.append((name, value))
    if not has_host:
        out_headers.insert(0, ("Host", parsed.netloc))

    head = [f"{method} {path} HTTP/1.1"] + [f"{k}: {v}" for k, v in out_headers] + [
        "Connection: close",
        "",
        "",
    ]
    try:
        remote_writer.write("\r\n".join(head).encode("iso-8859-1", errors="replace"))
        await remote_writer.drain()
        await relay(reader, writer, remote_reader, remote_writer, idle_timeout=IDLE_TIMEOUT)
    finally:
        try:
            remote_writer.close()
            await remote_writer.wait_closed()
        except Exception:
            pass


async def handle_http(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, state: BrokerState
) -> None:
    peer = writer.get_extra_info("peername")
    set_audit_client("http-proxy")
    set_audit_actor("client")
    try:
        await _serve(reader, writer, state)
    except (ConnectionError, OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
        pass
    except Exception:  # pragma: no cover
        log.exception("erro inesperado no proxy HTTP (peer=%s)", peer)
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass
