from __future__ import annotations

import asyncio

from egress.integrations import MCP_TOOLS, probe_mcp_endpoint

EXPECTED = {
    "session_create", "session_list", "session_rotate", "session_close", "check_egress",
    "http_request", "run_tool", "get_policy", "get_audit", "verify_audit", "get_report",
    "get_history", "get_status", "get_stats", "get_integrations_status",
    "get_audit_checkpoints", "list_egress_options",
}


def test_mcp_tools_catalog():
    names = [t["name"] for t in MCP_TOOLS]
    assert len(names) == 17 and set(names) == EXPECTED and len(set(names)) == 17
    assert all(t.get("description") for t in MCP_TOOLS)
    create = next(t for t in MCP_TOOLS if t["name"] == "session_create")
    assert "exit_pref" in create["description"] and "upstream" in create["description"]


def test_probe_mcp_endpoint_reachable_and_unreachable():
    async def scenario():
        async def handler(reader, writer):
            try:
                await reader.readuntil(b"\r\n\r\n")
                body = b'{"detail":"unauthorized"}'
                writer.write(
                    b"HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: "
                    + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body
                )
                await writer.drain()
            finally:
                writer.close()

        srv = await asyncio.start_server(handler, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        try:
            ok = await probe_mcp_endpoint(f"http://127.0.0.1:{port}/mcp", timeout=2.0)
            assert ok["reachable"] is True and ok["http_status"] == 401 and ok["auth_required"] is True
            assert ok["latency_ms"] is not None and ok["error"] is None
        finally:
            srv.close()
            await srv.wait_closed()
        bad = await probe_mcp_endpoint("http://127.0.0.1:1/mcp", timeout=0.3)
        assert bad["reachable"] is False and bad["error"] and bad["http_status"] is None
        empty = await probe_mcp_endpoint("")
        assert empty["reachable"] is False and "vazia" in (empty["error"] or "")

    asyncio.run(scenario())
