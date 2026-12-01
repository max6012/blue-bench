"""Streamable HTTP transport integration test.

Spins up the Blue-Bench MCP server over streamable HTTP (MCP 2.x) on an
ephemeral port in a background thread, connects a real MCP streamable-HTTP
client, calls list_tools, and asserts the expected tool surface is present.
Also verifies the CORS preflight response advertises an allowed origin.

This is the transport Crogl / OpenCode / Claude Code speak; the legacy SSE
transport is covered separately in test_server_sse.py.
"""
from __future__ import annotations

import contextlib
import socket
import threading
import time
from typing import Iterator

import httpx
import pytest
import uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from blue_bench_mcp.server import create_server
from blue_bench_mcp.transport_streamable_http import build_streamable_http_app


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@contextlib.contextmanager
def _streamable_http_server(origins: list[str] | None = None) -> Iterator[int]:
    """Start the streamable HTTP server in a background thread; yield its port."""
    port = _free_port()
    server = create_server()
    app = build_streamable_http_app(
        server, origins or ["http://localhost:*", "http://127.0.0.1:*"]
    )
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    uv = uvicorn.Server(config)

    t = threading.Thread(target=uv.run, daemon=True)
    t.start()

    deadline = time.time() + 10.0
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                break
        except OSError:
            time.sleep(0.05)
    else:
        uv.should_exit = True
        raise RuntimeError("streamable HTTP server did not start in time")

    try:
        yield port
    finally:
        uv.should_exit = True
        t.join(timeout=5.0)


EXPECTED_TOOLS = {
    "search_alerts",
    "nmap_scan",
    "list_evidence",
    "validate_sigma_rule",
}


@pytest.mark.asyncio
async def test_streamable_http_list_tools_and_cors():
    with _streamable_http_server() as port:
        url = f"http://127.0.0.1:{port}/mcp"

        # CORS preflight from an allowed origin should return allow-origin.
        async with httpx.AsyncClient() as http:
            preflight = await http.options(
                url,
                headers={
                    "Origin": "http://localhost:5173",
                    "Access-Control-Request-Method": "POST",
                },
                timeout=5.0,
            )
        assert preflight.status_code in (200, 204), preflight.text
        allow = preflight.headers.get("access-control-allow-origin", "")
        assert "localhost:5173" in allow or allow == "*", (
            f"unexpected CORS allow-origin header: {allow!r}"
        )

        # Real MCP streamable-HTTP client round-trip.
        async with streamable_http_client(url) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                result = await session.list_tools()
                tool_names = {t.name for t in result.tools}

        missing = EXPECTED_TOOLS - tool_names
        assert not missing, (
            f"streamable HTTP surface missing expected tools: {missing}; "
            f"got {sorted(tool_names)}"
        )
