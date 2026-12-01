"""Streamable HTTP transport for the Blue-Bench MCP server.

MCP 2.x clients (Crogl, OpenCode, Claude Code) speak the streamable HTTP
transport, not the legacy SSE transport. This module wraps
``MCPServer.streamable_http_app()`` with the same CORS middleware and
``/health`` route as the SSE transport, so both transports expose the same
tool surface.

CORS origin allowlist priority (first non-empty wins):
    1. Explicit `origins` argument
    2. BLUE_BENCH_CORS_ORIGINS env var (comma-separated; use "*" to allow all)
    3. The `origins` field on ServerConfig.transport.sse (from config.yaml)
    4. Default: ["http://localhost:*", "http://127.0.0.1:*"]

A single "*" entry disables origin checking entirely (dev mode).
"""
from __future__ import annotations

from typing import Iterable

import uvicorn
from mcp.server import MCPServer
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from blue_bench_mcp.transport_sse import _cors_middleware, resolve_origins


async def _health(_: Request) -> JSONResponse:
    """Liveness endpoint. Returns 200 whenever the app is serving."""
    return JSONResponse({"ok": True, "service": "blue-bench-mcp"})


def build_streamable_http_app(server: MCPServer, origins: list[str]) -> Starlette:
    """Wrap MCPServer.streamable_http_app() with our CORS middleware.

    The streamable HTTP app serves the MCP endpoint at ``/mcp``. We wrap it so
    the CORS middleware sits in front of every route and add a ``/health``
    route for container healthchecks.
    """
    inner: Starlette = server.streamable_http_app()
    routes = list(inner.routes) + [Route("/health", _health, methods=["GET"])]
    app = Starlette(
        debug=inner.debug,
        routes=routes,
        middleware=[_cors_middleware(origins)],
        lifespan=inner.router.lifespan_context,
    )
    return app


def run_streamable_http(
    server: MCPServer,
    host: str,
    port: int,
    origins: list[str] | None = None,
) -> None:
    """Blocking call: serve the streamable HTTP app via uvicorn."""
    app = build_streamable_http_app(server, resolve_origins(origins))
    uvicorn.run(app, host=host, port=port, log_level="info")
