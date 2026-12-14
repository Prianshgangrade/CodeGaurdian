"""MCP server helper (context/01 D15): FastMCP over streamable HTTP at /mcp, /health, X-Internal-Key auth on /mcp."""

from __future__ import annotations

import hmac
import json

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send


class ToolError(Exception):
    """Raise inside a tool: the message must be `CODE: detail` (context/02 section 3)."""

    def __init__(self, code: str, detail: str):
        super().__init__(f"{code}: {detail}")
        self.code, self.detail = code, detail


class _InternalKeyMiddleware:
    def __init__(self, app: ASGIApp, key: str | None):
        self.app, self.key = app, key

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and scope["path"].startswith("/mcp"):
            got = dict(scope["headers"]).get(b"x-internal-key", b"").decode()
            if not self.key or not hmac.compare_digest(got.encode(), self.key.encode()):
                body = {"error": {"code": "UNAUTHENTICATED", "message": "missing or invalid X-Internal-Key"}}
                await JSONResponse(body, status_code=401)(scope, receive, send)
                return
        await self.app(scope, receive, send)


def make_mcp(name: str) -> FastMCP:
    return FastMCP(
        name,
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )


def build_asgi_app(mcp: FastMCP, service: str, internal_key: str | None) -> ASGIApp:
    """Return an ASGI app serving `mcp` at /mcp and GET /health; /mcp requires X-Internal-Key."""

    @mcp.custom_route("/health", methods=["GET"])
    async def health(_: Request) -> JSONResponse:
        return JSONResponse({"status": "UP", "service": service})

    app = mcp.streamable_http_app()
    app.add_middleware(_InternalKeyMiddleware, key=internal_key)
    return app


def tool_result_json(value: object) -> str:
    return json.dumps(value, default=str)
