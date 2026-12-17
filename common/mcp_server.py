"""MCP server helper (context/01 D15): FastMCP over streamable HTTP at /mcp, /health, X-Internal-Key auth on /mcp."""

from __future__ import annotations

import functools
import hmac
import json
import re
import time
import uuid
from collections.abc import Callable

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from common.logging import bind, get_logger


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


_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


class _CorrelationMiddleware:
    """Binds X-Request-Id / X-Scan-Id of a /mcp request into the log context and echoes X-Request-Id (CLAUDE.md: every
    inter-service call carries both and the callee logs them). Ids that are not short plain tokens are ignored, so a
    header can never put odd text into a log line."""

    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not scope["path"].startswith("/mcp"):
            await self.app(scope, receive, send)
            return
        headers = dict(scope["headers"])
        rid = headers.get(b"x-request-id", b"").decode("latin-1")
        sid = headers.get(b"x-scan-id", b"").decode("latin-1")
        rid = rid if _ID_RE.match(rid) else uuid.uuid4().hex
        sid = sid if _ID_RE.match(sid) else None

        async def send_with_id(message: Message) -> None:
            if message["type"] == "http.response.start":
                message.setdefault("headers", []).append((b"x-request-id", rid.encode()))
            await send(message)

        with bind(request_id=rid, scan_id=sid):
            await self.app(scope, receive, send_with_id)


def logged_tool(service: str, fields: tuple[str, ...] = ()) -> Callable[[Callable[..., dict]], Callable[..., dict]]:
    """Decorator for an MCP tool function (put it under @mcp.tool()): one JSON log line per call with the tool name,
    the scan_id argument, duration and outcome. Only `fields` (plus scan_id) are logged from the arguments, never file
    contents, queries or other free text. Errors are re-raised unchanged."""
    log = get_logger(service)

    def deco(fn: Callable[..., dict]) -> Callable[..., dict]:
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            started = time.perf_counter()
            extra = {k: kwargs[k] for k in fields if k in kwargs}
            sid = kwargs.get("scan_id")
            with bind(scan_id=sid if isinstance(sid, str) and sid else None):
                try:
                    out = fn(*args, **kwargs)
                except Exception as e:
                    log.warning(
                        "tool %s failed",
                        fn.__name__,
                        extra={
                            "tool": fn.__name__,
                            "status": "error",
                            "error_code": getattr(e, "code", type(e).__name__),
                            "duration_ms": int((time.perf_counter() - started) * 1000),
                            **extra,
                        },
                    )
                    raise
                log.info(
                    "tool %s ok",
                    fn.__name__,
                    extra={
                        "tool": fn.__name__,
                        "status": "ok",
                        "duration_ms": int((time.perf_counter() - started) * 1000),
                        **extra,
                    },
                )
                return out

        return wrapper

    return deco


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
    app.add_middleware(_CorrelationMiddleware)  # outermost: ids are bound (and echoed) even on a 401
    return app


def tool_result_json(value: object) -> str:
    return json.dumps(value, default=str)
