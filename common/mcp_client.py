"""Tool access for agents (context/01 D16): HttpToolClient (real MCP) or LocalToolClient (in-process handlers)."""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Callable
from typing import Any, Protocol

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from opentelemetry.trace import SpanKind

from common.asyncutil import run_sync
from common.logging import request_id_var, scan_id_var
from common.telemetry import get_tracer, inject_trace_headers, span_error

_CODE_RE = re.compile(r"^([A-Z_]+):\s*(.*)$", re.S)


class McpToolError(Exception):
    def __init__(self, code: str, detail: str):
        super().__init__(f"{code}: {detail}")
        self.code, self.detail = code, detail

    @classmethod
    def from_text(cls, text: str) -> McpToolError:
        text = text.strip()
        # FastMCP prefixes tool errors: "Error executing tool x: CODE: detail"
        m = re.search(r"\b([A-Z][A-Z_]{2,}):\s*(.*)$", text, re.S)
        return cls(m.group(1), m.group(2)) if m else cls("TOOL_FAILED", text)


class ToolClient(Protocol):
    def call(self, tool: str, **args: Any) -> dict: ...

    def list_tools(self) -> list[str]: ...


class LocalToolClient:
    """In-process: handlers maps tool name -> plain function (same code the MCP servers expose)."""

    def __init__(self, handlers: dict[str, Callable[..., dict]]):
        self.handlers = handlers
        self.calls: list[tuple[str, dict]] = []

    def call(self, tool: str, **args: Any) -> dict:
        if tool not in self.handlers:
            raise McpToolError("BAD_ARGUMENT", f"unknown tool {tool}")
        self.calls.append((tool, args))
        attrs = {"cg.tool": tool, "cg.transport": "local"}
        sid = args.get("scan_id") or scan_id_var.get()
        if isinstance(sid, str) and sid:
            attrs["cg.scan_id"] = sid
        with get_tracer("codeguardian").start_as_current_span(f"mcp.{tool}", attributes=attrs) as span:
            try:
                return self.handlers[tool](**args)
            except McpToolError as e:
                span.set_attribute("cg.error_code", e.code)
                span_error(span, e)
                raise
            except Exception as e:  # noqa: BLE001 - same error type as HttpToolClient: tool errors carry (code, detail)
                code, detail = getattr(e, "code", None), getattr(e, "detail", None)
                if isinstance(code, str) and code.isupper() and detail is not None:
                    span.set_attribute("cg.error_code", code)
                    span_error(span, f"{code}: {detail}")
                    raise McpToolError(code, str(detail)) from e
                span_error(span, e)
                raise

    def list_tools(self) -> list[str]:
        return sorted(self.handlers)


class HttpToolClient:
    """Real MCP over streamable HTTP. `urls` maps tool name -> server URL (e.g. {'read_file': REPO_MCP_URL})."""

    def __init__(
        self, urls: dict[str, str], internal_key: str | None, request_id: str | None = None, scan_id: str | None = None
    ):
        self.urls = urls
        self.headers = {"X-Internal-Key": internal_key or ""}
        if request_id:
            self.headers["X-Request-Id"] = request_id
        if scan_id:
            self.headers["X-Scan-Id"] = scan_id

    def _call_headers(self) -> dict[str, str]:
        """Static headers + the correlation ids of the calling thread. Every call carries X-Request-Id (a new one when the
        caller has none) and, when a scan is bound, X-Scan-Id, so the MCP server's log lines can be joined to the run."""
        h = dict(self.headers)
        h["X-Request-Id"] = request_id_var.get() or h.get("X-Request-Id") or uuid.uuid4().hex
        scan_id = scan_id_var.get() or h.get("X-Scan-Id")
        if scan_id:
            h["X-Scan-Id"] = scan_id
        inject_trace_headers(h)
        return h

    async def _call(self, url: str, tool: str, args: dict, headers: dict[str, str] | None = None) -> dict:
        # never raise inside the transport context: anyio would wrap it in an ExceptionGroup
        async with httpx.AsyncClient(headers=headers or self.headers, timeout=httpx.Timeout(120.0)) as http:
            async with streamable_http_client(url, http_client=http) as (r, w, _):
                async with ClientSession(r, w) as session:
                    await session.initialize()
                    res = await session.call_tool(tool, args)
        text = "".join(getattr(c, "text", "") for c in res.content)
        if res.isError:
            raise McpToolError.from_text(text)
        sc = getattr(res, "structuredContent", None)
        if sc is not None:
            return (
                sc["result"]
                if isinstance(sc, dict) and set(sc) == {"result"} and isinstance(sc["result"], dict)
                else sc
            )
        return json.loads(text)

    def call(self, tool: str, **args: Any) -> dict:
        if tool not in self.urls:
            raise McpToolError("BAD_ARGUMENT", f"no server configured for tool {tool}")
        attrs = {"cg.tool": tool, "cg.transport": "http"}
        sid = args.get("scan_id") or scan_id_var.get() or self.headers.get("X-Scan-Id")
        if isinstance(sid, str) and sid:
            attrs["cg.scan_id"] = sid
        with get_tracer("codeguardian").start_as_current_span(
            f"mcp.{tool}", kind=SpanKind.CLIENT, attributes=attrs
        ) as span:
            try:
                return run_sync(
                    self._call(self.urls[tool], tool, args, self._call_headers())
                )  # ids read in THIS thread
            except McpToolError as e:
                span.set_attribute("cg.error_code", e.code)
                span_error(span, e)
                raise
            except (httpx.HTTPError, OSError, ExceptionGroup) as e:
                span.set_attribute("cg.error_code", "UPSTREAM_FAILED")
                span_error(span, e)
                raise McpToolError("UPSTREAM_FAILED", f"{tool}: {type(e).__name__}: {e}") from e

    def list_tools(self) -> list[str]:
        return sorted(self.urls)
