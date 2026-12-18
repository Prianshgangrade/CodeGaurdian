"""FastAPI app factory: /health, request-id propagation, the error shape of context/02 section 1, key auth helpers."""

from __future__ import annotations

import hmac
import inspect
import uuid
from collections.abc import Callable

from fastapi import FastAPI, Header, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from opentelemetry.trace import SpanKind, Status, StatusCode
from starlette.exceptions import HTTPException as StarletteHTTPException

from common.logging import bind, get_logger
from common.telemetry import extract_trace_context, get_tracer, span_error


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, details: list[dict] | None = None):
        super().__init__(message)
        self.status, self.code, self.message, self.details = status, code, message, details


def error_response(status: int, code: str, message: str, details: list[dict] | None = None) -> JSONResponse:
    body: dict = {"error": {"code": code, "message": message}}
    if details:
        body["error"]["details"] = details
    return JSONResponse(status_code=status, content=body)


_CODES = {
    401: "UNAUTHENTICATED",
    403: "FORBIDDEN",
    404: "NOT_FOUND",
    405: "NOT_FOUND",
    409: "CONFLICT",
    422: "VALIDATION_ERROR",
}


def create_app(service: str, **kwargs) -> FastAPI:
    if "telemetry" not in kwargs and "telemetry" in inspect.signature(FastAPI.__init__).parameters:
        # Request spans are created in request_id_mw (with /health skipped); disable FastAPI's duplicate/health spans.
        kwargs["telemetry"] = {"tracing": False, "metrics": False, "operation_spans": False}
    app = FastAPI(title=service, docs_url=None, redoc_url=None, openapi_url=None, **kwargs)
    log = get_logger(service)

    @app.middleware("http")
    async def request_id_mw(request: Request, call_next):
        rid = request.headers.get("X-Request-Id") or str(uuid.uuid4())
        request.state.request_id = rid
        if request.url.path == "/health":
            with bind(request_id=rid):
                response = await call_next(request)
            response.headers["X-Request-Id"] = rid
            return response
        parent = extract_trace_context(request.headers)
        tracer = get_tracer("codeguardian")
        with (
            tracer.start_as_current_span(
                f"http {request.method}",
                context=parent,
                kind=SpanKind.SERVER,
                attributes={"http.request.method": request.method, "cg.request_id": rid},
            ) as span,
            bind(request_id=rid),
        ):
            try:
                response = await call_next(request)
                span.set_attribute("http.response.status_code", response.status_code)
                if response.status_code >= 500:
                    span.set_status(Status(StatusCode.ERROR, f"HTTP {response.status_code}"))
            except Exception as e:
                span_error(span, e)
                raise
            finally:
                route = getattr(request.scope.get("route"), "path", None) or "unmatched"
                span.set_attribute("http.route", route)
                span.update_name(f"{request.method} {route}")
        response.headers["X-Request-Id"] = rid
        return response

    @app.exception_handler(ApiError)
    async def _api_error(_: Request, e: ApiError):
        return error_response(e.status, e.code, e.message, e.details)

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(_: Request, e: StarletteHTTPException):
        return error_response(e.status_code, _CODES.get(e.status_code, "INTERNAL"), str(e.detail))

    @app.exception_handler(RequestValidationError)
    async def _validation(_: Request, e: RequestValidationError):
        details = [
            {"field": ".".join(str(p) for p in err["loc"] if p != "body"), "issue": err["msg"]} for err in e.errors()
        ]
        return error_response(422, "VALIDATION_ERROR", "request validation failed", details)

    @app.exception_handler(Exception)
    async def _unhandled(_: Request, e: Exception):
        log.exception("unhandled error", extra={"error_type": type(e).__name__})
        return error_response(500, "INTERNAL", "internal error")

    @app.get("/health")
    async def health():
        return {"status": "UP", "service": service}

    return app


def _same(a: str | None, b: str | None) -> bool:
    return bool(a) and bool(b) and hmac.compare_digest(a.encode(), b.encode())


def internal_key_dependency(expected: Callable[[], str | None]):
    """FastAPI dependency: X-Internal-Key must equal the configured INTERNAL_API_KEY."""

    async def dep(x_internal_key: str | None = Header(default=None)) -> None:
        if not _same(x_internal_key, expected()):
            raise ApiError(401, "UNAUTHENTICATED", "missing or invalid X-Internal-Key")

    return dep
