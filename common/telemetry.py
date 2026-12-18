"""OpenTelemetry + Azure Monitor / OTLP (OBS-001/002, D20/D21). No-op unless a backend env var is set."""

from __future__ import annotations

import os
from collections.abc import Mapping
from typing import Any

from opentelemetry import metrics, trace
from opentelemetry.context import Context
from opentelemetry.propagate import extract, inject
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.trace import Status, StatusCode

CONN_ENV = "APPLICATIONINSIGHTS_CONNECTION_STRING"
OTLP_ENV = "OTEL_EXPORTER_OTLP_ENDPOINT"
OTLP_TRACES_ENV = "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"
_initialised = False


def _otlp_traces_endpoint(environ: Mapping[str, str]) -> str:
    direct = environ.get(OTLP_TRACES_ENV, "").strip()
    if direct:
        return direct
    base = environ.get(OTLP_ENV, "").strip().rstrip("/")
    if not base:
        return ""
    return base if base.endswith("/v1/traces") else f"{base}/v1/traces"


def init_telemetry(service: str, env: dict[str, str] | None = None) -> bool:
    """Configure Azure Monitor or OTLP HTTP tracing once per process. Returns True only when configured."""
    global _initialised
    if _initialised:
        return False
    environ = os.environ if env is None else env
    conn = environ.get(CONN_ENV, "").strip()
    if conn:
        from azure.monitor.opentelemetry import configure_azure_monitor

        os.environ.setdefault("OTEL_SERVICE_NAME", service)
        configure_azure_monitor(connection_string=conn)
        _initialised = True
        return True
    traces_url = _otlp_traces_endpoint(environ)
    if traces_url:
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

        provider = TracerProvider(resource=Resource.create({"service.name": service}))
        provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=traces_url)))
        trace.set_tracer_provider(provider)
        _initialised = True
        return True
    return False


def get_tracer(name: str = "codeguardian") -> trace.Tracer:
    return trace.get_tracer(name)


def current_trace_ids() -> tuple[str | None, str | None]:
    """Return (trace_id_hex, span_id_hex) for the active span, or (None, None) when no valid span is active."""
    ctx = trace.get_current_span().get_span_context()
    if not ctx.is_valid:
        return None, None
    return f"{ctx.trace_id:032x}", f"{ctx.span_id:016x}"


def inject_trace_headers(headers: dict[str, str]) -> dict[str, str]:
    """Inject W3C traceparent/tracestate headers into `headers` when a span is active."""
    inject(headers)
    return headers


def extract_trace_context(headers: Mapping[str, str]) -> Context:
    """Extract W3C traceparent/tracestate from case-insensitive HTTP headers."""
    return extract({k.lower(): v for k, v in headers.items()})


def span_error(span: trace.Span, err: BaseException | str) -> None:
    """Mark `span` as ERROR without breaking callers."""
    span.set_status(Status(StatusCode.ERROR, str(err)[:300]))
    if isinstance(err, BaseException):
        span.record_exception(err)


class ScanTelemetry:
    """Per-scan spans and metrics. Providers are injectable so tests can use in-memory exporters."""

    def __init__(self, meter_provider: Any = None, tracer_provider: Any = None):
        meter = (meter_provider or metrics.get_meter_provider()).get_meter("codeguardian")
        self.tracer = (tracer_provider or trace.get_tracer_provider()).get_tracer("codeguardian")
        self.scans = meter.create_counter("codeguardian.scans", description="scans finished")
        self.duration = meter.create_histogram("codeguardian.scan.duration_ms", unit="ms")
        self.tokens = meter.create_histogram(
            "codeguardian.scan.tokens", description="prompt+completion tokens per scan"
        )
        self.tool_calls = meter.create_histogram("codeguardian.scan.tool_calls")
        self.findings = meter.create_counter("codeguardian.findings", description="validated findings by severity")
        self.rejected = meter.create_counter(
            "codeguardian.validator.rejected", description="candidates rejected by the validator"
        )
        self.candidates = meter.create_counter(
            "codeguardian.validator.candidates", description="candidates sent to the validator"
        )
        self.decisions = meter.create_counter("codeguardian.gate.decisions", description="PR gate decisions")

    def record_scan(
        self,
        scan_id: str,
        mode: str,
        status: str,
        duration_ms: int,
        usage: dict[str, int],
        counts: dict[str, int],
        decision: str | None = None,
        candidates: int = 0,
        rejected: int = 0,
    ) -> None:
        tokens = int(usage.get("prompt_tokens", 0)) + int(usage.get("completion_tokens", 0))
        calls = int(usage.get("tool_calls", 0))
        attrs = {"mode": mode, "status": status}
        with self.tracer.start_as_current_span("codeguardian.scan") as span:
            span.set_attribute("scan_id", scan_id)
            span.set_attribute("mode", mode)
            span.set_attribute("status", status)
            span.set_attribute("duration_ms", duration_ms)
            span.set_attribute("tokens", tokens)
            span.set_attribute("tool_calls", calls)
            span.set_attribute("findings_total", sum(counts.values()))
            if decision:
                span.set_attribute("gate_decision", decision)
        self.scans.add(1, attrs)
        self.duration.record(duration_ms, attrs)
        self.tokens.record(tokens, attrs)
        self.tool_calls.record(calls, attrs)
        for sev, n in counts.items():
            if n:
                self.findings.add(n, {"severity": sev})
        self.candidates.add(candidates, attrs)
        self.rejected.add(rejected, attrs)
        if decision:
            self.decisions.add(1, {"decision": decision})
