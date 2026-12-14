"""OpenTelemetry + Azure Monitor (OBS-001/002). No-op unless APPLICATIONINSIGHTS_CONNECTION_STRING is set."""

from __future__ import annotations

import os
from typing import Any

from opentelemetry import metrics, trace

CONN_ENV = "APPLICATIONINSIGHTS_CONNECTION_STRING"
_initialised = False


def init_telemetry(service: str, env: dict[str, str] | None = None) -> bool:
    """Configure Azure Monitor once per process. Returns True only when it was configured."""
    global _initialised
    conn = (os.environ if env is None else env).get(CONN_ENV, "").strip()
    if not conn or _initialised:
        return False
    from azure.monitor.opentelemetry import configure_azure_monitor

    os.environ.setdefault("OTEL_SERVICE_NAME", service)
    configure_azure_monitor(connection_string=conn)
    _initialised = True
    return True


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
