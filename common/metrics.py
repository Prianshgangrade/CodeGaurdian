"""Prometheus metrics for the self-hosted monitoring stack (D20). Mirrors the Azure Monitor metrics of common/telemetry.py.

Served on a separate internal port (METRICS_PORT, default 9100) that is never published to the host, so /metrics is not part of
the public API surface. Labels are low-cardinality on purpose: no scan_id, repository or file path ever becomes a label.
"""

from __future__ import annotations

from typing import Any

from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram, start_http_server

SEVERITIES = ("critical", "major", "minor", "info")
SCAN_BUCKETS = (
    15,
    30,
    60,
    120,
    180,
    240,
    300,
    450,
    600,
    900,
)  # seconds; a full scan takes ~4 minutes, the timeout is 10
HTTP_BUCKETS = (0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30)


class Metrics:
    """All CodeGuardian series on one registry. The registry is injectable so tests do not share global state."""

    def __init__(self, registry: CollectorRegistry | None = None):
        self.registry = registry or CollectorRegistry()
        r = self.registry
        self.scans = Counter("codeguardian_scans_total", "scans that reached a state", ["mode", "status"], registry=r)
        self.duration = Histogram(
            "codeguardian_scan_duration_seconds",
            "wall-clock time of a scan",
            ["mode"],
            buckets=SCAN_BUCKETS,
            registry=r,
        )
        self.findings = Counter(
            "codeguardian_findings_total", "validated findings by severity", ["severity"], registry=r
        )
        self.gate = Counter("codeguardian_gate_decisions_total", "PR gate decisions", ["decision"], registry=r)
        self.tokens = Counter("codeguardian_llm_tokens_total", "model tokens used", ["kind"], registry=r)
        self.tool_calls = Counter("codeguardian_tool_calls_total", "MCP tool calls made by agents", registry=r)
        self.candidates = Counter(
            "codeguardian_validator_candidates_total", "candidates sent to the validator", registry=r
        )
        self.rejected = Counter(
            "codeguardian_validator_rejected_total", "candidates the validator rejected", registry=r
        )
        self.active = Gauge("codeguardian_scans_active", "scans currently queued or running", registry=r)
        self.http = Counter(
            "codeguardian_http_requests_total", "orchestrator HTTP requests", ["method", "route", "status"], registry=r
        )
        self.http_duration = Histogram(
            "codeguardian_http_request_duration_seconds",
            "orchestrator HTTP latency",
            ["route"],
            buckets=HTTP_BUCKETS,
            registry=r,
        )
        for mode in ("full", "pr"):
            self.duration.labels(mode)
            for status in ("completed", "failed", "awaiting_review"):
                self.scans.labels(mode, status)
        for sev in SEVERITIES:  # series exist from the first scrape: rate()/increase() miss a series' first sample, and panels show 0 not "no data"
            self.findings.labels(sev)
        for decision in ("BLOCK", "APPROVE", "APPROVE_WITH_WARNINGS"):
            self.gate.labels(decision)
        for kind in ("prompt", "completion"):
            self.tokens.labels(kind)

    def record_scan(
        self,
        mode: str,
        status: str,
        duration_ms: int,
        usage: dict[str, Any],
        counts: dict[str, int],
        decision: str | None = None,
        candidates: int = 0,
        rejected: int = 0,
    ) -> None:
        self.scans.labels(mode, status).inc()
        self.duration.labels(mode).observe(max(duration_ms, 0) / 1000)
        for sev, n in counts.items():
            if n:
                self.findings.labels(sev).inc(n)
        if decision:
            self.gate.labels(decision).inc()
        self.tokens.labels("prompt").inc(int(usage.get("prompt_tokens", 0)))
        self.tokens.labels("completion").inc(int(usage.get("completion_tokens", 0)))
        self.tool_calls.inc(int(usage.get("tool_calls", 0)))
        self.candidates.inc(candidates)
        self.rejected.inc(rejected)

    def record_crash(self, mode: str) -> None:
        """A run that died with an exception before it could be finalised: it still counts as a failed scan."""
        self.scans.labels(mode, "failed").inc()

    def record_http(self, method: str, route: str, status: int, seconds: float) -> None:
        self.http.labels(method, route, str(status)).inc()
        self.http_duration.labels(route).observe(seconds)


METRICS = Metrics()  # process-wide default used by the orchestrator


def route_label(scope: dict) -> str:
    """The route template ("/scans/{scan_id}") so ids never become label values; unmatched paths collapse to one label."""
    route = scope.get("route")
    return getattr(route, "path", None) or "unmatched"


def serve_metrics(port: int, metrics: Metrics = METRICS) -> bool:
    """Start the scrape endpoint on `port` in a daemon thread. port <= 0 disables it. Returns True when started."""
    if port <= 0:
        return False
    start_http_server(port, registry=metrics.registry)
    return True
