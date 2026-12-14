from pathlib import Path

import pytest
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from common import telemetry
from common.telemetry import ScanTelemetry, init_telemetry
from services.orchestrator.tests.conftest import env  # noqa: F401  (pytest fixture reused for the end-to-end metrics test)

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(autouse=True)
def reset_telemetry():
    telemetry._initialised = False
    yield
    telemetry._initialised = False


# ------------------------------------------------------------------------------------------ OBS-001
def test_OBS_001_noop_without_connection_string(monkeypatch):
    import azure.monitor.opentelemetry as azmon

    monkeypatch.setattr(
        azmon, "configure_azure_monitor", lambda **kw: pytest.fail("must not configure without a connection string")
    )
    assert init_telemetry("orchestrator", env={}) is False
    assert init_telemetry("orchestrator", env={"APPLICATIONINSIGHTS_CONNECTION_STRING": "  "}) is False


def test_OBS_001_configures_azure_monitor_once_when_connection_string_is_set(monkeypatch):
    import azure.monitor.opentelemetry as azmon

    calls = []
    monkeypatch.setattr(azmon, "configure_azure_monitor", lambda **kw: calls.append(kw))
    env_ = {"APPLICATIONINSIGHTS_CONNECTION_STRING": "InstrumentationKey=00000000-0000-0000-0000-000000000000"}
    assert init_telemetry("repo-mcp", env=env_) is True
    assert calls == [{"connection_string": env_["APPLICATIONINSIGHTS_CONNECTION_STRING"]}]
    assert init_telemetry("repo-mcp", env=env_) is False and len(calls) == 1  # once per process


def test_OBS_001_every_service_entry_point_calls_init_telemetry():
    entries = [
        *ROOT.glob("services/*/main.py"),
        *ROOT.glob("services/*/a2a_server.py"),
        *ROOT.glob("mcp_servers/*/server.py"),
    ]
    names = {p.parent.name for p in entries}
    assert {"orchestrator", "repo_mcp", "analysis_mcp", "github_mcp"} <= names
    missing = [
        p.relative_to(ROOT).as_posix() for p in entries if "init_telemetry(" not in p.read_text(encoding="utf-8")
    ]
    assert not missing, f"start path without init_telemetry: {missing}"


# ------------------------------------------------------------------------------------------ OBS-002
def providers():
    reader, exporter = InMemoryMetricReader(), InMemorySpanExporter()
    tp = TracerProvider()
    tp.add_span_processor(SimpleSpanProcessor(exporter))
    return reader, exporter, MeterProvider(metric_readers=[reader]), tp


def metric_points(reader):
    out = {}
    data = reader.get_metrics_data()
    for rm in data.resource_metrics:
        for sm in rm.scope_metrics:
            for m in sm.metrics:
                out[m.name] = list(m.data.data_points)
    return out


def test_OBS_002_scan_metrics_and_span_are_recorded():
    reader, exporter, mp, tp = providers()
    t = ScanTelemetry(mp, tp)
    t.record_scan("scan-1", "pr", "awaiting_review", 4200, {"prompt_tokens": 900, "completion_tokens": 100, "tool_calls": 7},
                  {"critical": 2, "major": 0, "minor": 1, "info": 0}, "BLOCK", candidates=5, rejected=2)  # fmt: skip
    pts = metric_points(reader)
    assert pts["codeguardian.scans"][0].value == 1 and pts["codeguardian.scans"][0].attributes == {
        "mode": "pr",
        "status": "awaiting_review",
    }
    assert pts["codeguardian.scan.duration_ms"][0].sum == 4200
    assert pts["codeguardian.scan.tokens"][0].sum == 1000
    assert pts["codeguardian.scan.tool_calls"][0].sum == 7
    sev = {p.attributes["severity"]: p.value for p in pts["codeguardian.findings"]}
    assert sev == {"critical": 2, "minor": 1}
    assert (
        pts["codeguardian.validator.candidates"][0].value == 5 and pts["codeguardian.validator.rejected"][0].value == 2
    )
    assert pts["codeguardian.gate.decisions"][0].attributes == {"decision": "BLOCK"}
    (span,) = exporter.get_finished_spans()
    a = span.attributes
    assert (
        span.name == "codeguardian.scan" and a["scan_id"] == "scan-1" and a["tokens"] == 1000 and a["tool_calls"] == 7
    )
    assert a["duration_ms"] == 4200 and a["findings_total"] == 3 and a["gate_decision"] == "BLOCK"


def test_OBS_002_full_scan_has_no_decision_metric():
    reader, exporter, mp, tp = providers()
    ScanTelemetry(mp, tp).record_scan(
        "s", "full", "completed", 10, {}, {"critical": 0, "major": 0, "minor": 0, "info": 0}
    )
    assert "codeguardian.gate.decisions" not in metric_points(reader)
    assert "gate_decision" not in exporter.get_finished_spans()[0].attributes


def test_OBS_002_orchestrator_records_telemetry_for_a_finished_run(env, tmp_path):  # noqa: F811
    reader, exporter, mp, tp = providers()
    c = env.api(tmp_path)
    env.svc.telemetry = ScanTelemetry(mp, tp)
    sid = c.post("/scans", json={"repo_url": "https://github.com/o/r"}, headers=env.DEV).json()["scan_id"]
    pts = metric_points(reader)
    assert (
        pts["codeguardian.scans"][0].value == 1 and pts["codeguardian.findings"][0].attributes["severity"] == "critical"
    )
    assert (
        pts["codeguardian.scan.tokens"][0].sum == 14 and pts["codeguardian.scan.tool_calls"][0].sum == 2
    )  # two scanner groups (5+2 tokens, 1 call each)
    assert exporter.get_finished_spans()[0].attributes["scan_id"] == sid


# ------------------------------------------------------------------------------------------ OBS-003
def test_OBS_003_workbook_is_valid_and_has_the_required_tiles():
    import json

    wb = json.loads((ROOT / "infra" / "workbook.json").read_text(encoding="utf-8"))
    assert wb["version"] == "Notebook/1.0" and isinstance(wb["items"], list) and len(wb["items"]) >= 5
    queries = [i["content"]["query"] for i in wb["items"] if i.get("type") == 3]
    titles = " ".join(i["content"].get("title", "") for i in wb["items"] if i.get("type") == 3).lower()
    for tile in ("scans per day", "average duration", "block rate", "rejection rate", "token"):
        assert tile in titles, tile
    assert all("customMetrics" in q or "traces" in q for q in queries)
