"""Grafana Tempo + Elasticsearch traceability and logs wiring tests (D20/D21 integration)."""

import io
import json
import logging
import re
from pathlib import Path

import pytest
import yaml
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from common import telemetry
from common.config import Settings
from common.llm import FakeLLM
from common.logging import JsonFormatter, bind, scan_id_var
from common.mcp_client import HttpToolClient, LocalToolClient
from common.mcp_server import build_asgi_app, logged_tool, make_mcp
from common.models import Finding
from common.testing import serve
from services.orchestrator.tests.conftest import env  # noqa: F401
from services.validator_agent.agent import ValidatorDeps, validate_findings

ROOT = Path(__file__).resolve().parents[2]
MON = ROOT / "infra" / "monitoring"
ELK = ROOT / "infra" / "elk"
KEY = "k" * 12
SCAN = "11111111-2222-4333-8444-555555555555"


@pytest.fixture()
def in_memory_tracing():
    prev = trace.get_tracer_provider()
    exporter = InMemorySpanExporter()
    tp = TracerProvider()
    tp.add_span_processor(SimpleSpanProcessor(exporter))
    trace._TRACER_PROVIDER = None
    trace._TRACER_PROVIDER_SET_ONCE._done = False
    trace.set_tracer_provider(tp)
    try:
        yield exporter
    finally:
        trace._TRACER_PROVIDER = None
        trace._TRACER_PROVIDER_SET_ONCE._done = False
        if not isinstance(prev, trace.ProxyTracerProvider):
            trace.set_tracer_provider(prev)


def test_TRC_005_init_telemetry_configures_otlp_exporter_when_endpoint_is_set(monkeypatch):
    telemetry._initialised = False
    prev = trace.get_tracer_provider()
    captured: list[str] = []

    class FakeExporter:
        def __init__(self, endpoint=None, **_kw):
            captured.append(endpoint)

        def export(self, _spans):
            return 0

        def shutdown(self):
            pass

    monkeypatch.setattr("opentelemetry.exporter.otlp.proto.http.trace_exporter.OTLPSpanExporter", FakeExporter)
    trace._TRACER_PROVIDER = None
    trace._TRACER_PROVIDER_SET_ONCE._done = False
    try:
        assert (
            telemetry.init_telemetry("orchestrator", env={"OTEL_EXPORTER_OTLP_ENDPOINT": "http://tempo:4318"}) is True
        )
        assert captured == ["http://tempo:4318/v1/traces"]
        assert (
            telemetry.init_telemetry("orchestrator", env={"OTEL_EXPORTER_OTLP_ENDPOINT": "http://tempo:4318"}) is False
        )
    finally:
        telemetry._initialised = False
        trace._TRACER_PROVIDER = None
        trace._TRACER_PROVIDER_SET_ONCE._done = False
        if not isinstance(prev, trace.ProxyTracerProvider):
            trace.set_tracer_provider(prev)


def test_TRC_005_json_logger_includes_trace_id_and_span_id_when_span_is_active(in_memory_tracing):
    buf = io.StringIO()
    lg = logging.getLogger(f"trc-log-{id(buf)}")
    lg.handlers.clear()
    lg.propagate = False
    h = logging.StreamHandler(buf)
    h.setFormatter(JsonFormatter("orchestrator"))
    lg.addHandler(h)
    lg.setLevel(logging.INFO)

    lg.info("outside span")
    with trace.get_tracer("test").start_as_current_span("parent") as span:
        ctx = span.get_span_context()
        lg.info("inside span")

    out = [json.loads(line) for line in buf.getvalue().splitlines() if line.strip()]
    assert "trace_id" not in out[0] and "span_id" not in out[0]
    assert out[1]["trace_id"] == f"{ctx.trace_id:032x}"
    assert out[1]["span_id"] == f"{ctx.span_id:016x}"


def test_TRC_005_http_and_mcp_propagate_traceparent_and_link_logs(in_memory_tracing):
    mcp = make_mcp("trc-mcp")

    @mcp.tool()
    @logged_tool("trc-mcp")
    def ping(scan_id: str) -> dict:
        return {"ok": True, "scan_id": scan_id}

    buf = io.StringIO()
    h = logging.StreamHandler(buf)
    h.setFormatter(JsonFormatter("trc-mcp"))
    lg = logging.getLogger("codeguardian.trc-mcp")
    lg.addHandler(h)
    lg.setLevel(logging.INFO)
    try:
        app = build_asgi_app(mcp, "trc-mcp", KEY)
        with serve(app) as base:
            client = HttpToolClient({"ping": f"{base}/mcp"}, KEY)
            with (
                trace.get_tracer("codeguardian").start_as_current_span("scan.run") as root,
                bind(request_id="req-1", scan_id=SCAN),
            ):
                assert client.call("ping", scan_id=SCAN) == {"ok": True, "scan_id": SCAN}
        spans = in_memory_tracing.get_finished_spans()
        by_name = {s.name: s for s in spans}
        assert {"scan.run", "mcp.ping", "mcp.http", "mcp.tool.ping"} <= set(by_name)
        root_tid = root.get_span_context().trace_id
        for s in spans:
            if s.name in ("mcp.ping", "mcp.http", "mcp.tool.ping"):
                assert s.context.trace_id == root_tid
        http_span_ids = {s.context.span_id for s in spans if s.name == "mcp.http"}
        assert by_name["mcp.tool.ping"].parent.span_id in http_span_ids
        tool_line = [json.loads(x) for x in buf.getvalue().splitlines() if '"tool": "ping"' in x][-1]
        assert tool_line["trace_id"] == f"{root_tid:032x}"
        assert tool_line["span_id"] == f"{by_name['mcp.tool.ping'].context.span_id:016x}"
    finally:
        lg.removeHandler(h)


def test_TRC_005_orchestrator_emits_scan_and_node_spans_and_skips_health(env, tmp_path, in_memory_tracing):  # noqa: F811
    c = env.api(tmp_path)
    assert c.get("/health").status_code == 200
    assert in_memory_tracing.get_finished_spans() == ()

    sid = c.post("/scans", json={"repo_url": "https://github.com/o/r"}, headers=env.DEV).json()["scan_id"]
    spans = in_memory_tracing.get_finished_spans()
    names = {s.name for s in spans}
    assert "POST /scans" in names
    assert "scan.run" in names
    assert {
        "graph.prepare_repo",
        "graph.scan",
        "graph.validate_findings",
        "graph.build_report",
        "graph.publish",
    } <= names
    run_span = next(s for s in spans if s.name == "scan.run")
    http_span = next(s for s in spans if s.name == "POST /scans")
    assert run_span.attributes["cg.scan_id"] == sid
    assert run_span.attributes["cg.status"] == "completed"
    assert run_span.links[0].context.trace_id == http_span.context.trace_id
    prep = next(s for s in spans if s.name == "graph.prepare_repo")
    assert prep.context.trace_id == run_span.context.trace_id


def test_TRC_005_validator_worker_threads_inherit_scan_id_and_trace_context(in_memory_tracing):
    observed: list[tuple[str | None, int | None]] = []

    def read_file(scan_id: str, path: str, start: int = 1, end: int = 200) -> dict:
        observed.append((scan_id_var.get(), trace.get_current_span().get_span_context().trace_id))
        return {"path": path, "start_line": 1, "end_line": 1, "total_lines": 1, "lines": [{"n": 1, "text": "x = 1"}]}

    f = Finding(
        id="f1",
        file_path="app.py",
        start_line=1,
        end_line=1,
        category="bug",
        severity="minor",
        title="t",
        explanation="e",
        evidence="x = 1",
        suggested_fix="fix",
        origin="static",
    ).model_dump(mode="json")

    class Mem:
        def suppression(self, *_a):
            return None

    llm = FakeLLM(
        [
            {
                "is_real": True,
                "reachable": True,
                "mitigated": False,
                "severity": "minor",
                "confidence": 0.9,
                "justification": "ok",
            },
            {
                "is_real": True,
                "reachable": True,
                "mitigated": False,
                "severity": "minor",
                "confidence": 0.9,
                "justification": "ok",
            },
        ]
    )
    deps = ValidatorDeps(LocalToolClient({"read_file": read_file}), llm, lambda *_a: [], Mem(), Settings(), workers=2)
    with trace.get_tracer("codeguardian").start_as_current_span("parent") as root, bind(scan_id=SCAN):
        out = validate_findings({"scan_id": SCAN, "repository": "o/r", "candidate_findings": [f, f]}, deps)
    assert len(out["validated_findings"]) == 2
    assert observed == [(SCAN, root.get_span_context().trace_id), (SCAN, root.get_span_context().trace_id)]


def test_TRC_005_grafana_tempo_elasticsearch_datasources_and_requirements_are_wired():
    tempo_cfg = yaml.safe_load((MON / "tempo/tempo.yml").read_text(encoding="utf-8"))
    assert tempo_cfg["server"]["http_listen_port"] == 3200
    assert tempo_cfg["distributor"]["receivers"]["otlp"]["protocols"]["http"]["endpoint"] == "0.0.0.0:4318"
    assert tempo_cfg["storage"]["trace"]["backend"] == "local"

    tempo_ds = yaml.safe_load((MON / "grafana/provisioning/datasources/tempo.yml").read_text(encoding="utf-8"))[
        "datasources"
    ][0]
    assert tempo_ds["uid"] == "tempo" and tempo_ds["url"] == "http://tempo:3200"
    t2l = tempo_ds["jsonData"]["tracesToLogsV2"]
    assert t2l["datasourceUid"] == "elasticsearch" and "cg.trace_id" in t2l["query"]

    es_ds = yaml.safe_load((MON / "grafana/provisioning/datasources/elasticsearch.yml").read_text(encoding="utf-8"))[
        "datasources"
    ][0]
    assert es_ds["uid"] == "elasticsearch" and es_ds["url"] == "http://elasticsearch:9200"
    assert es_ds["basicAuthUser"] == "codeguardian_reader"
    assert es_ds["jsonData"]["index"] == "codeguardian-logs-*"
    assert es_ds["jsonData"]["logMessageField"] == "cg.message"
    assert es_ds["jsonData"]["logLevelField"] == "cg.level"
    assert es_ds["jsonData"]["dataLinks"][0]["field"] == "cg.trace_id"
    assert es_ds["jsonData"]["dataLinks"][0]["datasourceUid"] == "tempo"

    reader = json.loads((ELK / "elasticsearch/role-reader.json").read_text(encoding="utf-8"))
    assert reader["indices"][0]["names"] == ["codeguardian-logs-*"]
    assert set(reader["indices"][0]["privileges"]) <= {"read", "view_index_metadata"}
    assert "role-reader.json" in (ELK / "setup/es-setup.sh").read_text(encoding="utf-8")

    template = json.loads((ELK / "elasticsearch/index-template.json").read_text(encoding="utf-8"))
    cg_props = template["template"]["mappings"]["properties"]["cg"]["properties"]
    assert cg_props["trace_id"] == {"type": "keyword"} and cg_props["span_id"] == {"type": "keyword"}

    pipeline = (ELK / "logstash/pipeline/logstash.conf").read_text(encoding="utf-8")
    assert '"[app][trace_id]" => "[cg][trace_id]"' in pipeline
    assert '"[app][span_id]" => "[cg][span_id]"' in pipeline

    for req in [*ROOT.glob("services/*/requirements.txt"), *ROOT.glob("mcp_servers/*/requirements.txt")]:
        assert re.search(r"^opentelemetry-exporter-otlp-proto-http==", req.read_text(encoding="utf-8"), re.M), req


def test_TRC_006_tempo_service_graph_exemplars_and_alertmanager_slack_are_wired():
    tempo_cfg = yaml.safe_load((MON / "tempo/tempo.yml").read_text(encoding="utf-8"))
    mg = tempo_cfg["metrics_generator"]
    assert mg["storage"]["remote_write"][0]["url"] == "http://prometheus:9090/api/v1/write"
    assert mg["storage"]["remote_write"][0]["send_exemplars"] is True
    assert set(mg["processor"]) >= {"span_metrics", "service_graphs"}
    assert tempo_cfg["overrides"]["defaults"]["metrics_generator"]["processors"] == ["span-metrics", "service-graphs"]

    mon_compose = yaml.safe_load((ROOT / "docker-compose.monitoring.yml").read_text(encoding="utf-8"))
    prom_cmd = mon_compose["services"]["prometheus"]["command"]
    assert "--web.enable-remote-write-receiver" in prom_cmd
    assert "--enable-feature=exemplar-storage" in prom_cmd

    tempo_ds = yaml.safe_load((MON / "grafana/provisioning/datasources/tempo.yml").read_text(encoding="utf-8"))[
        "datasources"
    ][0]
    assert tempo_ds["jsonData"]["serviceMap"]["datasourceUid"] == "prometheus"
    assert tempo_ds["jsonData"]["nodeGraph"]["enabled"] is True

    prom_ds = yaml.safe_load((MON / "grafana/provisioning/datasources/prometheus.yml").read_text(encoding="utf-8"))[
        "datasources"
    ][0]
    assert {d["datasourceUid"] for d in prom_ds["jsonData"]["exemplarTraceIdDestinations"]} == {"tempo"}

    board = json.loads((MON / "grafana/dashboards/codeguardian-traceability.json").read_text(encoding="utf-8"))
    assert any(p["type"] == "nodeGraph" and p["targets"][0]["queryType"] == "serviceMap" for p in board["panels"])
    assert "traces_spanmetrics_calls_total" in json.dumps(board)
    assert "traces_spanmetrics_latency_bucket" in json.dumps(board)

    am_dir = MON / "alertmanager"
    entry = (am_dir / "entrypoint.sh").read_text(encoding="utf-8")
    assert "\r" not in entry and "SLACK_WEBHOOK_URL" in entry
    slack_text = (am_dir / "alertmanager-slack.yml").read_text(encoding="utf-8")
    slack_cfg = yaml.safe_load(slack_text)
    assert slack_cfg["receivers"][0]["slack_configs"][0]["api_url_file"] == "/tmp/slack_webhook_url"
    assert "hooks.slack.com" not in slack_text
    assert "| default" not in slack_text  # Alertmanager Go templates do not have Sprig's `default` function
    noop_cfg = yaml.safe_load((am_dir / "alertmanager-noop.yml").read_text(encoding="utf-8"))
    assert noop_cfg["route"]["receiver"] == "blackhole"
    assert "SLACK_WEBHOOK_URL=" in (ROOT / ".env.example").read_text(encoding="utf-8")
