"""Traceability (D21): every log line has a unique log_id, MCP calls carry X-Request-Id / X-Scan-Id, the MCP servers log
one line per tool call with the scan_id, and Elasticsearch stores a re-delivered line only once.
Proposed feature ids TRC-001..004 (see harness/progress.md)."""

import io
import json
import logging
import re
from pathlib import Path

import httpx
import pytest

from common.logging import JsonFormatter, bind, request_id_var, scan_id_var
from common.mcp_client import HttpToolClient, McpToolError
from common.mcp_server import ToolError, build_asgi_app, logged_tool, make_mcp
from common.testing import serve

ROOT = Path(__file__).resolve().parents[2]
KEY = "k" * 12
SCAN = "11111111-2222-4333-8444-555555555555"


def capture(service: str) -> io.StringIO:
    """Attach a second handler (the real JsonFormatter) to a service logger and return its buffer."""
    buf = io.StringIO()
    handler = logging.StreamHandler(buf)
    handler.setFormatter(JsonFormatter(service))
    lg = logging.getLogger(f"codeguardian.{service}")
    lg.addHandler(handler)
    lg.setLevel(logging.INFO)
    return buf


def lines(buf: io.StringIO) -> list[dict]:
    return [json.loads(x) for x in buf.getvalue().splitlines() if x.strip()]


def demo_app():
    mcp = make_mcp("trc-mcp")

    @mcp.tool()
    @logged_tool("trc-mcp", fields=("repo",))
    def lookup(scan_id: str, repo: str = "o/r", mode: str = "ok") -> dict:
        """Demo tool."""
        if mode == "boom":
            raise ToolError("NOT_FOUND", "no such thing")
        return {"scan_id": scan_id}

    return build_asgi_app(mcp, "trc-mcp", KEY)


# ------------------------------------------------------------------------------------------ TRC-001 log_id
def test_TRC_001_every_line_has_a_unique_32_hex_log_id():
    buf = io.StringIO()
    lg = logging.getLogger("trc-001")
    lg.handlers.clear()
    lg.propagate = False
    h = logging.StreamHandler(buf)
    h.setFormatter(JsonFormatter("orchestrator"))
    lg.addHandler(h)
    lg.setLevel(logging.INFO)
    for i in range(5):
        lg.info("line %s", i)
    ids = [d["log_id"] for d in lines(buf)]
    assert len(set(ids)) == 5 and all(re.fullmatch(r"[0-9a-f]{32}", i) for i in ids)


# ------------------------------------------------------------------------------------------ TRC-002 client headers
def test_TRC_002_client_sends_the_bound_ids_and_makes_up_a_request_id_when_none_is_bound():
    c = HttpToolClient({}, KEY)
    with bind(request_id="req-abc", scan_id=SCAN):
        h = c._call_headers()
    assert h["X-Request-Id"] == "req-abc" and h["X-Scan-Id"] == SCAN and h["X-Internal-Key"] == KEY
    assert request_id_var.get() is None and scan_id_var.get() is None
    bare = c._call_headers()
    assert re.fullmatch(r"[0-9a-f]{32}", bare["X-Request-Id"]) and "X-Scan-Id" not in bare
    assert c._call_headers()["X-Request-Id"] != bare["X-Request-Id"]  # a new id per call


def test_TRC_002_static_ids_given_at_construction_are_the_fallback():
    c = HttpToolClient({}, KEY, request_id="fixed-req", scan_id="fixed-scan")
    h = c._call_headers()
    assert h["X-Request-Id"] == "fixed-req" and h["X-Scan-Id"] == "fixed-scan"


# ------------------------------------------------------------------------------------------ TRC-003 server side
def test_TRC_003_tool_call_is_logged_with_scan_id_tool_duration_and_the_callers_request_id():
    buf = capture("trc-mcp")
    with serve(demo_app()) as base:
        client = HttpToolClient({"lookup": f"{base}/mcp"}, KEY)
        with bind(request_id="req-xyz", scan_id=SCAN):
            assert client.call("lookup", scan_id=SCAN, repo="acme/app") == {"scan_id": SCAN}
    (line,) = [d for d in lines(buf) if d.get("tool") == "lookup"]
    assert line["scan_id"] == SCAN and line["request_id"] == "req-xyz"
    assert line["status"] == "ok" and isinstance(line["duration_ms"], int) and line["repo"] == "acme/app"
    assert line["service"] == "trc-mcp" and re.fullmatch(r"[0-9a-f]{32}", line["log_id"])


def test_TRC_003_failed_tool_call_logs_the_error_code_and_still_raises():
    buf = capture("trc-mcp")
    with serve(demo_app()) as base:
        client = HttpToolClient({"lookup": f"{base}/mcp"}, KEY)
        with pytest.raises(McpToolError) as e:
            client.call("lookup", scan_id=SCAN, mode="boom")
    assert e.value.code == "NOT_FOUND"
    err = [d for d in lines(buf) if d.get("tool") == "lookup" and d.get("status") == "error"]
    assert err and err[-1]["error_code"] == "NOT_FOUND" and err[-1]["scan_id"] == SCAN and err[-1]["level"] == "WARNING"


def test_TRC_003_scan_id_argument_is_logged_even_without_the_header_and_free_text_never_is():
    buf = capture("trc-mcp")
    with serve(demo_app()) as base:
        r = httpx.post(
            f"{base}/mcp",
            headers={"X-Internal-Key": KEY, "Accept": "application/json, text/event-stream"},
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "lookup", "arguments": {"scan_id": SCAN, "repo": "o/r"}},
            },
        )
    assert r.status_code == 200
    line = [d for d in lines(buf) if d.get("tool") == "lookup"][-1]
    assert line["scan_id"] == SCAN  # from the argument: header-less callers are still traceable
    assert set(line) >= {"tool", "status", "duration_ms", "scan_id", "log_id", "ts"}


def test_TRC_003_server_echoes_x_request_id_makes_one_if_missing_and_ignores_odd_ids():
    with serve(demo_app()) as base:
        post = {"headers": {"X-Internal-Key": KEY, "Accept": "application/json, text/event-stream"}, "json": {}}
        sent = httpx.post(f"{base}/mcp", **{**post, "headers": {**post["headers"], "X-Request-Id": "req-echo-1"}})
        assert sent.headers["x-request-id"] == "req-echo-1"
        made = httpx.post(f"{base}/mcp", **post)
        assert re.fullmatch(r"[0-9a-f]{32}", made.headers["x-request-id"])
        odd = httpx.post(
            f"{base}/mcp", **{**post, "headers": {**post["headers"], "X-Request-Id": "bad id\twith spaces"}}
        )
        assert odd.headers["x-request-id"] != "bad id\twith spaces"
        unauth = httpx.post(f"{base}/mcp", json={}, headers={"X-Request-Id": "req-401"})
        assert unauth.status_code == 401 and unauth.headers["x-request-id"] == "req-401"  # echoed even when rejected


def test_TRC_003_all_three_real_servers_wrap_every_tool():
    for rel, count in (("repo_mcp", 5), ("analysis_mcp", 5), ("github_mcp", 6)):
        text = (ROOT / "mcp_servers" / rel / "server.py").read_text(encoding="utf-8")
        assert text.count("@mcp.tool()") == count == text.count("@logged_tool("), rel
        # decorator order matters: @mcp.tool() must be the outer one, or FastMCP would register the unwrapped function
        assert not re.search(r"@logged_tool\([^\n]*\)\n\s*@mcp\.tool\(\)", text), rel


# ------------------------------------------------------------------------------------------ TRC-004 idempotent storage
PIPELINE = (ROOT / "infra/elk/logstash/pipeline/logstash.conf").read_text(encoding="utf-8")
TEMPLATE = json.loads((ROOT / "infra/elk/elasticsearch/index-template.json").read_text(encoding="utf-8"))


def test_TRC_004_logstash_uses_the_log_id_as_document_id_so_a_resent_line_is_stored_once():
    assert 'document_id => "%{[@metadata][doc_id]}"' in PIPELINE
    assert '"[app][log_id]" => "[cg][log_id]"' in PIPELINE
    assert '"[cg][log_id]" => "[@metadata][doc_id]"' in PIPELINE  # our own lines: the id the app printed
    assert (
        "fingerprint {" in PIPELINE and "[log][offset]" in PIPELINE
    )  # plain lines: file + offset, stable on re-delivery
    assert (
        "uuid {" in PIPELINE and "overwrite => false" in PIPELINE
    )  # last resort: always an id, never the literal %{...}
    assert PIPELINE.index("fingerprint {") < PIPELINE.index(
        'remove_field => ["app"'
    )  # `log` is still there when hashed


def test_TRC_004_template_maps_the_tool_call_fields_and_log_id():
    props = TEMPLATE["template"]["mappings"]["properties"]["cg"]["properties"]
    assert {"log_id", "tool", "status", "error_code", "duration_ms"} <= set(props)
    assert props["duration_ms"]["type"] == "long" and props["log_id"]["type"] == "keyword"
    for field in ("tool", "status", "duration_ms", "error_code", "log_id"):
        assert f'"[app][{field}]"' in PIPELINE, field


def test_TRC_004_tool_call_search_and_panel_exist_in_kibana():
    objs = [
        json.loads(x) for x in (ROOT / "infra/elk/kibana/codeguardian.ndjson").read_text(encoding="utf-8").splitlines()
    ]
    (tools,) = [o for o in objs if o["id"] == "cg-search-tools"]
    assert "cg.tool" in tools["attributes"]["kibanaSavedObjectMeta"]["searchSourceJSON"]
    assert {"cg.tool", "cg.status", "cg.duration_ms", "cg.scan_id"} <= set(tools["attributes"]["columns"])
    boards = {o["id"]: o for o in objs if o["type"] == "dashboard"}
    assert {"codeguardian-logs", "codeguardian-traceability"} <= set(boards)
    for dash in boards.values():
        assert any(r["id"] == "cg-search-tools" for r in dash["references"])
