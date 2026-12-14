import json
import time

import httpx
import pytest

from common.config import Settings
from common.testing import serve
from services.orchestrator.clients.a2a import A2AAgents
from services.orchestrator.clients.agents import AGENTS, AgentError
from tests.a2a.conftest import KEY, NAMES, cfg_for, gate_input, report_input, rv_input, scan_input, validate_input
from tests.a2a.helpers import raw_task

SID = "11111111-1111-4111-8111-111111111111"


def test_A2A_001_agent_cards(stack):
    for name in NAMES:
        for path in ("/.well-known/agent.json", "/.well-known/agent-card.json"):
            r = httpx.get(stack[name]["url"] + path)  # discovery needs no key
            assert r.status_code == 200, (name, path)
        card = httpx.get(stack[name]["url"] + "/.well-known/agent.json").json()
        assert card["name"] == f"{name}-agent" and card["description"] and card["version"]
        assert card["url"] and card["authentication"] == {"schemes": ["internal-key"]}
        assert [s["id"] for s in card["skills"]] == AGENTS[name]
        assert all(s["name"] and s["description"] for s in card["skills"])
        sdk = httpx.get(stack[name]["url"] + "/.well-known/agent-card.json").json()
        assert sdk["name"] == card["name"] and [s["id"] for s in sdk["skills"]] == AGENTS[name]
        assert httpx.get(stack[name]["url"] + "/health").json() == {"status": "UP", "service": f"{name}-agent"}


def _same(a2a_out, direct_out, drop=()):
    a, d = json.loads(json.dumps(a2a_out)), json.loads(json.dumps(direct_out))
    for k in drop:
        a.pop(k, None), d.pop(k, None)
    return a == d


def test_A2A_002_scanner_round_trip(stack):
    s = stack["scanner"]
    inp = scan_input()
    out = stack["client"].call("scanner", "scan_files", inp)
    direct = s["agent"].run("scan_files", inp, s["deps"])
    assert out["candidate_findings"] and _same(out, direct, drop=("usage",))
    assert all(
        isinstance(f["start_line"], int) for f in out["candidate_findings"]
    )  # protobuf doubles turned back into ints
    task = raw_task(s["url"], "scan_files", inp, SID)
    assert task.context_id == SID and task.status.state == 3  # TASK_STATE_COMPLETED
    assert (
        len(task.artifacts) == 1 and len(task.artifacts[0].parts) == 1 and task.artifacts[0].parts[0].HasField("data")
    )
    diff = stack["client"].call(
        "scanner", "scan_diff", {**inp, "files": [{"path": "app/db.py", "patch": "@@ -1 +1 @@"}]}
    )
    assert diff["files_scanned"] == ["app/db.py"]


def test_A2A_003_validator_round_trip(stack):
    v = stack["validator"]
    out = stack["client"].call("validator", "validate_findings", validate_input())
    direct = v["agent"].run("validate_findings", validate_input(), v["deps"])
    assert [f["id"] for f in out["validated_findings"]] == ["tmp-1"] and out["validated_findings"][0][
        "validated"
    ] is True
    assert _same(out, direct, drop=("usage",))


def test_A2A_004_report_round_trip(stack):
    inp = report_input()
    out = stack["client"].call("report", "build_report", inp)
    assert out["links"] is None and out["report"]["schema"] == "report.v1" and len(out["report"]["findings"]) == 2
    assert [f["id"] for f in out["report"]["findings"]] == ["CG-0001", "CG-0002"]
    final = stack["client"].call("report", "build_report", {**inp, "final": True})
    assert set(final["links"]) == {"html", "pdf", "json"} and final["links"]["html"].endswith("report.html")


def test_A2A_005_report_validator_round_trip(stack):
    out = stack["client"].call("report-validator", "validate_report", rv_input())
    rv = stack["report-validator"]
    assert out["status"] == "approved" and out["defects"] == []
    assert _same(out, rv["agent"].run("validate_report", rv_input(), rv["deps"]), drop=("usage",))
    bad = rv_input()
    bad["report"]["findings"][0]["file_path"] = "nope/missing.py"
    out = stack["client"].call("report-validator", "validate_report", bad)
    assert out["status"] == "defects" and out["defects"][0]["code"] == "PATH_NOT_FOUND"


def test_A2A_006_pr_gate_round_trip(stack):
    c = stack["client"]
    d = c.call("pr-gate", "decide_pr", gate_input())
    assert d["decision"] == "BLOCK" and d["blocking_finding_ids"] == ["CG-0001"] and d["overridable"] is True
    ok = c.call("pr-gate", "decide_pr", gate_input(findings=[]))
    assert ok["decision"] == "APPROVE"
    failed = c.call("pr-gate", "decide_pr", gate_input(failure={"reason": "timeout", "detail": "x"}))
    assert failed["decision"] == "BLOCK" and failed["fail_closed"] is True
    findings = gate_input()["validated_findings"]
    out = c.call("pr-gate", "publish_result", {"scan_id": "s", "repo": "o/r", "pr_number": 12, "head_sha": "abc", "check_run_id": 99,
                                               "decision": d, "findings": findings, "report_links": None})  # fmt: skip
    assert out["check_conclusion"] == "failure" and out["review_event"] == "REQUEST_CHANGES"
    names = [n for n, _ in stack["recorder"].calls]
    assert names == ["update_check_run", "submit_review", "post_comment"]


def test_A2A_007_client_discovers_card_sends_context_id_and_maps_failures(stack):
    seen = []

    class Spy:  # ASGI wrapper recording what the client asked for
        def __init__(self, app):
            self.app = app

        async def __call__(self, scope, receive, send):
            if scope["type"] == "http":
                seen.append((scope["method"], scope["path"], dict(scope["headers"]).get(b"x-request-id")))
            await self.app(scope, receive, send)

    from services.pr_gate_agent import a2a_server

    app = Spy(a2a_server.create_app(stack["cfg"], stack["pr-gate"]["deps"]))
    with serve(app) as url:
        client = A2AAgents(stack["cfg"], {**stack["urls"], "pr-gate": url})
        out = client.call("pr-gate", "decide_pr", gate_input())
        assert out["decision"] == "BLOCK"
    assert seen[0][:2] == ("GET", "/.well-known/agent-card.json") and ("POST", "/") in [s[:2] for s in seen]
    assert all(s[2] for s in seen)  # X-Request-Id sent on every call
    # context_id comes back as the scan_id
    task = raw_task(stack["pr-gate"]["url"], "decide_pr", gate_input(), "ctx-123")
    assert task.context_id == "ctx-123"
    # a failed task: the agent raises (bad input) -> AgentError('failed', ...) carrying UPSTREAM_FAILED and the agent's code
    with pytest.raises(AgentError) as e:
        stack["client"].call("pr-gate", "publish_result", {"scan_id": "s"})
    assert e.value.kind == "failed" and e.value.agent == "pr-gate" and "UPSTREAM_FAILED" in e.value.detail
    assert "INTERNAL" in e.value.detail
    failed = raw_task(stack["pr-gate"]["url"], "publish_result", {"scan_id": "s"}, "ctx-9")
    msg = failed.status.message.parts[0].data.struct_value
    assert failed.status.state == 4 and set(msg.fields) == {"code", "message"}  # TASK_STATE_FAILED, {"code","message"}
    with pytest.raises(AgentError) as e:
        stack["client"].call("pr-gate", "no_such_skill", {})
    assert e.value.kind == "failed"


def test_A2A_008_internal_key_required_on_every_agent(stack):
    body = {"jsonrpc": "2.0", "id": 1, "method": "SendMessage", "params": {}}
    for name in NAMES:
        url = stack[name]["url"]
        for headers in ({}, {"X-Internal-Key": "wrong-key-123456"}):
            r = httpx.post(url + "/", json=body, headers=headers)
            assert r.status_code == 401 and r.json()["error"]["code"] == "UNAUTHENTICATED", name
            assert r.headers["X-Request-Id"]
        assert httpx.post(url + "/", json=body, headers={"X-Internal-Key": KEY}).status_code != 401
    bad = A2AAgents(cfge := cfg_for(), stack["urls"])
    bad.cfg = Settings(**{**cfge.model_dump(), "internal_api_key": "wrong-key-123456"})
    with pytest.raises(AgentError) as e:
        bad.call("pr-gate", "decide_pr", gate_input())
    assert e.value.kind == "failed" and "401" in e.value.detail or "UNAUTHENTICATED" in e.value.detail


def test_A2A_009_unreachable_agent_times_out_retries_once_then_fails_closed(stack, tmp_path):
    from langgraph.checkpoint.memory import MemorySaver

    from services.orchestrator.clients.agents import AgentError  # noqa: F811
    from services.orchestrator.graph import GraphDeps, build_graph
    from services.orchestrator.tests.conftest import Clock, Tools

    # 1) a hanging agent: every attempt takes A2A_TIMEOUT_SECONDS, there are exactly 1 + A2A_RETRIES attempts
    hits = []

    async def hang(scope, receive, send):
        if scope["type"] == "http":
            hits.append(scope["path"])
            import asyncio

            await asyncio.sleep(30)

    cfg = cfg_for(a2a_timeout_seconds=1, a2a_retries=1)
    with serve(hang) as dead_url:
        t0 = time.time()
        with pytest.raises(AgentError) as e:
            A2AAgents(cfg, {**stack["urls"], "scanner": dead_url}).call("scanner", "scan_files", scan_input())
        took = time.time() - t0
    assert e.value.kind == "unreachable" and "2 attempts" in e.value.detail and len(hits) == 2 and 1.8 <= took < 8

    # 2) PR mode end to end: scanner stopped (closed port), pr-gate over real A2A -> BLOCK, fail closed, agent_unreachable
    tools = Tools()
    urls = {**stack["urls"], "scanner": "http://127.0.0.1:9"}
    pr_cfg = cfg_for(a2a_timeout_seconds=1, a2a_retries=1)
    clock = Clock()
    gate_calls = stack["recorder"].calls
    graph = build_graph(
        GraphDeps(cfg=pr_cfg, agents=A2AAgents(pr_cfg, urls), tools=tools.client(), clock=clock), MemorySaver()
    )
    state = {"scan_id": SID, "repo": "o/r", "ref": "feature", "mode": "pr", "retry_count": 0, "deadline": clock.t + 300,
             "pr": {"number": 12, "head_sha": "abc123", "check_run_id": 99, "head_clone_url": "https://github.com/o/r.git"}}  # fmt: skip
    out = graph.invoke(state, {"configurable": {"thread_id": SID}})
    assert out["failure"]["reason"] == "agent_unreachable" and "scanner" in out["failure"]["detail"]
    assert (
        out["decision"]["decision"] == "BLOCK" and out["decision"]["fail_closed"] and not out["decision"]["overridable"]
    )
    upd = [kw for n, kw in gate_calls if n == "update_check_run"][-1]
    assert upd["conclusion"] == "failure" and "human re-run required" in upd["summary"]
    assert not graph.get_state({"configurable": {"thread_id": SID}}).next


@pytest.mark.azure
@pytest.mark.e2e
@pytest.mark.skip(reason="needs `docker compose up` with live Azure OpenAI access; run manually (see README)")
def test_A2A_010_compose_scan_travels_over_a2a_only():
    raise AssertionError("manual / live test")
