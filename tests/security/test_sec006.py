"""SEC-006: MAX_TOKENS_PER_SCAN is enforced across agents (usage summed over all parallel scanner calls)."""

from langgraph.checkpoint.memory import MemorySaver

from common.config import Settings
from services.orchestrator.graph import GraphDeps, build_graph, over_token_budget, total_usage
from services.orchestrator.tests.conftest import Clock, FakeAgents, Tools

FILES = ["app/a.py", "lib/b.py", "web/c.py"]  # three top-level dirs -> three parallel scanner calls


def scanner(tokens_per_call):
    def handler(i):
        files = [f if isinstance(f, str) else f["path"] for f in i["files"]]
        return {"candidate_findings": [], "files_scanned": files, "files_skipped": [], "tool_errors": [], "partial": False,
                "usage": {"prompt_tokens": tokens_per_call, "completion_tokens": 50, "tool_calls": 2}}  # fmt: skip

    return handler


def run(mode, tokens_per_call, max_tokens=500):
    cfg = Settings(max_tokens_per_scan=max_tokens)
    tools = Tools(py_files=FILES, pr_files=[{"path": p, "status": "modified", "patch": "@@"} for p in FILES])
    clock = Clock()
    agents = FakeAgents(
        tools.client(),
        {("scanner", "scan_files"): scanner(tokens_per_call), ("scanner", "scan_diff"): scanner(tokens_per_call)},
    )
    graph = build_graph(GraphDeps(cfg=cfg, agents=agents, tools=tools.client(), clock=clock), MemorySaver())
    base = {"scan_id": "s1", "repo": "o/r", "ref": "main", "mode": mode, "retry_count": 0, "deadline": clock.t + 600}
    if mode == "full":
        state = {**base, "repo_url": "https://github.com/o/r"}
    else:
        state = {
            **base,
            "pr": {
                "number": 12,
                "head_sha": "abc123",
                "check_run_id": 99,
                "head_clone_url": "https://github.com/o/r.git",
            },
        }
    out = graph.invoke(state, {"configurable": {"thread_id": "s1"}})
    return out, agents, tools


def test_SEC_006_usage_is_summed_across_parallel_scanner_calls():
    out, agents, _ = run("full", 100)
    assert sum(1 for a, s in agents.names() if a == "scanner") == 3
    assert total_usage(out) == {"prompt_tokens": 300, "completion_tokens": 150, "tool_calls": 6}
    assert over_token_budget(out, Settings(max_tokens_per_scan=450)) and not over_token_budget(
        out, Settings(max_tokens_per_scan=451)
    )


def test_SEC_006_full_mode_over_budget_marks_report_scope_partial_and_still_completes():
    out, agents, _ = run("full", 200)  # 750 tokens >= 500, though no single call is over the limit
    build = next(i for a, s, i in agents.calls if (a, s) == ("report", "build_report"))
    assert build["scope"]["partial"] is True
    assert out.get("report_links") and not out.get("failure")


def test_SEC_006_full_mode_within_budget_is_not_partial():
    out, agents, _ = run("full", 100)  # 450 tokens < 500
    build = next(i for a, s, i in agents.calls if (a, s) == ("report", "build_report"))
    assert build["scope"]["partial"] is False and out.get("report_links")


def test_SEC_006_pr_mode_over_budget_fails_closed():
    out, agents, tools = run("pr", 200)
    assert out["failure"]["reason"] == "scan_failed" and "token budget" in out["failure"]["detail"]
    assert (
        out["decision"]["decision"] == "BLOCK" and out["decision"]["fail_closed"] and not out["decision"]["overridable"]
    )
    assert dict(tools.gh_calls)["update_check_run"]["conclusion"] == "failure"
    assert ("validator", "validate_findings") not in agents.names() and not out.get("report_links")


def test_SEC_006_pr_mode_within_budget_is_not_blocked_for_tokens():
    out, _, _ = run("pr", 100)
    assert not out.get("failure")
