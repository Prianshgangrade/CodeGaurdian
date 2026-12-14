from langgraph.graph import END

from services.orchestrator.clients.agents import AgentError
from services.orchestrator.graph import (
    add_unique,
    group_files,
    import_regex,
    route_after_human_review,
    route_after_publish,
    route_after_report_check,
)
from services.orchestrator.tests.conftest import finding  # noqa: F401  (re-exported fixture helper)


def test_ORC_001_graph_has_all_nodes_and_compiles_with_checkpointer(env):
    g = env.make()
    nodes = set(g.get_graph().nodes)
    assert {
        "prepare_repo",
        "scan",
        "validate_findings",
        "build_report",
        "validate_report",
        "decide_pr",
        "publish",
        "human_review",
        "fail",
    } <= nodes
    assert g.checkpointer is env.saver and "human_review" in g.interrupt_before_nodes


def test_ORC_002_full_mode_happy_path_ends_with_report_links(env):
    g = env.make()
    out = g.invoke(env.full_state(), env.cfgrun("s1"))
    assert out["report_links"]["html"].endswith("report.html") and not out.get("failure") and out["commit"] == "c0ffee"
    names = env.agents.names()
    assert names[0] == ("scanner", "scan_files") and names[-3:] == [
        ("report", "build_report"),
        ("report-validator", "validate_report"),
        ("report", "build_report"),
    ]
    assert ("pr-gate", "decide_pr") not in names and env.agents.calls[-1][2]["final"] is True
    assert env.agents.calls[-1][2]["validation"]["status"] == "approved" and not g.get_state(env.cfgrun("s1")).next


def test_ORC_003_prepare_repo_full_vs_pr(env):
    g = env.make()
    g.invoke(env.full_state(), env.cfgrun("a"))
    assert [n for n, _ in env.tools.calls][:2] == ["clone_repo", "list_files"]
    env2 = env
    env2.make(tools=type(env.tools)(neighbours=["app/user_of_a.py", "x/other.py", "app/a.py"]))
    out = env2.graph.invoke(env2.pr_state(), env2.cfgrun("b"))
    calls = [n for n, _ in env2.tools.calls]
    assert calls[:3] == ["get_pr_files", "get_pr_diff", "clone_repo"] and "list_files" not in calls
    clone = dict(env2.tools.calls)["clone_repo"]
    assert clone["ref"] == "abc123" and clone["repo_url"].endswith("o/r.git")
    assert out["file_inventory"] == [
        "app/a.py",
        "app/user_of_a.py",
        "x/other.py",
    ]  # changed file + neighbours capped at MAX_NEIGHBOURS=2, changed excluded
    assert env2.agents.calls[0][1] == "scan_diff" and env2.agents.calls[0][2]["files"][0]["patch"]


def test_ORC_004_scan_fans_out_per_group_and_reducer_dedupes(env):
    files = [f"app/m{i}.py" for i in range(12)] + ["lib/x.py", "top.py"]
    assert [len(g) for g in group_files(files)] == [1, 10, 2, 1]
    env.make(tools=type(env.tools)(py_files=files))
    same = lambda i: {
        "candidate_findings": [finding("a", "shared.py", fp="same"), finding("b", i["files"][0])],
        "files_scanned": i["files"],  # noqa: E731
        "files_skipped": [],
        "tool_errors": [],
        "partial": False,
        "usage": {},
    }
    g = env.make(handlers={("scanner", "scan_files"): same}, tools=env.tools)
    out = g.invoke(env.full_state(), env.cfgrun("s4"))
    assert sum(1 for a, s in env.agents.names() if a == "scanner") == 4
    assert len(out["candidate_findings"]) == 1 + 4 and len(out["scan_parts"]) == 4  # 'same' fingerprint merged once
    assert add_unique([{"id": "1", "fingerprint": "x"}], [{"id": "2", "fingerprint": "x"}, {"id": "3"}]) == [
        {"id": "1", "fingerprint": "x"},
        {"id": "3"},
    ]
    assert import_regex("app/db.py").startswith("^\\s*(?:from")


def test_ORC_005_routing_functions():
    ok = {"report_status": "approved"}
    assert (
        route_after_report_check({**ok, "mode": "full"}) == "publish"
        and route_after_report_check({**ok, "mode": "pr"}) == "decide_pr"
    )
    assert route_after_report_check({"report_status": "defects", "retry_count": 0}) == "build_report"
    assert route_after_report_check({"report_status": "defects", "retry_count": 1}) == "build_report"
    assert route_after_report_check({"report_status": "defects", "retry_count": 2}) == "fail"
    assert route_after_report_check({**ok, "mode": "full", "failure": {"reason": "timeout"}}) == "fail"
    block = {"decision": "BLOCK", "overridable": True}
    assert route_after_publish({"mode": "pr", "decision": block}) == "human_review"
    assert (
        route_after_publish({"mode": "pr", "decision": block, "override": {"user": "a", "reason": "b"}})
        == "human_review"
    )
    assert route_after_publish({"mode": "pr", "decision": {**block, "decision": "APPROVE", "overridden": True}}) == END
    assert route_after_publish({"mode": "pr", "decision": {"decision": "BLOCK", "overridable": False}}) == END
    assert route_after_publish({"mode": "full", "decision": None}) == END
    assert (
        route_after_human_review({"override": {"user": "a", "reason": "r"}}) == "publish"
        and route_after_human_review({}) == END
    )


def test_ORC_006_broken_report_loops_twice_then_fails_closed(env):
    bad = lambda i: {
        "status": "defects",
        "defects": [{"code": "COUNT_MISMATCH", "finding_id": None, "detail": "x"}],
        "checks": [],
    }  # noqa: E731
    g = env.make(handlers={("report-validator", "validate_report"): bad})
    out = g.invoke(env.full_state(), env.cfgrun("s6"))
    builds = [c for c in env.agents.calls if c[1] == "build_report"]
    assert (
        len(builds) == 3
        and out["failure"]["reason"] == "report_validation_failed"
        or out["failure"]["reason"] == "scan_failed"
    )
    assert [c[2]["retry_defects"] != [] for c in builds] == [False, True, True] and out["retry_count"] == 2
    assert out.get("report_links") is None and not any(c[2].get("final") for c in builds)


def test_ORC_007_budget_exceeded_fails_closed_with_timeout(env):
    g = env.make()
    state = env.pr_state(deadline=env.clock.t - 1)
    out = g.invoke(state, env.cfgrun("s7"))
    assert (
        out["failure"]["reason"] == "timeout"
        and out["decision"]["decision"] == "BLOCK"
        and out["decision"]["fail_closed"]
    )
    upd = dict(env.tools.gh_calls)["update_check_run"]
    assert upd["conclusion"] == "failure" and "human re-run required" in upd["summary"]
    assert ("scanner", "scan_diff") not in env.agents.names()


def test_ORC_008_block_pauses_for_human_review_then_override_publishes_approve(env):
    g = env.make()
    cfgrun = env.cfgrun("s8")
    out = g.invoke(env.pr_state(), cfgrun)
    assert out["decision"]["decision"] == "BLOCK" and g.get_state(cfgrun).next == ("human_review",)
    assert dict(env.tools.gh_calls)["update_check_run"]["conclusion"] == "failure"  # the PR is blocked while waiting
    g.update_state(cfgrun, {"override": {"user": "alice", "reason": "accepted risk", "timestamp": "t"}})
    out = g.invoke(None, cfgrun)
    assert out["decision"]["decision"] == "APPROVE" and out["decision"]["overridden"] and not g.get_state(cfgrun).next
    upd = [kw for n, kw in env.tools.gh_calls if n == "update_check_run"][-1]
    assert upd["conclusion"] == "success" and "alice" in upd["summary"]


def test_ORC_008_fail_closed_block_is_not_overridable_and_skips_human_review(env):
    g = env.make(handlers={("scanner", "scan_diff"): lambda i: AgentError("unreachable", "scanner", "timeout")})
    out = g.invoke(env.pr_state(), env.cfgrun("s9"))
    assert (
        out["failure"]["reason"] == "agent_unreachable"
        and out["decision"]["fail_closed"]
        and not out["decision"]["overridable"]
    )
    assert (
        not g.get_state(env.cfgrun("s9")).next
        and dict(env.tools.gh_calls)["update_check_run"]["conclusion"] == "failure"
    )
