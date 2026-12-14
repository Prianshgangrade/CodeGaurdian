from common.gate import decide
from common.mcp_client import LocalToolClient
from common.models import Finding
from services.pr_gate_agent.agent import Deps, run

KEYS = {
    "decision",
    "reasons",
    "counts",
    "blocking_finding_ids",
    "warning_finding_ids",
    "overridable",
    "fail_closed",
    "overridden",
}


def F(i, cat="vulnerability", sev="critical"):
    return Finding(
        id=i,
        category=cat,
        severity=sev,
        title=f"title {i}",
        file_path="app/a.py",
        start_line=3,
        end_line=4,
        evidence="x",
        explanation="explain " + i,
        suggested_fix="f",
    ).model_dump(mode="json")


class Recorder:
    def __init__(self):
        self.calls = []

    def tools(self):
        def rec(name, ret):
            def fn(**kw):
                self.calls.append((name, kw))
                return ret

            return fn

        return LocalToolClient(
            {
                "create_check_run": rec("create_check_run", {"check_run_id": 99}),
                "update_check_run": rec("update_check_run", {"check_run_id": 99, "annotations_posted": 2}),
                "submit_review": rec("submit_review", {"review_id": 5}),
                "post_comment": rec("post_comment", {"comment_id": 7}),
            }
        )


def test_GAT_007_decide_pr_skill_shape_and_delegates_to_gate():
    f = [F("CG-0001"), F("CG-0002", "code_smell", "info")]
    out = run("decide_pr", {"scan_id": "s", "validated_findings": f, "failure": None, "override": None})
    assert set(out) == KEYS and out == decide(f).model_dump() and out["decision"] == "BLOCK"
    assert (
        run("decide_pr", {"scan_id": "s", "validated_findings": [], "failure": {"reason": "timeout"}})["fail_closed"]
        is True
    )


def _publish(decision_in, findings, links=None):
    r = Recorder()
    d = run("decide_pr", decision_in)
    out = run(
        "publish_result",
        {
            "scan_id": "s",
            "repo": "o/r",
            "pr_number": 12,
            "head_sha": "abc",
            "check_run_id": 99,
            "decision": d,
            "findings": findings,
            "report_links": links,
        },
        Deps(tools=r.tools()),
    )
    return out, {n: kw for n, kw in r.calls}


def test_GAT_008_block_publishes_failure_request_changes_annotations_and_comment():
    f = [F("CG-0001"), F("CG-0002", "bug", "minor")]
    out, calls = _publish({"scan_id": "s", "validated_findings": f}, f, {"html": "file:///r/report.html"})
    assert out == {
        "check_conclusion": "failure",
        "review_event": "REQUEST_CHANGES",
        "comment_id": 7,
        "annotations_posted": 2,
    }
    ann = calls["update_check_run"]["annotations"]
    assert [(a["annotation_level"], a["path"], a["start_line"]) for a in ann] == [
        ("failure", "app/a.py", 3),
        ("warning", "app/a.py", 3),
    ]
    assert calls["update_check_run"]["conclusion"] == "failure" and "| 1 | 0 | 1 | 0 |" in calls["post_comment"]["body"]
    assert (
        "file:///r/report.html" in calls["post_comment"]["body"]
        and calls["submit_review"]["event"] == "REQUEST_CHANGES"
    )
    assert "evidence" not in str(ann)


def test_GAT_008_approve_warnings_and_override_and_failclosed():
    f = [F("CG-0001", "code_smell", "info")]
    out, calls = _publish({"scan_id": "s", "validated_findings": f}, f)
    assert (
        out["check_conclusion"] == "success"
        and out["review_event"] == "APPROVE"
        and calls["update_check_run"]["annotations"][0]["annotation_level"] == "warning"
    )
    b = [F("CG-0001")]
    out, calls = _publish(
        {"scan_id": "s", "validated_findings": b, "override": {"user": "alice", "reason": "accepted"}}, b
    )
    assert (
        out["check_conclusion"] == "success"
        and "alice" in calls["post_comment"]["body"]
        and calls["update_check_run"]["annotations"][0]["annotation_level"] == "warning"
    )
    out, calls = _publish({"scan_id": "s", "validated_findings": [], "failure": {"reason": "timeout"}}, [])
    assert out["check_conclusion"] == "failure" and "human re-run required" in calls["post_comment"]["body"]
