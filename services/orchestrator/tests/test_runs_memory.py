"""ORC-011 (run record lifecycle, Cosmos in the live variant) and MEM-008 (memory across two scans, real validator + report logic)."""

import os
import uuid
from types import SimpleNamespace

import pytest

from common.fingerprint import compute_fingerprint
from common.llm import FakeLLM
from common.mcp_client import LocalToolClient
from common.memory import FeedbackMemory
from services.orchestrator.clients.agents import AgentError
from services.orchestrator.clients.inprocess import InProcessAgents
from services.orchestrator.tests.conftest import Tools, finding

SQL = "q = \"SELECT * FROM users WHERE name = '%s'\" % name"
CMD = "os.system(cmd)"
FILE = f"import os\n{SQL}\n{CMD}\n"
live = pytest.mark.skipif(not os.environ.get("COSMOS_ENDPOINT"), reason="COSMOS_ENDPOINT not set (live Azure)")


def spy_statuses(store, seen=None):
    """Record (scan_id, status) for every run-record write, in order."""
    seen, orig = ([] if seen is None else seen), store.upsert

    def upsert(container, repository, doc):
        if container == "runs" and doc.get("type") == "run":
            seen.append(doc["status"])
        return orig(container, repository, doc)

    store.upsert = upsert
    return seen


# ---------------------------------------------------------------------------------- ORC-011
def test_ORC_011_full_run_record_goes_queued_running_completed_with_counts_links_duration(env, tmp_path):
    c = env.api(tmp_path)
    seen = spy_statuses(env.store)
    sid = c.post("/scans", json={"repo_url": "https://github.com/o/r"}, headers=env.DEV).json()["scan_id"]
    run = env.svc.runs.find(sid)
    assert [s for i, s in enumerate(seen) if i == 0 or s != seen[i - 1]] == ["queued", "running", "completed"]
    assert (
        run["status"] == "completed" and run["mode"] == "full" and run["decision"] is None and run["commit"] == "c0ffee"
    )
    assert run["counts"]["critical"] == 2 and run["report_links"]["html"].endswith("report.html")
    assert isinstance(run["duration_ms"], int) and run["duration_ms"] >= 0 and run["created_at"] <= run["updated_at"]


def test_ORC_011_pr_run_record_passes_awaiting_review_then_completes_after_override(env, tmp_path):
    c = env.api(tmp_path)
    seen = spy_statuses(env.store)
    sid = env.svc.start_pr("o/r", 12, "abc123", "https://github.com/o/r.git", "feature")
    run = env.svc.runs.find(sid)
    assert (
        run["status"] == "awaiting_review"
        and run["decision"] == "BLOCK"
        and run["pr_number"] == 12
        and run["check_run_id"] == 99
    )
    r = c.post(f"/scans/{sid}/override", json={"decision": "approve", "reason": "accepted"}, headers=env.REV)
    assert r.status_code == 200
    run = env.svc.runs.find(sid)
    assert [s for i, s in enumerate(seen) if i == 0 or s != seen[i - 1]] == [
        "queued",
        "running",
        "awaiting_review",
        "running",
        "completed",
    ]
    assert (
        run["status"] == "completed"
        and run["decision"] == "APPROVE"
        and run["overridden"]
        and run["override"]["user"] == "alice"
    )


def test_ORC_011_failed_run_record_has_errors(env, tmp_path):
    env.api(tmp_path, handlers={("scanner", "scan_files"): lambda i: AgentError("unreachable", "scanner", "down")})
    seen = spy_statuses(env.store)
    sid = env.svc.start_scan("https://github.com/o/r")
    run = env.svc.runs.find(sid)
    assert [s for i, s in enumerate(seen) if i == 0 or s != seen[i - 1]] == ["queued", "running", "failed"]
    assert run["errors"] and run["report_links"] is None


@pytest.mark.azure
@live
def test_ORC_011_live_run_record_and_checkpoints_in_cosmos_resume_in_a_fresh_service(env, tmp_path):
    from common.config import Settings
    from common.cosmos_checkpointer import CosmosCheckpointSaver
    from common.cosmos_store import CosmosDocStore

    cfg = Settings(cosmos_endpoint=os.environ["COSMOS_ENDPOINT"], cosmos_db=os.environ.get("COSMOS_DB", "codeguardian"))
    store, repo = CosmosDocStore(cfg), f"probe-{uuid.uuid4().hex[:12]}/r"
    try:
        env.api(tmp_path, store=store, saver=CosmosCheckpointSaver(store))
        seen = spy_statuses(store)
        sid = env.svc.start_pr(repo, 5, "abc123", f"https://github.com/{repo}.git", "feature")
        run = store.get("runs", repo, sid)
        assert run["status"] == "awaiting_review" and run["decision"] == "BLOCK" and run["counts"]["critical"] >= 1
        assert run["report_links"] and run["duration_ms"] >= 0
        assert [d["scan_id"] for d in store.query("runs", repo, type="checkpoint")][:1] == [sid]
        # a brand-new service object (fresh process) resumes the paused run from the Cosmos checkpoints
        store2 = CosmosDocStore(cfg)
        spy_statuses(store2, seen)
        env.api(tmp_path, store=store2, saver=CosmosCheckpointSaver(store2))
        view = env.svc.override(sid, "alice", "accepted risk")
        run = store.get("runs", repo, sid)
        assert view["status"] == "completed" and run["status"] == "completed" and run["decision"] == "APPROVE"
        assert run["override"]["user"] == "alice" and run["override"]["timestamp"].endswith("Z")
        assert [s for i, s in enumerate(seen) if i == 0 or s != seen[i - 1]] == [
            "queued",
            "running",
            "awaiting_review",
            "running",
            "completed",
        ]
    finally:
        for d in store.query("runs", repo):
            store.delete("runs", repo, d["id"])
    assert store.query("runs", repo) == []


# ---------------------------------------------------------------------------------- MEM-008
def cand(i, line, ev, title, cwe, rule):
    fp = compute_fingerprint(rule, cwe, "vulnerability", "app/db.py", ev)
    return {
        **finding(i, "app/db.py", fp=fp),
        "start_line": line,
        "end_line": line,
        "evidence": ev,
        "title": title,
        "cwe": cwe,
        "rule_id": rule,
    }


def _mem008(env, tmp_path, repo, **api_kw):
    reports, holder = [], {}

    def scanner(i):
        return {
            "candidate_findings": [
                cand("tmp-1", 2, SQL, "SQL injection", "CWE-89", "B608"),
                cand("tmp-2", 3, CMD, "Command injection", "CWE-78", "B605"),
            ],
            "files_scanned": i["files"],
            "files_skipped": [],
            "tool_errors": [],
            "partial": False,
            "usage": {},
        }

    def validator(i):
        lines = FILE.splitlines()
        tools = LocalToolClient(
            {
                "read_file": lambda scan_id, path, start=1, end=200: {
                    "path": path,
                    "start_line": start,
                    "end_line": len(lines),
                    "total_lines": len(lines),
                    "lines": [{"n": n, "text": lines[n - 1]} for n in range(start, len(lines) + 1)],
                }
            }
        )
        ok = FakeLLM(
            lambda s, u, sc: sc.model_validate(
                {
                    "is_real": True,
                    "reachable": True,
                    "mitigated": False,
                    "severity": "critical",
                    "confidence": 0.9,
                    "justification": "user input reaches it",
                }
            )
        )
        deps = SimpleNamespace(
            tools=tools,
            llm=ok,
            retrieve=lambda q, lang="python", k=4: [],
            memory=FeedbackMemory(env.store),
            cfg=env.cfg,
        )
        return InProcessAgents(env.cfg, deps={"validator": deps}).call("validator", "validate_findings", i)

    def report(i):
        out = InProcessAgents(env.cfg).call(
            "report", "build_report", i
        )  # real report agent: local SQLite memory + local files
        if i["final"]:
            reports.append(out["report"])
        return out

    handlers = {
        ("scanner", "scan_files"): scanner,
        ("validator", "validate_findings"): validator,
        ("report", "build_report"): report,
    }
    c = env.api(tmp_path, handlers=handlers, tools=Tools(py_files=("app/db.py",)), **api_kw)
    holder["c"] = c

    c.post("/scans", json={"repo_url": f"https://github.com/{repo}"}, headers=env.DEV)
    first = reports[-1]
    assert [f["status"] for f in first["findings"]] == ["new", "new"] and first["suppressed"] == []
    fp_cmd = next(f["fingerprint"] for f in first["findings"] if f["cwe"] == "CWE-78")
    fp_sql = next(f["fingerprint"] for f in first["findings"] if f["cwe"] == "CWE-89")

    r = c.post(
        "/feedback",
        json={"repository": repo, "fingerprint": fp_cmd, "decision": "false_positive", "note": "test fixture"},
        headers={**env.DEV, "X-User": "carol"},
    )
    assert r.status_code == 201

    c.post("/scans", json={"repo_url": f"https://github.com/{repo}"}, headers=env.DEV)
    second = reports[-1]
    assert [(f["fingerprint"], f["status"]) for f in second["findings"]] == [(fp_sql, "existing")]
    assert [s["finding"]["fingerprint"] for s in second["suppressed"]] == [fp_cmd]
    assert second["suppressed"][0]["decision"] == "false_positive" and second["suppressed"][0]["decided_by"] == "carol"
    assert all(f["fingerprint"] != fp_cmd for f in second["findings"])
    assert len(reports) == 2 and reports[0]["report_id"] != second["report_id"]


def test_MEM_008_second_scan_marks_old_findings_existing_and_false_positive_goes_to_suppressed_appendix(env, tmp_path):
    _mem008(env, tmp_path, "o/r")


@pytest.mark.azure
@live
def test_MEM_008_live_cosmos_two_scans_memory_and_suppressed_appendix(env, tmp_path):
    from common.config import Settings
    from common.cosmos_store import CosmosDocStore

    kw = dict(
        store_backend="cosmos",
        cosmos_endpoint=os.environ["COSMOS_ENDPOINT"],
        cosmos_db=os.environ.get("COSMOS_DB", "codeguardian"),
    )
    store, repo = CosmosDocStore(Settings(**kw)), f"probe-{uuid.uuid4().hex[:12]}/r"
    try:
        _mem008(env, tmp_path, repo, store=store, **kw)
    finally:
        for container in ("findings", "feedback", "runs"):
            for d in store.query(container, repo):
                store.delete(container, repo, d["id"])
    assert all(store.query(c, repo) == [] for c in ("findings", "feedback", "runs"))
