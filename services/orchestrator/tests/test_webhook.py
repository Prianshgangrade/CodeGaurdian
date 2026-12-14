import hashlib
import hmac
import json

from services.orchestrator.clients.agents import AgentError
from services.orchestrator.tests.conftest import Tools


def event(action="opened", number=12, sha="abc123", repo="o/r"):
    return {
        "action": action,
        "number": number,
        "pull_request": {
            "number": number,
            "head": {"sha": sha, "ref": "feature", "repo": {"clone_url": f"https://github.com/{repo}.git"}},
        },
        "repository": {"full_name": repo},
    }


def send(c, body, secret="whsec-123456", event_name="pull_request", delivery="d-1", sign=True):
    raw = json.dumps(body).encode()
    h = {"X-GitHub-Event": event_name, "X-GitHub-Delivery": delivery, "Content-Type": "application/json"}
    if sign:
        h["X-Hub-Signature-256"] = "sha256=" + hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
    return c.post("/webhooks/github", content=raw, headers=h)


def test_WHK_001_signature_checked_before_anything_else(env, tmp_path):
    c = env.api(tmp_path)
    r = send(c, event(), sign=False)
    assert r.status_code == 401 and r.json()["error"]["code"] == "BAD_SIGNATURE"
    assert send(c, event(), secret="wrong-secret").status_code == 401
    r = c.post("/webhooks/github", content=b"{}", headers={"X-Hub-Signature-256": "sha1=abc"})
    assert r.status_code == 401
    r = send(c, event(), event_name="ping", secret="nope")  # unsigned/ignored events never reach routing
    assert r.status_code == 401 and env.tools.gh_calls == [] and env.agents.calls == []
    assert send(c, event()).status_code == 202


def test_WHK_002_other_events_and_actions_are_ignored(env, tmp_path):
    c = env.api(tmp_path)
    for name, body in [
        ("push", {"ref": "x"}),
        ("ping", {"zen": "hi"}),
        ("pull_request", event("closed")),
        ("pull_request", event("labeled")),
        ("issues", event("opened")),
    ]:
        r = send(c, body, event_name=name, delivery=f"d-{name}-{body.get('action')}")
        assert r.status_code == 202 and r.json() == {"status": "ignored"}
    assert env.agents.calls == [] and env.tools.gh_calls == []
    for action in ("opened", "synchronize", "reopened"):
        r = send(c, event(action, sha=action), delivery=f"d-{action}")
        assert r.status_code == 202 and r.json()["status"] == "accepted"


def test_WHK_003_duplicate_delivery_starts_no_second_run(env, tmp_path):
    c = env.api(tmp_path)
    first = send(c, event(), delivery="same-id").json()
    n_calls = len(env.agents.calls)
    second = send(c, event(), delivery="same-id")
    assert first["status"] == "accepted" and second.status_code == 202 and second.json() == {"status": "duplicate"}
    assert len(env.agents.calls) == n_calls and len(env.store.query("runs", "o/r", type="run")) == 1
    doc = env.store.get("runs", "o/r", "delivery:same-id")
    assert doc["type"] == "delivery" and doc["scan_id"] == first["scan_id"]
    assert send(c, event(), delivery="other-id").json()["status"] == "accepted"


def test_WHK_004_accepted_event_creates_pr_run_and_in_progress_check(env, tmp_path):
    c = env.api(tmp_path)
    r = send(c, event(number=7, sha="deadbeef"))
    assert r.status_code == 202 and r.json()["status"] == "accepted"
    sid = r.json()["scan_id"]
    cc = [kw for n, kw in env.tools.gh_calls if n == "create_check_run"]
    assert (
        len(cc) == 1
        and cc[0]["head_sha"] == "deadbeef"
        and cc[0]["name"] == "CodeGuardian AI"
        and cc[0]["status"] == "in_progress"
    )
    run = env.svc.runs.find(sid)
    assert (
        run["mode"] == "pr"
        and run["pr_number"] == 7
        and run["check_run_id"] == 99
        and run["repository"] == "o/r"
        and run["ref"] == "feature"
    )
    assert env.svc.view(sid)["mode"] == "pr"


def test_WHK_004_check_run_failure_returns_502_and_starts_nothing(env, tmp_path):
    t = Tools()
    t.check_fails = True
    c = env.api(tmp_path, tools=t)
    r = send(c, event(), delivery="boom")
    assert r.status_code == 502 and r.json()["error"]["code"] == "UPSTREAM_FAILED"
    assert env.agents.calls == [] and env.store.query("runs", "o/r", type="run") == []
    t.check_fails = False
    assert send(c, event(), delivery="boom").json()["status"] == "accepted"  # redelivery is not treated as a duplicate


def test_WHK_005_pr_scope_changed_py_files_plus_neighbours_and_non_code_pr_approves(env, tmp_path):
    t = Tools(
        pr_files=[
            {"path": "app/a.py", "status": "modified", "patch": "@@"},
            {"path": "README.md", "status": "modified", "patch": "@@"},
            {"path": "old.py", "status": "removed", "patch": None},
        ],
        neighbours=["app/user.py", "app/other.py", "app/third.py"],
    )
    c = env.api(tmp_path, tools=t, max_neighbours=2)
    sid = send(c, event()).json()["scan_id"]
    scans = [i for a, s, i in env.agents.calls if (a, s) == ("scanner", "scan_diff")]
    scanned = sorted(f["path"] for i in scans for f in i["files"])
    assert scanned == [
        "app/a.py",
        "app/other.py",
        "app/user.py",
    ]  # changed .py only (no README / removed file) + 2 neighbours
    assert env.svc.view(sid)["status"] in ("awaiting_review", "completed")
    # non-code PR
    docs = Tools(
        pr_files=[
            {"path": "README.md", "status": "modified", "patch": "@@"},
            {"path": "docs/x.rst", "status": "added", "patch": "@@"},
        ]
    )
    c = env.api(tmp_path / "docs", tools=docs)
    sid = send(c, event(number=3, sha="docsha"), delivery="d-docs").json()["scan_id"]
    v = env.svc.view(sid)
    assert (
        v["decision"] == "APPROVE"
        and v["status"] == "completed"
        and v["report_links"]
        and not any(a == "scanner" for a, _, _ in env.agents.calls)
    )
    assert dict(docs.gh_calls)["update_check_run"]["conclusion"] == "success"
    assert ("report-validator", "validate_report") in env.agents.names()


def test_WHK_006_decision_is_published_to_github_per_policy_mapping(env, tmp_path):
    c = env.api(tmp_path)
    sid = send(c, event()).json()["scan_id"]  # fakes emit a critical vulnerability -> BLOCK
    calls = dict(env.tools.gh_calls)
    assert calls["update_check_run"]["conclusion"] == "failure" and calls["update_check_run"]["check_run_id"] == 99
    ann = calls["update_check_run"]["annotations"]
    assert (
        ann and ann[0]["annotation_level"] == "failure" and ann[0]["path"] == "app/a.py" and ann[0]["start_line"] == 1
    )
    assert "x = 1" not in json.dumps(ann)  # evidence never leaves in annotations
    assert calls["submit_review"]["event"] == "REQUEST_CHANGES" and calls["submit_review"]["commit_sha"] == "abc123"
    assert "report.html" in calls["post_comment"]["body"] and calls["post_comment"]["pr_number"] == 12
    assert env.svc.view(sid)["decision"] == "BLOCK" and env.svc.view(sid)["status"] == "awaiting_review"
    # a clean PR: no findings -> APPROVE / success
    ok = {
        ("scanner", "scan_diff"): lambda i: {
            "candidate_findings": [],
            "files_scanned": [f["path"] for f in i["files"]],
            "files_skipped": [],
            "tool_errors": [],
            "partial": False,
            "usage": {},
        }
    }
    c = env.api(tmp_path / "ok", handlers=ok)
    sid = send(c, event(sha="clean"), delivery="d-ok").json()["scan_id"]
    calls = dict(env.tools.gh_calls)
    assert calls["update_check_run"]["conclusion"] == "success" and calls["submit_review"]["event"] == "APPROVE"
    assert env.svc.view(sid)["decision"] == "APPROVE" and env.svc.view(sid)["status"] == "completed"


def test_WHK_007_timeout_fails_closed_with_failure_check(env, tmp_path):
    c = env.api(tmp_path, pr_timeout_seconds=-1)  # the budget is already spent when the run starts
    sid = send(c, event()).json()["scan_id"]
    upd = dict(env.tools.gh_calls)["update_check_run"]
    assert upd["conclusion"] == "failure" and "human re-run required" in upd["summary"]
    v = env.svc.view(sid)
    assert v["status"] == "failed" and v["decision"] == "BLOCK" and any("timeout" in e for e in v["errors"])
    # an unreachable agent is the same: fail closed, never approve
    c = env.api(
        tmp_path / "x", handlers={("scanner", "scan_diff"): lambda i: AgentError("unreachable", "scanner", "down")}
    )
    sid = send(c, event(sha="s2"), delivery="d-2").json()["scan_id"]
    assert (
        dict(env.tools.gh_calls)["update_check_run"]["conclusion"] == "failure"
        and env.svc.view(sid)["decision"] == "BLOCK"
    )
    assert (
        c.post(f"/scans/{sid}/override", json={"decision": "approve", "reason": "x"}, headers=env.REV).status_code
        == 409
    )


def test_WHK_008_override_republishes_approve_with_note_and_stores_audit(env, tmp_path):
    c = env.api(tmp_path)
    sid = send(c, event()).json()["scan_id"]
    assert env.svc.view(sid)["status"] == "awaiting_review"
    r = c.post(
        f"/scans/{sid}/override", json={"decision": "approve", "reason": "risk accepted by security"}, headers=env.REV
    )
    assert (
        r.status_code == 200
        and r.json()["decision"] == "APPROVE"
        and r.json()["overridden"]
        and r.json()["status"] == "completed"
    )
    updates = [kw for n, kw in env.tools.gh_calls if n == "update_check_run"]
    assert updates[0]["conclusion"] == "failure" and updates[-1]["conclusion"] == "success"
    assert "alice" in updates[-1]["summary"] and "risk accepted by security" in updates[-1]["summary"]
    reviews = [kw["event"] for n, kw in env.tools.gh_calls if n == "submit_review"]
    assert reviews == ["REQUEST_CHANGES", "APPROVE"]
    o = env.svc.runs.find(sid)["override"]
    assert o["user"] == "alice" and o["reason"] == "risk accepted by security" and o["timestamp"].endswith("Z")
