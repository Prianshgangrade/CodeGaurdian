import re

UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
ERR = {"UNAUTHENTICATED", "FORBIDDEN", "NOT_FOUND", "CONFLICT", "VALIDATION_ERROR"}


def test_ORC_009_post_and_get_scan_shape_and_errors(env, tmp_path):
    c = env.api(tmp_path)
    r = c.post("/scans", json={"repo_url": "https://github.com/o/r"}, headers=env.DEV)
    assert r.status_code == 202 and r.json()["status"] == "queued" and UUID.match(r.json()["scan_id"])
    g = c.get(f"/scans/{r.json()['scan_id']}", headers=env.DEV)
    assert g.status_code == 200
    b = g.json()
    assert set(b) == {
        "scan_id",
        "mode",
        "repository",
        "ref",
        "commit",
        "status",
        "decision",
        "overridden",
        "counts",
        "report_links",
        "errors",
        "created_at",
        "updated_at",
    }
    assert b["mode"] == "full" and b["repository"] == "o/r" and b["ref"] == "main" and b["decision"] is None
    assert b["status"] == "completed" and b["report_links"]["html"].endswith("report.html") and b["commit"] == "c0ffee"
    assert b["counts"] == {"critical": 2, "major": 0, "minor": 0, "info": 0}  # one finding per file group (app/, lib/)
    assert c.get("/scans/nope", headers=env.DEV).status_code == 404
    assert c.get("/scans/nope", headers=env.DEV).json()["error"]["code"] == "NOT_FOUND"
    for h in ({}, {"X-API-Key": "wrong"}):
        r = c.post("/scans", json={"repo_url": "x"}, headers=h)
        assert r.status_code == 401 and r.json()["error"]["code"] == "UNAUTHENTICATED"
        assert c.get("/scans/x", headers=h).status_code == 401
    r = c.post("/scans", json={}, headers=env.DEV)
    assert r.status_code == 422 and r.json()["error"]["code"] == "VALIDATION_ERROR"
    assert r.json()["error"]["details"][0]["field"] == "repo_url"


def test_ORC_009_failed_run_reports_failed_with_errors(env, tmp_path):
    from services.orchestrator.clients.agents import AgentError

    c = env.api(tmp_path, handlers={("scanner", "scan_files"): lambda i: AgentError("unreachable", "scanner", "down")})
    sid = c.post("/scans", json={"repo_url": "https://github.com/o/r.git", "ref": "dev"}, headers=env.DEV).json()[
        "scan_id"
    ]
    b = c.get(f"/scans/{sid}", headers=env.DEV).json()
    assert (
        b["status"] == "failed"
        and b["repository"] == "o/r"
        and b["ref"] == "dev"
        and "agent_unreachable" in " ".join(b["errors"])
    )


def _blocked_pr(env, tmp_path):
    c = env.api(tmp_path)
    sid = env.svc.start_pr("o/r", 12, "abc123", "https://github.com/o/r.git", "feature")
    assert env.svc.view(sid)["status"] == "awaiting_review"
    return c, sid


def test_ORC_010_override_permissions_validation_and_state(env, tmp_path):
    c, sid = _blocked_pr(env, tmp_path)
    body = {"decision": "approve", "reason": "accepted, tracked in JIRA-1"}
    assert c.post(f"/scans/{sid}/override", json=body, headers={**env.DEV, "X-User": "bob"}).status_code == 403
    assert c.post(f"/scans/{sid}/override", json=body, headers={"X-User": "alice"}).status_code == 401
    r = c.post(f"/scans/{sid}/override", json={**body, "reason": "   "}, headers=env.REV)
    assert r.status_code == 422 and r.json()["error"]["code"] == "VALIDATION_ERROR"
    assert (
        c.post(f"/scans/{sid}/override", json={"decision": "reject", "reason": "x"}, headers=env.REV).status_code == 422
    )
    assert (
        c.post(f"/scans/{sid}/override", json=body, headers={"X-API-Key": env.REV["X-API-Key"]}).status_code == 422
    )  # X-User required
    assert c.post("/scans/nope/override", json=body, headers=env.REV).status_code == 404
    done = c.post("/scans", json={"repo_url": "https://github.com/o/r"}, headers=env.DEV).json()["scan_id"]
    assert c.post(f"/scans/{done}/override", json=body, headers=env.REV).status_code == 409
    r = c.post(f"/scans/{sid}/override", json=body, headers=env.REV)
    assert (
        r.status_code == 200
        and r.json()["status"] == "completed"
        and r.json()["decision"] == "APPROVE"
        and r.json()["overridden"]
    )
    run = env.svc.runs.find(sid)
    assert (
        run["override"]["user"] == "alice"
        and run["override"]["reason"] == body["reason"]
        and run["override"]["timestamp"].endswith("Z")
    )
    assert c.post(f"/scans/{sid}/override", json=body, headers=env.REV).status_code == 409  # not awaiting any more


def test_ORC_012_health_request_id_and_error_shape(env, tmp_path):
    c = env.api(tmp_path)
    r = c.get("/health")
    assert (
        r.status_code == 200 and r.json() == {"status": "UP", "service": "orchestrator"} and r.headers["X-Request-Id"]
    )
    r = c.get("/health", headers={"X-Request-Id": "rid-42"})
    assert r.headers["X-Request-Id"] == "rid-42"
    for resp in (
        c.get("/nope"),
        c.put("/scans"),
        c.post("/scans", content="not json", headers={**env.DEV, "Content-Type": "application/json"}),
        c.get("/scans/x"),
        c.post("/feedback", json={}, headers=env.DEV),
    ):
        assert resp.status_code >= 400 and set(resp.json()) == {"error"} and resp.json()["error"]["code"].isupper()
        assert "detail" not in resp.json() and resp.headers["X-Request-Id"]
    assert c.get("/nope").json()["error"]["code"] == "NOT_FOUND"


def test_MEM_005_feedback_api(env, tmp_path):
    c = env.api(tmp_path)
    body = {"repository": "o/r", "fingerprint": "0123456789abcdef", "decision": "false_positive", "note": "test data"}
    assert c.post("/feedback", json=body).status_code == 401
    r = c.post("/feedback", json=body, headers={**env.DEV, "X-User": "carol"})
    assert r.status_code == 201 and r.json()["decided_by"] == "carol" and r.json()["decision"] == "false_positive"
    assert c.post("/feedback", json=body, headers=env.DEV).status_code == 201
    r = c.get("/feedback", params={"repository": "o/r"}, headers=env.DEV)
    assert r.status_code == 200 and len(r.json()["items"]) == 1 and r.json()["items"][0]["decided_by"] == "anonymous"
    assert c.get("/feedback", params={"repository": "other/x"}, headers=env.DEV).json() == {"items": []}
    assert c.get("/feedback", headers=env.DEV).status_code == 422
    bad = c.post("/feedback", json={**body, "decision": "maybe"}, headers=env.DEV)
    assert bad.status_code == 422 and bad.json()["error"]["code"] == "VALIDATION_ERROR"
    assert env.svc.feedback.suppression("o/r", "0123456789abcdef")
