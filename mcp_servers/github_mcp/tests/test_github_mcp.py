import httpx
import jwt
import pytest
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from common.asyncutil import run_sync
from common.mcp_client import HttpToolClient
from common.mcp_server import ToolError
from common.testing import serve
from mcp_servers.github_mcp import server
from mcp_servers.github_mcp.auth import READ_PERMISSIONS, WRITE_PERMISSIONS, GitHubAuth

KEY = "k" * 12
TOOLS = {"get_pr_files", "get_pr_diff", "create_check_run", "update_check_run", "submit_review", "post_comment"}


async def _remote_tool_names(url: str) -> set[str]:
    async with httpx.AsyncClient(headers={"X-Internal-Key": KEY}) as http:
        async with streamable_http_client(url, http_client=http) as (r, w, _):
            async with ClientSession(r, w) as session:
                await session.initialize()
                return {t.name for t in (await session.list_tools()).tools}


def _err(fn, *a, **kw) -> ToolError:
    with pytest.raises(ToolError) as e:
        fn(*a, **kw)
    return e.value


# ---------------------------------------------------------------- GHM-001
def test_GHM_001_server_health_auth_and_exact_tools(cfg, gh):
    assert server.DEFAULT_PORT == 8103
    with serve(server.build_app(cfg, gh.client)) as base:
        assert httpx.get(f"{base}/health").json() == {"status": "UP", "service": "github-mcp"}
        assert httpx.post(f"{base}/mcp", json={}).status_code == 401
        assert run_sync(_remote_tool_names(f"{base}/mcp")) == TOOLS
        # a real MCP call through the server reaches the (fake) GitHub
        out = HttpToolClient({"post_comment": f"{base}/mcp"}, KEY).call(
            "post_comment", repo="o/r", pr_number=5, body="hi"
        )
        assert out == {"comment_id": 666}
    assert set(server.handlers(server.make_tools(cfg, gh.client))) == TOOLS


# ---------------------------------------------------------------- GHM-002
def test_GHM_002_app_jwt_and_installation_token_permissions_and_cache(cfg, gh, tools, rsa_keys):
    auth = tools.auth
    claims = jwt.decode(auth.app_jwt(), rsa_keys[1], algorithms=["RS256"], options={"verify_iat": False})
    assert claims["iss"] == "12345" and claims["exp"] - claims["iat"] <= 10 * 60 + 60
    assert jwt.get_unverified_header(auth.app_jwt())["alg"] == "RS256"

    tools.get_pr_files("o/r", 5)  # read tool -> read-only permissions
    assert gh.token_requests == [{"permissions": {"contents": "read", "pull_requests": "read"}}]
    assert gh.token_requests[0]["permissions"] == READ_PERMISSIONS
    tools.get_pr_diff("o/r", 5)  # cached: no second token request
    assert len(gh.token_requests) == 1
    tools.create_check_run("o/r", "h" * 40)  # write tool -> its own, separate token with write scope
    assert (
        gh.token_requests[1] == {"permissions": {"checks": "write", "pull_requests": "write"}}
        and gh.token_requests[1]["permissions"] == WRITE_PERMISSIONS
    )
    assert all(
        "Bearer " + gh.TOKEN == r.headers["authorization"] for r in gh.requests if "/access_tokens" not in r.url.path
    )
    assert all(
        r.headers["authorization"].startswith("Bearer ey") for r in gh.requests if r.url.path.endswith("/access_tokens")
    )

    gh.expires_in = 30  # a token about to expire is not reused
    fresh = GitHubAuth("12345", cfg.github_private_key, "99", gh.client)
    fresh.token(READ_PERMISSIONS)
    fresh.token(READ_PERMISSIONS)
    assert len(gh.token_requests) == 4
    escaped = GitHubAuth(
        "12345", cfg.github_private_key.replace("\n", "\\n"), "99", gh.client
    )  # PEM on one line in an env file
    assert escaped.app_jwt()


# ---------------------------------------------------------------- GHM-003
def test_GHM_003_get_pr_files_paging_and_diff_truncation(tools, gh):
    gh.n_files = 120
    out = tools.get_pr_files("o/r", 5)
    assert len(out["files"]) == 120 and out["files"][0] == {
        "path": "f0.py",
        "status": "modified",
        "additions": 1,
        "deletions": 0,
        "patch": "@@ 0 @@",
    }
    assert out["head_sha"] == "h" * 40 and out["base_sha"] == "b" * 40 and out["base_ref"] == "main"
    assert out["head_clone_url"] == "https://github.com/o/r.git"
    pages = [r.url.params["page"] for r in gh.requests if r.url.path.endswith("/files")]
    assert pages == ["1", "2"]
    assert tools.get_pr_diff("o/r", 5) == {"diff": gh.diff_text, "truncated": False}
    gh.diff_text = "x" * 400_000
    big = tools.get_pr_diff("o/r", 5)
    assert big["truncated"] is True and len(big["diff"]) == 300_000


# ---------------------------------------------------------------- GHM-004
def test_GHM_004_check_runs_create_update_and_annotation_batches(tools, gh):
    assert tools.create_check_run("o/r", "h" * 40) == {"check_run_id": 77}
    assert gh.bodies("POST", "/check-runs")[0] == {
        "name": "CodeGuardian AI",
        "head_sha": "h" * 40,
        "status": "in_progress",
    }
    assert _err(tools.create_check_run, "o/r", "h" * 40, status="completed").code == "BAD_ARGUMENT"

    notes = [
        {
            "path": "a.py",
            "start_line": i + 1,
            "end_line": i + 1,
            "annotation_level": "failure",
            "message": "m",
            "title": "t",
        }
        for i in range(120)
    ]
    assert tools.update_check_run("o/r", 77, "failure", "Blocked", "2 blocking", notes) == {
        "check_run_id": 77,
        "annotations_posted": 120,
    }
    patches = gh.bodies("PATCH", "/check-runs/77")
    assert [len(p["output"]["annotations"]) for p in patches] == [50, 50, 20]
    assert patches[0]["status"] == "completed" and patches[0]["conclusion"] == "failure"
    assert "conclusion" not in patches[1] and "conclusion" not in patches[2]
    assert all(p["output"]["title"] == "Blocked" and p["output"]["summary"] == "2 blocking" for p in patches)

    gh.requests.clear()
    assert tools.update_check_run("o/r", 77, "success", "OK", "clean")["annotations_posted"] == 0
    assert len(gh.bodies("PATCH", "/check-runs/77")) == 1  # no annotations: still exactly one PATCH
    assert _err(tools.update_check_run, "o/r", 77, "cancelled", "t", "s").code == "BAD_ARGUMENT"


# ---------------------------------------------------------------- GHM-005
def test_GHM_005_submit_review_events(tools, gh):
    for event in ("APPROVE", "REQUEST_CHANGES", "COMMENT"):
        assert tools.submit_review("o/r", 5, "h" * 40, event, f"body {event}") == {"review_id": 555}
    sent = gh.bodies("POST", "/pulls/5/reviews")
    assert [s["event"] for s in sent] == ["APPROVE", "REQUEST_CHANGES", "COMMENT"]
    assert sent[0] == {"commit_id": "h" * 40, "body": "body APPROVE", "event": "APPROVE"}
    e = _err(tools.submit_review, "o/r", 5, "h" * 40, "MERGE", "x")
    assert e.code == "BAD_ARGUMENT" and len(gh.bodies("POST", "/pulls/5/reviews")) == 3


# ---------------------------------------------------------------- GHM-006
def test_GHM_006_post_comment_and_upstream_errors_never_leak_tokens(tools, gh):
    assert tools.post_comment("o/r", 5, "**CodeGuardian**: 2 blocking") == {"comment_id": 666}
    assert gh.bodies("POST", "/issues/5/comments")[0] == {"body": "**CodeGuardian**: 2 blocking"}
    for status in (403, 422, 500):
        gh.fail = (status, f"Resource not accessible {status}")
        e = _err(tools.post_comment, "o/r", 5, "x")
        assert e.code == "UPSTREAM_FAILED" and str(status) in e.detail and f"accessible {status}" in e.detail
        assert gh.TOKEN not in str(e) and "Bearer" not in str(e)
    gh.fail = None
    gh.network_error = True
    e = _err(tools.post_comment, "o/r", 5, "x")
    assert e.code == "UPSTREAM_FAILED" and gh.TOKEN not in str(e)
