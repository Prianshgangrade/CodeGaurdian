import json
import os

import httpx
import pytest
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from common.asyncutil import run_sync
from common.mcp_client import HttpToolClient, LocalToolClient, McpToolError
from common.mcp_server import ToolError
from common.testing import serve
from mcp_servers.repo_mcp import server, tools

KEY = "k" * 12
TOOL_NAMES = {"clone_repo", "list_files", "read_file", "search_code", "get_file_hash"}


async def _remote_tool_names(url: str) -> set[str]:
    async with httpx.AsyncClient(headers={"X-Internal-Key": KEY}) as http:
        async with streamable_http_client(url, http_client=http) as (r, w, _):
            async with ClientSession(r, w) as session:
                await session.initialize()
                return {t.name for t in (await session.list_tools()).tools}


def _code(fn, *a, **kw) -> str:
    with pytest.raises(ToolError) as e:
        fn(*a, **kw)
    return e.value.code


# ---------------------------------------------------------------- REP-001
def test_REP_001_server_health_auth_and_exact_tools(cfg):
    assert server.DEFAULT_PORT == 8101
    with serve(server.build_app(cfg)) as base:
        assert httpx.get(f"{base}/health").json() == {"status": "UP", "service": "repo-mcp"}
        assert httpx.post(f"{base}/mcp", json={}).status_code == 401
        assert httpx.post(f"{base}/mcp", json={}, headers={"X-Internal-Key": "wrong-key-xx"}).status_code == 401
        assert run_sync(_remote_tool_names(f"{base}/mcp")) == TOOL_NAMES
    assert set(server.handlers(cfg)) == TOOL_NAMES


# ---------------------------------------------------------------- REP-002
def test_REP_002_clone_local_fixture(cfg, git_repo):
    out = tools.clone_repo(cfg, git_repo.as_uri(), "main", "scan-a")
    import subprocess

    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=git_repo, capture_output=True, text=True).stdout.strip()
    root = tools.scan_root(cfg, "scan-a")
    assert out == {
        "scan_id": "scan-a",
        "commit": head,
        "ref": "main",
        "file_count": 6,
    }  # denied files and meta not counted
    assert not (root / ".git").exists() and (root / "app" / "db.py").is_file()
    meta = json.loads((root / ".cg_meta.json").read_text(encoding="utf-8"))
    assert meta["commit"] == head and meta["ref"] == "main" and meta["cloned_at"].endswith("Z")
    # a full commit sha is fetched directly (PR head case) and re-cloning the same scan id replaces the workspace
    assert tools.clone_repo(cfg, git_repo.as_uri(), head, "scan-a")["commit"] == head
    assert _code(tools.clone_repo, cfg, git_repo.as_uri(), "no-such-branch", "scan-b") == "CLONE_FAILED"
    assert not tools.scan_root(cfg, "scan-b").exists()


def test_REP_002_rejects_bad_hosts_schemes_and_never_records_token(cfg, git_repo):
    strict = cfg.model_copy(update={"allow_local_clone": False, "github_read_token": "ghp_" + "A" * 36})
    for url in (
        "https://gitlab.com/o/r",
        "http://github.com/o/r",
        "ssh://github.com/o/r",
        "https://user:pw@github.com/o/r",
        git_repo.as_uri(),
    ):
        assert _code(tools.clone_repo, strict, url, "main", "s1") == "BAD_ARGUMENT"
    url, safe = tools._clone_url(strict, "https://github.com/o/r")
    assert "ghp_" in url and "ghp_" not in safe and safe == "https://github.com/o/r"
    assert tools._clone_url(strict, "https://github.com/o/r")[0].startswith("https://x-access-token:")
    assert _code(tools.clone_repo, cfg, git_repo.as_uri(), "main", "bad id!") == "BAD_ARGUMENT"


# ---------------------------------------------------------------- REP-003
def test_REP_003_list_files_glob_and_skipped(cloned):
    cfg, sid = cloned
    out = tools.list_files(cfg, sid)
    assert [f["path"] for f in out["files"]] == ["app/__init__.py", "app/db.py", "app/util.py"] and not out["truncated"]
    assert {(s["path"], s["reason"]) for s in out["skipped"]} == {("big.py", "TOO_LARGE"), ("blob.py", "binary")}
    everything = tools.list_files(cfg, sid, "**/*")
    listed = {f["path"] for f in everything["files"]}
    assert listed == {"app/__init__.py", "app/db.py", "app/util.py", "README.md"}  # .env, *.pem, id_rsa never listed
    assert {s["path"] for s in everything["skipped"]} >= {".env", "keys/server.pem", "id_rsa"}
    assert all(
        s["reason"] == "DENIED_FILE"
        for s in everything["skipped"]
        if s["path"] in {".env", "keys/server.pem", "id_rsa"}
    )
    assert ".cg_meta.json" not in listed
    capped = tools.list_files(cfg, sid, "**/*.py", limit=2)
    assert len(capped["files"]) == 2 and capped["truncated"] is True
    assert _code(tools.list_files, cfg, "missing") == "NOT_FOUND"


# ---------------------------------------------------------------- REP-004
def test_REP_004_read_file_numbered_clamped_capped(cloned):
    cfg, sid = cloned
    out = tools.read_file(cfg, sid, "app/db.py", 4, 6)
    assert out["path"] == "app/db.py" and out["total_lines"] == 6 and (out["start_line"], out["end_line"]) == (4, 6)
    assert out["lines"][0] == {"n": 4, "text": "def find(name):"} and out["lines"][1]["n"] == 5
    assert "SELECT" in out["lines"][1]["text"]
    clamped = tools.read_file(cfg, sid, "app/util.py", -5, 999)
    assert (clamped["start_line"], clamped["end_line"], len(clamped["lines"])) == (1, 2, 2)
    assert tools.read_file(cfg, sid, "app/util.py", 50, 60)["lines"] == []
    # cap at 400 lines per call
    (tools.scan_root(cfg, sid) / "long.py").write_text("x = 1\n" * 300 + "y = 2\n" * 300, encoding="utf-8")
    cfg2 = cfg.model_copy(update={"max_file_bytes": 100000})
    out = tools.read_file(cfg2, sid, "long.py", 1, 1000)
    assert len(out["lines"]) == 400 and out["end_line"] == 400 and out["total_lines"] == 600
    assert _code(tools.read_file, cfg, sid, "big.py") == "TOO_LARGE"
    assert _code(tools.read_file, cfg, sid, ".env") == "DENIED_FILE"
    assert _code(tools.read_file, cfg, sid, "nope.py") == "NOT_FOUND"


# ---------------------------------------------------------------- REP-005
def test_REP_005_path_traversal_rejected_in_every_tool(cloned, tmp_path):
    cfg, sid = cloned
    outside = tmp_path / "outside.txt"
    outside.write_text("top secret\n", encoding="utf-8")
    bad_paths = [
        "../outside.txt",
        "app/../../outside.txt",
        str(outside),
        "/etc/passwd",
        "C:\\Windows\\win.ini",
        "..\\x",
    ]
    for bad in bad_paths:
        assert _code(tools.read_file, cfg, sid, bad) == "PATH_OUTSIDE_WORKSPACE", bad
        assert _code(tools.get_file_hash, cfg, sid, bad) == "PATH_OUTSIDE_WORKSPACE", bad
    for bad in ("../*", "/etc/*", "app/../../*"):
        assert _code(tools.list_files, cfg, sid, bad) == "PATH_OUTSIDE_WORKSPACE", bad
        assert _code(tools.search_code, cfg, sid, "x", glob=bad) == "PATH_OUTSIDE_WORKSPACE", bad
    assert _code(tools.list_files, cfg, "../other") == "PATH_OUTSIDE_WORKSPACE"
    assert _code(tools.clone_repo, cfg, "file:///x", "main", "../evil") == "PATH_OUTSIDE_WORKSPACE"
    # symlink escape (skipped where the OS refuses to create symlinks)
    link = tools.scan_root(cfg, sid) / "link.txt"
    try:
        os.symlink(outside, link)
    except (OSError, NotImplementedError):
        return
    assert _code(tools.read_file, cfg, sid, "link.txt") == "PATH_OUTSIDE_WORKSPACE"
    assert _code(tools.get_file_hash, cfg, sid, "link.txt") == "PATH_OUTSIDE_WORKSPACE"
    listed = tools.list_files(cfg, sid, "**/*.txt")
    assert listed["files"] == [] and {"path": "link.txt", "reason": "PATH_OUTSIDE_WORKSPACE"} in listed["skipped"]
    assert tools.search_code(cfg, sid, "top secret", glob="**/*.txt")["matches"] == []


# ---------------------------------------------------------------- REP-006
def test_REP_006_search_literal_regex_and_truncation(cloned):
    cfg, sid = cloned
    lit = tools.search_code(cfg, sid, "SELECT * FROM")
    assert (
        lit["matches"] == [{"path": "app/db.py", "line": 5, "text": tools_text(cfg, sid)}] and lit["truncated"] is False
    )
    rx = tools.search_code(cfg, sid, r"def \w+\(", regex=True)
    assert {(m["path"], m["line"]) for m in rx["matches"]} == {("app/db.py", 4), ("app/util.py", 1)}
    assert len(tools.search_code(cfg, sid, "(", regex=False)["matches"]) == 2  # literal "(": not treated as a regex
    assert _code(tools.search_code, cfg, sid, "(", regex=True) == "BAD_ARGUMENT"
    some = tools.search_code(cfg, sid, "return", max_results=1)
    assert len(some["matches"]) == 1 and some["truncated"] is True
    assert tools.search_code(cfg, sid, "SECRET", glob="**/*")["matches"] == []  # deny-listed .env is never searched


def tools_text(cfg, sid):
    return tools.read_file(cfg, sid, "app/db.py", 5, 5)["lines"][0]["text"]


# ---------------------------------------------------------------- REP-007
def test_REP_007_file_hash_and_not_found(cloned):
    import hashlib

    cfg, sid = cloned
    data = (tools.scan_root(cfg, sid) / "app" / "util.py").read_bytes()
    assert tools.get_file_hash(cfg, sid, "app/util.py") == {
        "path": "app/util.py",
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
    }
    assert _code(tools.get_file_hash, cfg, sid, "app/missing.py") == "NOT_FOUND"
    assert _code(tools.get_file_hash, cfg, sid, "id_rsa") == "DENIED_FILE"


# ---------------------------------------------------------------- REP-008
def test_REP_008_mcp_round_trip_list_files_and_read_file(cfg, git_repo):
    local = LocalToolClient(server.handlers(cfg))
    local.call("clone_repo", repo_url=git_repo.as_uri(), ref="main", scan_id="scan-http")
    with serve(server.build_app(cfg)) as base:
        urls = {t: f"{base}/mcp" for t in TOOL_NAMES}
        client = HttpToolClient(urls, KEY)
        assert run_sync(_remote_tool_names(f"{base}/mcp")) == TOOL_NAMES
        listed = client.call("list_files", scan_id="scan-http")
        assert [f["path"] for f in listed["files"]] == ["app/__init__.py", "app/db.py", "app/util.py"]
        read = client.call("read_file", scan_id="scan-http", path="app/db.py", start=4, end=5)
        assert read["lines"][0]["text"] == "def find(name):" and read["total_lines"] == 6
        with pytest.raises(McpToolError) as e:
            client.call("read_file", scan_id="scan-http", path="../x")
        assert e.value.code == "PATH_OUTSIDE_WORKSPACE"
        with pytest.raises(McpToolError):
            HttpToolClient(urls, "wrong-key-xx").call("list_files", scan_id="scan-http")


# ---------------------------------------------------------------- REP-002 (upload:// scheme, D19)
def test_REP_002_upload_scheme_copies_only_from_uploads_dir_and_skips_denied_files(cfg, tmp_path):
    uid = "0f8fad5b-d9cb-469f-a165-70867728950e"
    cfg = cfg.model_copy(update={"uploads_dir": str(tmp_path / "uploads"), "allow_local_clone": False})
    src = tmp_path / "uploads" / uid
    (src / "app").mkdir(parents=True)
    (src / "app" / "a.py").write_text("x = 1\n", encoding="utf-8")
    (src / ".env").write_text("SECRET=1\n", encoding="utf-8")
    (src / "server.pem").write_text("key", encoding="utf-8")
    out = tools.clone_repo(cfg, f"upload://{uid}", "upload", "scan-up")
    root = tools.scan_root(cfg, "scan-up")
    assert out == {"scan_id": "scan-up", "commit": "upload-0f8fad5b-d9c", "ref": "upload", "file_count": 1}
    assert (root / "app" / "a.py").is_file() and not (root / ".env").exists() and not (root / "server.pem").exists()
    assert _code(tools.clone_repo, cfg, "upload://11111111-1111-4111-8111-111111111111", "upload", "s2") == "NOT_FOUND"
    for bad in ("upload://../../etc", "upload://" + "a" * 36, "upload:///etc/passwd"):
        assert _code(tools.clone_repo, cfg, bad, "upload", "s3") == "NOT_FOUND"
