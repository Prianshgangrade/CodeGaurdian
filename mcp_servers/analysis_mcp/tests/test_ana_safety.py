from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from common.mcp_client import LocalToolClient, McpToolError
from common.mcp_server import ToolError
from mcp_servers.analysis_mcp import tools

CALLS = [
    ("run_semgrep", "semgrep"),
    ("run_bandit", "bandit"),
    ("run_dependency_audit", "pip-audit"),
    ("run_secret_scan", "gitleaks"),
    ("run_linter", "ruff"),
]


def test_ANA_007_traversal_is_rejected(work):
    c = LocalToolClient(tools.handlers(work))
    for name, _ in CALLS:
        for bad in ("../x", "..", "a/b", "..\\x", "C:\\Windows"):
            with pytest.raises((McpToolError, ToolError)) as e:
                c.call(name, scan_id=bad)
            assert e.value.code == "PATH_OUTSIDE_WORKSPACE"
        for bad in ("../../etc/passwd", "/etc/passwd", "C:/Windows", "app/../../x"):
            with pytest.raises((McpToolError, ToolError)) as e:
                c.call(name, scan_id="proj", paths=[bad])
            assert e.value.code == "PATH_OUTSIDE_WORKSPACE"
        with pytest.raises((McpToolError, ToolError)) as e:
            c.call(name, scan_id="nope")
        assert e.value.code == "NOT_FOUND"


def test_ANA_007_symlink_escape_is_rejected(work, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "x.py").write_text("x = 1\n")
    link = work / "proj" / "link"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("cannot create symlinks on this machine (needs privilege); path checks covered above")
    with pytest.raises((McpToolError, ToolError)) as e:
        LocalToolClient(tools.handlers(work)).call("run_linter", scan_id="proj", paths=["link"])
    assert e.value.code == "PATH_OUTSIDE_WORKSPACE"


def test_ANA_007_tool_failures_become_errors_not_exceptions(work, monkeypatch):
    # TOOL_MISSING: binary overrides point nowhere and the python modules are reported missing
    monkeypatch.setenv("GITLEAKS_BIN", str(work / "no-such-gitleaks"))
    monkeypatch.setenv("SEMGREP_BIN", str(work / "no-such-semgrep"))
    monkeypatch.setattr(tools, "_has_module", lambda mod: False)
    for tool in ("semgrep", "gitleaks", "bandit", "pip-audit", "ruff"):
        r = tools.run_tool(tool, work, "proj")
        assert r["findings"] == [] and [e["code"] for e in r["errors"]] == ["TOOL_MISSING"], tool
        assert r["tool"] == tool and "version" in r and "duration_ms" in r
    monkeypatch.undo()

    # TOOL_FAILED: tool prints garbage instead of JSON
    def garbage(cmd, cwd, timeout):
        return subprocess.CompletedProcess(cmd, 0, stdout="<<not json>>", stderr="boom")

    monkeypatch.setattr(tools, "_run", garbage)
    for tool in ("bandit", "ruff"):
        r = tools.run_tool(tool, work, "proj")
        assert r["findings"] == [] and r["errors"][0]["code"] == "TOOL_FAILED", tool

    # TIMEOUT
    def slow(cmd, cwd, timeout):
        raise subprocess.TimeoutExpired(cmd, timeout)

    monkeypatch.setattr(tools, "_run", slow)
    for tool in ("bandit", "ruff", "semgrep", "gitleaks"):
        r = tools.run_tool(tool, work, "proj")
        assert r["findings"] == [] and r["errors"][0]["code"] == "TIMEOUT", tool


def test_ANA_007_scanned_code_is_never_executed(work, tmp_path):
    marker = tmp_path / "EXECUTED.txt"
    root = work / "proj"
    evil = f"from pathlib import Path\nPath(r'{marker}').write_text('pwned')\n"
    (root / "evil.py").write_text(evil)
    (root / "conftest.py").write_text(evil)
    (root / "setup.py").write_text(evil)
    (root / "requirements.txt").write_text("evilpkg==1.0\n")  # pinned: audited by name, never installed/built
    (root / "pyproject.toml").write_text("[tool.ruff]\nselect=['ALL']\n")
    for name, _tool in CALLS:
        LocalToolClient(tools.handlers(work)).call(name, scan_id="proj")
    assert not marker.exists(), "scanned code was executed!"


def test_ANA_007_analysers_never_see_service_secrets(monkeypatch):
    monkeypatch.setenv("INTERNAL_API_KEY", "super-secret-internal")
    monkeypatch.setenv("GITHUB_APP_PRIVATE_KEY", "pem")
    env = tools._env()
    assert "INTERNAL_API_KEY" not in env and "GITHUB_APP_PRIVATE_KEY" not in env
    assert "super-secret-internal" not in " ".join(env.values())
    assert os.environ["INTERNAL_API_KEY"]  # sanity: still set in the parent
    assert Path(sys.executable).exists()
