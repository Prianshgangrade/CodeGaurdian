from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from common.mcp_client import LocalToolClient
from common.models import Finding
from mcp_servers.analysis_mcp import tools

REPO = Path(__file__).resolve().parents[3]
SEEDED = REPO / "evaluation" / "seeded_repo"
TOOL_CALLS = [
    ("run_semgrep", "semgrep"),
    ("run_bandit", "bandit"),
    ("run_dependency_audit", "pip-audit"),
    ("run_secret_scan", "gitleaks"),
    ("run_linter", "ruff"),
]
RAW_SECRETS = ("AKIAQ4ZRXNM5K7T2PLWE", "kd83Jf92kLm0QxZpR7vYtN4cB6wE1aSu5HgT3oIq", "hunter2-prod-password")


def test_ANA_008_all_five_tools_run_for_real(tmp_path, work):
    if SEEDED.is_dir() and any(SEEDED.rglob("*.py")):
        scan_dir, src = tmp_path / "w2", SEEDED
        shutil.copytree(src, scan_dir / "seeded", ignore=shutil.ignore_patterns(".git", "__pycache__", ".gitkeep"))
        wdir, scan_id = scan_dir, "seeded"
    else:
        wdir, scan_id = work, "proj"
    client = LocalToolClient(tools.handlers(wdir))
    ran = {}
    for name, tool in TOOL_CALLS:
        r = client.call(name, scan_id=scan_id)
        codes = [e["code"] for e in r["errors"]]
        if "TOOL_MISSING" in codes:
            pytest.fail(f"ANA-008 needs {tool} installed (analysis image/venv): {r['errors']}")
        assert r["tool"] == tool and r["version"] not in ("", None)
        for f in r["findings"]:
            Finding.model_validate(f)
        ran[tool] = r
    blob = json.dumps(ran)
    assert not [s for s in RAW_SECRETS if s in blob], "raw secret leaked into tool output"
    # every analyser works end-to-end (no TOOL_FAILED); the ones with network needs may TIMEOUT but not here
    for tool, r in ran.items():
        assert not r["errors"], f"{tool}: {r['errors']}"
    # the seeded repo / fixture must trip at least bandit/semgrep/gitleaks and one more
    assert sum(1 for r in ran.values() if r["findings"]) >= 3, {t: len(r["findings"]) for t, r in ran.items()}
    assert ran["gitleaks"]["findings"], "gitleaks found nothing on a repo with planted secrets"
