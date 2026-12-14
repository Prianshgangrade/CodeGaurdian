"""ORC-013 (live Azure): one POST /scans on the seeded repo, AGENT_MODE=inprocess, runs to a stored report.

Needs the local repo-mcp and analysis-mcp servers (scripts/run_local.sh) and a reachable chat model; skips otherwise.
The orchestrator is built in this process, so the test exercises the real REST surface, graph, agents and report store.
"""

import shutil
import subprocess
import time
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from common.config import load_config
from services.orchestrator.app import create_orchestrator_app
from services.orchestrator.service import build_service

SEEDED = Path(__file__).resolve().parents[3] / "evaluation" / "seeded_repo"


def _up(url: str) -> bool:
    try:
        return httpx.get(url.rsplit("/mcp", 1)[0] + "/health", timeout=3).status_code == 200
    except httpx.HTTPError:
        return False


@pytest.mark.azure
def test_ORC_013_live_post_scans_on_seeded_repo_runs_to_a_stored_report(tmp_path, monkeypatch):
    from evaluation.live import probe_chat

    monkeypatch.setenv("AGENT_MODE", "inprocess")
    try:
        cfg = load_config("orchestrator")
    except Exception as e:  # noqa: BLE001
        pytest.skip(f"no config: {e}")
    ok, why = probe_chat(cfg)
    if not ok:
        pytest.skip(f"chat not reachable: {why}")
    if not (_up(cfg.repo_mcp_url) and _up(cfg.analysis_mcp_url)):
        pytest.skip("repo-mcp / analysis-mcp not running (scripts/run_local.sh)")

    repo = tmp_path / "seeded"
    shutil.copytree(SEEDED, repo)
    for args in (["init", "-q", "-b", "main"], ["add", "-A"],
                 ["-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "-m", "seed"]):  # fmt: skip
        subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)  # noqa: S603, S607

    client = TestClient(create_orchestrator_app(cfg, build_service(cfg)))
    h = {"X-API-Key": cfg.api_key}
    r = client.post("/scans", json={"repo_url": str(repo), "ref": "main"}, headers=h)
    assert r.status_code in (200, 202), r.text
    sid = r.json()["scan_id"]

    view, deadline = {}, time.time() + 1200
    while time.time() < deadline:
        view = client.get(f"/scans/{sid}", headers=h).json()
        if view["status"] in ("completed", "failed", "awaiting_review"):
            break
        time.sleep(5)
    assert view["status"] == "completed", view
    links = view["report_links"]
    assert links and all(links.get(k) for k in ("html", "pdf", "json")), links
    assert sum(view["counts"].values()) > 0
