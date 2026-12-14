"""Static (no Azure) checks that back E2E-009 and E2E-010; the feature test_cmds are the authoritative commands."""

import subprocess
from pathlib import Path

from harness.hooks.dispatch import find_bash

ROOT = Path(__file__).resolve().parents[2]


def test_E2E_009_readme_and_docs_exist_and_are_substantial():
    for p in ("README.md", "docs/design-note.md", "docs/demo-script.md"):
        assert (ROOT / p).stat().st_size > 500, p
    readme = (ROOT / "README.md").read_text(encoding="utf-8").lower()
    for word in ("architecture", "setup", "deploy", "configuration"):
        assert word in readme


def test_E2E_010_teardown_dry_run_lists_stop_and_delete_steps():
    out = subprocess.run([find_bash(), "infra/teardown.sh", "--dry-run"], cwd=ROOT, capture_output=True, text=True)
    assert out.returncode == 0 and "stop" in out.stdout
    syntax = subprocess.run([find_bash(), "-n", "infra/teardown.sh"], cwd=ROOT)
    assert syntax.returncode == 0


def test_E2E_008_sample_reports_are_committed_and_pass_the_report_validator():
    import json

    from common.mcp_client import LocalToolClient
    from services.report_validator_agent.checks import run_mechanical

    reports = ROOT / "evaluation" / "reports"
    for ext in ("html", "pdf", "json"):
        assert (reports / f"seeded_repo_report.{ext}").stat().st_size > 1000, ext
    report = json.loads((reports / "seeded_repo_report.json").read_text(encoding="utf-8"))
    assert report["findings"]
    repo = ROOT / "evaluation" / "seeded_repo"

    def read_file(scan_id, path, start=1, end=200):
        target = repo / path
        if not target.is_file():
            from common.mcp_client import McpToolError

            raise McpToolError("NOT_FOUND", path)
        lines = target.read_text(encoding="utf-8").splitlines()
        return {
            "path": path,
            "start_line": start,
            "end_line": min(end, len(lines)),
            "total_lines": len(lines),
            "lines": [{"n": n, "text": lines[n - 1]} for n in range(start, min(end, len(lines)) + 1)],
        }

    defects, checks = run_mechanical(report.get("scan_id", "s"), report, LocalToolClient({"read_file": read_file}))
    assert defects == [] and all(c["passed"] for c in checks)
    assert "AKIAZ7Q2M4N6P8R1T3V5" not in json.dumps(report)  # secrets stay masked
