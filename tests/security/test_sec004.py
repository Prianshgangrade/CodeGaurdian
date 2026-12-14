"""SEC-004: a seeded secret never appears in findings, report JSON/HTML/PDF, logs, check annotations or PR comments."""

import io
import json
import re
import zlib

from common.logging import get_logger
from common.mcp_client import LocalToolClient
from common.stores import LocalDocStore
from mcp_servers.analysis_mcp.normalisers import gitleaks
from services.pr_gate_agent import agent as gate
from services.report_agent import agent as report_agent
from services.report_agent.store import LocalReportStore
from tests.security.conftest import SEEDED_KEY, SEEDED_PASSWORD

SECRETS = (SEEDED_KEY, SEEDED_PASSWORD)
LINE_KEY = f'API_KEY = "{SEEDED_KEY}"'
LINE_PW = f'password = "{SEEDED_PASSWORD}"'


def clean(text: str, where: str):
    for s in SECRETS:
        assert s not in text, f"raw secret leaked into {where}"


def pdf_text_blobs(pdf: bytes) -> str:
    """Raw bytes plus every zlib-decompressed stream (best-effort; fonts may hex-encode glyphs, so this is a floor)."""
    out = [pdf.decode("latin-1")]
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", pdf, re.S):
        for data in (m.group(1),):
            try:
                out.append(zlib.decompress(data).decode("latin-1"))
            except Exception:  # noqa: BLE001 - not a flate stream
                pass
    return "\n".join(out)


def seeded_findings(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    (root / "settings.py").write_text(f"{LINE_KEY}\n{LINE_PW}\n", encoding="utf-8")
    static = gitleaks.normalise(
        [
            {
                "File": str(root / "settings.py"),
                "RuleID": "generic-api-key",
                "StartLine": 1,
                "EndLine": 1,
                "Secret": SEEDED_KEY,
                "Match": LINE_KEY,
                "Description": "API key",
            }
        ],
        root,
    )
    assert static, "gitleaks normaliser should emit the seeded finding"
    llm_style = {  # what an LLM-written finding looks like: raw quote in evidence AND in the prose
        "id": "tmp-2", "category": "vulnerability", "severity": "critical", "title": "Hard-coded password", "file_path": "settings.py",
        "start_line": 2, "end_line": 2, "evidence": LINE_PW, "explanation": f"The line `{LINE_PW}` embeds the password {SEEDED_PASSWORD} in source.",
        "suggested_fix": "Use Key Vault.", "cwe": "CWE-798", "rule_id": "hardcoded-password", "confidence": 0.9, "validated": True,
    }  # fmt: skip
    return root, [f.model_dump(mode="json") | {"validated": True, "confidence": 0.9} for f in static], llm_style


def test_SEC_004_findings_from_static_tools_are_masked(tmp_path):
    _, static, _ = seeded_findings(tmp_path)
    clean(json.dumps(static), "static findings")
    assert "***" in static[0]["evidence"]


def test_SEC_004_report_json_html_pdf_are_masked(tmp_path):
    _, static, llm_style = seeded_findings(tmp_path)
    from services.report_agent.tests.helpers import make_input

    deps = report_agent.Deps(store=LocalDocStore(tmp_path / "r.db"), reports=LocalReportStore(tmp_path / "reports"))
    out = report_agent.run(
        "build_report",
        make_input(
            [*static, llm_style],
            final=True,
            validation={"status": "approved", "checks": [], "validated_at": "2026-12-14T10:00:00.000Z"},
        ),
        deps,
    )
    report_json = json.dumps(out["report"])
    clean(report_json, "report JSON")
    folder = tmp_path / "reports" / "scan-1"
    files = {p.name: p.read_bytes() for p in folder.iterdir()}
    assert {"report.html", "report.pdf", "report.json"} <= set(files)
    clean(files["report.html"].decode("utf-8"), "report HTML")
    clean(files["report.json"].decode("utf-8"), "report.json file")
    clean(pdf_text_blobs(files["report.pdf"]), "report PDF")


def test_SEC_004_logs_are_masked():
    buf = io.StringIO()
    log = get_logger("sec004-test", stream=buf)
    log.info(
        f"found {LINE_KEY} and {LINE_PW}",
        extra={"evidence": LINE_PW, "api_key": SEEDED_KEY, "token": "ghp_" + "a" * 36},
    )
    log.error("failed", extra={"authorization": f"Bearer {SEEDED_KEY}"})
    clean(buf.getvalue(), "logs")
    assert "ghp_" + "a" * 36 not in buf.getvalue()


def test_SEC_004_check_annotations_and_pr_comment_are_masked(tmp_path):
    _, _, llm_style = seeded_findings(tmp_path)
    calls = []

    def rec(name, ret):
        def fn(**kw):
            calls.append((name, kw))
            return ret

        return fn

    tools = LocalToolClient(
        {
            "update_check_run": rec("update_check_run", {"annotations_posted": 1}),
            "submit_review": rec("submit_review", {"review_id": 1}),
            "post_comment": rec("post_comment", {"comment_id": 2}),
        }
    )
    decision = gate.run(
        "decide_pr", {"scan_id": "s", "validated_findings": [llm_style], "failure": None, "override": None}
    )
    publish = {
        "scan_id": "s", "repo": "o/r", "pr_number": 3, "head_sha": "abc", "check_run_id": 9, "decision": decision,
        "findings": [llm_style], "report_links": {"html": "file:///r.html"},
    }  # fmt: skip
    gate.run("publish_result", publish, gate.Deps(tools=tools))
    assert {n for n, _ in calls} == {"update_check_run", "submit_review", "post_comment"}
    clean(json.dumps(calls), "check annotations / review / PR comment")
    ann = dict(calls)["update_check_run"]["annotations"]
    assert ann and ann[0]["path"] == "settings.py"
