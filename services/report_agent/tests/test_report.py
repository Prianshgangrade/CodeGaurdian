import json

import pytest
from pydantic import ValidationError

from common.models import Finding
from common.stores import LocalDocStore
from services.report_agent import agent
from services.report_agent.agent import Deps
from services.report_agent.store import BlobReportStore, LocalReportStore
from services.report_agent.tests.helpers import F, make_input


@pytest.fixture
def deps(tmp_path):
    return Deps(store=LocalDocStore(tmp_path / "t.db"), reports=LocalReportStore(tmp_path / "reports"))


MIXED = [
    F("tmp-a", "code_smell", "info", "z.py", 9, "long = 1", rule_id="C901", cwe=None, owasp=None),
    F("tmp-b", "bug", "major", "app/b.py", 8, "x = a / b", rule_id="B006", cwe=None, owasp=None),
    F("tmp-c", "vulnerability", "critical", "app/db.py", 3, "q = 1"),
    F("tmp-d", "vulnerability", "critical", "app/db.py", 3, "q   =   1"),  # duplicate of tmp-c (whitespace only)
    F("tmp-e", "bug", "minor", "app/a.py", 2, "y = None", rule_id="B007", cwe=None, owasp=None),
    F("tmp-f", "vulnerability", "critical", "app/auth.py", 1, "pw = 1", rule_id="B105", cwe="CWE-798"),
]


def test_RPT_001_dedupe_order_ids_counts_risk_top_files_and_status(deps):
    out = agent.run("build_report", make_input(MIXED), deps)["report"]
    f = out["findings"]
    assert len(f) == 5 and [x["id"] for x in f] == [
        f"CG-000{i}" for i in range(1, 6)
    ]  # duplicate removed, ids sequential
    assert [x["severity"] for x in f] == ["critical", "critical", "major", "minor", "info"]
    assert [x["file_path"] for x in f[:2]] == ["app/auth.py", "app/db.py"]  # severity, then file
    s = out["summary"]
    assert s["counts"]["by_severity"] == {"critical": 2, "major": 1, "minor": 1, "info": 1}
    assert s["counts"]["by_category"] == {"vulnerability": 2, "bug": 2, "code_smell": 1, "error": 0}
    assert s["risk_rating"] == "critical" and out["overview"]["top_risky_files"][0] == {
        "file": "app/auth.py",
        "score": 10,
    }
    assert len(out["overview"]["top_risky_files"]) == 5 and s["status_counts"] == {"new": 5, "existing": 0, "fixed": 0}
    for lone, rating in (
        ([F(sev="major")], "high"),
        ([F(sev="minor")], "medium"),
        ([F(cat="code_smell", sev="info")], "low"),
        ([], "none"),
    ):
        assert agent.run("build_report", make_input(lone), deps)["report"]["summary"]["risk_rating"] == rating
    # status via memory: finalise scan 1, then scan 2 with one finding gone and one new
    agent.run("build_report", make_input(MIXED, final=True), deps)
    second = agent.run("build_report", make_input([MIXED[1], F("tmp-n", ev="brand_new = 1")], scan_id="scan-2"), deps)[
        "report"
    ]
    assert second["summary"]["status_counts"] == {"new": 1, "existing": 1, "fixed": 4}
    assert sorted(x["status"] for x in second["findings"]) == ["existing", "new"]


def test_RPT_002_recommendations_by_severity(deps):
    rec = agent.run("build_report", make_input(MIXED), deps)["report"]["recommendations"]
    assert rec == {"fix_first": ["CG-0001", "CG-0002"], "fix_next": ["CG-0003"], "backlog": ["CG-0004", "CG-0005"]}


def test_RPT_003_report_json_shape_suppressed_dependency_secrets_quality(deps):
    dep = F(
        "tmp-p",
        "vulnerability",
        "major",
        "requirements.txt",
        1,
        "pyyaml==5.3",
        rule_id="PYSEC-2021-1",
        cwe=None,
        owasp=None,
        suggested_fix="upgrade pyyaml to 5.4, 6.0",
    )
    secret = F(
        "tmp-s",
        "vulnerability",
        "critical",
        "app/cfg.py",
        2,
        'password = "hunter2hunter2"',
        rule_id="generic-api-key",
        cwe="CWE-798",
        owasp=None,
    )
    sup = {
        "finding": F("tmp-x"),
        "decision": "false_positive",
        "decided_by": "alice",
        "decided_at": "2026-12-14T10:00:00.000Z",
    }
    r = agent.run("build_report", make_input([dep, secret, MIXED[0]], suppressed=[sup]), deps)["report"]
    assert list(r) == [
        "schema",
        "report_id",
        "summary",
        "scope",
        "overview",
        "findings",
        "suppressed",
        "dependency_scan",
        "code_quality",
        "recommendations",
        "validation",
        "appendix",
    ]
    assert r["schema"] == "report.v1" and r["report_id"] == "scan-1" and r["validation"] is None
    assert set(r["summary"]) == {
        "repository",
        "ref",
        "commit",
        "scan_date",
        "mode",
        "tools",
        "models",
        "risk_rating",
        "counts",
        "status_counts",
        "gate",
    }
    assert r["summary"]["scan_date"].endswith("Z") and r["summary"]["tools"] == [{"name": "bandit", "version": "1.9"}]
    for f in r["findings"]:
        Finding.model_validate(f)
    assert r["suppressed"] == [sup]
    pkg = r["dependency_scan"]["vulnerable_packages"][0]
    assert pkg == {
        "package": "pyyaml",
        "installed": "5.3",
        "fixed_versions": ["5.4", "6.0"],
        "advisory": "PYSEC-2021-1",
        "finding_id": next(x["id"] for x in r["findings"] if x["file_path"] == "requirements.txt"),
    }
    sec = r["dependency_scan"]["secrets"][0]
    assert (
        "hunter2hunter2" not in json.dumps(r) and "***" in sec["masked"] and sec["line"] == 2
    )  # secret masked everywhere in the JSON
    assert r["code_quality"] == {
        "smell_finding_ids": [r["findings"][-1]["id"]],
        "metrics": {"smell_count": 1, "files_with_smells": 1},
    }
    partial = agent.run(
        "build_report",
        make_input([], scope={"partial": True, "files_skipped": [{"path": "a.bin", "reason": "binary"}]}),
        deps,
    )
    assert any("partial" in x for x in partial["report"]["appendix"]["limitations"])


def final_report(deps, **kw):
    ev = F("tmp-h", ev="<script>alert('x')</script> & q = 1", title="XSS <b>bold</b>")
    sec = F(
        "tmp-s",
        "vulnerability",
        "critical",
        "app/cfg.py",
        2,
        'password = "hunter2hunter2"',
        rule_id="gl",
        cwe="CWE-798",
        owasp=None,
    )
    validation = {
        "status": "approved",
        "validated_at": "2026-12-14T10:00:00.000Z",
        "checks": [{"name": "paths_exist", "passed": True, "detail": "ok"}],
    }
    return agent.run("build_report", make_input([ev, sec, MIXED[0]], final=True, validation=validation, **kw), deps)


def test_RPT_004_html_has_nine_sections_is_escaped_and_hides_secrets(deps):
    out = final_report(deps)
    html = (
        open(out["links"]["html"].replace("file:///", "")).read() if out["links"]["html"].startswith("file:///") else ""
    )
    for n, title in enumerate(
        [
            "Executive summary",
            "Scope and method",
            "Findings overview",
            "Detailed findings",
            "Suppressed findings",
            "Dependency and secret scan",
            "Code quality",
            "Recommendations",
            "Validation record",
        ],
        1,
    ):
        assert f"{n}. {title}" in html, title
    assert "<script>alert" not in html and "&lt;script&gt;alert" in html and "XSS &lt;b&gt;bold" in html
    assert "hunter2hunter2" not in html and "CG-0001" in html and "CWE-89" in html and "approved" in html


def test_RPT_005_pdf_is_valid_and_non_empty(deps):
    out = final_report(deps)
    pdf = open(out["links"]["pdf"].replace("file:///", ""), "rb").read()
    assert pdf.startswith(b"%PDF") and len(pdf) > 1500 and b"%%EOF" in pdf[-1024:]


def test_RPT_006_final_false_writes_nothing_final_true_writes_three_local_files(deps, tmp_path):
    draft = agent.run("build_report", make_input(MIXED), deps)
    assert draft["links"] is None and not (tmp_path / "reports").exists()
    out = final_report(deps)
    assert set(out["links"]) == {"html", "pdf", "json"} and all(v.startswith("file:///") for v in out["links"].values())
    folder = tmp_path / "reports" / "scan-1"
    assert sorted(p.name for p in folder.iterdir()) == ["report.html", "report.json", "report.pdf"]
    saved = json.loads((folder / "report.json").read_text(encoding="utf-8"))
    assert saved["validation"]["status"] == "approved" and saved["report_id"] == "scan-1"
    assert deps.store.query("findings", "o/r", state="open")  # final=true recorded findings in memory


def test_RPT_006_blob_store_with_fake_azure_client():
    import base64

    from azure.storage.blob import UserDelegationKey

    class Container:
        def __init__(self):
            self.up = {}

        def upload_blob(self, name, data, overwrite, content_settings):
            self.up[name] = (data, content_settings.content_type)

    class Svc:
        account_name, url = "acct", "https://acct.blob.core.windows.net/"

        def __init__(self):
            self.c = Container()

        def get_container_client(self, name):
            assert name == "reports"
            return self.c

        def get_user_delegation_key(self, start, expiry):
            k = UserDelegationKey()
            k.signed_oid, k.signed_tid, k.signed_start, k.signed_expiry = (
                "oid",
                "tid",
                "2026-12-14T00:00:00Z",
                "2026-12-21T00:00:00Z",
            )
            k.signed_service, k.signed_version, k.value = "b", "2023-11-03", base64.b64encode(b"k" * 32).decode()
            return k

    from common.config import Settings

    svc = Svc()
    links = BlobReportStore(Settings(report_container="reports"), service=svc).save(
        "scan-9", {"report.html": b"<html/>", "report.json": b"{}"}
    )
    assert (
        set(svc.c.up) == {"scan-9/report.html", "scan-9/report.json"}
        and svc.c.up["scan-9/report.html"][1] == "text/html"
    )
    assert (
        links["html"].startswith("https://acct.blob.core.windows.net/reports/scan-9/report.html?")
        and "sp=r" in links["html"]
    )


def test_RPT_007_run_returns_exactly_the_contract_shape(deps):
    out = agent.run(
        "build_report",
        make_input(MIXED, retry_defects=[{"code": "COUNT_MISMATCH", "finding_id": None, "detail": "x"}]),
        deps,
    )
    assert set(out) == {"report", "links"} and out["links"] is None
    same = agent.run("build_report", make_input(MIXED), deps)
    assert same["report"]["findings"] == out["report"]["findings"]  # retry_defects are ignored by the builder
    assert set(agent.run("build_report", make_input([], final=True, scan_id="s-final"), deps)["links"]) == {
        "html",
        "pdf",
        "json",
    }
    with pytest.raises(ValueError):
        agent.run("scan", {}, deps)
    with pytest.raises(ValidationError):
        agent.run("build_report", make_input([{"id": "x"}]), deps)
