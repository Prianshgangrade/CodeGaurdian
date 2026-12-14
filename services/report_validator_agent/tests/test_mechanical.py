import copy

from services.report_validator_agent.checks import (
    check_counts,
    check_duplicates,
    check_files,
    check_reference_ids,
    check_required_fields,
    run_mechanical,
)
from services.report_validator_agent.tests.helpers import clean_report, fake_repo, finding

TOOLS = fake_repo()


def codes(defects):
    return [d["code"] for d in defects]


def test_RVA_001_missing_required_fields():
    for field in ("file_path", "start_line", "end_line", "evidence", "severity", "explanation", "suggested_fix"):
        f = finding()
        f[field] = "  " if field in ("evidence", "explanation") else None
        d = check_required_fields([f])
        assert codes(d) == ["MISSING_FIELD"] and field in d[0]["detail"] and d[0]["finding_id"] == "CG-0001"
    assert check_required_fields(clean_report()["findings"]) == []


def test_RVA_002_path_not_found_and_line_out_of_range():
    bad_path = finding("CG-0003", file_path="app/ghost.py")
    bad_line = finding("CG-0004", start_line=40, end_line=41)
    d = check_files("s", [bad_path, bad_line, finding()], TOOLS)
    assert codes(d) == ["PATH_NOT_FOUND", "LINE_OUT_OF_RANGE"]
    assert d[0]["finding_id"] == "CG-0003" and d[1]["finding_id"] == "CG-0004"


def test_RVA_003_evidence_mismatch_and_masked_secret_ok():
    wrong = finding("CG-0005", evidence="q = totally_different(code)")
    assert codes(check_files("s", [wrong], TOOLS)) == ["EVIDENCE_MISMATCH"]
    masked = finding("CG-0006", start_line=5, end_line=5, evidence="SECRET = 'AKIA***'")
    assert check_files("s", [masked], TOOLS) == []
    ws = finding("CG-0007", evidence="q   =  \"SELECT * FROM users WHERE name = '%s'\"   % name")
    assert check_files("s", [ws], TOOLS) == []


def test_RVA_004_count_mismatch():
    r = clean_report()
    assert check_counts(r, r["findings"]) == []
    r["summary"]["counts"]["by_severity"]["critical"] = 5
    r["summary"]["counts"]["by_category"]["bug"] = 2
    d = check_counts(r, r["findings"])
    assert codes(d) == ["COUNT_MISMATCH", "COUNT_MISMATCH"] and "critical" in d[0]["detail"] and "bug" in d[1]["detail"]
    r["summary"].pop("counts")
    assert codes(check_counts(r, r["findings"])) == ["COUNT_MISMATCH"]


def test_RVA_005_duplicates_and_reference_ids():
    a, b = finding("CG-0001"), finding("CG-0002")  # same rule/file/evidence -> same fingerprint
    d = check_duplicates([a, b, finding("CG-0003", evidence="other = 1")])
    assert codes(d) == ["DUPLICATE_FINDING"] and d[0]["finding_id"] == "CG-0002"
    assert (
        check_duplicates([finding(fingerprint="ab12"), finding("CG-0002", fingerprint="ab12")])[0]["finding_id"]
        == "CG-0002"
    )
    bad = [
        finding(cwe="89"),
        finding("CG-0002", owasp="Injection"),
        finding("CG-0003", cwe="CWE-89", owasp="A03:2021 Injection"),
    ]
    d = check_reference_ids(bad)
    assert codes(d) == ["BAD_REFERENCE_ID", "BAD_REFERENCE_ID"] and [x["finding_id"] for x in d] == [
        "CG-0001",
        "CG-0002",
    ]


def test_RVA_007_one_check_entry_per_check_and_none_fail_when_clean():
    defects, checks = run_mechanical("s", clean_report(), TOOLS)
    assert defects == [] and len(checks) == 7 and all(c["passed"] for c in checks)
    r = copy.deepcopy(clean_report())
    r["findings"][0]["file_path"] = "nope.py"
    defects, checks = run_mechanical("s", r, TOOLS)
    assert {c["name"]: c["passed"] for c in checks}["paths_exist"] is False
