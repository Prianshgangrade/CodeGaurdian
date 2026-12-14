import json
from pathlib import Path

import pytest

from evaluation.evaluate import compute_metrics, load_truth, match

FIX = Path(__file__).parent / "fixtures"
REPO = Path(__file__).resolve().parents[1] / "seeded_repo"


def row(**kw):
    base = {"id": "R", "file": "a.py", "start_line": 10, "end_line": 12, "category": "bug", "cwe": "CWE-476"}
    return {**base, **kw}


def finding(**kw):
    base = {"file_path": "a.py", "start_line": 10, "end_line": 10, "category": "bug", "cwe": None}
    return {**base, **kw}


def test_EVL_002_match_rules():
    assert match(finding(), row())
    assert match(finding(start_line=15, end_line=15), row())  # end_line + 3 is still a match
    assert not match(finding(start_line=16, end_line=16), row())  # +4 is not
    assert match(finding(start_line=7, end_line=7), row())  # start_line - 3 is a match
    assert not match(finding(start_line=6, end_line=6), row())
    assert not match(finding(file_path="b.py"), row())  # same file only
    assert match(finding(category="vulnerability", cwe="CWE-476"), row())  # same cwe, other category
    assert match(finding(category="bug", cwe="CWE-1"), row())  # same category, other cwe
    assert not match(finding(category="vulnerability", cwe="CWE-1"), row())  # neither
    assert not match(finding(category="vulnerability", cwe=None), row(cwe=""))  # empty row cwe never matches by cwe
    assert match(finding(file_path="a\\b.py"), row(file="a/b.py"))  # path separators normalised


def test_EVL_002_compute_metrics_on_fixture_report():
    m = compute_metrics(json.loads((FIX / "report_sample.json").read_text()), load_truth(FIX / "truth_small.csv"))
    # reported = 3 (the validated=false finding is excluded); TP = CG-0001, CG-0002; matched rows = T1, T3
    assert m["counts"] == {"reported": 3, "true_positive": 2, "false_positive": 1, "ground_truth": 4, "matched": 2,
                           "missed_ids": ["T2", "T4"]}  # fmt: skip
    assert m["recall"] == 0.5 and m["vulnerability_recall"] == 0.5
    assert m["precision"] == pytest.approx(2 / 3, abs=1e-4) and m["f1"] == pytest.approx(0.5714, abs=1e-4)
    assert m["report_validity"] == 1.0
    empty = compute_metrics({"findings": []}, load_truth(FIX / "truth_small.csv"))
    assert (
        empty["recall"] == 0.0 and empty["precision"] == 0.0 and empty["f1"] == 0.0 and empty["report_validity"] == 1.0
    )


def test_EVL_002_report_validity_structural_and_repo_checks():
    ok = {"file_path": "shopmate/users.py", "start_line": 1, "end_line": 2, "evidence": "x", "category": "bug"}
    bad = [
        {**ok, "evidence": ""}, {**ok, "file_path": ""}, {**ok, "start_line": 0}, {**ok, "end_line": 1, "start_line": 2},
        {**ok, "file_path": "shopmate/nope.py"}, {**ok, "end_line": 9999},
    ]  # fmt: skip
    rep = {"findings": [ok, *bad]}
    assert compute_metrics(rep, [])["report_validity"] == pytest.approx(
        3 / 7, abs=1e-4
    )  # structural: ok + 2 path/limit cases pass
    assert compute_metrics(rep, [], repo_root=REPO)["report_validity"] == pytest.approx(
        1 / 7, abs=1e-4
    )  # + existence and length
