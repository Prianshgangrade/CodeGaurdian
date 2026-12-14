import json

import pytest

from evaluation.heuristic_llm import heuristic_llm
from evaluation.pipeline import no_retrieval, split_patch
from evaluation.run_pr_cases import CASES, run_all
from evaluation.tests.conftest import live_or_skip


def test_EVL_005_split_patch_per_file():
    parts = split_patch((CASES / "01" / "diff.patch").read_text(encoding="utf-8"))
    assert (
        list(parts) == ["shop/users.py"]
        and parts["shop/users.py"].startswith("--- a/shop/users.py")
        and "@@" in parts["shop/users.py"]
    )
    two = "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-x\n+y\ndiff --git a/b.py b/b.py\n--- a/b.py\n+++ b/b.py\n@@ -1 +1 @@\n-1\n+2\n"
    assert list(split_patch(two)) == ["a.py", "b.py"]


def test_EVL_005_dry_run_pipeline_in_pr_mode_with_fake_github(tmp_path, fast_tools):
    """Offline: scripted heuristic model (no static tools), so APPROVE_WITH_WARNINGS cases are not expected to match here;
    the invariants are that all ten cases run to a decision through the pr graph and the clear BLOCK / docs-only cases hold."""
    out = tmp_path / "pr_cases.json"
    doc = run_all(heuristic_llm(), no_retrieval, out=out, work_dir=tmp_path)
    assert doc["cases"] == 10 and json.loads(out.read_text(encoding="utf-8"))["cases"] == 10
    by = {r["case"]: r for r in doc["results"]}
    assert all(r["failure"] is None and r["decision"] for r in doc["results"])
    for n, r in by.items():
        if r["expected"] == "BLOCK" or r["name"].startswith("docs-only"):
            assert r["decision"] == r["expected"], (n, r["name"], r["decision"])


@pytest.mark.azure
def test_EVL_005_live_decision_accuracy_is_100_percent():
    cfg, llm = live_or_skip()
    from evaluation.pipeline import live_retriever

    doc = run_all(llm, live_retriever(5, cfg), cfg)
    assert doc["accuracy"] == 1.0, [r for r in doc["results"] if not r["ok"]]
