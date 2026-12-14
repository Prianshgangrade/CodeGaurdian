import json

import pytest

from evaluation.heuristic_llm import heuristic_llm
from evaluation.pipeline import no_retrieval
from evaluation.run_final import TARGETS, check_targets, run_final
from evaluation.tests.conftest import live_or_skip


def test_EVL_006_target_check_lists_every_miss():
    ok = {"recall": 0.8, "vulnerability_recall": 0.9, "precision": 0.8, "report_validity": 1.0}
    assert check_targets(ok) == [] and TARGETS == ok
    assert (
        len(check_targets({"recall": 0.5, "vulnerability_recall": 0.5, "precision": 0.5, "report_validity": 0.9})) == 4
    )


def test_EVL_006_dry_run_writes_report_metrics_and_row(tmp_path, fast_tools):
    """Offline: scripted heuristic model; only the plumbing is checked, not whether real targets are met."""
    res = run_final(
        heuristic_llm(),
        no_retrieval,
        results_dir=tmp_path / "r",
        experiments=tmp_path / "e.csv",
        work_dir=tmp_path / "w",
    )
    assert set(res) == {"metrics", "targets", "misses", "passed"} and res["metrics"]["report_validity"] == 1.0
    assert json.loads((tmp_path / "r" / "final_report.json").read_text(encoding="utf-8"))["schema"] == "report.v1"
    assert (tmp_path / "r" / "final.json").exists() and (tmp_path / "e.csv").read_text(encoding="utf-8").count(
        "final"
    ) >= 1


@pytest.mark.azure
def test_EVL_006_live_final_run_meets_targets():
    cfg, llm = live_or_skip()
    from evaluation.pipeline import live_retriever

    res = run_final(llm, live_retriever(5, cfg), cfg)
    assert res["passed"], res["misses"]
