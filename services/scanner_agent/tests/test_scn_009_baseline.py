import json

import pytest

from evaluation.baselines import scanner_baseline
from evaluation.heuristic_llm import heuristic_llm
from evaluation.pipeline import no_retrieval
from evaluation.tests.conftest import fast_tools, live_or_skip  # noqa: F401  (fixture re-export)


def test_SCN_009_dry_run_baseline_runner_writes_raw_output(tmp_path, fast_tools):  # noqa: F811
    """Offline: scripted heuristic model; proves the runner and output file, not the real model's recall."""
    out = tmp_path / "scanner_baseline.json"
    doc = scanner_baseline(heuristic_llm(), no_retrieval, work_dir=tmp_path / "w", out=out)
    saved = json.loads(out.read_text(encoding="utf-8"))
    assert saved["vulnerability_recall"] == doc["vulnerability_recall"] and saved["vulnerabilities_total"] == 11
    assert saved["raw"]["candidate_findings"] and not saved["tool_errors"] and saved["found"]


@pytest.mark.azure
def test_SCN_009_live_baseline_recall_of_seeded_vulnerabilities_at_least_0_7():
    cfg, llm = live_or_skip()
    from evaluation.pipeline import live_retriever

    doc = scanner_baseline(llm, live_retriever(5, cfg), base_cfg=cfg)  # saves evaluation/results/scanner_baseline.json
    assert doc["vulnerability_recall"] >= 0.7, doc["found"]
