import csv

import pytest

from evaluation.evaluate import EXPERIMENT_FIELDS
from evaluation.heuristic_llm import heuristic_llm
from evaluation.pipeline import no_retrieval
from evaluation.run_experiments import PROMPT_VERSIONS, retrieval_settings, run_experiments
from evaluation.tests.conftest import live_or_skip
from services.scanner_agent.logic import build_system_prompt


def test_EVL_004_prompt_versions_differ_and_unknown_falls_back_to_v1():
    assert (
        build_system_prompt("v2") != build_system_prompt("v1") == build_system_prompt("nope") == build_system_prompt()
    )
    assert "Precision first" in build_system_prompt("v2")


def test_EVL_004_dry_run_writes_one_row_per_prompt_x_retrieval(tmp_path, fast_tools):
    """Offline: scripted heuristic model. Proves the runner; says nothing about the real model."""
    llm, exp = heuristic_llm(), tmp_path / "experiments.csv"
    rows = run_experiments(
        llm, retrieval_settings(False), results_dir=tmp_path / "results", experiments=exp, work_dir=tmp_path / "w"
    )
    assert len(PROMPT_VERSIONS) >= 2 and len(retrieval_settings(False)) >= 2
    assert len(rows) == len(PROMPT_VERSIONS) * len(retrieval_settings(False)) == 4 and not any(
        r["failed"] for r in rows
    )
    got = list(csv.DictReader(exp.open(encoding="utf-8")))
    assert list(got[0]) == EXPERIMENT_FIELDS and len(got) == 4
    assert {(r["prompt_version"], r["retrieval"]) for r in got} == {
        (p, r) for p in PROMPT_VERSIONS for r in ("no-rag", "rag-k5")
    }
    assert all(float(r["recall"]) > 0 for r in got) and (tmp_path / "results" / "exp-v2-rag-k5.json").exists()
    # the prompt version really reached the scanner prompt
    systems = {c["system"] for c in llm.calls if "reviewer" in c["system"]}
    assert any("Precision first" in s for s in systems) and any("Precision first" not in s for s in systems)
    assert no_retrieval("q") == []


@pytest.mark.azure
def test_EVL_004_live_experiments_fill_evaluation_experiments_csv():
    cfg, llm = live_or_skip()
    from evaluation.run_experiments import PROMPT_VERSIONS, run_experiments

    rows = run_experiments(llm, retrieval_settings(True, cfg), cfg)
    assert len(rows) >= 4 and not any(r["failed"] for r in rows)
    from evaluation.evaluate import HERE

    got = list(csv.DictReader((HERE / "experiments.csv").open(encoding="utf-8")))
    assert {(r["prompt_version"], r["retrieval"]) for r in got} >= {
        (p, r) for p in PROMPT_VERSIONS for r in ("no-rag", "rag-k5")
    }
