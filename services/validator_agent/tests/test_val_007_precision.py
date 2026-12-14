import json

import pytest

from common.llm import FakeLLM
from evaluation.baselines import precision_of, validator_precision
from evaluation.evaluate import HERE, load_truth
from evaluation.heuristic_llm import _FILE, LLMFinding, LLMFindingList, Verdict, heuristic_llm
from evaluation.pipeline import no_retrieval
from evaluation.tests.conftest import fast_tools, live_or_skip  # noqa: F401  (fixture re-export)


def test_VAL_007_precision_helper_counts_matches_against_ground_truth():
    rows = load_truth(HERE / "ground_truth.csv")
    hit = {"file_path": rows[0]["file"], "start_line": rows[0]["start_line"], "end_line": rows[0]["end_line"], "category": rows[0]["category"],
           "cwe": rows[0]["cwe"]}  # fmt: skip
    miss = {"file_path": "nowhere.py", "start_line": 1, "end_line": 1, "category": "bug", "cwe": None}
    assert precision_of([hit, miss], rows) == 0.5 and precision_of([], rows) == 0.0


def test_VAL_007_dry_run_validator_that_rejects_false_positives_raises_precision(tmp_path, fast_tools):  # noqa: F811
    """Offline: the scanner stand-in is noisy (also flags the parameterised SELECT / fixture strings) and the scripted validator
    rejects what is not a real flaw. Proves the measurement path, not the real model's judgement."""
    base = heuristic_llm()

    def respond(system, user, schema):
        if schema is LLMFindingList:  # noisy scanner: add a bogus finding on the first numbered line of every file
            res = base.responses(system, user, schema)
            m = _FILE.search(user)
            n, _, text = m.group(2).splitlines()[0].partition(": ")
            res.findings.append(LLMFinding(category="code_smell", severity="minor", title="noise", start_line=int(n), end_line=int(n),
                                           evidence=text.strip(), explanation="noise", cwe="", owasp="", suggested_fix="-"))  # fmt: skip
            return res
        if schema is Verdict:
            noisy = "NOISE" in user.upper() and "title: noise" in user
            return Verdict(
                is_real=not noisy,
                reachable=True,
                mitigated=False,
                severity="critical",
                confidence=0.9,
                justification="dry run",
            )
        return base.responses(system, user, schema)

    out = tmp_path / "v.json"
    doc = validator_precision(FakeLLM(respond), no_retrieval, work_dir=tmp_path / "w", out=out)
    assert json.loads(out.read_text(encoding="utf-8"))["improved"] is doc["improved"] is True
    assert doc["precision_validated"] > doc["precision_candidates"] and any(
        "NOT_REAL" in r["reason"] for r in doc["rejected"]
    )


@pytest.mark.azure
def test_VAL_007_live_validator_precision_beats_scanner_candidates():
    cfg, llm = live_or_skip()
    from evaluation.pipeline import live_retriever

    doc = validator_precision(
        llm, live_retriever(5, cfg), base_cfg=cfg
    )  # saves evaluation/results/validator_precision.json
    assert doc["precision_validated"] > doc["precision_candidates"], doc
