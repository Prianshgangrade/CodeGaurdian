"""EVL-006: final run on the seeded repo; passes only if the context/04 section 11 targets are met.

    python -m evaluation.run_final [--prompt-version v2] [--retrieval rag-k5] [--dry-run]
Targets: recall >= 0.80, vulnerability recall >= 0.90, precision >= 0.80, report validity 1.0.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

from common.config import Settings
from common.llm import LLM
from evaluation.evaluate import HERE, write_outputs
from evaluation.pipeline import Retriever, eval_settings, no_retrieval
from evaluation.run_experiments import run_one

TARGETS = {"recall": 0.80, "vulnerability_recall": 0.90, "precision": 0.80, "report_validity": 1.0}


def check_targets(metrics: dict) -> list[str]:
    return [f"{k} {metrics[k]} < {v}" for k, v in TARGETS.items() if metrics[k] < v]


def run_final(llm: LLM, retrieve: Retriever, base_cfg: Settings | None = None, prompt_version: str = "v2", retrieval: str = "rag-k5",
              results_dir: Path | None = None, experiments: Path | None = None, work_dir: str | Path | None = None) -> dict:  # fmt: skip
    results_dir, experiments = results_dir or HERE / "results", experiments or HERE / "experiments.csv"
    work = Path(work_dir or tempfile.mkdtemp(prefix="cg-final-"))
    cfg = eval_settings(work, base_cfg, prompt_version=prompt_version)
    metrics, state = run_one(cfg, llm, retrieve)
    failure = state.get("failure")
    misses = check_targets(metrics) + ([f"run failed: {failure['reason']}"] if failure else [])
    results_dir.mkdir(parents=True, exist_ok=True)
    (results_dir / "final_report.json").write_text(
        json.dumps(state.get("report_draft") or {}, indent=2) + "\n", encoding="utf-8"
    )
    write_outputs(metrics, "final", results_dir, experiments, prompt_version, retrieval, "final run", str(results_dir / "final_report.json"))  # fmt: skip
    return {"metrics": metrics, "targets": TARGETS, "misses": misses, "passed": not misses}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--prompt-version", default="v2")
    ap.add_argument("--retrieval", default="rag-k5", choices=["no-rag", "rag-k5"])
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    if a.dry_run:
        from evaluation.heuristic_llm import heuristic_llm

        tmp = Path(tempfile.mkdtemp(prefix="cg-final-dry-"))
        doc = run_final(heuristic_llm(), no_retrieval, None, a.prompt_version, a.retrieval, tmp / "results", tmp / "experiments.csv", tmp / "work")  # fmt: skip
        print(f"dry run only (not real model results); outputs in {tmp}")
    else:
        from common.llm import get_llm
        from evaluation.live import live_settings, probe_chat
        from evaluation.pipeline import live_retriever

        cfg = live_settings()
        ok, why = probe_chat(cfg)
        if not ok:
            print(f"chat model not reachable: {why}", file=sys.stderr)
            return 2
        retrieve = no_retrieval if a.retrieval == "no-rag" else live_retriever(5, cfg)
        doc = run_final(get_llm(cfg), retrieve, cfg, a.prompt_version, a.retrieval)
    print(json.dumps(doc, indent=2))
    return 0 if doc["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
