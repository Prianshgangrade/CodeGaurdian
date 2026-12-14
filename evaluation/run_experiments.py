"""EVL-004: compare prompt versions x retrieval settings on the seeded repo (full pipeline), one experiments.csv row each.

python -m evaluation.run_experiments            # live: Azure OpenAI chat + embeddings (az login, OpenAI User role)
python -m evaluation.run_experiments --dry-run  # offline: scripted heuristic model (proves the code path only)
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

from common.config import Settings
from common.llm import LLM
from evaluation.evaluate import HERE, compute_metrics, load_truth, write_outputs
from evaluation.pipeline import SEEDED_REPO, Retriever, build_pipeline, eval_settings, full_scan, no_retrieval

PROMPT_VERSIONS = ["v1", "v2"]


def retrieval_settings(live: bool, cfg: Settings | None = None) -> dict[str, Retriever]:
    """>= 2 settings: no retrieval vs RAG top-5. Dry runs have no embeddings/index, so both are stubs."""
    if not live:
        return {"no-rag": no_retrieval, "rag-k5": no_retrieval}
    from evaluation.pipeline import live_retriever

    return {"no-rag": no_retrieval, "rag-k5": live_retriever(5, cfg)}


def run_one(cfg: Settings, llm: LLM, retrieve: Retriever, repo: Path = SEEDED_REPO) -> tuple[dict, dict]:
    """One full scan -> (metrics, final state). A failed run yields zero metrics so the row still exists."""
    p = build_pipeline(cfg, llm, retrieve, {str(repo): repo})
    state = full_scan(p, repo)
    report = state.get("report_draft") or {"findings": []}
    return compute_metrics(report, load_truth(HERE / "ground_truth.csv"), repo), state


def run_experiments(llm: LLM, retrievers: dict[str, Retriever], base_cfg: Settings | None = None, prompts: list[str] | None = None,
                    results_dir: Path | None = None, experiments: Path | None = None, work_dir: str | Path | None = None) -> list[dict]:  # fmt: skip
    results_dir, experiments = results_dir or HERE / "results", experiments or HERE / "experiments.csv"
    work = Path(work_dir or tempfile.mkdtemp(prefix="cg-exp-"))
    rows = []
    for pv in prompts or PROMPT_VERSIONS:
        for rname, retrieve in retrievers.items():
            cfg = eval_settings(work / f"{pv}-{rname}", base_cfg, prompt_version=pv)
            metrics, state = run_one(cfg, llm, retrieve)
            failure = state.get("failure")
            note = f"FAILED: {failure['reason']}: {failure.get('detail', '')}"[:200] if failure else ""
            run = f"exp-{pv}-{rname}"
            write_outputs(metrics, run, results_dir, experiments, prompt_version=pv, retrieval=rname, notes=note)
            rows.append({"run": run, "prompt_version": pv, "retrieval": rname, "failed": bool(failure), **metrics})
    return rows


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument(
        "--dry-run", action="store_true", help="offline scripted model; writes to a temp dir, not evaluation/"
    )
    a = ap.parse_args(argv)
    if a.dry_run:
        from evaluation.heuristic_llm import heuristic_llm

        tmp = Path(tempfile.mkdtemp(prefix="cg-exp-dry-"))
        rows = run_experiments(heuristic_llm(), retrieval_settings(False), results_dir=tmp / "results", experiments=tmp / "experiments.csv", work_dir=tmp / "work")  # fmt: skip
        print(f"dry run only (not real model results); outputs in {tmp}")
    else:
        from common.llm import get_llm
        from evaluation.live import live_settings, probe_chat

        cfg = live_settings()
        ok, why = probe_chat(cfg)
        if not ok:
            print(f"chat model not reachable: {why}", file=sys.stderr)
            return 2
        rows = run_experiments(get_llm(cfg), retrieval_settings(True, cfg), cfg)
    print(json.dumps(rows, indent=2))
    return 1 if any(r["failed"] for r in rows) else 0


if __name__ == "__main__":
    sys.exit(main())
