"""EVL-005: the ten PR cases through the pr-mode pipeline with a fake github-mcp; decision accuracy must be 100%.

python -m evaluation.run_pr_cases [--dry-run]
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

from common.config import Settings
from common.llm import LLM
from evaluation.evaluate import HERE
from evaluation.pipeline import Retriever, eval_settings, no_retrieval, run_pr_case

BASE, CASES = HERE / "pr_base", HERE / "pr_cases"


def run_all(llm: LLM, retrieve: Retriever, base_cfg: Settings | None = None, cases_dir: Path = CASES, base: Path = BASE,
            out: Path | None = None, work_dir: str | Path | None = None) -> dict:  # fmt: skip
    tmp = Path(work_dir or tempfile.mkdtemp(prefix="cg-prcases-"))
    cfg = eval_settings(tmp / "work", base_cfg)
    results = []
    for case in sorted(p for p in cases_dir.iterdir() if p.is_dir()):
        r = run_pr_case(cfg, llm, retrieve, base, case, tmp)
        r.pop("github")
        results.append(r)
    doc = {"cases": len(results), "correct": sum(r["ok"] for r in results), "results": results}
    doc["accuracy"] = round(doc["correct"] / len(results), 4) if results else 0.0
    path = out or HERE / "results" / "pr_cases.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return doc


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    if a.dry_run:
        from evaluation.heuristic_llm import heuristic_llm

        tmp = Path(tempfile.mkdtemp(prefix="cg-prcases-dry-"))
        doc = run_all(heuristic_llm(), no_retrieval, out=tmp / "pr_cases.json", work_dir=tmp)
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
        doc = run_all(get_llm(cfg), live_retriever(5, cfg), cfg)
    print(
        json.dumps(
            {k: v for k, v in doc.items() if k != "results"} | {"wrong": [r for r in doc["results"] if not r["ok"]]},
            indent=2,
        )
    )
    return 0 if doc["accuracy"] == 1.0 else 1


if __name__ == "__main__":
    sys.exit(main())
