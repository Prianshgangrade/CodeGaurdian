"""Retrieval quality check (RAG-007): each question must return its expected source in the top-k.

    python -m rag.eval_retrieval [--k 5] [--ingest]    # REAL Azure embeddings (needs Azure OpenAI access; unverified until the role exists)
The unit test runs the same `run_eval` with the HashEmbedder test double on the local backend.
"""

from __future__ import annotations

import argparse
import json
from collections.abc import Callable
from pathlib import Path

QUESTIONS = Path(__file__).parent / "tests" / "retrieval_questions.json"
RESULTS = Path(__file__).resolve().parents[1] / "evaluation" / "results" / "rag_retrieval.json"
MIN_HITS = 9


def run_eval(retrieve_fn: Callable[..., list[dict]], questions: list[dict], k: int = 5, label: str = "") -> dict:
    rows = []
    for q in questions:
        passages = retrieve_fn(q["question"], "python", k)
        hit = any(q["expected_source"].lower() in p["source"].lower() for p in passages)
        rows.append(
            {
                "question": q["question"],
                "expected_source": q["expected_source"],
                "hit": hit,
                "top_sources": [p["source"] for p in passages],
            }
        )
    hits = sum(r["hit"] for r in rows)
    return {"embedder": label, "k": k, "hits": hits, "total": len(rows), "passed": hits >= MIN_HITS, "results": rows}


def write_results(result: dict, path: Path = RESULTS) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, indent=2), encoding="utf-8")


def main() -> int:
    from common.config import load_config
    from rag.embedder import get_embedder
    from rag.ingest import ingest
    from rag.retrieve import retrieve
    from rag.store import get_store

    ap = argparse.ArgumentParser()
    ap.add_argument("--k", type=int, default=5)
    ap.add_argument("--ingest", action="store_true", help="(re)ingest rag/data first")
    args = ap.parse_args()
    cfg = load_config("common")
    embedder = get_embedder(cfg)
    if embedder is None:
        print("AOAI_ENDPOINT / AOAI_API_VERSION not configured: cannot run the real-embedding evaluation")
        return 2
    store = get_store(cfg)
    if args.ingest:
        print(ingest(cfg, store, embedder))
    questions = json.loads(QUESTIONS.read_text(encoding="utf-8"))
    result = run_eval(
        lambda q, lang, k: retrieve(q, lang, k, cfg=cfg, store=store, embedder=embedder), questions, args.k, "azure"
    )
    write_results(result)
    print(f"{result['hits']}/{result['total']} hit; passed={result['passed']}")
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
