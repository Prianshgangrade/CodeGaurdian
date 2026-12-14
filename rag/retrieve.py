"""retrieve(query, language, k) -> passages (context/02 section 4): hybrid search with source metadata."""

from __future__ import annotations

from common.config import Settings, load_config
from common.logging import get_logger
from rag.embedder import Embedder, get_embedder
from rag.store import VectorStore, get_store

log = get_logger("rag")


def retrieve(
    query: str,
    language: str | None = "python",
    k: int = 5,
    *,
    cfg: Settings | None = None,
    store: VectorStore | None = None,
    embedder: Embedder | None = None,
) -> list[dict]:
    """Passages {content, source, topic, cwe_id, owasp_id, score}, best first. k is clamped to 1..10.

    If the query cannot be embedded (no Azure OpenAI access, outage) it falls back to keyword-only ranking.
    """
    cfg = cfg or load_config("common")
    k = max(1, min(10, k))
    store = store or get_store(cfg)
    embedder = embedder if embedder is not None else get_embedder(cfg)
    vector = None
    if embedder is not None:
        try:
            vector = embedder.embed([query])[0]
        except Exception as e:  # noqa: BLE001
            log.warning(
                "query embedding failed, keyword-only retrieval", extra={"error": f"{type(e).__name__}: {e}"[:300]}
            )
    hits = store.search(query, vector, k, language=language)
    return [
        {
            "content": h.get("content", ""),
            "source": h.get("source", ""),
            "topic": h.get("topic", ""),
            "cwe_id": h.get("cwe_id"),
            "owasp_id": h.get("owasp_id"),
            "score": h.get("score", 0.0),
        }
        for h in hits
    ]
