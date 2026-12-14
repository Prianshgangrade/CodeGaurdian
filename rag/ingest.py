"""Ingest rag/data/*.md into the vector store: chunk -> embed (batches of 16) -> upsert. Idempotent (deterministic chunk ids).

    python -m rag.ingest            # uses RAG_BACKEND / AOAI settings from .env
If embedding fails (e.g. no Azure OpenAI access) chunks are stored WITHOUT vectors, so keyword retrieval still works.
"""

from __future__ import annotations

from pathlib import Path

from common.config import Settings, load_config
from common.logging import get_logger
from rag.chunker import chunk_file
from rag.embedder import Embedder, get_embedder
from rag.store import DEFAULT_DIMENSIONS, VectorStore, get_store

DATA_DIR = Path(__file__).parent / "data"
BATCH = 16
log = get_logger("rag")


def load_chunks(data_dir: Path = DATA_DIR) -> list[dict]:
    chunks: list[dict] = []
    for p in sorted(data_dir.glob("*.md")):
        chunks += chunk_file(p)
    return chunks


def ingest(
    cfg: Settings | None = None,
    store: VectorStore | None = None,
    embedder: Embedder | None = None,
    data_dir: Path = DATA_DIR,
) -> dict:
    cfg = cfg or load_config("common")
    store = store or get_store(cfg)
    embedder = embedder if embedder is not None else get_embedder(cfg)
    chunks = load_chunks(data_dir)
    vectors: list[list[float] | None] = [None] * len(chunks)
    embedded = 0
    if embedder is not None:
        try:
            for i in range(0, len(chunks), BATCH):
                vecs = embedder.embed([c["content"] for c in chunks[i : i + BATCH]])
                vectors[i : i + len(vecs)] = vecs
                embedded += len(vecs)
        except Exception as e:  # noqa: BLE001 - keyword-only fallback
            log.warning(
                "embedding failed, storing chunks without vectors", extra={"error": f"{type(e).__name__}: {e}"[:300]}
            )
            vectors, embedded = [None] * len(chunks), 0
    dims = len(next((v for v in vectors if v), [])) or DEFAULT_DIMENSIONS
    store.ensure_index(dims)
    n = store.upsert([{**c, "content_vector": v} for c, v in zip(chunks, vectors, strict=True)])
    return {"chunks": len(chunks), "upserted": n, "embedded": embedded, "dimensions": dims}


if __name__ == "__main__":
    print(ingest())
