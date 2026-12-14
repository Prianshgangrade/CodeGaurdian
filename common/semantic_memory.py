"""Semantic memory (context/04 section 7): confirmed findings and fixes in the `findings-semantic` index.

`store` is a rag VectorStore (LocalVectorStore or AzureSearchVectorStore), `embedder` anything with embed(list[str]).
Doc id = `<sha1(repository)[:8]>-<fingerprint>`: fingerprints do not include the repository, so the prefix keeps repos apart.
"""

from __future__ import annotations

import hashlib
from typing import Any

from common.config import Settings
from common.models import Finding
from common.timeutil import now_iso

STATUSES = {"confirmed", "fixed", "false_positive"}


def _g(f: Any, name: str):
    return f.get(name) if isinstance(f, dict) else getattr(f, name, None)


def content_of(f: Finding | dict) -> str:
    return " | ".join(str(_g(f, n) or "") for n in ("title", "explanation", "suggested_fix"))


class SemanticMemory:
    def __init__(self, store: Any, embedder: Any):
        self.store, self.embedder = store, embedder

    @staticmethod
    def doc_id(repository: str, fingerprint: str) -> str:
        return f"{hashlib.sha1(repository.encode()).hexdigest()[:8]}-{fingerprint}"

    def upsert_finding(self, repository: str, finding: Finding | dict, status: str = "confirmed") -> dict:
        if status not in STATUSES:
            raise ValueError(f"status must be one of {sorted(STATUSES)}")
        content = content_of(finding)
        cwe = _g(finding, "cwe")
        doc = {
            "id": self.doc_id(repository, str(_g(finding, "fingerprint"))),
            "repository": repository,
            "content": content,
            "content_vector": self.embedder.embed([content])[0],
            "cwe_id": cwe,
            "status": status,
            "updated_at": now_iso(),
        }
        self.store.upsert([doc])
        return {k: v for k, v in doc.items() if k != "content_vector"}

    def record_fix(self, repository: str, finding: Finding | dict) -> dict:
        return self.upsert_finding(repository, finding, "fixed")

    def similar(self, repository: str, finding: Finding | dict, k: int = 3) -> list[dict]:
        """Top-k similar earlier findings of the SAME repository (never the finding itself)."""
        text = content_of(finding)
        own = self.doc_id(repository, str(_g(finding, "fingerprint")))
        vector = self.embedder.embed([text])[0]
        hits = self.store.search(text, vector, k + 1, filters={"repository": repository})
        return [h for h in hits if h["id"] != own][:k]


def get_semantic_memory(cfg: Settings) -> SemanticMemory:
    from rag.embedder import get_embedder
    from rag.store import get_store

    embedder = get_embedder(cfg)
    if embedder is None:
        raise RuntimeError("semantic memory needs the embedding deployment (AOAI_ENDPOINT / AOAI_API_VERSION)")
    return SemanticMemory(get_store(cfg, cfg.semantic_index), embedder)
