"""Embedders: AzureEmbedder (real, keyless) and HashEmbedder (deterministic test/dev double, no network)."""

from __future__ import annotations

import hashlib
import math
import re
from typing import Protocol

from common.config import Settings


class Embedder(Protocol):
    def embed(self, texts: list[str]) -> list[list[float]]: ...


class AzureEmbedder:
    def __init__(self, cfg: Settings):
        from common.azure_clients import embeddings

        self._emb = embeddings(cfg)

    def embed(self, texts: list[str]) -> list[list[float]]:
        return self._emb.embed_documents(texts)


class HashEmbedder:
    """Hashed bag-of-words into `dims` buckets, L2-normalised. A test double: similar words -> similar vectors."""

    def __init__(self, dims: int = 256):
        self.dims = dims

    def embed(self, texts: list[str]) -> list[list[float]]:
        out = []
        for t in texts:
            v = [0.0] * self.dims
            for w in re.findall(r"[a-z0-9_]+", t.lower()):
                v[int(hashlib.md5(w.encode()).hexdigest(), 16) % self.dims] += 1.0
            n = math.sqrt(sum(x * x for x in v)) or 1.0
            out.append([x / n for x in v])
        return out


def get_embedder(cfg: Settings) -> Embedder | None:
    """Real embedder when Azure OpenAI is configured, else None (keyword-only retrieval)."""
    return AzureEmbedder(cfg) if cfg.aoai_endpoint and cfg.aoai_api_version else None
