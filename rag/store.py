"""Vector stores (context/01 D14, context/03 section 5). LocalVectorStore = JSON file; AzureSearchVectorStore = AI Search.

Both expose: ensure_index(dimensions), upsert(docs) -> int, search(query_text, query_vector, k, language, filters) -> list[dict].
`language` filter keeps docs of that language PLUS `general` ones (OWASP etc. apply to every language).
"""

from __future__ import annotations

import json
import math
import re
from pathlib import Path
from typing import Any, Protocol

from common.config import Settings

DEFAULT_DIMENSIONS = 1536  # text-embedding-3-small
RRF_K = 60
_STOP = set(
    "a an the of to in on for and or is are be it this that with as by at from how do does should what which why when can i".split()
)

# index schemas: name -> [(field, kind)], kind in key|text|filter|bool|vector|date
SCHEMAS: dict[str, list[tuple[str, str]]] = {
    "security-kb": [
        ("id", "key"),
        ("content", "text"),
        ("content_vector", "vector"),
        ("source", "textfilter"),
        ("topic", "filter"),
        ("language", "filter"),
        ("cwe_id", "filter"),
        ("owasp_id", "filter"),
        ("mandatory", "bool"),
    ],
    "findings-semantic": [
        ("id", "key"),
        ("repository", "filter"),
        ("content", "text"),
        ("content_vector", "vector"),
        ("cwe_id", "filter"),
        ("status", "filter"),
        ("updated_at", "date"),
    ],
}


class VectorStore(Protocol):
    def ensure_index(self, dimensions: int = DEFAULT_DIMENSIONS) -> None: ...
    def upsert(self, docs: list[dict]) -> int: ...
    def search(
        self,
        query_text: str,
        query_vector: list[float] | None,
        k: int,
        language: str | None = None,
        filters: dict[str, Any] | None = None,
    ) -> list[dict]: ...


# ---------------------------------------------------------------------------------------------- local
def _stem(t: str) -> str:
    if len(t) > 4 and t.endswith("ies"):
        return t[:-3] + "y"
    for suf, minlen in (("ing", 6), ("ed", 5), ("es", 5)):
        if len(t) >= minlen and t.endswith(suf):
            return t[: -len(suf)]
    return t[:-1] if len(t) > 3 and t.endswith("s") and not t.endswith("ss") else t


def tokenize(text: str) -> list[str]:
    return [_stem(t) for t in re.findall(r"[a-z0-9_]+", text.lower()) if t not in _STOP]


def _cosine(a: list[float], b: list[float]) -> float:
    na, nb = math.sqrt(sum(x * x for x in a)), math.sqrt(sum(x * x for x in b))
    return sum(x * y for x, y in zip(a, b, strict=False)) / (na * nb) if na and nb else 0.0


def _doc_text(d: dict) -> str:
    return " ".join(str(d.get(k) or "") for k in ("source", "source", "topic", "cwe_id", "owasp_id", "content"))


def _keep(d: dict, language: str | None, filters: dict[str, Any] | None) -> bool:
    if language and d.get("language") not in (language, "general", None):
        return False
    return all(d.get(k) == v for k, v in (filters or {}).items())


class LocalVectorStore:
    def __init__(self, path: str | Path, index_name: str = "security-kb"):
        self.path, self.index_name = Path(path), index_name
        self._cache: tuple[float, dict] | None = None

    def _load(self) -> dict:
        if not self.path.is_file():
            return {"index": self.index_name, "dimensions": None, "docs": {}}
        mtime = self.path.stat().st_mtime
        if self._cache is None or self._cache[0] != mtime:
            self._cache = (mtime, json.loads(self.path.read_text(encoding="utf-8")))
        return self._cache[1]

    def _save(self, data: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data), encoding="utf-8")
        tmp.replace(self.path)
        self._cache = None

    def ensure_index(self, dimensions: int = DEFAULT_DIMENSIONS) -> None:
        data = self._load()
        if not self.path.is_file():
            self._save({**data, "dimensions": dimensions})

    def upsert(self, docs: list[dict]) -> int:
        data = self._load()
        for d in docs:
            data["docs"][str(d["id"])] = d
        self._save(data)
        return len(docs)

    def count(self) -> int:
        return len(self._load()["docs"])

    def search(
        self,
        query_text: str,
        query_vector: list[float] | None,
        k: int,
        language: str | None = None,
        filters: dict[str, Any] | None = None,
    ) -> list[dict]:
        docs = [d for d in self._load()["docs"].values() if _keep(d, language, filters)]
        if not docs:
            return []
        kw = self._bm25(query_text, docs)
        kw_ranked = [d for d, s in sorted(kw, key=lambda x: -x[1]) if s > 0]
        vec_ranked: list[dict] = []
        if query_vector:
            sims = [(d, _cosine(query_vector, d["content_vector"])) for d in docs if d.get("content_vector")]
            vec_ranked = [d for d, s in sorted(sims, key=lambda x: -x[1]) if s > 0]
        if not vec_ranked:  # keyword-only (no embeddings): plain BM25 score
            scores = {id(d): s for d, s in kw}
            return [self._out(d, scores[id(d)]) for d in kw_ranked[:k]]
        fused: dict[str, float] = {}
        by_id = {str(d["id"]): d for d in docs}
        for ranked in (kw_ranked, vec_ranked):
            for rank, d in enumerate(ranked):
                fused[str(d["id"])] = fused.get(str(d["id"]), 0.0) + 1.0 / (RRF_K + rank + 1)
        top = sorted(fused.items(), key=lambda x: -x[1])[:k]
        return [self._out(by_id[i], s) for i, s in top]

    @staticmethod
    def _out(d: dict, score: float) -> dict:
        return {**{k: v for k, v in d.items() if k != "content_vector"}, "score": float(score)}

    @staticmethod
    def _bm25(query: str, docs: list[dict], k1: float = 1.5, b: float = 0.75) -> list[tuple[dict, float]]:
        q = set(tokenize(query))
        toks = [tokenize(_doc_text(d)) for d in docs]
        avg = (sum(len(t) for t in toks) / len(toks)) or 1.0
        df = {w: sum(1 for t in toks if w in t) for w in q}
        n, out = len(docs), []
        for d, t in zip(docs, toks, strict=True):
            score = 0.0
            for w in q:
                tf = t.count(w)
                if tf:
                    idf = math.log(1 + (n - df[w] + 0.5) / (df[w] + 0.5))
                    score += idf * tf * (k1 + 1) / (tf + k1 * (1 - b + b * len(t) / avg))
            out.append((d, score))
        return out


# ---------------------------------------------------------------------------------------------- azure
def _quote(v: Any) -> str:
    return "'" + str(v).replace("'", "''") + "'"


def build_filter(language: str | None, filters: dict[str, Any] | None) -> str | None:
    parts = []
    if language:
        parts.append(f"(language eq {_quote(language)} or language eq 'general')")
    parts += [f"{k} eq {_quote(v)}" for k, v in (filters or {}).items()]
    return " and ".join(parts) or None


def build_index(name: str, dimensions: int):
    from azure.search.documents.indexes.models import (
        HnswAlgorithmConfiguration,
        SearchableField,
        SearchField,
        SearchFieldDataType,
        SearchIndex,
        SimpleField,
        VectorSearch,
        VectorSearchProfile,
    )

    fields = []
    for fname, kind in SCHEMAS[name]:
        if kind == "key":
            fields.append(SimpleField(name=fname, type=SearchFieldDataType.String, key=True, filterable=True))
        elif kind == "text":
            fields.append(SearchableField(name=fname, type=SearchFieldDataType.String))
        elif kind == "textfilter":
            fields.append(SearchableField(name=fname, type=SearchFieldDataType.String, filterable=True))
        elif kind == "filter":
            fields.append(SimpleField(name=fname, type=SearchFieldDataType.String, filterable=True))
        elif kind == "bool":
            fields.append(SimpleField(name=fname, type=SearchFieldDataType.Boolean, filterable=True))
        elif kind == "date":
            fields.append(
                SimpleField(name=fname, type=SearchFieldDataType.DateTimeOffset, filterable=True, sortable=True)
            )
        elif kind == "vector":
            fields.append(
                SearchField(
                    name=fname,
                    type=SearchFieldDataType.Collection(SearchFieldDataType.Single),
                    searchable=True,
                    vector_search_dimensions=dimensions,
                    vector_search_profile_name="cg-vector-profile",
                )
            )
    vs = VectorSearch(
        algorithms=[HnswAlgorithmConfiguration(name="cg-hnsw")],
        profiles=[VectorSearchProfile(name="cg-vector-profile", algorithm_configuration_name="cg-hnsw")],
    )
    return SearchIndex(name=name, fields=fields, vector_search=vs)


class AzureSearchVectorStore:
    """Azure AI Search backend. Clients are injectable (tests); by default built keyless from common.azure_clients."""

    def __init__(
        self, cfg: Settings, index_name: str | None = None, index_client: Any = None, search_client: Any = None
    ):
        self.index_name = index_name or cfg.search_index
        if self.index_name not in SCHEMAS:
            raise ValueError(f"no schema for index {self.index_name!r}")
        if index_client is None or search_client is None:
            from common import azure_clients as ac

            index_client = index_client or ac.search_index_client(cfg)
            search_client = search_client or ac.search_client(cfg, self.index_name)
        self.index_client, self.search_client = index_client, search_client

    def ensure_index(self, dimensions: int = DEFAULT_DIMENSIONS) -> None:
        self.index_client.create_or_update_index(build_index(self.index_name, dimensions))  # idempotent

    def upsert(self, docs: list[dict]) -> int:
        allowed = {f for f, _ in SCHEMAS[self.index_name]}
        rows = [{k: v for k, v in d.items() if k in allowed} for d in docs]
        for i in range(0, len(rows), 500):
            self.search_client.merge_or_upload_documents(rows[i : i + 500])
        return len(rows)

    def search(
        self,
        query_text: str,
        query_vector: list[float] | None,
        k: int,
        language: str | None = None,
        filters: dict[str, Any] | None = None,
    ) -> list[dict]:
        kwargs: dict[str, Any] = {"search_text": query_text, "top": k, "filter": build_filter(language, filters)}
        if query_vector:
            from azure.search.documents.models import VectorizedQuery

            kwargs["vector_queries"] = [
                VectorizedQuery(vector=query_vector, k_nearest_neighbors=k, fields="content_vector")
            ]
        out = []
        for r in self.search_client.search(**kwargs):
            d = {
                k2: v
                for k2, v in dict(r).items()
                if k2 not in ("content_vector", "@search.score", "@search.reranker_score")
            }
            d["score"] = float(r.get("@search.score", 0.0))
            out.append(d)
        return out


def get_store(cfg: Settings, index_name: str | None = None) -> VectorStore:
    name = index_name or cfg.search_index
    if cfg.rag_backend == "local":
        return LocalVectorStore(Path(cfg.work_dir) / "rag" / f"{name}.json", name)
    if cfg.rag_backend == "azure":
        return AzureSearchVectorStore(cfg, name)
    raise ValueError(f"RAG_BACKEND must be local or azure, got {cfg.rag_backend!r}")
