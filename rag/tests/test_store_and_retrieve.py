import json

import pytest

from common.config import Settings, load_config
from rag.embedder import HashEmbedder
from rag.ingest import BATCH, ingest, load_chunks
from rag.retrieve import retrieve
from rag.store import AzureSearchVectorStore, LocalVectorStore, build_filter, build_index, get_store

PASSAGE_KEYS = {"content", "source", "topic", "cwe_id", "owasp_id", "score"}


class FakeIndexClient:
    def __init__(self):
        self.created = []

    def create_or_update_index(self, index):
        self.created.append(index)


class FakeSearchClient:
    def __init__(self):
        self.docs, self.batches, self.search_kwargs = {}, [], None

    def merge_or_upload_documents(self, docs):
        self.batches.append(len(docs))
        for d in docs:
            self.docs[d["id"]] = d

    def search(self, **kwargs):
        self.search_kwargs = kwargs
        return [
            {
                "id": "x",
                "content": "c",
                "source": "S",
                "topic": "t",
                "cwe_id": "CWE-89",
                "owasp_id": None,
                "content_vector": [0.1],
                "@search.score": 1.5,
            }
        ]


def _live_cfg():
    cfg = load_config("common")
    return cfg if cfg.rag_backend == "azure" and cfg.search_endpoint else None


def test_RAG_003_index_schema_matches_context_and_is_idempotent():
    ic, sc = FakeIndexClient(), FakeSearchClient()
    store = AzureSearchVectorStore(Settings(), "security-kb", index_client=ic, search_client=sc)
    store.ensure_index(1536)
    store.ensure_index(1536)  # create_or_update twice: idempotent, same definition
    assert len(ic.created) == 2 and ic.created[0].as_dict() == ic.created[1].as_dict()
    idx = ic.created[0]
    fields = {f.name: f for f in idx.fields}
    assert set(fields) == {
        "id",
        "content",
        "content_vector",
        "source",
        "topic",
        "language",
        "cwe_id",
        "owasp_id",
        "mandatory",
    }
    assert fields["id"].key and fields["content"].searchable and fields["source"].searchable
    for name in ("source", "topic", "language", "cwe_id", "owasp_id", "mandatory"):
        assert fields[name].filterable, name
    assert fields["mandatory"].type == "Edm.Boolean"
    vec = fields["content_vector"]
    assert (
        vec.type == "Collection(Edm.Single)" and vec.vector_search_dimensions == 1536 and vec.vector_search_profile_name
    )
    assert idx.vector_search.algorithms[0].name == "cg-hnsw"
    sem = build_index("findings-semantic", 3072)
    assert {f.name for f in sem.fields} == {
        "id",
        "repository",
        "content",
        "content_vector",
        "cwe_id",
        "status",
        "updated_at",
    }


@pytest.mark.azure
@pytest.mark.skipif(
    _live_cfg() is None,
    reason="LIVE test skipped: needs RAG_BACKEND=azure + SEARCH_ENDPOINT (AI Search does not exist yet)",
)
def test_RAG_003_RAG_004_RAG_005_live_roundtrip(tmp_path):
    cfg = _live_cfg()
    store = AzureSearchVectorStore(cfg, "security-kb")
    ingest(cfg, store)
    assert retrieve("How should SQL queries be built safely in Python?", "python", 5, cfg=cfg, store=store)


def test_RAG_004_ingest_batches_embeds_and_is_idempotent(tmp_path, cfg):
    class CountingEmbedder(HashEmbedder):
        sizes: list = []

        def embed(self, texts):
            self.sizes.append(len(texts))
            return super().embed(texts)

    emb = CountingEmbedder()
    store = LocalVectorStore(tmp_path / "kb.json")
    r1 = ingest(cfg, store, emb)
    assert (
        r1["chunks"] == len(load_chunks()) == r1["upserted"] == r1["embedded"]
        and max(emb.sizes) <= BATCH
        and len(emb.sizes) > 1
    )
    ids = set(store._load()["docs"])
    ingest(cfg, store, emb)
    assert set(store._load()["docs"]) == ids and store.count() == r1["chunks"]  # re-run: no duplicates
    # same through the Azure store (fake client keyed by id): merge_or_upload in batches, no duplicates
    sc = FakeSearchClient()
    az = AzureSearchVectorStore(cfg, "security-kb", index_client=FakeIndexClient(), search_client=sc)
    ingest(cfg, az, emb)
    ingest(cfg, az, emb)
    assert len(sc.docs) == r1["chunks"] and all("heading" not in d and "kind" not in d for d in sc.docs.values())

    # embedding failure: chunks are still stored (keyword-only)
    class Broken:
        def embed(self, texts):
            raise RuntimeError("PermissionDenied")

    s2 = LocalVectorStore(tmp_path / "kb2.json")
    r2 = ingest(cfg, s2, Broken())
    assert r2["embedded"] == 0 and s2.count() == r1["chunks"]


def test_RAG_005_retrieve_hybrid_language_filter_and_fallback(local_store, cfg, embedder):
    hits = retrieve(
        "How should SQL queries be built safely in Python?", "python", 5, cfg=cfg, store=local_store, embedder=embedder
    )
    assert 1 <= len(hits) <= 5 and all(set(h) == PASSAGE_KEYS for h in hits) and "SQL" in hits[0]["source"]
    assert hits[0]["score"] >= hits[-1]["score"]
    py = retrieve("innerHTML textContent DOMPurify", "python", 10, cfg=cfg, store=local_store, embedder=embedder)
    js = retrieve("innerHTML textContent DOMPurify", "javascript", 10, cfg=cfg, store=local_store, embedder=embedder)
    assert not any("JavaScript" in h["source"] for h in py) and any("JavaScript" in h["source"] for h in js)
    assert (
        len(retrieve("sql", "python", 99, cfg=cfg, store=local_store, embedder=embedder)) <= 10
        and len(retrieve("sql", "python", 0, cfg=cfg, store=local_store, embedder=embedder)) == 1
    )

    class Broken:
        def embed(self, texts):
            raise RuntimeError("PermissionDenied")

    fb = retrieve(
        "parameterised SQL query", "python", 3, cfg=cfg, store=local_store, embedder=Broken()
    )  # keyword-only fallback
    assert fb and "SQL" in fb[0]["source"]
    # azure store: hybrid call carries text + vector query + language filter
    sc = FakeSearchClient()
    az = AzureSearchVectorStore(cfg, "security-kb", index_client=FakeIndexClient(), search_client=sc)
    out = retrieve("sql", "python", 4, cfg=cfg, store=az, embedder=embedder)
    kw = sc.search_kwargs
    assert kw["search_text"] == "sql" and kw["top"] == 4 and len(kw["vector_queries"]) == 1
    assert (
        kw["filter"] == "(language eq 'python' or language eq 'general')"
        and out[0]["score"] == 1.5
        and set(out[0]) == PASSAGE_KEYS
    )
    assert build_filter(None, {"repository": "o'r"}) == "repository eq 'o''r'"


def test_RAG_005_get_store_follows_backend(tmp_path):
    assert isinstance(get_store(Settings(work_dir=str(tmp_path), rag_backend="local")), LocalVectorStore)
    with pytest.raises(ValueError):
        get_store(Settings(rag_backend="nope"))


def test_local_store_generic_index_with_arbitrary_metadata(tmp_path):
    s = LocalVectorStore(tmp_path / "sem.json", "findings-semantic")
    s.upsert(
        [
            {
                "id": "a",
                "repository": "o/r",
                "content": "sql injection login",
                "content_vector": [1.0, 0.0],
                "status": "confirmed",
            },
            {
                "id": "b",
                "repository": "x/y",
                "content": "sql injection login",
                "content_vector": [1.0, 0.0],
                "status": "confirmed",
            },
        ]
    )
    out = s.search("sql injection", [1.0, 0.0], 3, filters={"repository": "o/r"})
    assert [d["id"] for d in out] == ["a"] and "content_vector" not in out[0]
    json.loads((tmp_path / "sem.json").read_text(encoding="utf-8"))
