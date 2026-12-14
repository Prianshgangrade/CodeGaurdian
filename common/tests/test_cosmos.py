"""MEM-001 (Cosmos store + idempotent init), MEM-006 (semantic memory), MEM-007 (Cosmos checkpoint saver).

Plain tests run on fakes / the local store. `@pytest.mark.azure` variants run only when COSMOS_ENDPOINT is set
(real Cosmos, unique `probe/<uuid>` repositories, everything created is deleted again).
"""

import os
import uuid

import pytest
from langgraph.graph import END, START, StateGraph
from typing_extensions import TypedDict

from common.config import Settings
from common.cosmos_checkpointer import CosmosCheckpointSaver
from common.cosmos_store import CONTAINERS, CosmosDocStore, CosmosInitError, ensure_containers
from common.models import Finding
from common.semantic_memory import SemanticMemory
from common.stores import LocalDocStore, get_store

live = pytest.mark.skipif(not os.environ.get("COSMOS_ENDPOINT"), reason="COSMOS_ENDPOINT not set (live Azure)")


def live_cfg() -> Settings:
    return Settings(
        cosmos_endpoint=os.environ["COSMOS_ENDPOINT"], cosmos_db=os.environ.get("COSMOS_DB", "codeguardian")
    )


# ---------------------------------------------------------------------------------- a tiny in-memory Cosmos
class NotFound(Exception):
    status_code = 404


class Forbidden(Exception):
    status_code = 403


class FakeContainer:
    def __init__(self, pk="/repository"):
        self.items, self.pk, self.queries = {}, pk, []

    def read(self):
        return {"partitionKey": {"paths": [self.pk]}}

    def upsert_item(self, doc):
        self.items[(doc["repository"], doc["id"])] = {**doc, "_rid": "x", "_etag": "e", "_ts": 1}
        return self.items[(doc["repository"], doc["id"])]

    def read_item(self, item, partition_key):
        if (partition_key, item) not in self.items:
            raise NotFound()
        return self.items[(partition_key, item)]

    def delete_item(self, item, partition_key):
        if (partition_key, item) not in self.items:
            raise NotFound()
        del self.items[(partition_key, item)]

    def query_items(self, query, parameters, partition_key=None, enable_cross_partition_query=False):
        self.queries.append((query, partition_key, enable_cross_partition_query))
        assert partition_key is not None or enable_cross_partition_query
        want = {p["name"]: p["value"] for p in parameters}
        fields = (
            [seg.split(" = ")[0].strip().removeprefix("c.") for seg in query.split(" WHERE ")[1].split(" AND ")]
            if parameters
            else []
        )
        eq = dict(zip(fields, [want[f"@p{i}"] for i in range(len(fields))], strict=True))
        return [
            d
            for (r, _), d in self.items.items()
            if (partition_key is None or r == partition_key) and all(d.get(k) == v for k, v in eq.items())
        ]


class FakeDb:
    def __init__(self, containers=None, deny_create=False, exists=True):
        self.containers, self.deny, self.exists, self.created = containers or {}, deny_create, exists, []

    def read(self):
        if not self.exists:
            raise NotFound()

    def get_container_client(self, name):
        if name not in self.containers:
            return type("Missing", (), {"read": lambda s: (_ for _ in ()).throw(NotFound())})()
        return self.containers[name]

    def create_container_if_not_exists(self, id, partition_key):  # noqa: A002
        if self.deny:
            raise Forbidden()
        self.created.append((id, partition_key.path))
        self.containers[id] = FakeContainer(partition_key.path)


class FakeClient:
    def __init__(self, db):
        self.db = db

    def get_database_client(self, name):
        return self.db

    def create_database_if_not_exists(self, name):
        if self.db.deny:
            raise Forbidden()
        self.db.exists = True
        return self.db


def fake_store(db=None):
    db = db or FakeDb({n: FakeContainer() for n in CONTAINERS})
    return CosmosDocStore(Settings(cosmos_db="codeguardian"), FakeClient(db)), db


# ---------------------------------------------------------------------------------- MEM-001
def test_MEM_001_init_is_idempotent_and_only_creates_what_is_missing():
    db = FakeDb({"findings": FakeContainer(), "feedback": FakeContainer()})
    first = ensure_containers(FakeClient(db), "codeguardian")
    assert first == {"database": "exists", "findings": "exists", "feedback": "exists", "runs": "created"}
    assert db.created == [("runs", "/repository")]
    assert set(ensure_containers(FakeClient(db), "codeguardian").values()) == {"exists"}
    assert db.created == [("runs", "/repository")]  # second run changes nothing


def test_MEM_001_init_creates_missing_database_and_reports_denied_create_clearly():
    db = FakeDb(exists=False)
    assert ensure_containers(FakeClient(db), "codeguardian")["database"] == "created"
    assert sorted(c for c, _ in db.created) == sorted(CONTAINERS)
    with pytest.raises(CosmosInitError, match="control-plane"):
        ensure_containers(FakeClient(FakeDb(deny_create=True)), "codeguardian")
    with pytest.raises(CosmosInitError, match="partition key"):
        ensure_containers(
            FakeClient(
                FakeDb({"findings": FakeContainer("/id"), "feedback": FakeContainer(), "runs": FakeContainer()})
            ),
            "d",
        )


def test_MEM_001_cosmos_doc_store_implements_the_docstore_contract():
    s, db = fake_store()
    d = s.upsert("findings", "o/r", {"id": 7, "x": 1})
    assert d == {"id": "7", "x": 1, "repository": "o/r"} and "_rid" not in s.get("findings", "o/r", "7")
    assert s.get("findings", "o/r", "nope") is None and s.get("findings", "other/r", "7") is None
    s.upsert("runs", "o/r", {"id": "a", "type": "run"})
    s.upsert("runs", "p/q", {"id": "b", "type": "run"})
    assert [x["id"] for x in s.query("runs", "o/r", type="run")] == ["a"]
    assert sorted(x["id"] for x in s.query("runs", None, type="run")) == ["a", "b"]  # cross-partition
    assert db.containers["runs"].queries[-1][2] is True
    s.delete("runs", "o/r", "a")
    s.delete("runs", "o/r", "a")  # idempotent
    assert s.get("runs", "o/r", "a") is None
    with pytest.raises(ValueError):
        s.upsert("nope", "o/r", {"id": "1"})
    with pytest.raises(ValueError):
        s.query("runs", "o/r", **{"id; DROP": 1})
    with pytest.raises(ValueError):
        s.upsert("runs", "o/r", {"no_id": 1})


def test_MEM_001_get_store_selects_cosmos_backend(monkeypatch):
    import common.azure_clients as ac

    monkeypatch.setattr(ac, "cosmos_client", lambda cfg: FakeClient(FakeDb({n: FakeContainer() for n in CONTAINERS})))
    assert isinstance(
        get_store(Settings(store_backend="cosmos", cosmos_endpoint="https://x", cosmos_db="codeguardian")),
        CosmosDocStore,
    )


@pytest.mark.azure
@live
def test_MEM_001_live_containers_exist_with_repository_partition_key_and_store_roundtrips():
    from common.azure_clients import cosmos_client

    cfg = live_cfg()
    client = cosmos_client(cfg)
    assert set(ensure_containers(client, cfg.cosmos_db).values()) <= {
        "exists"
    }  # all four already there; nothing created
    for n in CONTAINERS:
        assert client.get_database_client(cfg.cosmos_db).get_container_client(n).read()["partitionKey"]["paths"] == [
            "/repository"
        ]
    store, repo = CosmosDocStore(cfg), f"probe/{uuid.uuid4()}"
    try:
        store.upsert("findings", repo, {"id": "fp1", "state": "open"})
        assert store.get("findings", repo, "fp1")["state"] == "open" and "_etag" not in store.get(
            "findings", repo, "fp1"
        )
        assert [d["id"] for d in store.query("findings", repo, state="open")] == ["fp1"]
        assert any(d["repository"] == repo for d in store.query("findings", None, state="open"))
    finally:
        store.delete("findings", repo, "fp1")
    assert store.get("findings", repo, "fp1") is None


# ---------------------------------------------------------------------------------- MEM-006
def F(title, expl, fp, cwe="CWE-89"):
    return Finding(
        id=f"tmp-{fp}",
        category="vulnerability",
        severity="critical",
        title=title,
        file_path="a.py",
        start_line=1,
        end_line=1,
        evidence=f"x = {fp}",
        explanation=expl,
        suggested_fix="use parameterised queries",
        cwe=cwe,
        fingerprint=fp,
    )


@pytest.fixture
def sem(tmp_path):
    from rag.embedder import HashEmbedder
    from rag.store import LocalVectorStore

    return SemanticMemory(LocalVectorStore(tmp_path / "findings-semantic.json", "findings-semantic"), HashEmbedder())


def test_MEM_006_similar_lookup_returns_top3_same_repo_only_best_first(sem):
    sqls = [
        F(f"SQL injection variant {i}", "string formatted SQL query built from user input", f"sql{i}") for i in range(5)
    ]
    for f in sqls:
        sem.upsert_finding("o/r", f)
    sem.upsert_finding("o/r", F("Weak hash", "md5 used for passwords", "md5", "CWE-327"))
    sem.upsert_finding(
        "other/repo", F("SQL injection elsewhere", "string formatted SQL query built from user input", "sqlx")
    )
    hits = sem.similar("o/r", F("SQL injection in login", "SQL query built by string formatting of user input", "new1"))
    assert len(hits) == 3 and all(h["repository"] == "o/r" for h in hits)
    assert all("SQL" in h["content"] for h in hits) and hits[0]["score"] >= hits[-1]["score"]
    assert all(h["status"] == "confirmed" and h["cwe_id"] == "CWE-89" and "content_vector" not in h for h in hits)
    again = sem.similar("o/r", sqls[0])  # a finding never returns itself
    assert sem.doc_id("o/r", "sql0") not in [h["id"] for h in again]
    assert sem.similar("empty/repo", sqls[0]) == []


def test_MEM_006_same_fingerprint_in_two_repos_does_not_collide_and_fix_updates_status(sem):
    a = F("SQL injection", "query built from input", "samefp")
    sem.upsert_finding("o/r", a)
    sem.upsert_finding("p/q", a)
    assert sem.doc_id("o/r", "samefp") != sem.doc_id("p/q", "samefp") and sem.store.count() == 2
    sem.record_fix("o/r", a)
    assert sem.store.count() == 2
    hit = sem.similar("o/r", F("SQL injection!", "query built from input", "other"), k=3)[0]
    assert hit["status"] == "fixed" and hit["id"] == sem.doc_id("o/r", "samefp")
    with pytest.raises(ValueError):
        sem.upsert_finding("o/r", a, "maybe")


@pytest.mark.azure
def test_MEM_006_live_azure_embeddings_similar_lookup_top3_same_repo(tmp_path):
    """Same lookup with real text-embedding-3-small vectors (live Azure OpenAI) into a local vector store."""
    from common.config import load_config
    from rag.embedder import AzureEmbedder
    from rag.store import LocalVectorStore

    try:
        cfg = load_config("common")
        emb = AzureEmbedder(cfg)
        emb.embed(["ping"])
    except Exception as e:  # noqa: BLE001
        pytest.skip(f"embeddings not reachable: {e}")
    live = SemanticMemory(LocalVectorStore(tmp_path / "findings-semantic.json", "findings-semantic"), emb)
    for i in range(4):
        live.upsert_finding(
            "o/r", F(f"SQL injection variant {i}", "string formatted SQL query built from user input", f"sql{i}")
        )
    live.upsert_finding("o/r", F("Weak hash", "md5 used to hash passwords", "md5", "CWE-327"))
    live.upsert_finding(
        "other/repo", F("SQL injection elsewhere", "string formatted SQL query from user input", "sqlx")
    )
    hits = live.similar(
        "o/r", F("SQL injection in login", "SQL query built by string formatting of user input", "new1")
    )
    assert len(hits) == 3 and all(h["repository"] == "o/r" for h in hits)
    assert all(h["cwe_id"] == "CWE-89" for h in hits), [
        h["title"] for h in hits
    ]  # the md5 finding ranks below the SQLi ones
    assert hits[0]["score"] >= hits[-1]["score"]


# ---------------------------------------------------------------------------------- MEM-007
class S(TypedDict, total=False):
    scan_id: str
    steps: list[str]
    override: str


def toy_graph(saver):
    g = StateGraph(S)
    g.add_node("scan", lambda s: {"steps": [*s.get("steps", []), "scan"]})
    g.add_node("human_review", lambda s: {"steps": [*s["steps"], f"reviewed:{s.get('override')}"]})
    g.add_edge(START, "scan")
    g.add_edge("scan", "human_review")
    g.add_edge("human_review", END)
    return g.compile(checkpointer=saver, interrupt_before=["human_review"])


def _interrupt_and_resume_in_fresh_saver(store, repo):
    scan_id = str(uuid.uuid4())
    store.upsert("runs", repo, {"id": scan_id, "type": "run", "status": "running"})
    first = CosmosCheckpointSaver(store)
    first.bind(scan_id, repo)
    cfg = {"configurable": {"thread_id": scan_id}}
    toy_graph(first).invoke({"scan_id": scan_id}, cfg)
    assert toy_graph(first).get_state(cfg).next == ("human_review",)

    fresh = CosmosCheckpointSaver(store)  # "new process": no in-memory state at all
    g2 = toy_graph(fresh)
    state = g2.get_state(cfg)
    assert state.next == ("human_review",) and state.values["steps"] == ["scan"] and state.values["scan_id"] == scan_id
    g2.update_state(cfg, {"override": "alice"})
    out = g2.invoke(None, cfg)
    assert out["steps"] == ["scan", "reviewed:alice"] and not g2.get_state(cfg).next
    return scan_id, fresh


def test_MEM_007_interrupted_graph_resumes_from_a_fresh_saver_and_docs_follow_the_contract(tmp_path):
    store, repo = LocalDocStore(tmp_path / "t.db"), "o/r"
    scan_id, saver = _interrupt_and_resume_in_fresh_saver(store, repo)
    ckpts = [d for d in store.query("runs", repo, type="checkpoint")]
    assert ckpts and all(
        d["scan_id"] == scan_id and d["repository"] == repo and d["id"] == f"ckpt:{scan_id}:{d['checkpoint_id']}"
        for d in ckpts
    )
    cfg = {"configurable": {"thread_id": scan_id}}
    listed = list(saver.list(cfg))
    assert len(listed) == len(ckpts) and listed[0].checkpoint["id"] > listed[-1].checkpoint["id"]  # newest first
    assert len(list(saver.list(cfg, limit=1))) == 1
    assert len(list(saver.list(cfg, before=listed[0].config))) == len(ckpts) - 1
    assert (
        saver.get_tuple(
            {"configurable": {"thread_id": scan_id, "checkpoint_id": listed[-1].checkpoint["id"]}}
        ).checkpoint["id"]
        == listed[-1].checkpoint["id"]
    )
    assert saver.get_tuple({"configurable": {"thread_id": "nope"}}) is None
    saver.delete_thread(scan_id)
    assert store.query("runs", repo, type="checkpoint") == [] and store.get(
        "runs", repo, scan_id
    )  # the run record stays


def test_MEM_007_pending_writes_are_stored_once_and_repository_is_looked_up_from_the_run_record(tmp_path):
    store = LocalDocStore(tmp_path / "t.db")
    store.upsert("runs", "o/r", {"id": "scan-1", "type": "run"})
    s = CosmosCheckpointSaver(store)  # never bound: finds the partition from the run record
    cfg = {"configurable": {"thread_id": "scan-1", "checkpoint_ns": ""}}
    ck = {
        "v": 1,
        "id": "0001",
        "ts": "t",
        "channel_values": {"a": 1},
        "channel_versions": {"a": 1},
        "versions_seen": {},
        "updated_channels": None,
    }
    out = s.put(cfg, ck, {"source": "input", "step": -1, "parents": {}}, {"a": 1})
    s.put_writes(out, [("a", {"x": 1})], "task-1")
    s.put_writes(out, [("a", {"x": 2})], "task-1")  # same task + index: first write wins
    t = s.get_tuple(out)
    assert t.pending_writes == [("task-1", "a", {"x": 1})] and t.metadata["step"] == -1
    assert [d["repository"] for d in store.query("runs", None, type="checkpoint")] == ["o/r"]


@pytest.mark.azure
@live
def test_MEM_007_live_checkpoints_in_cosmos_runs_survive_a_fresh_saver():
    store, repo = CosmosDocStore(live_cfg()), f"probe/{uuid.uuid4()}"
    scan_id = None
    try:
        scan_id, saver = _interrupt_and_resume_in_fresh_saver(store, repo)
        docs = store.query("runs", repo, type="checkpoint")
        assert docs and all(d["id"].startswith(f"ckpt:{scan_id}:") for d in docs)
    finally:
        for d in store.query("runs", repo):
            store.delete("runs", repo, d["id"])
    assert store.query("runs", repo) == []
