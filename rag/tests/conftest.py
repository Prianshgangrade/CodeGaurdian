import pytest

from common.config import Settings
from rag.embedder import HashEmbedder
from rag.ingest import ingest
from rag.store import LocalVectorStore


@pytest.fixture
def cfg(tmp_path):
    return Settings(work_dir=str(tmp_path), rag_backend="local")


@pytest.fixture
def embedder():
    return HashEmbedder()


@pytest.fixture
def local_store(tmp_path, cfg, embedder):
    store = LocalVectorStore(tmp_path / "rag" / "security-kb.json", "security-kb")
    ingest(cfg, store, embedder)
    return store
