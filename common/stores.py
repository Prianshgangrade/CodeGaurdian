"""Document store behind the memory features (context/03 section 4). LocalDocStore = SQLite; Cosmos backend added in MEM stage."""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any, Protocol

from common.config import Settings

CONTAINERS = ("findings", "feedback", "runs")


class DocStore(Protocol):
    def upsert(self, container: str, repository: str, doc: dict) -> dict: ...
    def get(self, container: str, repository: str, doc_id: str) -> dict | None: ...
    def query(self, container: str, repository: str | None = None, **equals: Any) -> list[dict]: ...
    def delete(self, container: str, repository: str, doc_id: str) -> None: ...


class LocalDocStore:
    def __init__(self, path: str | Path):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        with self._conn() as c:
            c.execute(
                "CREATE TABLE IF NOT EXISTS docs (container TEXT, repository TEXT, id TEXT, body TEXT, PRIMARY KEY (container, repository, id))"
            )

    def _conn(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path, timeout=30)

    @staticmethod
    def _check(container: str) -> None:
        if container not in CONTAINERS:
            raise ValueError(f"unknown container {container!r}")

    def upsert(self, container: str, repository: str, doc: dict) -> dict:
        self._check(container)
        if "id" not in doc:
            raise ValueError("doc needs an id")
        doc = {**doc, "repository": repository}
        with self._lock, self._conn() as c:
            c.execute(
                "INSERT OR REPLACE INTO docs VALUES (?,?,?,?)",
                (container, repository, str(doc["id"]), json.dumps(doc, default=str)),
            )
        return doc

    def get(self, container: str, repository: str, doc_id: str) -> dict | None:
        self._check(container)
        with self._conn() as c:
            row = c.execute(
                "SELECT body FROM docs WHERE container=? AND repository=? AND id=?", (container, repository, doc_id)
            ).fetchone()
        return json.loads(row[0]) if row else None

    def query(self, container: str, repository: str | None = None, **equals: Any) -> list[dict]:
        self._check(container)
        sql, args = "SELECT body FROM docs WHERE container=?", [container]
        if repository is not None:
            sql, args = sql + " AND repository=?", [*args, repository]
        with self._conn() as c:
            rows = [json.loads(r[0]) for r in c.execute(sql, args).fetchall()]
        return [d for d in rows if all(d.get(k) == v for k, v in equals.items())]

    def delete(self, container: str, repository: str, doc_id: str) -> None:
        self._check(container)
        with self._lock, self._conn() as c:
            c.execute("DELETE FROM docs WHERE container=? AND repository=? AND id=?", (container, repository, doc_id))


def get_store(cfg: Settings) -> DocStore:
    if cfg.store_backend == "local":
        return LocalDocStore(Path(cfg.work_dir) / "codeguardian.db")
    if cfg.store_backend == "cosmos":
        from common.cosmos_store import CosmosDocStore  # implemented in the memory stage (MEM-001)

        return CosmosDocStore(cfg)
    raise ValueError(f"STORE_BACKEND must be local or cosmos, got {cfg.store_backend!r}")
