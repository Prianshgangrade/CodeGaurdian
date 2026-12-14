"""Cosmos DB backend of DocStore (context/03 section 4). Database `codeguardian`, partition key `/repository`.

Keyless: DefaultAzureCredential via common.azure_clients. `ensure_containers` is the idempotent init used by infra/init_cosmos.py.
"""

from __future__ import annotations

import re
from typing import Any

from common.config import Settings

CONTAINERS = ("findings", "feedback", "runs")
PARTITION_KEY = "/repository"
_SYSTEM = ("_rid", "_self", "_etag", "_attachments", "_ts")
_FIELD = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _clean(doc: dict | None) -> dict | None:
    return None if doc is None else {k: v for k, v in doc.items() if k not in _SYSTEM}


def _not_found(e: Exception) -> bool:
    return getattr(e, "status_code", None) == 404


class CosmosDocStore:
    def __init__(self, cfg: Settings, client: Any = None):
        if client is None:
            from common.azure_clients import cosmos_client

            client = cosmos_client(cfg)
        self.db = client.get_database_client(cfg.cosmos_db)
        self._containers: dict[str, Any] = {}

    def _c(self, container: str):
        if container not in CONTAINERS:
            raise ValueError(f"unknown container {container!r}")
        if container not in self._containers:
            self._containers[container] = self.db.get_container_client(container)
        return self._containers[container]

    def upsert(self, container: str, repository: str, doc: dict) -> dict:
        if "id" not in doc:
            raise ValueError("doc needs an id")
        doc = {**doc, "id": str(doc["id"]), "repository": repository}
        return _clean(self._c(container).upsert_item(doc))

    def get(self, container: str, repository: str, doc_id: str) -> dict | None:
        try:
            return _clean(self._c(container).read_item(item=str(doc_id), partition_key=repository))
        except Exception as e:  # noqa: BLE001
            if _not_found(e):
                return None
            raise

    def query(self, container: str, repository: str | None = None, **equals: Any) -> list[dict]:
        sql, params = "SELECT * FROM c", []
        for i, (k, v) in enumerate(equals.items()):
            if not _FIELD.match(k):
                raise ValueError(f"bad field name {k!r}")
            sql += (" WHERE" if i == 0 else " AND") + f" c.{k} = @p{i}"
            params.append({"name": f"@p{i}", "value": v})
        kw: dict[str, Any] = {"query": sql, "parameters": params}
        if repository is None:
            kw["enable_cross_partition_query"] = True
        else:
            kw["partition_key"] = repository
        return [_clean(d) for d in self._c(container).query_items(**kw)]

    def delete(self, container: str, repository: str, doc_id: str) -> None:
        try:
            self._c(container).delete_item(item=str(doc_id), partition_key=repository)
        except Exception as e:  # noqa: BLE001
            if not _not_found(e):
                raise


class CosmosInitError(RuntimeError):
    pass


def ensure_containers(client: Any, db_name: str) -> dict[str, str]:
    """Idempotent: verify the database and the three containers (pk /repository); create only what is missing.

    Returns {name: "exists"|"created"}. Creating needs control-plane rights; a 403 gives a clear CosmosInitError.
    """
    from azure.cosmos import PartitionKey

    out: dict[str, str] = {}

    def denied(what: str, e: Exception) -> CosmosInitError:
        return CosmosInitError(
            f"cannot create {what}: {type(e).__name__}. Creating databases/containers needs control-plane rights "
            "(portal, or an account with the Cosmos DB Operator role); data-plane roles can only read/write documents."
        )

    db = client.get_database_client(db_name)
    try:
        db.read()
        out["database"] = "exists"
    except Exception as e:  # noqa: BLE001
        if not _not_found(e):
            raise
        try:
            db = client.create_database_if_not_exists(db_name)
        except Exception as e2:  # noqa: BLE001
            raise denied(f"database {db_name!r}", e2) from e2
        out["database"] = "created"
    for name in CONTAINERS:
        c = db.get_container_client(name)
        try:
            props = c.read()
            path = (props.get("partitionKey") or {}).get("paths", [None])[0]
            if path != PARTITION_KEY:
                raise CosmosInitError(f"container {name!r} has partition key {path!r}, expected {PARTITION_KEY!r}")
            out[name] = "exists"
        except CosmosInitError:
            raise
        except Exception as e:  # noqa: BLE001
            if not _not_found(e):
                raise
            try:
                db.create_container_if_not_exists(id=name, partition_key=PartitionKey(path=PARTITION_KEY))
            except Exception as e2:  # noqa: BLE001
                raise denied(f"container {name!r}", e2) from e2
            out[name] = "created"
    return out
