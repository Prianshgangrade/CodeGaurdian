"""LangGraph checkpoint saver on the Cosmos `runs` container (context/03 section 4: type:"checkpoint").

One doc per checkpoint: id `ckpt:<scan_id>:<checkpoint_id>`, partition `repository`, `scan_id` = thread id, the serialised
checkpoint + metadata, and the pending writes. State survives a process restart: a fresh saver finds the docs by scan_id.
Works over any DocStore (CosmosDocStore in production; LocalDocStore in tests).
"""

from __future__ import annotations

import asyncio
import base64
import json
from collections.abc import Iterator, Sequence
from typing import Any

from langchain_core.runnables import RunnableConfig
from langgraph.checkpoint.base import (
    WRITES_IDX_MAP,
    BaseCheckpointSaver,
    ChannelVersions,
    Checkpoint,
    CheckpointMetadata,
    CheckpointTuple,
    get_checkpoint_id,
)

from common.stores import DocStore

UNBOUND = "_unbound"


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


class CosmosCheckpointSaver(BaseCheckpointSaver[str]):
    def __init__(self, store: DocStore):
        super().__init__()
        self.store = store
        self._repo: dict[str, str] = {}

    # ------------------------------------------------------------------ helpers
    def bind(self, scan_id: str, repository: str) -> None:
        """The service tells the saver which repository (partition) a scan belongs to."""
        self._repo[scan_id] = repository

    def _repository(self, scan_id: str) -> str:
        if scan_id not in self._repo:
            runs = [d for d in self.store.query("runs", None, id=scan_id) if d.get("type") == "run"]
            self._repo[scan_id] = runs[0]["repository"] if runs else UNBOUND
        return self._repo[scan_id]

    @staticmethod
    def _doc_id(scan_id: str, ns: str, checkpoint_id: str) -> str:
        return f"ckpt:{scan_id}:{checkpoint_id}" if not ns else f"ckpt:{scan_id}:{ns}:{checkpoint_id}"

    def _docs(self, thread_id: str, ns: str | None = None) -> list[dict]:
        eq: dict[str, Any] = {"type": "checkpoint", "scan_id": thread_id}
        if ns is not None:
            eq["checkpoint_ns"] = ns
        return sorted(self.store.query("runs", None, **eq), key=lambda d: d["checkpoint_id"], reverse=True)

    def _tuple(self, d: dict) -> CheckpointTuple:
        cfg = {
            "configurable": {
                "thread_id": d["scan_id"],
                "checkpoint_ns": d["checkpoint_ns"],
                "checkpoint_id": d["checkpoint_id"],
            }
        }
        parent = (
            {
                "configurable": {
                    "thread_id": d["scan_id"],
                    "checkpoint_ns": d["checkpoint_ns"],
                    "checkpoint_id": d["parent_checkpoint_id"],
                }
            }
            if d.get("parent_checkpoint_id")
            else None
        )
        writes = [
            (w["task_id"], w["channel"], self.serde.loads_typed((w["t"], base64.b64decode(w["b"]))))
            for w in sorted(d.get("writes", []), key=lambda w: (w["task_id"], w["idx"]))
        ]
        ck = self.serde.loads_typed((d["checkpoint_type"], base64.b64decode(d["checkpoint"])))
        return CheckpointTuple(cfg, ck, d["metadata"], parent, writes)

    # ------------------------------------------------------------------ sync API
    def get_tuple(self, config: RunnableConfig) -> CheckpointTuple | None:
        c = config["configurable"]
        ns, cid = c.get("checkpoint_ns", ""), get_checkpoint_id(config)
        docs = self._docs(str(c["thread_id"]), ns)
        if cid:
            docs = [d for d in docs if d["checkpoint_id"] == cid]
        return self._tuple(docs[0]) if docs else None

    def list(
        self,
        config: RunnableConfig | None,
        *,
        filter: dict[str, Any] | None = None,
        before: RunnableConfig | None = None,
        limit: int | None = None,
    ) -> Iterator[CheckpointTuple]:
        if config is None:
            return
        c = config["configurable"]
        docs = self._docs(str(c["thread_id"]), c.get("checkpoint_ns"))
        if cid := get_checkpoint_id(config):
            docs = [d for d in docs if d["checkpoint_id"] == cid]
        if before and (bid := get_checkpoint_id(before)):
            docs = [d for d in docs if d["checkpoint_id"] < bid]
        if filter:
            docs = [d for d in docs if all(d["metadata"].get(k) == v for k, v in filter.items())]
        for d in docs[:limit] if limit is not None else docs:
            yield self._tuple(d)

    def put(
        self,
        config: RunnableConfig,
        checkpoint: Checkpoint,
        metadata: CheckpointMetadata,
        new_versions: ChannelVersions,
    ) -> RunnableConfig:
        c = config["configurable"]
        scan_id, ns = str(c["thread_id"]), c.get("checkpoint_ns", "")
        ctype, cdata = self.serde.dumps_typed(checkpoint)
        doc_id = self._doc_id(scan_id, ns, checkpoint["id"])
        repo = self._repository(scan_id)
        old = self.store.get("runs", repo, doc_id)
        self.store.upsert(
            "runs",
            repo,
            {
                "id": doc_id,
                "type": "checkpoint",
                "scan_id": scan_id,
                "checkpoint_ns": ns,
                "checkpoint_id": checkpoint["id"],
                "parent_checkpoint_id": c.get("checkpoint_id"),
                "checkpoint_type": ctype,
                "checkpoint": _b64(cdata),
                "metadata": json.loads(json.dumps(dict(metadata), default=str)),
                "writes": (old or {}).get("writes", []),
            },
        )
        return {"configurable": {"thread_id": scan_id, "checkpoint_ns": ns, "checkpoint_id": checkpoint["id"]}}

    def put_writes(
        self, config: RunnableConfig, writes: Sequence[tuple[str, Any]], task_id: str, task_path: str = ""
    ) -> None:
        c = config["configurable"]
        scan_id, ns = str(c["thread_id"]), c.get("checkpoint_ns", "")
        repo = self._repository(scan_id)
        doc_id = self._doc_id(scan_id, ns, c["checkpoint_id"])
        doc = self.store.get("runs", repo, doc_id)
        if doc is None:
            return
        existing = {(w["task_id"], w["idx"]): w for w in doc.get("writes", [])}
        for idx, (channel, value) in enumerate(writes):
            widx = WRITES_IDX_MAP.get(channel, idx)
            if widx >= 0 and (task_id, widx) in existing:
                continue  # regular writes are write-once
            t, data = self.serde.dumps_typed(value)
            existing[(task_id, widx)] = {
                "task_id": task_id,
                "idx": widx,
                "channel": channel,
                "t": t,
                "b": _b64(data),
                "task_path": task_path,
            }
        self.store.upsert("runs", repo, {**doc, "writes": list(existing.values())})

    def delete_thread(self, thread_id: str) -> None:
        for d in self._docs(str(thread_id)):
            self.store.delete("runs", d["repository"], d["id"])

    # ------------------------------------------------------------------ async API (thin wrappers; the store is blocking)
    async def aget_tuple(self, config: RunnableConfig) -> CheckpointTuple | None:
        return await asyncio.to_thread(self.get_tuple, config)

    async def alist(self, config, *, filter=None, before=None, limit=None):
        for t in await asyncio.to_thread(lambda: list(self.list(config, filter=filter, before=before, limit=limit))):
            yield t

    async def aput(self, config, checkpoint, metadata, new_versions) -> RunnableConfig:
        return await asyncio.to_thread(self.put, config, checkpoint, metadata, new_versions)

    async def aput_writes(self, config, writes, task_id, task_path: str = "") -> None:
        await asyncio.to_thread(self.put_writes, config, writes, task_id, task_path)

    async def adelete_thread(self, thread_id: str) -> None:
        await asyncio.to_thread(self.delete_thread, thread_id)
