"""Run records in the `runs` container (context/03 section 4)."""

from __future__ import annotations

from common.stores import DocStore
from common.timeutil import now_iso


class RunRecorder:
    def __init__(self, store: DocStore):
        self.store = store

    def create(
        self,
        scan_id: str,
        repository: str,
        mode: str,
        ref: str,
        pr_number: int | None = None,
        check_run_id: int | None = None,
    ) -> dict:
        ts = now_iso()
        return self.store.upsert(
            "runs",
            repository,
            {
                "id": scan_id,
                "type": "run",
                "mode": mode,
                "ref": ref,
                "commit": None,
                "status": "queued",
                "decision": None,
                "overridden": False,
                "override": None,
                "pr_number": pr_number,
                "check_run_id": check_run_id,
                "counts": {"critical": 0, "major": 0, "minor": 0, "info": 0},
                "report_links": None,
                "errors": [],
                "usage": {},
                "duration_ms": None,
                "created_at": ts,
                "updated_at": ts,
            },
        )

    def find(self, scan_id: str) -> dict | None:
        docs = [d for d in self.store.query("runs", None, id=scan_id) if d.get("type") == "run"]
        return docs[0] if docs else None

    def list(self, mode: str | None = None, limit: int = 50) -> list[dict]:
        """Newest-first run records (run docs only: no checkpoints, no webhook delivery markers)."""
        flt = {"type": "run", **({"mode": mode} if mode else {})}
        docs = self.store.query("runs", None, **flt)
        return sorted(docs, key=lambda d: d.get("created_at", ""), reverse=True)[:limit]

    def update(self, scan_id: str, **fields) -> dict:
        doc = self.find(scan_id)
        if doc is None:
            raise KeyError(scan_id)
        return self.store.upsert("runs", doc["repository"], {**doc, **fields, "updated_at": now_iso()})
