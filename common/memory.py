"""Long-term memory logic (context/04 section 7) over any DocStore: findings history + developer feedback."""

from __future__ import annotations

from common.fingerprint import fingerprint_of
from common.models import Finding
from common.stores import DocStore
from common.timeutil import now_iso

DECISIONS = {"false_positive", "accepted_risk", "fixed"}
SUPPRESSING = {"false_positive", "accepted_risk"}


class FindingsMemory:
    def __init__(self, store: DocStore):
        self.store = store

    def _open(self, repository: str) -> dict[str, dict]:
        return {d["fingerprint"]: d for d in self.store.query("findings", repository, state="open")}

    def tag_status(self, repository: str, findings: list[Finding]) -> list[Finding]:
        """Copies of findings with fingerprint set and status new/existing (a previously fixed finding that returns is new)."""
        open_fps = set(self._open(repository))
        out = []
        for f in findings:
            fp = f.fingerprint or fingerprint_of(f)
            out.append(f.model_copy(update={"fingerprint": fp, "status": "existing" if fp in open_fps else "new"}))
        return out

    def count_fixed(self, repository: str, findings: list[Finding]) -> int:
        """Findings open before this scan that are absent from `findings` (they will be marked fixed by record_scan)."""
        now_fps = {f.fingerprint or fingerprint_of(f) for f in findings}
        return sum(1 for fp in self._open(repository) if fp not in now_fps)

    def record_scan(
        self, repository: str, scan_id: str, findings: list[Finding], full_scan: bool = True
    ) -> dict[str, int]:
        """Upsert findings as open; when full_scan, open findings no longer present become fixed. Returns new/existing/fixed counts."""
        ts, before = now_iso(), self._open(repository)
        counts = {"new": 0, "existing": 0, "fixed": 0}
        seen: set[str] = set()
        for f in findings:
            fp = f.fingerprint or fingerprint_of(f)
            seen.add(fp)
            prev = before.get(fp)
            counts["existing" if prev else "new"] += 1
            self.store.upsert(
                "findings",
                repository,
                {
                    "id": fp,
                    "fingerprint": fp,
                    "finding": f.model_copy(update={"fingerprint": fp}).model_dump(mode="json"),
                    "first_seen_scan": prev["first_seen_scan"] if prev else scan_id,
                    "last_seen_scan": scan_id,
                    "last_seen_at": ts,
                    "state": "open",
                    "fixed_at": None,
                },
            )
        if full_scan:
            for fp, doc in before.items():
                if fp not in seen:
                    self.store.upsert("findings", repository, {**doc, "state": "fixed", "fixed_at": ts})
                    counts["fixed"] += 1
        return counts


class FeedbackMemory:
    def __init__(self, store: DocStore):
        self.store = store

    def record(
        self,
        repository: str,
        fingerprint: str,
        decision: str,
        user: str,
        note: str = "",
        rule_id: str | None = None,
        file_path: str | None = None,
    ) -> dict:
        if decision not in DECISIONS:
            raise ValueError(f"decision must be one of {sorted(DECISIONS)}")
        doc = self.store.upsert(
            "feedback",
            repository,
            {
                "id": fingerprint,
                "fingerprint": fingerprint,
                "decision": decision,
                "note": note,
                "decided_by": user,
                "decided_at": now_iso(),
                "rule_id": rule_id,
                "file_path": file_path,
            },
        )
        if decision == "fixed":
            f = self.store.get("findings", repository, fingerprint)
            if f:
                self.store.upsert("findings", repository, {**f, "state": "fixed", "fixed_at": doc["decided_at"]})
        return doc

    def get(self, repository: str, fingerprint: str) -> dict | None:
        return self.store.get("feedback", repository, fingerprint)

    def list(self, repository: str) -> list[dict]:
        return sorted(self.store.query("feedback", repository), key=lambda d: d["decided_at"])

    def suppression(self, repository: str, fingerprint: str) -> dict | None:
        d = self.get(repository, fingerprint)
        return d if d and d["decision"] in SUPPRESSING else None
