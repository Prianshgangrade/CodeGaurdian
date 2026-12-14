"""Stable finding fingerprint (context/03 section 2): survives reformatting and line moves, changes when the code changes."""

from __future__ import annotations

import hashlib

from common.models import Category, Finding


def normalise_evidence(evidence: str) -> str:
    return " ".join(evidence.split())


def compute_fingerprint(
    rule_id: str | None, cwe: str | None, category: Category | str, file_path: str, evidence: str
) -> str:
    cat = category.value if isinstance(category, Category) else str(category)
    key = rule_id or cwe or cat
    snippet_hash = hashlib.sha256(normalise_evidence(evidence).encode("utf-8")).hexdigest()
    return hashlib.sha256(f"{key}|{file_path}|{snippet_hash}".encode()).hexdigest()[:16]


def fingerprint_of(f: Finding) -> str:
    return compute_fingerprint(f.rule_id, f.cwe, f.category, f.file_path, f.evidence)
