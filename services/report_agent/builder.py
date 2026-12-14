"""Pure report builder (context/02 section 6, context/04 sections 6-7). No I/O."""

from __future__ import annotations

import re
from typing import Any

from common.fingerprint import fingerprint_of
from common.logging import mask_known, mask_text
from common.memory import FindingsMemory
from common.models import Finding
from common.timeutil import now_iso

SEV_ORDER = {"critical": 0, "major": 1, "minor": 2, "info": 3}
WEIGHT = {"critical": 10, "major": 5, "minor": 2, "info": 1}
DEP_FILE_RE = re.compile(r"(^|/)(requirements[^/]*\.txt|pyproject\.toml|Pipfile|setup\.py)$")
PKG_RE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*(?:==|>=|<=|~=|>|<)\s*([\w.\-]+)")
UPGRADE_RE = re.compile(r"upgrade\s+(\S+)\s+to\s+(.+)", re.I)


def _sev(f: Finding) -> str:
    return f.severity.value


def dedupe(findings: list[Finding]) -> list[Finding]:
    """One finding per fingerprint (keeps the highest-severity copy); fingerprint is set on every result."""
    best: dict[str, Finding] = {}
    for f in findings:
        fp = f.fingerprint or fingerprint_of(f)
        f = f.model_copy(update={"fingerprint": fp})
        if fp not in best or SEV_ORDER[_sev(f)] < SEV_ORDER[_sev(best[fp])]:
            best[fp] = f
    return list(best.values())


def order_and_number(findings: list[Finding]) -> list[Finding]:
    ordered = sorted(findings, key=lambda f: (SEV_ORDER[_sev(f)], f.file_path, f.start_line))
    return [f.model_copy(update={"id": f"CG-{i:04d}"}) for i, f in enumerate(ordered, 1)]


def mask_secret_evidence(f: Finding) -> Finding:
    """Secrets never reach the report: prose of every finding is scrubbed of values found in its evidence; CWE-798 evidence is masked."""
    update = {k: mask_known(getattr(f, k) or "", f.evidence) for k in ("title", "explanation", "suggested_fix")}
    if f.cwe == "CWE-798":
        update["evidence"] = mask_text(f.evidence)
    return f.model_copy(update=update)


def counts(findings: list[Finding]) -> dict[str, dict[str, int]]:
    by_sev = {"critical": 0, "major": 0, "minor": 0, "info": 0}
    by_cat = {"vulnerability": 0, "bug": 0, "code_smell": 0, "error": 0}
    for f in findings:
        by_sev[_sev(f)] += 1
        by_cat[f.category.value] += 1
    return {"by_severity": by_sev, "by_category": by_cat}


def risk_rating(findings: list[Finding]) -> str:
    sevs = {_sev(f) for f in findings}
    for sev, rating in (("critical", "critical"), ("major", "high"), ("minor", "medium")):
        if sev in sevs:
            return rating
    return "low" if findings else "none"


def top_risky_files(findings: list[Finding], n: int = 5) -> list[dict]:
    score: dict[str, int] = {}
    for f in findings:
        score[f.file_path] = score.get(f.file_path, 0) + WEIGHT[_sev(f)]
    return [{"file": k, "score": v} for k, v in sorted(score.items(), key=lambda kv: (-kv[1], kv[0]))[:n]]


def recommendations(findings: list[Finding]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {"fix_first": [], "fix_next": [], "backlog": []}
    for f in findings:
        out["fix_first" if _sev(f) == "critical" else "fix_next" if _sev(f) == "major" else "backlog"].append(f.id)
    return out


def dependency_scan(findings: list[Finding]) -> dict[str, list[dict]]:
    pkgs, secrets = [], []
    for f in findings:
        if f.category.value == "vulnerability" and DEP_FILE_RE.search(f.file_path) and f.rule_id:
            m = PKG_RE.match(f.evidence)
            up = UPGRADE_RE.search(f.suggested_fix)
            fixed = [v.strip(" .;") for v in re.split(r",|\bor\b|\s+", up.group(2)) if v.strip(" .;")] if up else []
            pkgs.append(
                {
                    "package": (up.group(1) if up else (m.group(1) if m else "")),
                    "installed": m.group(2) if m else "",
                    "fixed_versions": fixed,
                    "advisory": f.rule_id,
                    "finding_id": f.id,
                }
            )
        if f.cwe == "CWE-798":
            secrets.append(
                {"finding_id": f.id, "file": f.file_path, "line": f.start_line, "masked": mask_text(f.evidence)}
            )
    return {"vulnerable_packages": pkgs, "secrets": secrets}


def code_quality(findings: list[Finding]) -> dict[str, Any]:
    smells = [f for f in findings if f.category.value == "code_smell"]
    return {
        "smell_finding_ids": [f.id for f in smells],
        "metrics": {"smell_count": len(smells), "files_with_smells": len({f.file_path for f in smells})},
    }


def limitations(scope: dict) -> list[str]:
    out = ["Static analysis combined with LLM reasoning: findings can include false positives and miss defects."]
    if scope.get("partial"):
        out.append(
            "The scan was partial: a file, token, tool-call or time limit was reached, so some files may be unscanned."
        )
    if scope.get("files_skipped"):
        out.append(f"{len(scope['files_skipped'])} file(s) were skipped (deny-list, size or binary).")
    return out


def build_report(inp: dict, findings: list[Finding], fixed_count: int, now: str | None = None) -> dict:
    """findings: deduplicated, tagged, numbered and masked already. Returns the report.v1 dict."""
    scope = {
        "files_scanned": [],
        "files_skipped": [],
        "tools": [],
        "knowledge_sources": [],
        "limits": {},
        "partial": False,
        **(inp.get("scope") or {}),
    }
    c = counts(findings)
    status_counts = {
        "new": sum(f.status == "new" for f in findings),
        "existing": sum(f.status == "existing" for f in findings),
        "fixed": fixed_count,
    }
    return {
        "schema": "report.v1",
        "report_id": inp["scan_id"],
        "summary": {
            "repository": inp["repository"],
            "ref": inp["ref"],
            "commit": inp.get("commit"),
            "scan_date": now or now_iso(),
            "mode": inp["mode"],
            "tools": scope["tools"],
            "models": inp.get("models") or {},
            "risk_rating": risk_rating(findings),
            "counts": c,
            "status_counts": status_counts,
            "gate": inp.get("gate"),
        },
        "scope": scope,
        "overview": {"top_risky_files": top_risky_files(findings)},
        "findings": [f.model_dump(mode="json") for f in findings],
        "suppressed": list(inp.get("suppressed") or []),
        "dependency_scan": dependency_scan(findings),
        "code_quality": code_quality(findings),
        "recommendations": recommendations(findings),
        "validation": inp.get("validation"),
        "appendix": {"limitations": limitations(scope), "config": scope["limits"]},
    }


def prepare_findings(inp: dict, memory: FindingsMemory) -> tuple[list[Finding], int]:
    """validated_findings -> (deduped, status-tagged, ordered, numbered, secrets masked) + count of findings fixed since last scan."""
    raw = [Finding.model_validate(f) for f in inp.get("validated_findings", [])]
    uniq = dedupe(raw)
    tagged = memory.tag_status(inp["repository"], uniq)
    fixed = memory.count_fixed(inp["repository"], tagged) if inp["mode"] == "full" else 0
    numbered = order_and_number(tagged)
    return [mask_secret_evidence(f) for f in numbered], fixed
