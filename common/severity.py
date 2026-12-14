"""Severity mapping for static-tool findings (context/04 section 2). Pure functions, no LLM."""

from __future__ import annotations

import re

from common.models import Category, Severity

ORDER = [Severity.INFO, Severity.MINOR, Severity.MAJOR, Severity.CRITICAL]
CRITICAL_CWES = {89, 78, 77, 94, 798, 287, 306}
MAJOR_CWES = {327, 328, 502, 22, 79, 918, 611, 295, 330}
BANDIT_CRITICAL = {"B102", "B307", "B602", "B604", "B605", "B608", "B105", "B106", "B107"}
_B_RE = re.compile(r"^B\d")


def max_severity(a: Severity, b: Severity) -> Severity:
    return a if ORDER.index(a) >= ORDER.index(b) else b


def _cwe_number(cwe: str | None) -> int | None:
    if cwe and cwe.startswith("CWE-") and cwe[4:].isdigit():
        return int(cwe[4:])
    return None


def cwe_floor(cwe: str | None, category: Category) -> Severity | None:
    n = _cwe_number(cwe)
    if n is None:
        return None
    if n in CRITICAL_CWES and category == Category.VULNERABILITY:
        return Severity.CRITICAL
    if n in MAJOR_CWES:
        return Severity.MAJOR
    return None


def normalise_severity(tool_severity: Severity, cwe: str | None, category: Category) -> Severity:
    """Final preliminary severity = max(tool severity, CWE floor)."""
    floor = cwe_floor(cwe, category)
    return max_severity(tool_severity, floor) if floor else tool_severity


def bandit_severity(issue_severity: str, test_id: str) -> Severity:
    if test_id in BANDIT_CRITICAL:
        return Severity.CRITICAL
    return {"HIGH": Severity.MAJOR, "MEDIUM": Severity.MINOR, "LOW": Severity.INFO}.get(
        issue_severity.upper(), Severity.INFO
    )


def semgrep_severity(level: str) -> Severity:
    return {"ERROR": Severity.MAJOR, "WARNING": Severity.MINOR, "INFO": Severity.INFO}.get(level.upper(), Severity.INFO)


def semgrep_category(metadata_category: str | None) -> Category:
    return Category.VULNERABILITY if (metadata_category or "").lower() == "security" else Category.BUG


def pip_audit_severity(fix_versions: list[str] | None) -> Severity:
    return Severity.MAJOR if fix_versions else Severity.MINOR


def gitleaks_severity() -> Severity:
    return Severity.CRITICAL


def ruff_classification(code: str) -> tuple[Category, Severity]:
    if code.startswith(("E9", "F63", "F7", "F82")):
        return Category.ERROR, Severity.MAJOR
    if _B_RE.match(code):
        return Category.BUG, Severity.MINOR
    return Category.CODE_SMELL, Severity.INFO
