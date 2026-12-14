"""Mechanical report checks (context/04 section 5). Plain Python; file access goes through a ToolClient (repo-mcp read_file)."""

from __future__ import annotations

from typing import Any

from common.evidence import evidence_matches
from common.fingerprint import compute_fingerprint
from common.mcp_client import McpToolError, ToolClient
from common.models import CWE_RE, OWASP_RE

SEVERITIES = ("critical", "major", "minor", "info")
CATEGORIES = ("vulnerability", "bug", "code_smell", "error")
REQUIRED = ("file_path", "start_line", "end_line", "evidence", "severity", "explanation", "suggested_fix")
CHECK_NAMES = {
    "MISSING_FIELD": "required_fields",
    "PATH_NOT_FOUND": "paths_exist",
    "LINE_OUT_OF_RANGE": "line_ranges",
    "EVIDENCE_MISMATCH": "evidence_matches",
    "COUNT_MISMATCH": "summary_counts",
    "DUPLICATE_FINDING": "no_duplicates",
    "BAD_REFERENCE_ID": "reference_ids",
}


def _defect(code: str, finding_id: str | None, detail: str) -> dict:
    return {"code": code, "finding_id": finding_id, "detail": detail}


def _missing(f: dict) -> list[str]:
    out = []
    for k in REQUIRED:
        v = f.get(k)
        if (
            v is None
            or (isinstance(v, str) and not v.strip())
            or (k.endswith("_line") and (not isinstance(v, int) or v < 1))
        ):
            out.append(k)
    return out


def check_required_fields(findings: list[dict]) -> list[dict]:
    return [
        _defect("MISSING_FIELD", f.get("id"), f"missing or empty: {', '.join(m)}")
        for f in findings
        if (m := _missing(f))
    ]


def check_reference_ids(findings: list[dict]) -> list[dict]:
    out = []
    for f in findings:
        if f.get("cwe") is not None and not CWE_RE.match(str(f["cwe"])):
            out.append(_defect("BAD_REFERENCE_ID", f.get("id"), f"malformed CWE id {f['cwe']!r}"))
        if f.get("owasp") is not None and not OWASP_RE.match(str(f["owasp"])):
            out.append(_defect("BAD_REFERENCE_ID", f.get("id"), f"malformed OWASP id {f['owasp']!r}"))
    return out


def check_duplicates(findings: list[dict]) -> list[dict]:
    seen: set[str] = set()
    out = []
    for f in findings:
        fp = f.get("fingerprint")
        if not fp and not _missing(f):
            fp = compute_fingerprint(
                f.get("rule_id"), f.get("cwe"), f.get("category", ""), f["file_path"], f["evidence"]
            )
        if not fp:
            continue
        if fp in seen:
            out.append(_defect("DUPLICATE_FINDING", f.get("id"), f"duplicate of an earlier finding (fingerprint {fp})"))
        seen.add(fp)
    return out


def recount(findings: list[dict]) -> dict[str, dict[str, int]]:
    by_sev = dict.fromkeys(SEVERITIES, 0)
    by_cat = dict.fromkeys(CATEGORIES, 0)
    for f in findings:
        if f.get("severity") in by_sev:
            by_sev[f["severity"]] += 1
        if f.get("category") in by_cat:
            by_cat[f["category"]] += 1
    return {"by_severity": by_sev, "by_category": by_cat}


def check_counts(report: dict, findings: list[dict]) -> list[dict]:
    counts = (report.get("summary") or {}).get("counts")
    if not isinstance(counts, dict):
        return [_defect("COUNT_MISMATCH", None, "summary.counts is missing")]
    out = []
    for key, actual in recount(findings).items():
        have = counts.get(key) or {}
        for name, n in actual.items():
            if have.get(name, 0) != n:
                out.append(
                    _defect(
                        "COUNT_MISMATCH",
                        None,
                        f"summary.counts.{key}.{name} is {have.get(name, 0)} but findings contain {n}",
                    )
                )
    return out


def check_files(scan_id: str, findings: list[dict], tools: ToolClient) -> list[dict]:
    """PATH_NOT_FOUND, LINE_OUT_OF_RANGE and EVIDENCE_MISMATCH via repo-mcp read_file."""
    out: list[dict] = []
    for f in findings:
        if _missing(f) and any(k in _missing(f) for k in ("file_path", "start_line", "end_line")):
            continue  # already reported as MISSING_FIELD
        fid, path, start, end = f.get("id"), f["file_path"], f["start_line"], f["end_line"]
        try:
            res: dict[str, Any] = tools.call("read_file", scan_id=scan_id, path=path, start=start, end=end)
        except McpToolError as e:
            out.append(_defect("PATH_NOT_FOUND", fid, f"{path}: {e.code}"))
            continue
        total = int(res.get("total_lines", 0))
        if end > total or start > total:
            out.append(_defect("LINE_OUT_OF_RANGE", fid, f"{path} has {total} lines but finding cites {start}-{end}"))
            continue
        if f.get("evidence"):
            lines = [""] * (start - 1) + [row["text"] for row in res.get("lines", [])]
            if not evidence_matches(lines, start, end, f["evidence"]):
                out.append(_defect("EVIDENCE_MISMATCH", fid, f"evidence not found at {path}:{start}-{end}"))
    return out


def run_mechanical(scan_id: str, report: dict, tools: ToolClient) -> tuple[list[dict], list[dict]]:
    """Returns (defects, checks): one checks[] entry per check name, passed iff none of its defect code occurred."""
    findings = [f for f in report.get("findings", []) if isinstance(f, dict)]
    defects = (
        check_required_fields(findings)
        + check_files(scan_id, findings, tools)
        + check_counts(report, findings)
        + check_duplicates(findings)
        + check_reference_ids(findings)
    )
    checks = []
    for code, name in CHECK_NAMES.items():
        mine = [d for d in defects if d["code"] == code]
        detail = f"{len(mine)} defect(s)" if mine else f"ok ({len(findings)} findings)"
        checks.append({"name": name, "passed": not mine, "detail": detail})
    return defects, checks
