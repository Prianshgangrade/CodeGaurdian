"""Shared test fixtures: a tiny fake repo-mcp and a clean report."""

from __future__ import annotations

import copy

from common.mcp_client import LocalToolClient, McpToolError

FILES = {
    "app/db.py": [
        "import sqlite3",
        "def find(name):",
        "    q = \"SELECT * FROM users WHERE name = '%s'\" % name",
        "    return conn.execute(q)",
        "SECRET = 'AKIA1234567890ABCDEF'",
    ],
    "requirements.txt": ["flask==0.12", "pyyaml==5.3"],
}


def fake_repo(files: dict[str, list[str]] | None = None) -> LocalToolClient:
    files = FILES if files is None else files

    def read_file(scan_id, path, start=1, end=200):
        if path not in files:
            raise McpToolError("NOT_FOUND", path)
        lines = files[path]
        s, e = max(1, start), min(end, len(lines))
        return {
            "path": path,
            "start_line": s,
            "end_line": e,
            "total_lines": len(lines),
            "lines": [{"n": i, "text": lines[i - 1]} for i in range(s, e + 1)],
        }

    def list_files(scan_id, pattern="**/*.py", limit=2000):
        return {"files": [{"path": p, "size": 1} for p in files], "skipped": [], "truncated": False}

    return LocalToolClient({"read_file": read_file, "list_files": list_files})


def finding(i="CG-0001", **kw):
    base = {
        "id": i,
        "category": "vulnerability",
        "severity": "critical",
        "title": "SQL injection",
        "file_path": "app/db.py",
        "start_line": 3,
        "end_line": 3,
        "evidence": "q = \"SELECT * FROM users WHERE name = '%s'\" % name",
        "explanation": "User input is formatted into the SQL string.",
        "rule_id": "B608",
        "cwe": "CWE-89",
        "owasp": "A03:2021 Injection",
        "suggested_fix": "Use a parameterised query.",
        "confidence": 0.9,
        "validated": True,
    }
    return {**base, **kw}


def clean_report():
    f1 = finding("CG-0001")
    f2 = finding(
        "CG-0002",
        category="code_smell",
        severity="info",
        title="Hard-coded value",
        start_line=5,
        end_line=5,
        evidence="SECRET = 'AKIA***'",
        rule_id="F401",
        cwe=None,
        owasp=None,
        explanation="Constant in code.",
    )
    return copy.deepcopy(
        {
            "schema": "report.v1",
            "report_id": "scan-1",
            "summary": {
                "repository": "o/r",
                "ref": "main",
                "mode": "full",
                "risk_rating": "critical",
                "counts": {
                    "by_severity": {"critical": 1, "major": 0, "minor": 0, "info": 1},
                    "by_category": {"vulnerability": 1, "bug": 0, "code_smell": 1, "error": 0},
                },
            },
            "findings": [f1, f2],
            "validation": None,
        }
    )
