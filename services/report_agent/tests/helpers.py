from __future__ import annotations


def F(i="tmp-1", cat="vulnerability", sev="critical", path="app/db.py", line=3, ev="q = 1", **kw):
    base = {
        "id": i,
        "category": cat,
        "severity": sev,
        "title": f"{cat} in {path}",
        "file_path": path,
        "start_line": line,
        "end_line": line,
        "evidence": ev,
        "explanation": "Because.",
        "suggested_fix": "Fix it.",
        "rule_id": "B608",
        "cwe": "CWE-89",
        "owasp": "A03:2021 Injection",
        "confidence": 0.9,
        "validated": True,
    }
    return {**base, **kw}


def make_input(findings, **kw):
    base = {
        "scan_id": "scan-1",
        "repository": "o/r",
        "ref": "main",
        "commit": "abc123",
        "mode": "full",
        "validated_findings": findings,
        "suppressed": [],
        "scope": {
            "files_scanned": ["app/db.py"],
            "files_skipped": [],
            "tools": [{"name": "bandit", "version": "1.9"}],
            "knowledge_sources": ["OWASP Top 10"],
            "limits": {"max_files": 200},
            "partial": False,
        },
        "models": {"chat": "gpt-6-luna", "embed": "text-embedding-3-small"},
        "gate": None,
        "validation": None,
        "final": False,
    }
    return {**base, **kw}
