from __future__ import annotations

import re
from pathlib import Path

from common.models import Category
from common.severity import bandit_severity
from mcp_servers.analysis_mcp.normalisers.base import FileCache, build_finding, cwe_id, dedupe, rel_path

HARDCODED_SECRET_TESTS = {"B105", "B106", "B107"}

IMPORT_ONLY_RE = re.compile(r"^B4(0[1-9]|1[0-5])$")


def normalise(raw: dict, root: Path) -> list:
    cache, out = FileCache(root), []
    for r in raw.get("results", []):
        rel = rel_path(r.get("filename", ""), root)
        if not rel:
            continue
        rng = r.get("line_range") or [r.get("line_number", 0)]
        start, end = int(min(rng)), int(max(rng))
        test_id = r.get("test_id", "")
        text = r.get("issue_text", "") or r.get("test_name", "")
        f = build_finding(
            cache,
            rel,
            start,
            end,
            category=Category.VULNERABILITY,
            tool_severity=bandit_severity(r.get("issue_severity", "LOW"), test_id),
            title=text,
            explanation=f"{text} (Bandit {test_id}: {r.get('test_name', '')}). {r.get('more_info', '')}".strip(),
            rule_id=test_id or None,
            # Import-only blacklist tests (B401-B415) flag a harmless import line: no CWE, so no CWE severity floor.
            cwe=None if IMPORT_ONLY_RE.match(test_id) else cwe_id((r.get("issue_cwe") or {}).get("id")),
            mask_string_literals=test_id in HARDCODED_SECRET_TESTS,
        )
        if f:
            out.append(f)
    return dedupe(out)
