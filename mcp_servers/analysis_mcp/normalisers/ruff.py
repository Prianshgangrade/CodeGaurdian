from __future__ import annotations

from pathlib import Path

from common.models import Category, Severity
from common.severity import ruff_classification
from mcp_servers.analysis_mcp.normalisers.base import FileCache, build_finding, dedupe, default_fix, rel_path


def normalise(raw: list, root: Path) -> list:
    cache, out = FileCache(root), []
    for r in raw or []:
        rel = rel_path(r.get("filename", ""), root)
        if not rel:
            continue
        code = r.get("code")
        if code:
            category, severity = ruff_classification(code)
        else:  # syntax error: ruff reports code=null
            code, category, severity = "E999", Category.ERROR, Severity.MAJOR
        start, end = int(r["location"]["row"]), int((r.get("end_location") or r["location"])["row"])
        msg = r.get("message", code)
        fix = (r.get("fix") or {}).get("message")
        f = build_finding(
            cache,
            rel,
            start,
            end,
            category=category,
            tool_severity=severity,
            title=msg,
            explanation=f"{msg} (Ruff {code}: {r.get('name', '')}). {r.get('url') or ''}".strip(),
            rule_id=code,
            suggested_fix=fix or default_fix(code, None),
        )
        if f:
            out.append(f)
    return dedupe(out)
