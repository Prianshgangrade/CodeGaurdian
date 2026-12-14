from __future__ import annotations

from pathlib import Path

from common.models import Category
from common.severity import gitleaks_severity
from mcp_servers.analysis_mcp.normalisers.base import FileCache, build_finding, dedupe, rel_path

FIX = "Rotate this credential now, remove it from the source, and load it from an environment variable or Azure Key Vault."


def normalise(raw: list, root: Path) -> list:
    """raw = Gitleaks JSON list. The raw `Secret`/`Match` values are used ONLY to mask the evidence and are never emitted."""
    cache, out = FileCache(root), []
    for r in raw or []:
        rel = rel_path(r.get("File", ""), root)
        if not rel:
            continue
        rule = r.get("RuleID", "")
        f = build_finding(
            cache,
            rel,
            int(r.get("StartLine", 0)),
            int(r.get("EndLine", 0) or r.get("StartLine", 0)),
            category=Category.VULNERABILITY,
            tool_severity=gitleaks_severity(),
            title=f"Hard-coded secret ({rule})",
            explanation=f"{r.get('Description', 'A secret was detected in source code.')} (Gitleaks rule {rule}). The value is masked.",
            rule_id=rule or None,
            cwe="CWE-798",
            suggested_fix=FIX,
            secrets=[r.get("Secret") or r.get("Match", "")],
        )
        if f:
            out.append(f)
    return dedupe(out)
