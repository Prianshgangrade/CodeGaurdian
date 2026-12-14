from __future__ import annotations

import re
from pathlib import Path

from common.severity import semgrep_category, semgrep_severity
from mcp_servers.analysis_mcp.normalisers.base import FileCache, build_finding, cwe_id, dedupe, rel_path

_OWASP_RE = re.compile(r"^(A(?:0[1-9]|10):2021)\s*[-:–]?\s*(.*)$")


def _first(v):
    if isinstance(v, list):
        return v[0] if v else None
    return v


def owasp_id(v) -> str | None:
    m = _OWASP_RE.match(str(_first(v) or "").strip())
    return f"{m.group(1)} {m.group(2)}".strip() if m else None


def clean_rule_id(check_id: str) -> str:
    """Semgrep prefixes the config path to the rule id (C.Users...cg.python.x): keep from our `cg.` namespace on."""
    i = check_id.rfind("cg.")
    return check_id[i:] if i > 0 else check_id


def normalise(raw: dict, root: Path) -> list:
    cache, out = FileCache(root), []
    for r in raw.get("results", []):
        rel = rel_path(r.get("path", ""), root)
        if not rel:
            continue
        extra, meta = r.get("extra", {}), r.get("extra", {}).get("metadata", {}) or {}
        rule = clean_rule_id(r.get("check_id", ""))
        msg = (extra.get("message") or rule).strip()
        f = build_finding(
            cache,
            rel,
            int(r["start"]["line"]),
            int(r["end"]["line"]),
            category=semgrep_category(meta.get("category")),
            tool_severity=semgrep_severity(extra.get("severity", "INFO")),
            title=msg.splitlines()[0],
            explanation=f"{msg} (Semgrep rule {rule})",
            rule_id=rule,
            cwe=cwe_id(_first(meta.get("cwe"))),
            owasp=owasp_id(meta.get("owasp")),
            suggested_fix=meta.get("fix") or None,
        )
        if f:
            out.append(f)
    return dedupe(out)
