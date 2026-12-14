from __future__ import annotations

import re
from pathlib import Path

from common.models import Category
from common.severity import pip_audit_severity
from mcp_servers.analysis_mcp.normalisers.base import FileCache, build_finding, dedupe

_PIN_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9._!+*-]+)")


def _shorten(text: str, limit: int = 400) -> str:
    """Cut at a sentence end (or a word end) so the explanation never stops mid-word."""
    if len(text) <= limit:
        return text
    cut = text[:limit]
    end = max(cut.rfind(". "), cut.rfind("? "), cut.rfind("! "))
    if end >= limit // 2:
        return cut[: end + 1]
    return cut.rsplit(" ", 1)[0].rstrip(",;:") + "..."


def canon(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def pinned_lines(text: str) -> dict[str, tuple[int, str]]:
    """canonical package name -> (1-based line number, 'name==version') for every exactly-pinned requirement line."""
    out: dict[str, tuple[int, str]] = {}
    for i, line in enumerate(text.splitlines(), 1):
        m = _PIN_RE.match(line.split("#", 1)[0])
        if m:
            out[canon(m.group(1))] = (i, f"{m.group(1)}=={m.group(2)}")
    return out


def normalise(raw: dict, root: Path, source_file: str) -> list:
    """raw = pip-audit JSON for ONE requirements file; findings are placed on that file's dependency line."""
    cache, out = FileCache(root), []
    lines = pinned_lines("\n".join(cache.lines(source_file) or []))
    for dep in raw.get("dependencies", []):
        name, version = dep.get("name", ""), dep.get("version", "")
        lineno = lines.get(canon(name), (1, ""))[0]
        for v in dep.get("vulns", []):
            fixes = v.get("fix_versions") or []
            vid = v.get("id", "")
            desc = _shorten(" ".join((v.get("description") or "").split()))
            aliases = ", ".join(v.get("aliases") or [])
            fix = (
                f"upgrade {name} to {' or '.join(fixes)}"
                if fixes
                else f"No fixed version of {name} is published yet; monitor {vid} and consider replacing the package."
            )
            f = build_finding(
                cache,
                source_file,
                lineno,
                lineno,
                category=Category.VULNERABILITY,
                tool_severity=pip_audit_severity(fixes),
                title=f"Vulnerable dependency {name} {version} ({vid})",
                explanation=f"{name} {version} has a known vulnerability {vid}"
                + (f" (aliases: {aliases})" if aliases else "")
                + (f": {desc}" if desc else "."),
                rule_id=vid or None,
                suggested_fix=fix,
            )
            if f:
                out.append(f)
    return dedupe(out)
