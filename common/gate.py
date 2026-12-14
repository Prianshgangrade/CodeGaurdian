"""PR gate policy (context/04 section 1). Pure and deterministic: depends only on category and severity. No LLM."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel

BLOCKING_CATEGORIES = {"vulnerability", "bug", "error"}
BLOCKING_SEVERITIES = {"critical", "major"}
FAIL_REASONS = {"scan_failed", "timeout", "report_validation_failed", "agent_unreachable"}


class Decision(BaseModel):
    decision: Literal["APPROVE", "APPROVE_WITH_WARNINGS", "BLOCK"]
    reasons: list[str] = []
    counts: dict[str, int] = {"critical": 0, "major": 0, "minor": 0, "info": 0}
    blocking_finding_ids: list[str] = []
    warning_finding_ids: list[str] = []
    overridable: bool = False
    fail_closed: bool = False
    overridden: bool = False


def _get(f: Any, name: str) -> str:
    v = f.get(name) if isinstance(f, dict) else getattr(f, name)
    return str(getattr(v, "value", v))


def _line(f: Any) -> str:
    g = (lambda n: f.get(n)) if isinstance(f, dict) else (lambda n: getattr(f, n))
    return f"{g('id')} {_get(f, 'severity')} {_get(f, 'category')} {g('file_path')}:{g('start_line')}"


def _valid_override(o: dict | None) -> bool:
    return bool(o) and bool(str(o.get("user", "")).strip()) and bool(str(o.get("reason", "")).strip())


def decide(findings: list[Any], failure: dict | None = None, override: dict | None = None) -> Decision:
    counts = {"critical": 0, "major": 0, "minor": 0, "info": 0}
    for f in findings:
        counts[_get(f, "severity")] += 1
    if failure:
        reason = failure.get("reason", "scan_failed")
        detail = failure.get("detail")
        msg = f"fail closed: {reason}" + (f" ({detail})" if detail else "") + "; human re-run required"
        return Decision(decision="BLOCK", reasons=[msg], counts=counts, overridable=False, fail_closed=True)
    warnings = [f for f in findings if _get(f, "severity") == "minor" or _get(f, "category") == "code_smell"]
    wids = [str(f.get("id") if isinstance(f, dict) else f.id) for f in warnings]
    blocking = [
        f for f in findings if _get(f, "category") in BLOCKING_CATEGORIES and _get(f, "severity") in BLOCKING_SEVERITIES
    ]
    if blocking:
        ids = [str(f.get("id") if isinstance(f, dict) else f.id) for f in blocking]
        if _valid_override(override):
            return Decision(
                decision="APPROVE",
                reasons=[f"override by {override['user']}: {override['reason']}"],
                counts=counts,
                blocking_finding_ids=ids,
                warning_finding_ids=wids,
                overridable=True,
                overridden=True,
            )
        return Decision(
            decision="BLOCK",
            reasons=[_line(f) for f in blocking],
            counts=counts,
            blocking_finding_ids=ids,
            warning_finding_ids=wids,
            overridable=True,
        )
    if warnings:
        return Decision(
            decision="APPROVE_WITH_WARNINGS",
            reasons=[_line(f) for f in warnings],
            counts=counts,
            warning_finding_ids=wids,
        )
    return Decision(decision="APPROVE", reasons=[], counts=counts)
