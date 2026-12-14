"""Scripted stand-in for the chat model, for OFFLINE dry runs of the evaluation runners only.

It reads the numbered file the scanner puts in the prompt and "finds" the obvious seeded patterns by regex, approves every
validator candidate and returns no judgement defects. It proves the code path (prompts -> schema -> evidence check -> report ->
metrics); it says nothing about the real model's recall or precision.
"""

from __future__ import annotations

import re
from typing import Any

from common.llm import FakeLLM
from services.report_validator_agent.judge import JudgementResult
from services.scanner_agent.schemas import LLMFinding, LLMFindingList
from services.validator_agent.schemas import Verdict

PATTERNS = [
    (r"execute\(.*(%|\.format\(|f[\"'])", "SQL injection", "CWE-89", "critical"),
    (r"(?i)\b(select|insert|update|delete)\b.*(%s|%\s*\w|\.format\(|\{\w+\})", "SQL injection", "CWE-89", "critical"),
    (r"os\.system\(|shell\s*=\s*True", "Command injection", "CWE-78", "critical"),
    (r"pickle\.loads?\(", "Unsafe deserialisation", "CWE-502", "critical"),
    (r"yaml\.load\(", "Unsafe YAML load", "CWE-502", "critical"),
    (r"hashlib\.md5\(", "Weak hash", "CWE-327", "major"),
    (r"verify\s*=\s*False", "TLS verification disabled", "CWE-295", "major"),
    (r"(?i)(password|secret|api_key|token)\s*=\s*[\"'][^\"']{6,}[\"']", "Hard-coded secret", "CWE-798", "critical"),
]
_FILE = re.compile(r'<file path="([^"]+)">\n(.*?)\n</file>', re.S)


def _scan(user: str) -> LLMFindingList:
    m = _FILE.search(user)
    if not m:
        return LLMFindingList(findings=[])
    out: list[LLMFinding] = []
    for raw in m.group(2).splitlines():
        n, _, text = raw.partition(": ")
        if not n.isdigit():
            continue
        for rx, title, cwe, sev in PATTERNS:
            if re.search(rx, text):
                out.append(LLMFinding(category="vulnerability", severity=sev, title=title, start_line=int(n), end_line=int(n),
                                      evidence=text.strip(), explanation=f"{title} at this line.", cwe=cwe, owasp="",
                                      suggested_fix="Use a safe API (parameterised query, no shell, safe loader)."))  # fmt: skip
                break
    return LLMFindingList(findings=out)


def _respond(system: str, user: str, schema: type) -> Any:
    if schema is LLMFindingList:
        return _scan(user)
    if schema is Verdict:
        return Verdict(
            is_real=True, reachable=True, mitigated=False, severity="critical", confidence=0.9, justification="dry run"
        )
    if schema is JudgementResult:
        return JudgementResult(defects=[])
    raise AssertionError(f"unexpected schema {schema}")


def heuristic_llm() -> FakeLLM:
    return FakeLLM(_respond)
