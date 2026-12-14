"""Structured-output schema for the scanner LLM step: simple, all fields required, no defaults (strict-mode friendly)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel


class LLMFinding(BaseModel):
    category: Literal["vulnerability", "bug", "code_smell", "error"]
    severity: Literal["critical", "major", "minor", "info"]
    title: str
    start_line: int
    end_line: int
    evidence: str  # verbatim code from the file at those lines
    explanation: str
    cwe: str  # e.g. "CWE-89", empty string if unknown
    owasp: str  # e.g. "A03:2021 Injection", empty string if unknown
    suggested_fix: str


class LLMFindingList(BaseModel):
    findings: list[LLMFinding]
