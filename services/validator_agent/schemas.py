"""Structured verdict for the validator LLM step (all fields required, no defaults: strict-mode friendly)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel


class Verdict(BaseModel):
    is_real: bool
    reachable: bool  # is user-controlled data involved?
    mitigated: bool  # is a mitigation already present in the surrounding code?
    severity: Literal["critical", "major", "minor", "info"]
    confidence: float  # 0..1
    justification: str  # short
