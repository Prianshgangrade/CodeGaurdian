"""One rule for 'is this evidence really at those lines' (context/04 sections 3-5), shared by scanner, validator, report-validator."""

from __future__ import annotations

import re

from common.fingerprint import normalise_evidence

_MASK_RE = re.compile(r"[A-Za-z0-9_\-]{0,8}\*\*\*")


def evidence_matches(file_lines: list[str], start_line: int, end_line: int, evidence: str, slack: int = 0) -> bool:
    """True if the whitespace-normalised evidence occurs inside lines [start_line, end_line] (1-based, inclusive).

    Masked secrets (`abcd***`) match any run of non-space characters. `slack` widens the window by that many lines each side.
    """
    if not evidence.strip() or start_line < 1 or start_line > len(file_lines):
        return False
    lo, hi = max(1, start_line - slack), min(len(file_lines), end_line + slack)
    window = normalise_evidence(" ".join(file_lines[lo - 1 : hi]))
    want = normalise_evidence(evidence)
    if want in window:
        return True
    if "***" in want:
        pattern = r"\S*".join(re.escape(part) for part in want.split("***"))
        pattern = re.sub(r"(\\S\*)+", r"\\S*", pattern)
        return re.search(pattern, window) is not None
    return False


def snippet(file_lines: list[str], start_line: int, end_line: int) -> str:
    """The exact lines [start_line, end_line] joined with newlines (used to fill evidence from the file, never from LLM text)."""
    return "\n".join(file_lines[max(1, start_line) - 1 : end_line])
