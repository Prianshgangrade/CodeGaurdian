from __future__ import annotations

from datetime import UTC, datetime


def now_iso() -> str:
    """ISO-8601 UTC with milliseconds and Z (cross-service timestamp format)."""
    d = datetime.now(UTC)
    return d.strftime("%Y-%m-%dT%H:%M:%S.") + f"{d.microsecond // 1000:03d}Z"
