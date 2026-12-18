"""JSON logging with request-id / scan_id correlation and secret masking (CLAUDE.md cross-service standards)."""

from __future__ import annotations

import json
import logging as _logging
import re
import sys
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import UTC, datetime

from opentelemetry import trace

request_id_var: ContextVar[str | None] = ContextVar("request_id", default=None)
scan_id_var: ContextVar[str | None] = ContextVar("scan_id", default=None)

_RESERVED = set(_logging.LogRecord("", 0, "", 0, "", (), None).__dict__) | {"message", "asctime"}
_PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S)
_TOKEN_RES = [
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),  # AWS access key id
    re.compile(r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{10,}\b"),  # Stripe-style keys
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b"),
]
_BEARER_RE = re.compile(r"(?i)\b(bearer\s+)([A-Za-z0-9._~+/=-]{8,})")
_SECRET_FIELD_RE = re.compile(r"(?i)(api[_-]?key|token|secret|password|authorization|private[_-]?key|x-internal-key)")
_KV_RE = re.compile(
    r"(?i)((?:api[_-]?key|token|secret|password|authorization|accountkey|x-internal-key)[\"']?\s*[:=]\s*[\"']?(?:bearer\s+)?)([^\s\"',;&]+)"
)


def mask_secret(value: str) -> str:
    """First 4 chars + '***' (values of 4 chars or fewer are fully hidden)."""
    return "***" if len(value) <= 4 else value[:4] + "***"


def mask_text(text: str) -> str:
    text = _PRIVATE_KEY_RE.sub("-----PRIVATE KEY REDACTED-----", text)
    for rx in _TOKEN_RES:
        text = rx.sub(lambda m: mask_secret(m.group(0)), text)
    text = _BEARER_RE.sub(lambda m: m.group(1) + mask_secret(m.group(2)), text)
    return _KV_RE.sub(lambda m: m.group(1) + mask_secret(m.group(2)), text)


def secret_values(text: str) -> set[str]:
    """The raw secret values mask_text would redact in `text` (used to scrub the same values from prose)."""
    vals = {m.group(0) for rx in _TOKEN_RES for m in rx.finditer(text)}
    vals |= {m.group(2) for m in _BEARER_RE.finditer(text)} | {m.group(2) for m in _KV_RE.finditer(text)}
    return {v for v in vals if len(v) > 4}


def mask_known(text: str, evidence: str = "") -> str:
    """mask_text(text) plus: any secret value found in `evidence` is masked wherever it appears in `text`."""
    text = mask_text(text)
    for v in sorted(secret_values(evidence), key=len, reverse=True):
        text = text.replace(v, mask_secret(v))
    return text


class JsonFormatter(_logging.Formatter):
    def __init__(self, service: str):
        super().__init__()
        self.service = service

    def format(self, record: _logging.LogRecord) -> str:
        doc: dict = {
            "log_id": uuid.uuid4().hex,  # unique per line: the key a log store uses to store a re-delivered line only once
            "ts": datetime.fromtimestamp(record.created, UTC).strftime("%Y-%m-%dT%H:%M:%S.")
            + f"{int(record.msecs):03d}Z",
            "level": record.levelname,
            "service": self.service,
            "message": mask_text(record.getMessage()),
            "request_id": request_id_var.get(),
            "scan_id": scan_id_var.get(),
        }
        ctx = trace.get_current_span().get_span_context()
        if ctx.is_valid:
            doc["trace_id"] = f"{ctx.trace_id:032x}"
            doc["span_id"] = f"{ctx.span_id:016x}"
        for k, v in record.__dict__.items():
            if k not in _RESERVED and k not in doc:
                if isinstance(v, str):
                    doc[k] = mask_secret(v) if _SECRET_FIELD_RE.search(k) else mask_text(v)
                else:
                    doc[k] = v
        if record.exc_info:
            doc["exc"] = mask_text(self.formatException(record.exc_info))
        return json.dumps(doc, default=str)


def get_logger(service: str, stream=None) -> _logging.Logger:
    log = _logging.getLogger(f"codeguardian.{service}")
    if not any(getattr(h, "_cg", False) for h in log.handlers):
        h = _logging.StreamHandler(stream or sys.stdout)
        h.setFormatter(JsonFormatter(service))
        h._cg = True  # type: ignore[attr-defined]
        log.addHandler(h)
        log.setLevel(_logging.INFO)
        log.propagate = False
    return log


@contextmanager
def bind(request_id: str | None = None, scan_id: str | None = None) -> Iterator[None]:
    t1 = request_id_var.set(request_id) if request_id is not None else None
    t2 = scan_id_var.set(scan_id) if scan_id is not None else None
    try:
        yield
    finally:
        if t2 is not None:
            scan_id_var.reset(t2)
        if t1 is not None:
            request_id_var.reset(t1)
