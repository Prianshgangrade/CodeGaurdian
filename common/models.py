"""Shared Finding schema (context/03 section 1). First 16 fields = capstone 4.2 schema; the last five are optional extensions."""

from __future__ import annotations

import re
from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class Category(str, Enum):
    VULNERABILITY = "vulnerability"
    BUG = "bug"
    CODE_SMELL = "code_smell"
    ERROR = "error"


class Severity(str, Enum):
    CRITICAL = "critical"
    MAJOR = "major"
    MINOR = "minor"
    INFO = "info"


CWE_RE = re.compile(r"^CWE-\d{1,5}$")
OWASP_RE = re.compile(r"^A(0[1-9]|10):2021\b")
_DRIVE_RE = re.compile(r"^[A-Za-z]:")


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    category: Category
    severity: Severity
    title: str
    file_path: str
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    evidence: str = Field(description="Exact code snippet from the repo")
    explanation: str
    rule_id: str | None = None
    cwe: str | None = None
    owasp: str | None = None
    suggested_fix: str
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    validated: bool = False
    # extensions
    fingerprint: str | None = None
    origin: Literal["static", "llm"] = "static"
    justification: str = ""
    citations: list[str] = Field(default_factory=list)
    status: Literal["new", "existing"] | None = None

    @field_validator("file_path")
    @classmethod
    def _relative_posix(cls, v: str) -> str:
        p = v.replace("\\", "/")
        if not p or p.startswith("/") or _DRIVE_RE.match(p) or ".." in p.split("/"):
            raise ValueError("file_path must be relative and must not contain '..'")
        return p

    @field_validator("cwe")
    @classmethod
    def _cwe(cls, v: str | None) -> str | None:
        if v is not None and not CWE_RE.match(v):
            raise ValueError("cwe must look like CWE-89")
        return v

    @field_validator("owasp")
    @classmethod
    def _owasp(cls, v: str | None) -> str | None:
        if v is not None and not OWASP_RE.match(v):
            raise ValueError("owasp must look like 'A03:2021 Injection'")
        return v

    @field_validator("suggested_fix")
    @classmethod
    def _fix_not_empty(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("suggested_fix must not be empty")
        return v

    @model_validator(mode="after")
    def _lines(self) -> Finding:
        if self.end_line < self.start_line:
            raise ValueError("end_line must be >= start_line")
        return self
