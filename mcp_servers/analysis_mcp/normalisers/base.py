"""Shared helpers for all normalisers: safe relative paths, evidence read from the file, masking, default fixes."""

from __future__ import annotations

import re
from pathlib import Path

from common.evidence import snippet
from common.fingerprint import compute_fingerprint
from common.logging import mask_secret
from common.models import Category, Finding, Severity
from common.severity import normalise_severity

MAX_EVIDENCE_LINES = 15
_LITERAL_RE = re.compile(r"([\"'])((?:(?!\1).){4,})\1")
MAX_EVIDENCE_CHARS = 2000

FIX_BY_CWE = {
    89: "Use parameterised queries (cursor.execute(sql, params)) instead of building SQL with string formatting.",
    78: "Do not pass user input to a shell: use subprocess with an argument list and shell=False, and validate the input.",
    77: "Do not build commands from user input: pass an argument list and validate or allow-list the values.",
    94: "Avoid eval/exec on dynamic data; use ast.literal_eval or an explicit parser.",
    798: "Remove the hard-coded credential, rotate it, and load it from an environment variable or Azure Key Vault.",
    502: "Do not deserialise untrusted data with pickle/yaml.load; use JSON or yaml.safe_load.",
    327: "Use a modern algorithm: SHA-256 or stronger for hashing, bcrypt/argon2 for passwords, AES-GCM for encryption.",
    328: "Use SHA-256 or stronger instead of MD5/SHA-1.",
    295: "Enable TLS certificate verification (remove verify=False).",
    330: "Use the secrets module for security-sensitive random values.",
    22: "Validate and normalise file paths and keep them inside an allowed base directory.",
    79: "Escape or sanitise user-controlled output before rendering it into HTML.",
    918: "Validate and allow-list outbound URLs; block internal address ranges.",
    611: "Disable external entity resolution when parsing XML (use defusedxml).",
}
FIX_BY_RULE = {
    "B105": FIX_BY_CWE[798],
    "B106": FIX_BY_CWE[798],
    "B107": FIX_BY_CWE[798],
    "B506": "Use yaml.safe_load instead of yaml.load.",
    "B307": FIX_BY_CWE[94],
    "B102": FIX_BY_CWE[94],
    "F401": "Remove the unused import.",
    "F841": "Remove the unused variable or use it.",
    "F821": "Define the name before it is used, or replace it with the intended existing variable.",
    "E501": "Wrap or shorten the line to fit the project's line-length limit.",
    "PLR2004": "Replace the magic number with a named constant that explains its meaning.",
    "SIM115": "Open the file in a `with` block so it is always closed.",
    "B006": "Do not use a mutable default argument; default to None and create the object inside the function.",
    "B603": "Pass a fixed argument list and never include untrusted input.",
    "B607": "Call the executable by its full path instead of relying on PATH lookup.",
    "B113": "Pass an explicit timeout to the request.",
    "B101": "Replace the assert with explicit error handling; asserts are removed in optimised runs.",
}
# Bandit import blacklist rules (B401..B415) only flag an import line.
FIX_BY_RULE.update(
    {
        f"B{n}": "This line only imports the module: review the code that calls it and apply the module-specific guidance "
        "(never pass untrusted input to it)."
        for n in range(401, 416)
    }
)


def generic_fix(rule_id: str | None) -> str:
    return f"Review and remediate per {rule_id or 'the reported rule'}."


def default_fix(rule_id: str | None, cwe: str | None) -> str:
    if rule_id and rule_id in FIX_BY_RULE:
        return FIX_BY_RULE[rule_id]
    if cwe and cwe.startswith("CWE-") and cwe[4:].isdigit() and int(cwe[4:]) in FIX_BY_CWE:
        return FIX_BY_CWE[int(cwe[4:])]
    return generic_fix(rule_id)


def mask_in(text: str, secrets: list[str]) -> str:
    """Replace every occurrence of each secret with first-4-chars + ***."""
    for s in sorted({x for x in secrets if x}, key=len, reverse=True):
        text = text.replace(s, mask_secret(s))
    return text


def rel_path(raw: str, root: Path) -> str | None:
    """A tool-reported path -> posix path relative to the scan root, or None if it lies outside it."""
    p = raw.replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    path = Path(p)
    if path.is_absolute() or re.match(r"^[A-Za-z]:/", p):
        try:
            p = path.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            return None
    if not p or p.startswith("..") or "/../" in f"/{p}":
        return None
    return p


class FileCache:
    """Lines of scanned files, read once per normalise call."""

    def __init__(self, root: Path):
        self.root, self._c = root, {}

    def lines(self, rel: str) -> list[str] | None:
        if rel not in self._c:
            f = self.root / rel
            try:
                self._c[rel] = f.read_text(encoding="utf-8", errors="replace").splitlines() if f.is_file() else None
            except OSError:
                self._c[rel] = None
        return self._c[rel]


def build_finding(
    cache: FileCache,
    rel: str,
    start: int,
    end: int,
    *,
    category: Category,
    tool_severity: Severity,
    title: str,
    explanation: str,
    rule_id: str | None,
    cwe: str | None = None,
    owasp: str | None = None,
    suggested_fix: str | None = None,
    secrets: list[str] | None = None,
    mask_string_literals: bool = False,
) -> Finding | None:
    """Build a validated Finding with evidence read from the file; None if the range is outside the file."""
    lines = cache.lines(rel)
    if not lines or start < 1 or start > len(lines):
        return None
    end = min(max(end, start), len(lines), start + MAX_EVIDENCE_LINES - 1)
    evidence = snippet(lines, start, end)
    if not evidence.strip():
        return None
    secrets = list(secrets or [])
    if mask_string_literals:  # e.g. Bandit B105-B107: the flagged string literal IS the secret
        secrets += [m.group(2) for m in _LITERAL_RE.finditer(evidence)]
    evidence = mask_in(evidence, secrets)[:MAX_EVIDENCE_CHARS]
    fp = compute_fingerprint(rule_id, cwe, category, rel, evidence)
    try:
        return Finding(
            id=f"tmp-{fp[:8]}",
            category=category,
            severity=normalise_severity(tool_severity, cwe, category),
            title=mask_in(title, secrets)[:200] or (rule_id or "finding"),
            file_path=rel,
            start_line=start,
            end_line=end,
            evidence=evidence,
            explanation=mask_in(explanation, secrets)[:1500] or (rule_id or "finding"),
            rule_id=rule_id,
            cwe=cwe,
            owasp=owasp,
            suggested_fix=suggested_fix or default_fix(rule_id, cwe),
            confidence=0.0,
            validated=False,
            fingerprint=fp,
            origin="static",
        )
    except ValueError:
        return None


def dedupe(findings: list[Finding]) -> list[Finding]:
    seen, out = set(), []
    for f in findings:
        if f.fingerprint not in seen:
            seen.add(f.fingerprint)
            out.append(f)
    return out


def cwe_id(n: int | str | None) -> str | None:
    if n is None:
        return None
    m = re.search(r"(\d{1,5})", str(n))
    return f"CWE-{int(m.group(1))}" if m else None
