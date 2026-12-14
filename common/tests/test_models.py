import pytest
from pydantic import ValidationError

from common.models import Category, Finding, Severity

SAMPLE = {
    "id": "CG-0007",
    "category": "vulnerability",
    "severity": "critical",
    "title": "SQL injection through string-formatted query",
    "file_path": "app/db/users.py",
    "start_line": 42,
    "end_line": 47,
    "evidence": "query = \"SELECT * FROM users WHERE name = '%s'\" % name",
    "explanation": "User-controlled input is concatenated into the SQL statement.",
    "rule_id": "B608",
    "cwe": "CWE-89",
    "owasp": "A03:2021 Injection",
    "suggested_fix": 'cursor.execute("SELECT * FROM users WHERE name = %s", (name,))',
    "confidence": 0.94,
    "validated": True,
}


def test_COM_002_spec_shaped_sample_validates():
    f = Finding.model_validate(SAMPLE)
    assert f.category is Category.VULNERABILITY and f.severity is Severity.CRITICAL
    assert f.origin == "static" and f.citations == [] and f.fingerprint is None
    assert Finding.model_validate_json(f.model_dump_json()) == f


@pytest.mark.parametrize(
    "patch",
    [
        {"severity": "blocker"},
        {"category": "style"},
        {"start_line": 10, "end_line": 9},
        {"start_line": 0},
        {"file_path": "/etc/passwd"},
        {"file_path": "../secret.py"},
        {"file_path": "a/../../b.py"},
        {"file_path": "C:\\x\\y.py"},
        {"cwe": "89"},
        {"cwe": "CWE-"},
        {"owasp": "Injection"},
        {"owasp": "A11:2021"},
        {"suggested_fix": ""},
        {"suggested_fix": "   "},
        {"confidence": 1.5},
        {"unexpected_field": 1},
    ],
)
def test_COM_002_invalid_findings_rejected(patch):
    with pytest.raises(ValidationError):
        Finding.model_validate({**SAMPLE, **patch})


def test_COM_002_backslash_paths_normalised_and_optional_ids_ok():
    f = Finding.model_validate(
        {**SAMPLE, "file_path": "app\\db\\users.py", "cwe": None, "owasp": None, "rule_id": None}
    )
    assert f.file_path == "app/db/users.py"
