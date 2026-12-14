import pytest

from common.models import Category, Severity
from common.severity import (
    bandit_severity,
    cwe_floor,
    gitleaks_severity,
    max_severity,
    normalise_severity,
    pip_audit_severity,
    ruff_classification,
    semgrep_category,
    semgrep_severity,
)

C, M, N, I = Severity.CRITICAL, Severity.MAJOR, Severity.MINOR, Severity.INFO
V = Category.VULNERABILITY


def test_COM_006_max_severity_order():
    assert max_severity(I, N) is N and max_severity(C, M) is C and max_severity(M, M) is M


@pytest.mark.parametrize(
    "cwe,cat,expected",
    [
        ("CWE-89", V, C),
        ("CWE-798", V, C),
        ("CWE-78", V, C),
        ("CWE-89", Category.BUG, None),
        ("CWE-327", V, M),
        ("CWE-502", V, M),
        ("CWE-22", Category.BUG, M),
        ("CWE-476", V, None),
        (None, V, None),
        ("junk", V, None),
    ],
)
def test_COM_006_cwe_floor(cwe, cat, expected):
    assert cwe_floor(cwe, cat) is expected


def test_COM_006_final_is_max_of_tool_and_floor():
    assert normalise_severity(I, "CWE-89", V) is C
    assert normalise_severity(C, "CWE-327", V) is C  # never lowered
    assert normalise_severity(N, "CWE-327", V) is M
    assert normalise_severity(N, None, V) is N


@pytest.mark.parametrize(
    "sev,test_id,expected",
    [
        ("HIGH", "B324", M),
        ("MEDIUM", "B104", N),
        ("LOW", "B101", I),
        ("LOW", "B105", C),
        ("MEDIUM", "B608", C),
        ("HIGH", "B602", C),
    ],
)
def test_COM_006_bandit(sev, test_id, expected):
    assert bandit_severity(sev, test_id) is expected


def test_COM_006_semgrep_pipaudit_gitleaks():
    assert semgrep_severity("ERROR") is M and semgrep_severity("WARNING") is N and semgrep_severity("INFO") is I
    assert (
        semgrep_category("security") is V
        and semgrep_category("correctness") is Category.BUG
        and semgrep_category(None) is Category.BUG
    )
    assert pip_audit_severity(["2.0.1"]) is M and pip_audit_severity([]) is N and pip_audit_severity(None) is N
    assert gitleaks_severity() is C


@pytest.mark.parametrize(
    "code,expected",
    [
        ("E902", (Category.ERROR, M)),
        ("F821", (Category.ERROR, M)),
        ("F632", (Category.ERROR, M)),
        ("F704", (Category.ERROR, M)),
        ("B006", (Category.BUG, N)),
        ("B008", (Category.BUG, N)),
        ("F401", (Category.CODE_SMELL, I)),
        ("F841", (Category.CODE_SMELL, I)),
        ("C901", (Category.CODE_SMELL, I)),
        ("SIM102", (Category.CODE_SMELL, I)),
        ("PLR0913", (Category.CODE_SMELL, I)),
        ("BLE001", (Category.CODE_SMELL, I)),
    ],
)
def test_COM_006_ruff_classification(code, expected):
    assert ruff_classification(code) == expected
