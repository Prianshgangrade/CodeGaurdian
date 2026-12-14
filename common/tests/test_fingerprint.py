from common.fingerprint import compute_fingerprint, fingerprint_of, normalise_evidence
from common.models import Category, Finding

EV = "query = \"SELECT * FROM users WHERE name = '%s'\" % name"


def _fp(evidence=EV, path="app/db.py", rule="B608", cwe="CWE-89"):
    return compute_fingerprint(rule, cwe, Category.VULNERABILITY, path, evidence)


def test_COM_007_stable_under_whitespace_and_indentation():
    assert _fp() == _fp("    " + EV.replace(" ", "  ") + "\n") == _fp("\t" + EV)
    assert len(_fp()) == 16 and int(_fp(), 16) >= 0


def test_COM_007_changes_when_code_file_or_rule_changes():
    assert _fp() != _fp(EV.replace("users", "accounts"))
    assert _fp() != _fp(path="app/other.py") and _fp() != _fp(rule="B610")
    assert _fp() != _fp(EV.upper())  # not lower-cased: case is part of the code


def test_COM_007_key_falls_back_to_cwe_then_category():
    a = compute_fingerprint(None, "CWE-89", "vulnerability", "a.py", "x = 1")
    b = compute_fingerprint(None, None, Category.VULNERABILITY, "a.py", "x = 1")
    assert a != b and b == compute_fingerprint(None, None, "vulnerability", "a.py", "x = 1")


def test_COM_007_line_moves_do_not_change_it():
    base = dict(
        id="t",
        category="vulnerability",
        severity="critical",
        title="t",
        file_path="a.py",
        evidence=EV,
        explanation="e",
        suggested_fix="f",
        rule_id="B608",
        cwe="CWE-89",
    )
    f1 = Finding(**base, start_line=10, end_line=10)
    f2 = Finding(**base, start_line=250, end_line=251)
    assert fingerprint_of(f1) == fingerprint_of(f2) == _fp(path="a.py")
    assert normalise_evidence("  a \n\t b  ") == "a b"
