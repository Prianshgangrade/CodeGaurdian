from common.models import Finding


def candidate_finding(**kw) -> Finding:
    base = dict(
        id="tmp-1",
        category="vulnerability",
        severity="critical",
        title="SQL injection",
        file_path="app/db.py",
        start_line=3,
        end_line=3,
        evidence="q = 1",
        explanation="e",
        suggested_fix="f",
        cwe="CWE-89",
        rule_id="B608",
    )
    return Finding(**{**base, **kw})
