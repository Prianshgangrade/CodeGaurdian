from common.evidence import evidence_matches, snippet

LINES = [
    "import os",
    "def q(name):",
    "    query = \"SELECT * FROM u WHERE n = '%s'\" % name",
    "    return query",
    "key = 'AKIA1234567890ABCDEF'",
]


def test_evidence_matches_rules():
    assert evidence_matches(LINES, 3, 3, "query = \"SELECT * FROM u WHERE n = '%s'\" % name")
    assert evidence_matches(
        LINES, 3, 4, "query   =   \"SELECT * FROM u WHERE n = '%s'\" % name return query"
    )  # whitespace-normalised, multi-line
    assert not evidence_matches(LINES, 1, 1, "query = ")  # evidence is on another line
    assert evidence_matches(LINES, 1, 1, "query = ", slack=2)  # ...unless slack allows
    assert not evidence_matches(LINES, 3, 3, "")  # empty evidence never matches
    assert not evidence_matches(LINES, 99, 99, "x")  # out of range
    assert evidence_matches(LINES, 5, 5, "key = 'AKIA***'")  # masked secret tolerated
    assert not evidence_matches(LINES, 5, 5, "key = 'ZZZZ***'")
    assert snippet(LINES, 2, 3).startswith("def q(name):\n    query")
