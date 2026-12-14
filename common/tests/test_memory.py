import pytest

from common.memory import FeedbackMemory, FindingsMemory
from common.models import Finding
from common.stores import LocalDocStore

REPO = "o/r"


def F(path="a.py", ev="x = 1", rule="B608"):
    return Finding(
        id="tmp-1",
        category="vulnerability",
        severity="critical",
        title="t",
        file_path=path,
        start_line=1,
        end_line=1,
        evidence=ev,
        explanation="e",
        suggested_fix="f",
        rule_id=rule,
        cwe="CWE-89",
    )


@pytest.fixture
def store(tmp_path):
    return LocalDocStore(tmp_path / "t.db")


def test_MEM_002_findings_upsert_idempotent_and_marks_fixed(store):
    m = FindingsMemory(store)
    a, b = F(ev="a = 1"), F(ev="b = 2")
    assert m.record_scan(REPO, "s1", m.tag_status(REPO, [a, b])) == {"new": 2, "existing": 0, "fixed": 0}
    assert (
        m.record_scan(REPO, "s1", m.tag_status(REPO, [a, b]))["existing"] == 2
    )  # re-running the same scan id is idempotent
    assert len(store.query("findings", REPO)) == 2
    assert m.count_fixed(REPO, [a]) == 1
    assert m.record_scan(REPO, "s2", [a]) == {"new": 0, "existing": 1, "fixed": 1}
    states = {d["finding"]["evidence"]: d["state"] for d in store.query("findings", REPO)}
    assert states == {"a = 1": "open", "b = 2": "fixed"}
    assert m.record_scan(REPO, "s3", [b], full_scan=False)["fixed"] == 0  # partial (PR) scan never marks others fixed
    assert {d["state"] for d in store.query("findings", REPO)} == {"open"}


def test_MEM_003_feedback_records_user_time_and_last_decision_wins(store):
    fb = FeedbackMemory(store)
    d = fb.record(REPO, "abcd1234abcd1234", "false_positive", "alice", note="test fixture")
    assert d["decided_by"] == "alice" and d["decided_at"].endswith("Z") and fb.suppression(REPO, "abcd1234abcd1234")
    fb.record(REPO, "abcd1234abcd1234", "accepted_risk", "bob")
    assert fb.get(REPO, "abcd1234abcd1234")["decided_by"] == "bob" and len(fb.list(REPO)) == 1
    fb.record(REPO, "abcd1234abcd1234", "fixed", "bob")
    assert fb.suppression(REPO, "abcd1234abcd1234") is None  # fixed does not suppress
    with pytest.raises(ValueError):
        fb.record(REPO, "x", "ignore", "bob")
    assert fb.suppression("other/repo", "abcd1234abcd1234") is None  # partitioned by repository


def test_MEM_004_new_existing_fixed_tagging(store):
    m = FindingsMemory(store)
    first = m.tag_status(REPO, [F(ev="a = 1")])
    assert [f.status for f in first] == ["new"] and first[0].fingerprint
    m.record_scan(REPO, "s1", first)
    second = m.tag_status(REPO, [F(ev="a   =   1"), F(ev="c = 3")])  # whitespace change keeps the fingerprint
    assert [f.status for f in second] == ["existing", "new"]
    m.record_scan(REPO, "s2", [])  # everything fixed
    assert m.tag_status(REPO, [F(ev="a = 1")])[0].status == "new"  # a regression is new again
