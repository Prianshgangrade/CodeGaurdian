"""Backs MAF-004: the comparison doc exists, is one page and covers the required topics."""

from pathlib import Path

DOC = Path(__file__).resolve().parents[3] / "docs" / "langgraph-vs-maf.md"


def test_MAF_004_comparison_doc_covers_required_topics_in_one_page():
    text = DOC.read_text(encoding="utf-8")
    low = text.lower()
    for key in ("lines of code", "state", "human-in-the-loop", "checkpoint", "observability", "deployment"):
        assert key in low, key
    assert len(text.split()) < 900  # one page
