from pathlib import Path

from rag.chunker import MAX_TOKENS, chunk_document, count_tokens, parse_front_matter
from rag.ingest import DATA_DIR, load_chunks

KINDS = {"owasp", "cwe", "language_guide", "org_standard", "remediation"}


def test_RAG_001_corpus_covers_all_five_source_types_with_metadata():
    files = sorted(Path(DATA_DIR).glob("*.md"))
    kinds = set()
    for p in files:
        front, _ = parse_front_matter(p.read_text(encoding="utf-8"))
        assert front.get("source") and front.get("topic") and front.get("language"), f"{p.name} front matter incomplete"
        kinds.add(front["kind"])
    assert kinds == KINDS
    chunks = load_chunks()
    assert 40 <= len(chunks) <= 200
    assert all(c["source"] and c["topic"] and c["language"] and c["content"] for c in chunks)
    by = {k: [c for c in chunks if c["kind"] == k] for k in KINDS}
    assert all(c["cwe_id"] for c in by["cwe"]) and len(by["cwe"]) >= 20
    assert all(c["owasp_id"] and c["owasp_id"].startswith("A") for c in by["owasp"][:10])
    assert {c["owasp_id"][:3] for c in by["owasp"]} >= {f"A{n:02d}" for n in range(1, 11)}
    assert all(c["cwe_id"] for c in by["remediation"]) and {"python", "javascript"} <= {c["language"] for c in chunks}
    assert by["org_standard"] and {c["mandatory"] for c in by["org_standard"]} == {True, False}
    assert any(c["mandatory"] is False and c["kind"] != "org_standard" for c in chunks)


def test_RAG_002_chunker_sizes_overlap_headings_and_ids():
    words = " ".join(f"word{i}" for i in range(2500))
    doc = f"---\nsource: Long Doc\ntopic: t\nlanguage: python\n---\n# Title\n\n## Big Section\n<!-- cwe_id: CWE-89 -->\n{words}\n\n## Small\nshort text\n"
    chunks = chunk_document(doc, "long.md")
    big = [c for c in chunks if c["heading"] == "Big Section"]
    assert len(big) >= 4
    for c in big[:-1]:
        assert 500 <= count_tokens(c["content"]) <= 800
    for c in chunks:  # heading path kept + metadata copied onto every chunk
        assert c["content"].startswith(f"Title > {c['heading']}")
        assert c["source"] == "Long Doc" and c["language"] == "python"
    assert all(c["cwe_id"] == "CWE-89" for c in big)
    for a, b in zip(big, big[1:], strict=False):  # 10-15 % overlap: the tail of a is the head of b
        ta, tb = a["content"].split("\n\n", 1)[1].split(), b["content"].split("\n\n", 1)[1].split()
        overlap = next(n for n in range(200, 0, -1) if ta[-n:] == tb[:n])
        assert 0.10 * 700 <= overlap <= 0.15 * 700
    assert [c["heading"] for c in chunks][-1] == "Small" and len(
        chunks[-1]["content"]
    ) < 80  # small section = one chunk
    assert chunk_document(doc, "long.md") == chunks  # deterministic ids and content
    assert len({c["id"] for c in chunks}) == len(chunks)
    assert max(count_tokens(c["content"]) for c in load_chunks()) <= MAX_TOKENS
