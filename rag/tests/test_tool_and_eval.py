import json

from rag.eval_retrieval import QUESTIONS, RESULTS, run_eval, write_results
from rag.retrieve import retrieve
from rag.tool import build_tool, format_passages


def test_RAG_006_langchain_tool_formats_sources_and_handles_empty():
    seen = {}

    def fake(query, language):
        seen["args"] = (query, language)
        return [
            {"content": "Use parameterised queries.", "source": "CWE-89 SQL Injection"},
            {"content": "Allow-list identifiers.", "source": "OWASP SQLi"},
        ]

    t = build_tool(fake)
    assert t.name == "security_knowledge_search" and set(t.args) == {"query", "language"}
    out = t.invoke({"query": "sql", "language": "python"})
    assert out == "[CWE-89 SQL Injection] Use parameterised queries.\n\n[OWASP SQLi] Allow-list identifiers." and seen[
        "args"
    ] == ("sql", "python")
    assert build_tool(lambda q, lang: []).invoke({"query": "zzz"}) == "No relevant guidance found."
    assert format_passages([]) == "No relevant guidance found."


def test_RAG_007_ten_questions_hit_expected_source_in_top_k(local_store, cfg, embedder):
    questions = json.loads(QUESTIONS.read_text(encoding="utf-8"))
    assert len(questions) == 10
    result = run_eval(
        lambda q, lang, k: retrieve(q, lang, k, cfg=cfg, store=local_store, embedder=embedder),
        questions,
        5,
        "hash-embedder (test double)",
    )
    write_results(result)
    assert RESULTS.is_file() and json.loads(RESULTS.read_text(encoding="utf-8"))["total"] == 10
    misses = [r["question"] for r in result["results"] if not r["hit"]]
    assert result["hits"] >= 9, f"misses: {misses}"
