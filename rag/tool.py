"""LangChain tool `security_knowledge_search` (context/02 section 4)."""

from __future__ import annotations

from collections.abc import Callable

from langchain_core.tools import StructuredTool

from rag.retrieve import retrieve as default_retrieve


def format_passages(passages: list[dict]) -> str:
    if not passages:
        return "No relevant guidance found."
    return "\n\n".join(f"[{p['source']}] {p['content']}" for p in passages)


def build_tool(retrieve_fn: Callable[..., list[dict]] = default_retrieve) -> StructuredTool:
    def security_knowledge_search(query: str, language: str = "python") -> str:
        """Search the OWASP/CWE/secure-coding/organisation-standards knowledge base; returns '[source] text' passages to cite."""
        return format_passages(retrieve_fn(query, language))

    return StructuredTool.from_function(security_knowledge_search, name="security_knowledge_search")


security_knowledge_search = build_tool()
