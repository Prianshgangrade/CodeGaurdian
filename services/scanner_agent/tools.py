"""LangChain tool wrappers over MCP tools (SCN-002): read-only allow-list only, never any GitHub tool."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from langchain_core.tools import StructuredTool
from pydantic import BaseModel, create_model

from common.mcp_client import ToolClient
from services.scanner_agent.logic import READ_ONLY_TOOLS

_PATHS = (list[str] | None, None)
# tool -> (description, {arg: (type, default)}) ; default ... = required
_SPECS: dict[str, tuple[str, dict[str, tuple[Any, Any]]]] = {
    "list_files": ("List files in the cloned repo matching a glob.", {"scan_id": (str, ...), "pattern": (str, "**/*.py"), "limit": (int, 2000)}),
    "read_file": ("Read a numbered line range of a file (max 400 lines).", {"scan_id": (str, ...), "path": (str, ...), "start": (int, 1), "end": (int, 200)}),
    "search_code": ("Search the repo for text or a regex.", {"scan_id": (str, ...), "query": (str, ...), "regex": (bool, False), "glob": (str, "**/*.py"), "max_results": (int, 50)}),
    "get_file_hash": ("SHA-256 of a file.", {"scan_id": (str, ...), "path": (str, ...)}),
    "run_semgrep": ("Run Semgrep.", {"scan_id": (str, ...), "paths": _PATHS}),
    "run_bandit": ("Run Bandit.", {"scan_id": (str, ...), "paths": _PATHS}),
    "run_dependency_audit": ("Run pip-audit over requirement files.", {"scan_id": (str, ...), "paths": _PATHS}),
    "run_secret_scan": ("Run Gitleaks (secrets are masked).", {"scan_id": (str, ...), "paths": _PATHS}),
    "run_linter": ("Run Ruff.", {"scan_id": (str, ...), "paths": _PATHS}),
}  # fmt: skip


def _mcp_tool(client: ToolClient, name: str) -> StructuredTool:
    desc, fields = _SPECS[name]
    schema: type[BaseModel] = create_model(f"{name}_args", **fields)  # type: ignore[call-overload]

    def func(**kwargs: Any) -> str:
        return json.dumps(client.call(name, **kwargs), default=str)

    return StructuredTool.from_function(func=func, name=name, description=desc, args_schema=schema)


def _knowledge_tool(retrieve: Callable[..., list[dict]]) -> StructuredTool:
    class Args(BaseModel):
        query: str
        language: str = "python"

    def func(query: str, language: str = "python") -> str:
        hits = retrieve(query, language, 5)
        return (
            "\n\n".join(f"[{h.get('source', '?')}] {h.get('content', '')}" for h in hits)
            or "No relevant passages found."
        )

    return StructuredTool.from_function(
        func=func, name="security_knowledge_search", args_schema=Args,
        description="Search OWASP/CWE/secure-coding knowledge; cite the [source] shown.",
    )  # fmt: skip


def build_langchain_tools(tools: ToolClient, retrieve: Callable[..., list[dict]]) -> list[StructuredTool]:
    available = set(tools.list_tools())
    out = [_mcp_tool(tools, n) for n in READ_ONLY_TOOLS if n in _SPECS and n in available]
    out.append(_knowledge_tool(retrieve))
    return out
