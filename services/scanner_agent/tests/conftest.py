import re

import pytest

from common.config import Settings
from common.llm import FakeLLM
from common.mcp_client import LocalToolClient, McpToolError
from services.scanner_agent.agent import ScannerDeps

SQL_FILE = (
    "import sqlite3\n"
    "\n"
    "def find_user(name):\n"
    "    conn = sqlite3.connect('app.db')\n"
    "    query = \"SELECT * FROM users WHERE name = '%s'\" % name\n"
    "    return conn.execute(query).fetchall()\n"
)
PLAIN_FILE = "def add(a, b):\n    return a + b\n"
SQL_EVIDENCE = "query = \"SELECT * FROM users WHERE name = '%s'\" % name"


def static_finding(path="app/db.py", start=5, end=5, rule="B608", cwe="CWE-89", sev="critical", title="SQL injection"):
    return {
        "id": "tmp-aaaa1111", "category": "vulnerability", "severity": sev, "title": title, "file_path": path,
        "start_line": start, "end_line": end, "evidence": SQL_EVIDENCE, "explanation": "tool says so", "rule_id": rule,
        "cwe": cwe, "owasp": None, "suggested_fix": "parameterise", "confidence": 0.0, "validated": False, "origin": "static",
    }  # fmt: skip


def make_tools(
    files: dict[str, str], static: dict[str, list] | None = None, tool_errors: dict[str, list] | None = None
):
    static, tool_errors = static or {}, tool_errors or {}

    def read_file(scan_id, path, start=1, end=200):
        if path not in files:
            raise McpToolError("NOT_FOUND", path)
        lines = files[path].splitlines()
        end = min(end, len(lines), start + 399)
        return {"path": path, "start_line": start, "end_line": end, "total_lines": len(lines),
                "lines": [{"n": i, "text": lines[i - 1]} for i in range(start, end + 1)]}  # fmt: skip

    def search_code(scan_id, query, regex=False, glob="**/*.py", max_results=50):
        rx = re.compile(query, re.I)
        return {"matches": [{"path": p, "line": i + 1, "text": t} for p, c in files.items()
                            for i, t in enumerate(c.splitlines()) if rx.search(t)][:max_results], "truncated": False}  # fmt: skip

    def analysis(name):
        def h(scan_id, paths=None):
            return {
                "tool": name,
                "version": "1",
                "findings": static.get(name, []),
                "errors": tool_errors.get(name, []),
                "duration_ms": 1,
            }

        return h

    handlers = {"read_file": read_file, "search_code": search_code, "list_files": lambda **k: {"files": []},
                "get_file_hash": lambda **k: {}}  # fmt: skip
    for n in ("run_semgrep", "run_bandit", "run_dependency_audit", "run_secret_scan", "run_linter"):
        handlers[n] = analysis(n)
    return LocalToolClient(handlers)


@pytest.fixture
def cfg():
    return Settings(
        chat_deployment="gpt-6-luna", aoai_endpoint="https://x.openai.azure.com/", aoai_api_version="2025-04-01-preview"
    )


@pytest.fixture
def deps_factory(cfg):
    def factory(files, llm=None, static=None, tool_errors=None, retrieve=None, cfg_=None, clock=None):
        d = ScannerDeps(make_tools(files, static, tool_errors), llm or FakeLLM(lambda s, u, sc: sc(findings=[])),
                        retrieve or (lambda q, lang="python", k=5: []), cfg_ or cfg)  # fmt: skip
        if clock:
            d.clock = clock
        return d

    return factory
