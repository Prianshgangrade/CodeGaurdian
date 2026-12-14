import pytest

from common.config import Settings
from common.llm import FakeLLM
from common.mcp_client import LocalToolClient, McpToolError
from common.memory import FeedbackMemory
from common.stores import LocalDocStore
from services.validator_agent.agent import ValidatorDeps
from services.validator_agent.schemas import Verdict

REPO = "o/r"
SCAN_ID = "11111111-1111-4111-8111-111111111111"
EVIDENCE = "query = \"SELECT * FROM users WHERE name = '%s'\" % name"


def code_file(sql_line: int = 100, total: int = 200) -> str:
    lines = [f"x{i} = {i}" for i in range(1, total + 1)]
    lines[sql_line - 1] = "    " + EVIDENCE
    return "\n".join(lines) + "\n"


def candidate(
    i="tmp-1",
    path="app/db.py",
    start=100,
    end=100,
    evidence=EVIDENCE,
    cwe="CWE-89",
    severity="critical",
    citations=None,
):
    return {"id": i, "category": "vulnerability", "severity": severity, "title": "SQL injection", "file_path": path,
            "start_line": start, "end_line": end, "evidence": evidence, "explanation": "string-formatted query", "rule_id": "B608",
            "cwe": cwe, "owasp": None, "suggested_fix": "parameterise", "confidence": 0.0, "validated": False, "origin": "static",
            "citations": citations or []}  # fmt: skip


def verdict(**kw):
    return Verdict(**{"is_real": True, "reachable": True, "mitigated": False, "severity": "critical", "confidence": 0.9,
                      "justification": "user input reaches the query", **kw})  # fmt: skip


def make_tools(files):
    def read_file(scan_id, path, start=1, end=200):
        if path not in files:
            raise McpToolError("NOT_FOUND", path)
        lines = files[path].splitlines()
        end = min(end, len(lines))
        return {"path": path, "start_line": start, "end_line": end, "total_lines": len(lines),
                "lines": [{"n": i, "text": lines[i - 1]} for i in range(start, end + 1)]}  # fmt: skip

    return LocalToolClient({"read_file": read_file})


@pytest.fixture
def memory(tmp_path):
    return FeedbackMemory(LocalDocStore(tmp_path / "v.db"))


@pytest.fixture
def make_deps(memory):
    def factory(files=None, verdicts=None, retrieve=None, llm=None):
        files = files if files is not None else {"app/db.py": code_file()}
        llm = llm or FakeLLM(verdicts if verdicts is not None else (lambda s, u, sc: verdict()))
        return ValidatorDeps(make_tools(files), llm, retrieve or (lambda q, lang="python", k=4: []), memory, Settings())

    return factory
