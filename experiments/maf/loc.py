"""Count real lines of code (no blanks, comments or docstrings) for docs/langgraph-vs-maf.md: `python -m experiments.maf.loc`."""

import ast
import io
import tokenize
from pathlib import Path

GROUPS = {
    "LangGraph pipeline (services/orchestrator/graph.py)": ["services/orchestrator/graph.py"],
    "LangGraph PR gate agent (services/pr_gate_agent/agent.py)": ["services/pr_gate_agent/agent.py"],
    "MAF PR gate agent (experiments/maf/pr_gate.py)": ["experiments/maf/pr_gate.py"],
    "MAF workflows (experiments/maf/workflows.py)": ["experiments/maf/workflows.py"],
}


def loc(path: str) -> int:
    src = Path(path).read_text(encoding="utf-8")
    doc_lines: set[int] = set()
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.body:
            first = node.body[0]
            if (
                isinstance(first, ast.Expr)
                and isinstance(getattr(first, "value", None), ast.Constant)
                and isinstance(first.value.value, str)
            ):
                doc_lines.update(range(first.lineno, first.end_lineno + 1))
    code_lines = {
        t.start[0]
        for t in tokenize.generate_tokens(io.StringIO(src).readline)
        if t.type
        not in (tokenize.COMMENT, tokenize.NL, tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT, tokenize.ENDMARKER)
    }
    return len(code_lines - doc_lines)


if __name__ == "__main__":
    for name, files in GROUPS.items():
        print(f"{sum(loc(f) for f in files):5d}  {name}")
