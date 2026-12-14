"""scanner-agent (context/02 section 5.1, context/04 section 3): static tools + RAG-grounded LLM analysis -> candidate findings."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from pydantic import ValidationError

from common.config import Settings, load_config
from common.llm import LLM, AzureLLM, get_llm
from common.logging import get_logger
from common.mcp_client import HttpToolClient, McpToolError, ToolClient
from common.models import Finding
from services.scanner_agent.logic import (
    RISK_REGEX,
    build_rag_query,
    build_system_prompt,
    build_user_prompt,
    est_tokens,
    merge_findings,
    rank_files,
    select_window,
    to_findings,
)  # fmt: skip
from services.scanner_agent.schemas import LLMFindingList

log = get_logger("scanner-agent")

REPO_TOOLS = ["list_files", "read_file", "search_code", "get_file_hash"]
ANALYSIS_TOOLS = ["run_semgrep", "run_bandit", "run_dependency_audit", "run_secret_scan", "run_linter"]
EXTENSIONS = {"python": (".py",), "javascript": (".js", ".jsx", ".ts", ".tsx")}
MAX_READ_LINES = 4000
CHUNK = 400


@dataclass
class ScannerDeps:
    tools: ToolClient
    llm: LLM
    retrieve: Callable[..., list[dict]]
    cfg: Settings
    clock: Callable[[], float] = time.monotonic


class BudgetExceeded(Exception):
    pass


class _Meter:
    """Counts MCP calls and enforces the tool-call limit and the time budget."""

    def __init__(self, tools: ToolClient, max_calls: int, deadline: float, clock: Callable[[], float]):
        self.tools, self.max_calls, self.deadline, self.clock, self.calls = tools, max_calls, deadline, clock, 0

    def call(self, tool: str, **args: Any) -> dict:
        if self.calls >= self.max_calls:
            raise BudgetExceeded("tool call limit")
        if self.clock() >= self.deadline:
            raise BudgetExceeded("time budget")
        self.calls += 1
        return self.tools.call(tool, **args)


def build_llm(cfg: Settings) -> AzureLLM:
    return AzureLLM(cfg)


def default_retrieve(query: str, language: str | None = "python", k: int = 5) -> list[dict]:
    """RAG retrieval (rag.retrieve.retrieve); any failure means 'no passages' - scanning continues ungrounded."""
    try:
        from rag.retrieve import retrieve

        return retrieve(query, language, k)
    except Exception as e:  # noqa: BLE001
        log.warning("rag retrieve unavailable: %s", type(e).__name__)
        return []


def build_deps(cfg: Settings) -> ScannerDeps:
    urls = {t: cfg.repo_mcp_url for t in REPO_TOOLS} | {t: cfg.analysis_mcp_url for t in ANALYSIS_TOOLS}
    return ScannerDeps(HttpToolClient(urls, cfg.internal_api_key), get_llm(cfg), default_retrieve, cfg)


def _read_whole_file(meter: _Meter, scan_id: str, path: str) -> tuple[list[str], bool]:
    first = meter.call("read_file", scan_id=scan_id, path=path, start=1, end=CHUNK)
    total = int(first.get("total_lines", 0))
    lines = {x["n"]: x["text"] for x in first.get("lines", [])}
    cut = total > MAX_READ_LINES
    total = min(total, MAX_READ_LINES)
    start = CHUNK + 1
    while start <= total:
        res = meter.call("read_file", scan_id=scan_id, path=path, start=start, end=min(start + CHUNK - 1, total))
        lines.update({x["n"]: x["text"] for x in res.get("lines", [])})
        start += CHUNK
    return [lines.get(i, "") for i in range(1, total + 1)], cut


def _is_requirements(path: str) -> bool:
    name = path.rsplit("/", 1)[-1].lower()
    return name.startswith("requirements") or name in ("pyproject.toml", "pipfile")


def run_scan(skill: str, inp: dict, deps: ScannerDeps) -> dict:
    cfg, lim = deps.cfg, inp.get("limits") or {}
    cap_tokens = int(lim.get("max_tokens_per_file", cfg.max_tokens_per_file))
    max_calls = int(lim.get("max_tool_calls", cfg.max_tool_calls))
    t0 = deps.clock()
    meter = _Meter(deps.tools, max_calls, t0 + float(lim.get("time_budget_seconds", 120)), deps.clock)
    scan_id, language = inp["scan_id"], inp.get("language", "python")
    diff = skill == "scan_diff"
    entries = inp["files"]
    paths = list(dict.fromkeys(e["path"] for e in entries)) if diff else list(dict.fromkeys(entries))
    patches = {e["path"]: e.get("patch") for e in entries} if diff else {}

    exts = EXTENSIONS.get(language, EXTENSIONS["python"])
    code_files = [p for p in paths if p.endswith(exts)]
    skipped: list[dict] = [
        {"path": p, "reason": "not_source_file"} for p in paths if p not in code_files and not _is_requirements(p)
    ]
    tool_errors: list[dict] = []
    partial = False
    usage = {"prompt_tokens": 0, "completion_tokens": 0}
    static: list[Finding] = []
    scanned: list[str] = []
    llm_findings: list[Finding] = []

    def finish() -> dict:
        merged = merge_findings(static, llm_findings)
        return {
            "candidate_findings": [f.model_dump(mode="json") for f in merged],
            "files_scanned": scanned, "files_skipped": skipped, "tool_errors": tool_errors, "partial": partial,
            "usage": {**usage, "tool_calls": meter.calls},
        }  # fmt: skip

    req_files = [p for p in paths if _is_requirements(p)]
    if not code_files and not (diff and req_files):
        return finish()

    # 1) static analysis tools (deterministic evidence)
    calls: list[tuple[str, dict]] = [("run_semgrep", {"paths": code_files}), ("run_bandit", {"paths": code_files})]
    if not diff:
        calls.append(("run_dependency_audit", {}))
    elif req_files:
        calls.append(("run_dependency_audit", {"paths": req_files}))
    calls += [("run_secret_scan", {"paths": code_files}), ("run_linter", {"paths": code_files})]
    for tool, extra in calls:
        if tool != "run_dependency_audit" and not code_files:
            continue
        try:
            res = meter.call(tool, scan_id=scan_id, **extra)
        except BudgetExceeded:
            partial = True
            break
        except McpToolError as e:
            tool_errors.append({"tool": tool, "code": e.code, "message": e.detail})
            continue
        for err in res.get("errors", []):
            tool_errors.append(
                {"tool": tool, "code": err.get("code", "TOOL_FAILED"), "message": err.get("message", "")}
            )
        for raw in res.get("findings", []):
            try:
                static.append(Finding.model_validate(raw))
            except ValidationError as e:
                tool_errors.append({"tool": tool, "code": "BAD_FINDING", "message": str(e.errors()[0]["msg"])})

    # 2) rank (path hints + one regex search for content hints)
    snippets: dict[str, str] = {}
    if code_files:
        try:
            res = meter.call(
                "search_code", scan_id=scan_id, query=RISK_REGEX, regex=True, glob="**/*.py", max_results=500
            )
            for m in res.get("matches", []):
                snippets[m["path"]] = snippets.get(m["path"], "") + "\n" + m["text"]
        except BudgetExceeded:
            partial = True
        except McpToolError as e:
            tool_errors.append({"tool": "search_code", "code": e.code, "message": e.detail})
    ranked = rank_files(code_files, snippets)
    max_files = cfg.max_files
    for p in ranked[max_files:]:
        skipped.append({"path": p, "reason": "max_files"})
        partial = True
    ranked = ranked[:max_files]

    # 3) LLM analysis per file (read -> RAG -> structured output -> evidence check)
    for i, path in enumerate(ranked):
        out_of_tokens = usage["prompt_tokens"] + usage["completion_tokens"] >= cfg.max_tokens_per_scan
        if partial and meter.calls >= max_calls or out_of_tokens or deps.clock() >= meter.deadline:
            partial = True
            skipped += [{"path": p, "reason": "budget"} for p in ranked[i:]]
            break
        try:
            lines, cut = _read_whole_file(meter, scan_id, path)
        except BudgetExceeded:
            partial = True
            skipped += [{"path": p, "reason": "budget"} for p in ranked[i:]]
            break
        except McpToolError as e:
            tool_errors.append({"tool": "read_file", "code": e.code, "message": e.detail})
            skipped.append({"path": path, "reason": "unreadable"})
            continue
        scanned.append(path)
        mine = [f for f in static if f.file_path == path]
        numbered, truncated = select_window(lines, cap_tokens, [f.start_line for f in mine])
        partial = partial or truncated or cut
        passages = _safe_retrieve(deps, build_rag_query(path, mine), language)
        user = build_user_prompt(path, numbered, mine, passages, patches.get(path), truncated)
        try:
            result, u = deps.llm.structured(build_system_prompt(cfg.prompt_version), user, LLMFindingList)
        except Exception as e:  # noqa: BLE001 - one bad file must not stop the scan
            tool_errors.append(
                {"tool": "llm", "code": "LLM_FAILED", "message": f"{path}: {type(e).__name__}: {e}"[:300]}
            )
            continue
        usage["prompt_tokens"] += u.get("prompt_tokens", est_tokens(user))
        usage["completion_tokens"] += u.get("completion_tokens", 0)
        llm_findings += to_findings(result, path, lines, passages)
    return finish()


def _safe_retrieve(deps: ScannerDeps, query: str, language: str) -> list[dict]:
    try:
        return list(deps.retrieve(query, language, 5))
    except Exception:  # noqa: BLE001
        return []


def run(skill: str, input: dict, deps: ScannerDeps | None = None) -> dict:  # noqa: A002 - contract name
    if skill not in ("scan_files", "scan_diff"):
        raise ValueError(f"unknown skill {skill!r}")
    return run_scan(skill, input, deps or build_deps(load_config("scanner")))
