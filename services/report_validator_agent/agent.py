"""report-validator-agent (context/02 section 5.4): mechanical checks in Python, judgement via LLM or Foundry."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from common.config import Settings, load_config
from common.llm import add_usage, get_llm
from common.mcp_client import HttpToolClient, ToolClient

from .checks import run_mechanical
from .judge import FoundryJudge, Judge, LLMJudge, clean, sample_findings


@dataclass
class Deps:
    tools: ToolClient
    judge: Judge


def build_deps(cfg: Settings | None = None) -> Deps:
    cfg = cfg or load_config("report_validator")
    tools = HttpToolClient({"read_file": cfg.repo_mcp_url, "list_files": cfg.repo_mcp_url}, cfg.internal_api_key)
    judge: Judge = FoundryJudge(cfg) if cfg.foundry_agent_id else LLMJudge(get_llm(cfg))
    return Deps(tools=tools, judge=judge)


class _Counting:
    def __init__(self, tools: ToolClient):
        self.tools, self.n = tools, 0

    def call(self, tool: str, **args: Any) -> dict:
        self.n += 1
        return self.tools.call(tool, **args)

    def list_tools(self) -> list[str]:
        return self.tools.list_tools()


def validate_report(scan_id: str, report: dict, deps: Deps) -> dict:
    usage = {"prompt_tokens": 0, "completion_tokens": 0, "tool_calls": 0}
    tools = _Counting(deps.tools)
    defects, checks = run_mechanical(scan_id, report, tools)
    usage["tool_calls"] = tools.n
    if defects:
        checks.append({"name": "judgement", "passed": False, "detail": "not run: mechanical defects present"})
    else:
        findings = [f for f in report.get("findings", []) if isinstance(f, dict)]
        sample = sample_findings(findings)
        if sample:
            result, u = deps.judge.judge(report.get("summary") or {}, sample)
            usage = {**usage, **add_usage(usage, u)}
            defects = clean(result, {f["id"] for f in sample if "id" in f})
            checks.append(
                {
                    "name": "judgement",
                    "passed": not defects,
                    "detail": f"{len(sample)} finding(s) judged, {len(defects)} defect(s)",
                }
            )
        else:
            checks.append({"name": "judgement", "passed": True, "detail": "no findings to judge"})
    return {"status": "defects" if defects else "approved", "defects": defects, "checks": checks, "usage": usage}


def run(skill: str, input: dict, deps: Deps | None = None) -> dict[str, Any]:  # noqa: A002 - contract name
    if skill != "validate_report":
        raise ValueError(f"unknown skill {skill!r}")
    return validate_report(input["scan_id"], input["report"], deps or build_deps())
