"""How the orchestrator reaches the five agents (context/01 D12). Same inputs/outputs in both modes."""

from __future__ import annotations

from typing import Protocol

# agent name -> skills (context/02 section 5)
AGENTS = {
    "scanner": ["scan_files", "scan_diff"],
    "validator": ["validate_findings"],
    "report": ["build_report"],
    "report-validator": ["validate_report"],
    "pr-gate": ["decide_pr", "publish_result"],
}


class AgentError(Exception):
    """kind: 'unreachable' (timeout / connection) or 'failed' (the agent answered with a failure)."""

    def __init__(self, kind: str, agent: str, detail: str):
        super().__init__(f"{agent}: {kind}: {detail}")
        self.kind, self.agent, self.detail = kind, agent, detail


class AgentClient(Protocol):
    def call(self, agent: str, skill: str, input: dict) -> dict: ...
