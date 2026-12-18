"""AGENT_MODE=inprocess: call each agent's run(skill, input, deps) directly. The single allowed cross-service import."""

from __future__ import annotations

import importlib
from typing import Any

from common.config import Settings
from common.telemetry import get_tracer, span_error
from services.orchestrator.clients.agents import AGENTS, AgentError

_MODULES = {
    "scanner": "services.scanner_agent.agent",
    "validator": "services.validator_agent.agent",
    "report": "services.report_agent.agent",
    "report-validator": "services.report_validator_agent.agent",
    "pr-gate": "services.pr_gate_agent.agent",
}


class InProcessAgents:
    def __init__(self, cfg: Settings, deps: dict[str, Any] | None = None):
        """`deps` pre-seeds an agent's dependencies (tests inject fake tool clients); others come from build_deps(cfg)."""
        self.cfg = cfg
        self._mods: dict[str, Any] = {}
        self._deps: dict[str, Any] = dict(deps or {})

    def _load(self, agent: str):
        if agent not in self._mods:
            if agent not in _MODULES:
                raise AgentError("failed", agent, "unknown agent")
            self._mods[agent] = importlib.import_module(_MODULES[agent])
            if agent not in self._deps:
                self._deps[agent] = self._mods[agent].build_deps(self.cfg)
        return self._mods[agent], self._deps[agent]

    def call(self, agent: str, skill: str, input: dict) -> dict:
        if agent not in AGENTS or skill not in AGENTS[agent]:
            raise AgentError("failed", agent, f"unknown skill {skill!r}")
        attrs = {"cg.agent": agent, "cg.skill": skill, "cg.mode": "inprocess"}
        if isinstance(input.get("scan_id"), str) and input["scan_id"]:
            attrs["cg.scan_id"] = input["scan_id"]
        with get_tracer("codeguardian").start_as_current_span(f"a2a.{agent}.{skill}", attributes=attrs) as span:
            try:
                mod, deps = self._load(agent)
                return mod.run(skill, input, deps)
            except AgentError as e:
                span_error(span, e)
                raise
            except Exception as e:  # noqa: BLE001 - any agent crash is a failed task, never an orchestrator crash
                span_error(span, e)
                raise AgentError("failed", agent, f"{type(e).__name__}: {e}") from e
