"""Pick the agent client by AGENT_MODE (context/01 D12)."""

from __future__ import annotations

from common.config import Settings


def make_agents(cfg: Settings):
    if cfg.agent_mode == "a2a":
        from services.orchestrator.clients.a2a import A2AAgents

        return A2AAgents(cfg)
    if cfg.agent_mode == "inprocess":
        from services.orchestrator.clients.inprocess import InProcessAgents

        return InProcessAgents(cfg)
    raise ValueError(f"AGENT_MODE must be inprocess or a2a, got {cfg.agent_mode!r}")
