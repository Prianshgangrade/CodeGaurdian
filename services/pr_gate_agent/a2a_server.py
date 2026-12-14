"""pr-gate-agent A2A server (a2a-sdk 1.4.1): wraps agent.run(skill, input, deps). Port 8005; contract context/02 section 5."""

from __future__ import annotations

import os

from common.a2a_common import create_agent_app
from common.config import Settings, load_config
from common.logging import get_logger
from common.telemetry import init_telemetry
from services.pr_gate_agent import agent

NAME = "pr-gate-agent"
DESCRIPTION = "Deterministic pull request gate decision and publication to GitHub."
SKILLS = [
    ("decide_pr", "Decide PR", "Apply the gate policy to validated findings (no LLM)."),
    ("publish_result", "Publish result", "Publish the decision as check run, annotations, review and comment."),
]


def create_app(cfg: Settings | None = None, deps=None):
    cfg = cfg or load_config("pr_gate")
    deps = deps if deps is not None else agent.build_deps(cfg)
    url = os.environ.get("PUBLIC_URL") or f"http://localhost:{os.environ.get('PORT', '8005')}"
    return create_agent_app(
        NAME,
        NAME,
        DESCRIPTION,
        SKILLS,
        lambda skill, inp: agent.run(skill, inp, deps),
        lambda: cfg.internal_api_key,
        url,
    )


if __name__ == "__main__":
    import uvicorn

    get_logger(NAME).info("starting", extra={"port": os.environ.get("PORT", "8005")})
    init_telemetry("pr-gate-agent")
    uvicorn.run(create_app(), host="0.0.0.0", port=int(os.environ.get("PORT", "8005")))  # noqa: S104
