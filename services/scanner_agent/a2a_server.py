"""scanner-agent A2A server (a2a-sdk 1.4.1): wraps agent.run(skill, input, deps). Port 8001; contract context/02 section 5."""

from __future__ import annotations

import os

from common.a2a_common import create_agent_app
from common.config import Settings, load_config
from common.logging import get_logger
from common.telemetry import init_telemetry
from services.scanner_agent import agent

NAME = "scanner-agent"
DESCRIPTION = "Finds candidate vulnerabilities, bugs and code smells with static tools plus LLM triage."
SKILLS = [
    ("scan_files", "Scan files", "Scan whole files and return candidate findings."),
    ("scan_diff", "Scan diff", "Scan changed files of a pull request, focusing on the patch."),
]


def create_app(cfg: Settings | None = None, deps=None):
    cfg = cfg or load_config("scanner")
    deps = deps if deps is not None else agent.build_deps(cfg)
    url = os.environ.get("PUBLIC_URL") or f"http://localhost:{os.environ.get('PORT', '8001')}"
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

    get_logger(NAME).info("starting", extra={"port": os.environ.get("PORT", "8001")})
    init_telemetry("scanner-agent")
    uvicorn.run(create_app(), host="0.0.0.0", port=int(os.environ.get("PORT", "8001")))  # noqa: S104
