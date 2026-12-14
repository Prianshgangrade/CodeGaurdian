"""Create (idempotently) the Foundry agent `report-validator` with the context/04 section 5 checklist as instructions (FND-001).

    python infra/foundry_setup.py --dry-run     # print what would happen, touch nothing
    python infra/foundry_setup.py               # create / update the agent (needs az login + a Foundry project)
Env: FOUNDRY_PROJECT_ENDPOINT (e.g. https://<account>.services.ai.azure.com/api/projects/<project>), CHAT_DEPLOYMENT (model).
azure-ai-projects 2.x addresses an agent by NAME, so put `FOUNDRY_AGENT_ID=report-validator` in .env afterwards.
Re-running with unchanged instructions/model creates nothing; changed ones create a new immutable version.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from services.report_validator_agent.judge import FOUNDRY_INSTRUCTIONS  # noqa: E402

AGENT_NAME = "report-validator"
DESCRIPTION = "CodeGuardian AI report validator: judgement checks (explanation, fix, clarity) on a finished report."


def ensure_agent(project: Any, model: str, instructions: str = FOUNDRY_INSTRUCTIONS, name: str = AGENT_NAME) -> dict:
    """Create-or-reuse. Returns {name, id, version, action: created|updated|unchanged}."""
    from azure.core.exceptions import ResourceNotFoundError

    try:
        existing = project.agents.get(name)
    except ResourceNotFoundError:
        existing = None
    if existing is not None:
        d = existing.versions.latest.definition
        if getattr(d, "instructions", None) == instructions and getattr(d, "model", None) == model:
            return {"name": name, "id": existing.id, "version": existing.versions.latest.version, "action": "unchanged"}
    from azure.ai.projects.models import PromptAgentDefinition

    ver = project.agents.create_version(
        agent_name=name,
        definition=PromptAgentDefinition(model=model, instructions=instructions),
        description=DESCRIPTION,
    )
    return {
        "name": name,
        "id": ver.id,
        "version": ver.version,
        "action": "updated" if existing is not None else "created",
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    endpoint, model = os.environ.get("FOUNDRY_PROJECT_ENDPOINT", ""), os.environ.get("CHAT_DEPLOYMENT", "")
    if a.dry_run:
        print(
            f"[dry-run] would create-or-reuse Foundry agent '{AGENT_NAME}' in project {endpoint or '<FOUNDRY_PROJECT_ENDPOINT unset>'}"
        )
        print(f"[dry-run] model deployment: {model or '<CHAT_DEPLOYMENT unset>'}")
        print(f"[dry-run] instructions ({len(FOUNDRY_INSTRUCTIONS)} chars):\n{FOUNDRY_INSTRUCTIONS}")
        return 0
    if not endpoint or not model:
        print("FOUNDRY_PROJECT_ENDPOINT and CHAT_DEPLOYMENT must be set", file=sys.stderr)
        return 2
    from azure.ai.projects import AIProjectClient

    from common.azure_clients import credential

    res = ensure_agent(AIProjectClient(endpoint=endpoint, credential=credential()), model)
    print(f"{res['action']}: agent '{res['name']}' id={res['id']} version={res['version']}")
    print(f"FOUNDRY_AGENT_ID={res['name']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
