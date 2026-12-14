"""Idempotent Cosmos init: python infra/init_cosmos.py  (env: COSMOS_ENDPOINT, COSMOS_DB). Verifies first, creates only what is missing."""

from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common.azure_clients import cosmos_client  # noqa: E402
from common.config import load_config  # noqa: E402
from common.cosmos_store import CosmosInitError, ensure_containers  # noqa: E402


def main() -> int:
    cfg = load_config("common", dotenv_path=None if os.environ.get("COSMOS_ENDPOINT") else ".env")
    try:
        result = ensure_containers(cosmos_client(cfg), cfg.cosmos_db)
    except CosmosInitError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        return 1
    for name, state in result.items():
        print(f"{name}: {state}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
