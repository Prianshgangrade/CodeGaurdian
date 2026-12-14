"""Live-run helpers: build the real chat model / retriever from the environment, and probe whether chat works at all."""

from __future__ import annotations

from pydantic import BaseModel

from common.config import Settings, load_config
from common.llm import LLM, get_llm


class _Ping(BaseModel):
    ok: bool


def live_settings() -> Settings:
    return load_config("common")  # .env + environment; raises ConfigError if unreadable


def probe_chat(cfg: Settings | None = None) -> tuple[bool, str]:
    """(True, '') when one tiny structured call to the configured chat deployment succeeds, else (False, reason)."""
    try:
        cfg = cfg or live_settings()
        if not cfg.aoai_endpoint:
            return False, "AOAI_ENDPOINT not set"
        llm: LLM = get_llm(cfg)
        llm.structured("Reply with ok=true.", "ping", _Ping)
        return True, ""
    except Exception as e:  # noqa: BLE001 - any failure (no role, no network, no endpoint) means: do not run live
        return False, f"{type(e).__name__}: {e}"[:300]
