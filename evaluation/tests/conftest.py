import pytest

from mcp_servers.analysis_mcp import tools as analysis_tools


@pytest.fixture
def fast_tools(monkeypatch):
    """Offline dry tests: skip the real analysers (semgrep etc. take a minute per scan); the LLM path is what is exercised."""
    monkeypatch.setattr(
        analysis_tools,
        "run_tool",
        lambda tool, work_dir, scan_id, paths=None: {
            "tool": tool,
            "version": "stub",
            "findings": [],
            "errors": [],
            "duration_ms": 0,
        },
    )


def live_or_skip():
    """(cfg, llm) for a live run; skips the test when the chat deployment is not reachable (e.g. role not assigned yet)."""
    from common.llm import get_llm
    from evaluation.live import live_settings, probe_chat

    try:
        cfg = live_settings()
    except Exception as e:  # noqa: BLE001
        pytest.skip(f"no config: {e}")
    ok, why = probe_chat(cfg)
    if not ok:
        pytest.skip(f"chat model not reachable: {why}")
    return cfg, get_llm(cfg)
