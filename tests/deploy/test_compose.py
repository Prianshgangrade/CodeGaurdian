"""DEP-003: docker-compose.yml structure (docker compose config -q validates the syntax in the test_cmd)."""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
NINE = {"orchestrator", "scanner-agent", "validator-agent", "report-agent", "report-validator-agent", "pr-gate-agent",
        "repo-mcp", "analysis-mcp", "github-mcp"}  # fmt: skip


def _compose() -> dict:
    return yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))


def test_DEP_003_defines_all_nine_services_with_builds():
    c = _compose()
    assert set(c["services"]) == NINE
    for name, svc in c["services"].items():
        assert svc["build"]["dockerfile"].endswith("/Dockerfile") and svc["build"]["context"] == ".", name


def test_DEP_003_shared_work_volume_repo_rw_analysis_ro():
    c = _compose()
    assert "work" in c["volumes"]
    assert "work:/work" in c["services"]["repo-mcp"]["volumes"]
    assert "work:/work:ro" in c["services"]["analysis-mcp"]["volumes"]
    for name, svc in c["services"].items():
        if name not in ("repo-mcp", "analysis-mcp"):
            assert not any(str(v).startswith("work:") for v in svc.get("volumes", [])), name


def test_DEP_003_env_from_dotenv_and_only_orchestrator_publishes_a_port():
    c = _compose()
    for name, svc in c["services"].items():
        envf = svc["env_file"]
        assert any((e if isinstance(e, str) else e["path"]) == ".env" for e in envf), name
        if name == "orchestrator":
            assert svc["ports"] == ["8000:8000"]
        else:
            assert "ports" not in svc, f"{name} must not publish a host port"
    assert not any(k.lower().endswith(("key", "secret", "token")) and v for s in c["services"].values()
                   for k, v in s["environment"].items() if isinstance(v, str) and not v.startswith("${")), "no literal secrets"  # fmt: skip


def test_DEP_003_agents_are_a2a_profile_and_inprocess_is_default():
    c = _compose()
    for name in NINE - {"orchestrator", "repo-mcp", "analysis-mcp", "github-mcp"}:
        assert c["services"][name]["profiles"] == ["a2a"]
    assert "AGENT_MODE:-inprocess" in str(c["x-common-env"]["AGENT_MODE"])
