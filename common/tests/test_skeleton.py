import re
from pathlib import Path

import yaml

from common.config import parse_dotenv

ROOT = Path(__file__).resolve().parents[2]
DIRS = [
    "common",
    "rag/data",
    "mcp_servers/repo_mcp",
    "mcp_servers/analysis_mcp",
    "mcp_servers/github_mcp",
    "services/orchestrator",
    "services/scanner_agent",
    "services/validator_agent",
    "services/report_agent",
    "services/report_validator_agent",
    "services/pr_gate_agent",
    "experiments/maf",
    "evaluation/seeded_repo",
    "tests/a2a",
    "tests/security",
    "tests/obs",
    "tests/e2e",
    "infra",
    "docs",
    "context",
    "harness",
]
PACKAGES = [
    "common",
    "rag",
    "services",
    "mcp_servers",
    "services/orchestrator",
    "services/scanner_agent",
    "services/validator_agent",
    "services/report_agent",
    "services/report_validator_agent",
    "services/pr_gate_agent",
    "mcp_servers/repo_mcp",
    "mcp_servers/analysis_mcp",
    "mcp_servers/github_mcp",
]


def _context_env_keys() -> set[str]:
    text = (ROOT / "context" / "01-architecture.md").read_text(encoding="utf-8")
    section = text.split("## 4.")[1].split("## 5.")[0]
    keys: set[str] = set()
    for line in section.splitlines():
        if line.startswith("|") and not line.startswith("|---") and not line.startswith("| Key"):
            keys |= set(re.findall(r"`([A-Z][A-Z0-9_]+)`", line.split("|")[1]))
    return keys


def test_COM_001_skeleton_exists():
    for d in DIRS:
        assert (ROOT / d).is_dir(), f"missing dir {d}"
    for p in PACKAGES:
        assert (ROOT / p / "__init__.py").is_file(), f"missing {p}/__init__.py"
    assert (ROOT / "pyproject.toml").is_file() and (ROOT / "requirements.txt").is_file()


def test_COM_001_gitignore_ignores_env():
    lines = (ROOT / ".gitignore").read_text(encoding="utf-8").split()
    assert ".env" in lines and "!.env.example" in lines


def test_COM_001_env_example_lists_every_context_key():
    expected = _context_env_keys()
    assert len(expected) > 40, "failed to parse context/01 section 4"
    have = set(parse_dotenv(ROOT / ".env.example"))
    assert not expected - have, f".env.example is missing: {sorted(expected - have)}"


def test_COM_008_precommit_has_ruff_and_gitleaks():
    cfg = yaml.safe_load((ROOT / ".pre-commit-config.yaml").read_text(encoding="utf-8"))
    ids = {h["id"] for repo in cfg["repos"] for h in repo["hooks"]}
    assert {"ruff", "ruff-format", "gitleaks"} <= ids
