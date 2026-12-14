"""DEP-001: every deployable folder has a hardened Dockerfile and pinned requirements (static check, no docker needed)."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEPLOYABLE = {
    "services/orchestrator": 8000, "services/scanner_agent": 8001, "services/validator_agent": 8002,
    "services/report_agent": 8003, "services/report_validator_agent": 8004, "services/pr_gate_agent": 8005,
    "mcp_servers/repo_mcp": 8101, "mcp_servers/analysis_mcp": 8102, "mcp_servers/github_mcp": 8103,
}  # fmt: skip
SECRET_RE = re.compile(r"(?i)(password|secret|token|api[_-]?key|private[_-]?key|AccountKey)\s*[=:]\s*\S{6,}")


def _text(folder: str) -> str:
    return (ROOT / folder / "Dockerfile").read_text(encoding="utf-8")


def test_DEP_001_every_deployable_folder_has_a_dockerfile():
    for d in DEPLOYABLE:
        assert (ROOT / d / "Dockerfile").is_file(), f"{d}/Dockerfile missing"


def test_DEP_001_slim_python_base_non_root_user_and_health_check():
    for d, port in DEPLOYABLE.items():
        t = _text(d)
        assert re.search(r"^FROM python:3\.12-slim\b", t, re.M), f"{d}: base must be python:3.12-slim"
        users = re.findall(r"^USER\s+(\S+)", t, re.M)
        assert users and users[-1] not in ("root", "0"), f"{d}: must end as a non-root USER"
        assert re.search(r"^HEALTHCHECK\b[\s\S]*?/health", t, re.M), f"{d}: HEALTHCHECK on /health missing"
        assert f"PORT={port}" in t and f"EXPOSE {port}" in t, f"{d}: port {port} (context/01 section 1)"
        assert re.search(r"^CMD \[", t, re.M)


def test_DEP_001_requirements_are_pinned():
    for d in DEPLOYABLE:
        req = ROOT / d / "requirements.txt"
        assert req.is_file(), f"{d}/requirements.txt missing"
        lines = [
            ln.strip() for ln in req.read_text(encoding="utf-8").splitlines() if ln.strip() and not ln.startswith("#")
        ]
        assert lines, d
        for ln in lines:
            assert re.match(r"^[A-Za-z0-9_.\-\[\]]+==\S+$", ln), f"{d}: {ln!r} is not pinned with =="
        assert f"{d}/requirements.txt" in _text(d), f"{d}: Dockerfile must install its own requirements.txt"


def test_DEP_001_no_secrets_in_dockerfiles():
    for d in DEPLOYABLE:
        for n, line in enumerate(_text(d).splitlines(), 1):
            if line.lstrip().startswith("#"):
                continue
            assert not SECRET_RE.search(line), f"{d}/Dockerfile:{n} looks like a secret"
            assert not re.match(r"^\s*(ENV|ARG)\s+\S*(KEY|SECRET|TOKEN|PASSWORD)\S*\s*=", line, re.I), (
                f"{d}/Dockerfile:{n}"
            )


def test_DEP_001_images_carry_what_they_run():
    ana = _text("mcp_servers/analysis_mcp")
    assert "gitleaks" in ana and "sha256sum -c" in ana  # binary is checksum-verified
    reqs = (ROOT / "mcp_servers/analysis_mcp/requirements.txt").read_text(encoding="utf-8").lower()
    for tool in ("semgrep", "bandit", "pip-audit", "ruff"):
        assert tool in reqs
    assert "git" in _text("mcp_servers/repo_mcp") and "apt-get install" in _text("mcp_servers/repo_mcp")
    assert "COPY common" in _text("services/scanner_agent") and "COPY rag" in _text("services/scanner_agent")
    assert "COPY services ./services" in _text(
        "services/orchestrator"
    )  # in-process agents live in the orchestrator image
    ignore = (ROOT / ".dockerignore").read_text(encoding="utf-8")
    assert ".env" in ignore and ".venv" in ignore
