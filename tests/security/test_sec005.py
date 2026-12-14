"""SEC-005 least privilege (the boundary scan itself is run by the test_cmd: `dispatch.py check-boundaries`)."""

import re
import subprocess
from pathlib import Path

import yaml

from harness.hooks.dispatch import find_bash

ROOT = Path(__file__).resolve().parents[2]
APP_CREDS = re.compile(r"github_private_key|github_app_id|github_installation_id", re.I)
READ_TOKEN = re.compile(r"github_read_token", re.I)


def py_files(*parts: str):
    for p in ROOT.joinpath(*parts).rglob("*.py"):
        if "tests" not in p.parts and ".venv" not in p.parts:
            yield p


def users_of(rx: re.Pattern) -> set[str]:
    out = set()
    for top in ("services", "mcp_servers", "common", "rag", "evaluation"):
        for p in py_files(top):
            if rx.search(p.read_text(encoding="utf-8", errors="ignore")):
                out.add(p.relative_to(ROOT).as_posix())
    return out


def test_SEC_005_only_github_mcp_reads_github_app_credentials():
    users = users_of(APP_CREDS)
    assert users, "github-mcp must read the App credentials"
    assert all(u.startswith("mcp_servers/github_mcp/") or u == "common/config.py" for u in users), users
    assert any(u.startswith("mcp_servers/github_mcp/") for u in users)


def test_SEC_005_repo_mcp_uses_only_the_read_token():
    assert not any(u.startswith("mcp_servers/repo_mcp/") for u in users_of(APP_CREDS))
    read_users = users_of(READ_TOKEN)
    assert any(u.startswith("mcp_servers/repo_mcp/") for u in read_users)
    assert all(u.startswith("mcp_servers/repo_mcp/") or u == "common/config.py" for u in read_users), read_users
    api = users_of(re.compile(r"api\.github\.com"))
    assert api and all(u.startswith("mcp_servers/github_mcp/") or u == "common/config.py" for u in api), api


def test_SEC_005_compose_publishes_only_the_orchestrator_port():
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    published = [name for name, svc in compose["services"].items() if svc.get("ports")]
    assert published == ["orchestrator"]


def test_SEC_005_deploy_script_gives_external_ingress_only_to_the_orchestrator():
    script = ROOT / "infra" / "deploy.sh"
    assert script.exists(), "infra/deploy.sh is required by SEC-005 (built in the deploy stage, DEP-005)"
    r = subprocess.run(
        [find_bash(), str(script), "--dry-run", "--rg", "rg-test"], capture_output=True, text=True, cwd=ROOT, timeout=60
    )
    assert r.returncode == 0, r.stderr
    text = r.stdout.replace("\\\n", " ")
    apps = {}
    for line in text.splitlines():
        if "containerapp create" in line or "containerapp update" in line:
            name = re.search(r"(?:--name|-n)\s+(\S+)", line)
            ing = re.search(r"--ingress\s+(\w+)", line)
            if name and ing:
                apps[name.group(1)] = ing.group(1)
    assert len(apps) >= 9, apps
    external = {n for n, i in apps.items() if i == "external"}
    assert len(external) == 1 and "orchestrator" in next(iter(external)), apps
    assert all(i == "internal" for n, i in apps.items() if n not in external)


def test_SEC_005_agents_do_not_spawn_processes():
    # only MCP servers may spawn processes: nothing under services/ imports subprocess
    for p in py_files("services"):
        assert "subprocess" not in p.read_text(encoding="utf-8"), p
