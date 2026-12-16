"""D19 static checks for the self-hosted VM stack (no Docker engine needed): compose wiring, image prerequisites, env template."""

from pathlib import Path

import yaml

from common.config import load_config

ROOT = Path(__file__).resolve().parents[2]
COMPOSE = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
SVC = COMPOSE["services"]


def test_VM_001_github_mcp_is_optional_and_the_https_proxy_lives_in_its_own_override_file():
    assert "github" in SVC["github-mcp"]["profiles"] and "github-mcp" not in SVC["orchestrator"]["depends_on"]
    https = yaml.safe_load((ROOT / "docker-compose.https.yml").read_text(encoding="utf-8"))
    assert set(https["services"]) == {"caddy"} and "orchestrator:8000" in (ROOT / "infra/Caddyfile").read_text(
        encoding="utf-8"
    )
    assert "caddy" not in SVC


def test_VM_001_uploads_volume_is_writable_for_the_orchestrator_and_read_only_for_repo_mcp():
    assert "uploads:/uploads" in SVC["orchestrator"]["volumes"] and "uploads:/uploads:ro" in SVC["repo-mcp"]["volumes"]
    assert not any("uploads" in v for v in SVC["analysis-mcp"]["volumes"])
    assert "uploads" in COMPOSE["volumes"] and "state" in COMPOSE["volumes"]
    for n in ("orchestrator", "repo-mcp"):
        assert SVC[n]["environment"]["UPLOADS_DIR"] == "/uploads"


def test_VM_002_orchestrator_image_creates_the_dirs_the_non_root_user_writes():
    docker = (ROOT / "services/orchestrator/Dockerfile").read_text(encoding="utf-8")
    assert "mkdir -p /work /state /uploads" in docker and "chown -R app:app /work /state /uploads" in docker
    assert "COPY services ./services" in docker and (ROOT / "services/orchestrator/static/index.html").is_file()


def test_VM_002_every_image_requirements_file_has_opentelemetry_because_common_imports_it():
    for req in [*ROOT.glob("services/*/requirements.txt"), *ROOT.glob("mcp_servers/*/requirements.txt")]:
        text = req.read_text(encoding="utf-8").lower()
        assert "opentelemetry-api" in text and "opentelemetry-sdk" in text, req


def test_VM_003_env_vm_template_is_local_only_and_boots_every_in_process_service():
    text = (ROOT / ".env.vm.example").read_text(encoding="utf-8")
    assert "STORE_BACKEND=local" in text and "RAG_BACKEND=local" in text and "REPORT_BACKEND=local" in text
    for line in text.splitlines():  # a template: no real secret values
        k, _, v = line.partition("=")
        if k in ("API_KEY", "REVIEWER_KEY", "INTERNAL_API_KEY", "WEBHOOK_SECRET", "AOAI_API_KEY", "GITHUB_PRIVATE_KEY"):
            assert v == "", k
    env = dict(INTERNAL_API_KEY="i" * 20, API_KEY="a" * 20, REVIEWER_KEY="r" * 20, WEBHOOK_SECRET="w" * 20,
               AOAI_ENDPOINT="https://x/", AOAI_API_VERSION="v", STORE_BACKEND="local", RAG_BACKEND="local", REPORT_BACKEND="local")  # fmt: skip
    for svc in (
        "orchestrator",
        "scanner",
        "validator",
        "report",
        "report_validator",
        "pr_gate",
        "repo_mcp",
        "analysis_mcp",
    ):
        load_config(svc, env=env, dotenv_path=None)


def test_VM_003_docs_for_the_vm_and_github_app_exist_and_cover_the_steps():
    vm = (ROOT / "docs/deploy-vm.md").read_text(encoding="utf-8")
    for needle in (
        "docker compose up -d --build",
        "rag.ingest",
        ".env.vm.example",
        "--profile github",
        "docker-compose.https.yml",
    ):
        assert needle in vm, needle
    gh = (ROOT / "docs/github-app-setup.md").read_text(encoding="utf-8")
    for needle in (
        "Checks: Read and write",
        "Pull request",
        "WEBHOOK_SECRET",
        "GITHUB_INSTALLATION_ID",
        "branch protection",
    ):
        assert needle.lower() in gh.lower(), needle


def test_VM_002_dockerignore_lets_the_seeded_repo_into_the_build_context():
    ignore = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    assert "evaluation" in ignore and ignore.index("!evaluation/seeded_repo") > ignore.index("evaluation")
    assert not list((ROOT / "evaluation" / "seeded_repo").rglob("tests"))
