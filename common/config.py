"""Config loader (context/01 section 4). Reads os.environ plus a local .env; fails fast naming every missing required key."""

from __future__ import annotations

import os
from pathlib import Path

from pydantic import BaseModel

SECRET_KEYS = (
    "WEBHOOK_SECRET",
    "GITHUB_PRIVATE_KEY",
    "GITHUB_READ_TOKEN",
    "INTERNAL_API_KEY",
    "API_KEY",
    "REVIEWER_KEY",
    "AOAI_API_KEY",
)

# service -> env keys that must be present (non-empty) for it to start
REQUIRED: dict[str, list[str]] = {
    "common": [],
    "orchestrator": ["COSMOS_ENDPOINT", "INTERNAL_API_KEY", "API_KEY", "REVIEWER_KEY", "WEBHOOK_SECRET"],
    "scanner": ["AOAI_ENDPOINT", "AOAI_API_VERSION", "SEARCH_ENDPOINT", "INTERNAL_API_KEY"],
    "validator": ["AOAI_ENDPOINT", "AOAI_API_VERSION", "SEARCH_ENDPOINT", "COSMOS_ENDPOINT", "INTERNAL_API_KEY"],
    "report": ["COSMOS_ENDPOINT", "BLOB_ACCOUNT_URL", "INTERNAL_API_KEY"],
    "report_validator": ["AOAI_ENDPOINT", "AOAI_API_VERSION", "INTERNAL_API_KEY"],
    "pr_gate": ["INTERNAL_API_KEY"],
    "repo_mcp": ["INTERNAL_API_KEY"],
    "analysis_mcp": ["INTERNAL_API_KEY"],
    "github_mcp": ["INTERNAL_API_KEY", "GITHUB_APP_ID", "GITHUB_INSTALLATION_ID", "GITHUB_PRIVATE_KEY"],
    "rag": ["AOAI_ENDPOINT", "AOAI_API_VERSION", "SEARCH_ENDPOINT"],
}


# Keys that are not needed when the matching backend switch is EXPLICITLY set to `local` (D14, D19): a self-hosted VM
# with no Cosmos / AI Search / Blob account. Unset switches keep the strict Azure requirements.
LOCAL_OPTIONAL = {
    "STORE_BACKEND": ("COSMOS_ENDPOINT",),
    "RAG_BACKEND": ("SEARCH_ENDPOINT",),
    "REPORT_BACKEND": ("BLOB_ACCOUNT_URL",),
}


class ConfigError(Exception):
    pass


class Settings(BaseModel):
    # Azure OpenAI
    aoai_endpoint: str | None = None
    aoai_api_key: str | None = None  # local-dev fallback only (D18); unset => keyless Entra auth
    aoai_api_version: str | None = None
    chat_deployment: str = "chat"
    embed_deployment: str = "embed"
    # Search / Cosmos / Blob / Key Vault
    search_endpoint: str | None = None
    search_index: str = "security-kb"
    semantic_index: str = "findings-semantic"
    cosmos_endpoint: str | None = None
    cosmos_db: str = "codeguardian"
    blob_account_url: str | None = None
    report_container: str = "reports"
    keyvault_url: str | None = None
    # secrets: never a default value
    webhook_secret: str | None = None
    github_app_id: str | None = None
    github_installation_id: str | None = None
    github_private_key: str | None = None
    github_read_token: str | None = None
    github_api_url: str = (
        "https://api.github.com"  # GitHub Enterprise, or the offline PR demo's mock (scripts/pr_demo.py)
    )
    internal_api_key: str | None = None
    api_key: str | None = None
    reviewer_key: str | None = None
    # endpoints
    repo_mcp_url: str = "http://localhost:8101/mcp"
    analysis_mcp_url: str = "http://localhost:8102/mcp"
    github_mcp_url: str = "http://localhost:8103/mcp"
    scanner_a2a_url: str = "http://localhost:8001"
    validator_a2a_url: str = "http://localhost:8002"
    report_a2a_url: str = "http://localhost:8003"
    report_validator_a2a_url: str = "http://localhost:8004"
    prgate_a2a_url: str = "http://localhost:8005"
    agent_mode: str = "inprocess"
    foundry_project_endpoint: str = ""
    foundry_agent_id: str = ""
    # work volume + clone policy
    work_dir: str = "./.work"
    allowed_git_hosts: str = "github.com"
    allow_local_clone: bool = False
    uploads_dir: str = (
        "./.work/uploads"  # shared by the orchestrator (writes) and repo-mcp (reads) for upload://<id> repos (D19)
    )
    upload_max_mb: int = 50
    public_url: str = (
        ""  # externally reachable base URL (https://host); PR comments then link to the UI instead of a file:// path
    )
    # limits and budgets
    max_files: int = 200
    max_tokens_per_file: int = 6000
    max_tool_calls: int = 40
    max_tokens_per_scan: int = 400000
    max_file_bytes: int = 204800
    max_neighbours: int = 5
    prompt_version: str = "v1"  # scanner prompt variant (v1 baseline, v2 precision-focused) for the experiments
    scan_timeout_seconds: int = 600
    pr_timeout_seconds: int = 300
    a2a_timeout_seconds: int = 120
    a2a_retries: int = 1
    applicationinsights_connection_string: str = ""
    otel_exporter_otlp_endpoint: str = ""  # OTLP HTTP base URL for self-hosted tracing (e.g. http://tempo:4318)
    port: int = 8000
    metrics_port: int = 9100  # Prometheus scrape port (D20), internal to the compose network; 0 disables it
    store_backend: str = "local"
    rag_backend: str = "local"
    report_backend: str = "local"


def parse_dotenv(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not path.is_file():
        return out
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
            v = v[1:-1]
        out[k.strip()] = v
    return out


def load_config(service: str, env: dict[str, str] | None = None, dotenv_path: str | Path | None = ".env") -> Settings:
    """Merge .env (lowest priority) with the environment; raise ConfigError naming ALL missing required keys."""
    svc = service.replace("-", "_")
    if svc not in REQUIRED:
        raise ConfigError(f"unknown service {service!r}; known: {sorted(REQUIRED)}")
    merged: dict[str, str] = {}
    if dotenv_path is not None:
        merged.update(parse_dotenv(Path(dotenv_path)))
    merged.update(os.environ if env is None else env)
    present = {k: v for k, v in merged.items() if v != ""}  # blank means unset
    optional = {k for sw, keys in LOCAL_OPTIONAL.items() if present.get(sw, "").lower() == "local" for k in keys}
    missing = [k for k in REQUIRED[svc] if k not in present and k not in optional]
    if missing:
        raise ConfigError(f"missing required config for {service}: {', '.join(missing)}")
    fields = {name: present[name.upper()] for name in Settings.model_fields if name.upper() in present}
    return Settings(**fields)
