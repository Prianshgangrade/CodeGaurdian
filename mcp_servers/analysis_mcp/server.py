"""analysis-mcp: FastMCP over streamable HTTP at /mcp (port 8102), GET /health, X-Internal-Key required on /mcp."""

from __future__ import annotations

import os

import uvicorn

from common.config import load_config
from common.mcp_server import build_asgi_app, logged_tool, make_mcp
from common.telemetry import init_telemetry
from mcp_servers.analysis_mcp import tools

SERVICE = "analysis-mcp"


def create_app(work_dir: str, internal_key: str | None):
    mcp = make_mcp(SERVICE)

    @mcp.tool()
    @logged_tool(SERVICE)
    def run_semgrep(scan_id: str, paths: list[str] | None = None) -> dict:
        """Run Semgrep (bundled security rules) on /work/<scan_id>; returns normalised Finding JSON."""
        return tools.run_tool("semgrep", work_dir, scan_id, paths)

    @mcp.tool()
    @logged_tool(SERVICE)
    def run_bandit(scan_id: str, paths: list[str] | None = None) -> dict:
        """Run Bandit on /work/<scan_id>; returns normalised Finding JSON."""
        return tools.run_tool("bandit", work_dir, scan_id, paths)

    @mcp.tool()
    @logged_tool(SERVICE)
    def run_dependency_audit(scan_id: str, paths: list[str] | None = None) -> dict:
        """Run pip-audit over exactly-pinned requirements*.txt lines; returns normalised Finding JSON."""
        return tools.run_tool("pip-audit", work_dir, scan_id, paths)

    @mcp.tool()
    @logged_tool(SERVICE)
    def run_secret_scan(scan_id: str, paths: list[str] | None = None) -> dict:
        """Run Gitleaks; returns critical CWE-798 findings with masked evidence."""
        return tools.run_tool("gitleaks", work_dir, scan_id, paths)

    @mcp.tool()
    @logged_tool(SERVICE)
    def run_linter(scan_id: str, paths: list[str] | None = None) -> dict:
        """Run Ruff (E,F,B,C90,SIM,PLR); returns normalised Finding JSON."""
        return tools.run_tool("ruff", work_dir, scan_id, paths)

    return build_asgi_app(mcp, SERVICE, internal_key)


def main() -> None:
    cfg = load_config("analysis_mcp")
    init_telemetry("analysis-mcp")
    uvicorn.run(create_app(cfg.work_dir, cfg.internal_api_key), host="0.0.0.0", port=int(os.environ.get("PORT", 8102)))  # noqa: S104


if __name__ == "__main__":
    main()
