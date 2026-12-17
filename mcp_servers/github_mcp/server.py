"""github-mcp: MCP server (streamable HTTP at /mcp, port 8103). Thin wrappers over tools.py."""

from __future__ import annotations

import os
from collections.abc import Callable

import httpx
import uvicorn

from common.config import Settings, load_config
from common.mcp_server import build_asgi_app, logged_tool, make_mcp
from common.telemetry import init_telemetry
from mcp_servers.github_mcp.auth import GitHubAuth
from mcp_servers.github_mcp.tools import GitHubTools

DEFAULT_PORT = 8103


def make_tools(cfg: Settings, http: httpx.Client | None = None) -> GitHubTools:
    http = http or httpx.Client(timeout=30.0)
    auth = GitHubAuth(
        cfg.github_app_id or "",
        cfg.github_private_key or "",
        cfg.github_installation_id or "",
        http,
        cfg.github_api_url,
    )
    return GitHubTools(auth, http, cfg.github_api_url)


def handlers(t: GitHubTools) -> dict[str, Callable[..., dict]]:
    """tool name -> function, for common.mcp_client.LocalToolClient."""
    return {
        "get_pr_files": t.get_pr_files,
        "get_pr_diff": t.get_pr_diff,
        "create_check_run": t.create_check_run,
        "update_check_run": t.update_check_run,
        "submit_review": t.submit_review,
        "post_comment": t.post_comment,
    }


def build_app(cfg: Settings, http: httpx.Client | None = None):
    t = make_tools(cfg, http)
    mcp = make_mcp("github-mcp")

    @mcp.tool()
    @logged_tool("github-mcp", fields=("repo", "pr_number", "check_run_id"))
    def get_pr_files(repo: str, pr_number: int) -> dict:
        """List the files changed by a pull request (with patches), plus head/base shas."""
        return t.get_pr_files(repo, pr_number)

    @mcp.tool()
    @logged_tool("github-mcp", fields=("repo", "pr_number", "check_run_id"))
    def get_pr_diff(repo: str, pr_number: int) -> dict:
        """Unified diff of a pull request (truncated at 300 KB)."""
        return t.get_pr_diff(repo, pr_number)

    @mcp.tool()
    @logged_tool("github-mcp", fields=("repo", "pr_number", "check_run_id"))
    def create_check_run(
        repo: str,
        head_sha: str,
        name: str = "CodeGuardian AI",
        status: str = "in_progress",
        details_url: str | None = None,
    ) -> dict:
        """Create a check run on a commit."""
        return t.create_check_run(repo, head_sha, name, status, details_url)

    @mcp.tool()
    @logged_tool("github-mcp", fields=("repo", "pr_number", "check_run_id"))
    def update_check_run(
        repo: str, check_run_id: int, conclusion: str, title: str, summary: str, annotations: list[dict] | None = None
    ) -> dict:
        """Complete a check run with a conclusion, summary and line annotations."""
        return t.update_check_run(repo, check_run_id, conclusion, title, summary, annotations)

    @mcp.tool()
    @logged_tool("github-mcp", fields=("repo", "pr_number", "check_run_id"))
    def submit_review(repo: str, pr_number: int, commit_sha: str, event: str, body: str) -> dict:
        """Submit a pull request review (APPROVE, REQUEST_CHANGES or COMMENT)."""
        return t.submit_review(repo, pr_number, commit_sha, event, body)

    @mcp.tool()
    @logged_tool("github-mcp", fields=("repo", "pr_number", "check_run_id"))
    def post_comment(repo: str, pr_number: int, body: str) -> dict:
        """Post a comment on a pull request."""
        return t.post_comment(repo, pr_number, body)

    return build_asgi_app(mcp, "github-mcp", cfg.internal_api_key)


def main() -> None:
    cfg = load_config("github_mcp")
    init_telemetry("github-mcp")
    uvicorn.run(build_app(cfg), host="0.0.0.0", port=int(os.environ.get("PORT") or DEFAULT_PORT))  # noqa: S104


if __name__ == "__main__":
    main()
