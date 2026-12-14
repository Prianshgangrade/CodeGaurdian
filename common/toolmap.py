"""Which MCP server serves which tool (context/02 section 3). Used to build an HttpToolClient from config."""

from __future__ import annotations

from common.config import Settings

REPO_TOOLS = ["clone_repo", "list_files", "read_file", "search_code", "get_file_hash"]
ANALYSIS_TOOLS = ["run_semgrep", "run_bandit", "run_dependency_audit", "run_secret_scan", "run_linter"]
GITHUB_TOOLS = ["get_pr_files", "get_pr_diff", "create_check_run", "update_check_run", "submit_review", "post_comment"]


def tool_urls(cfg: Settings, groups: tuple[str, ...] = ("repo", "analysis", "github")) -> dict[str, str]:
    urls: dict[str, str] = {}
    if "repo" in groups:
        urls.update({t: cfg.repo_mcp_url for t in REPO_TOOLS})
    if "analysis" in groups:
        urls.update({t: cfg.analysis_mcp_url for t in ANALYSIS_TOOLS})
    if "github" in groups:
        urls.update({t: cfg.github_mcp_url for t in GITHUB_TOOLS})
    return urls
