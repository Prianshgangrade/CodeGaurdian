"""repo-mcp: MCP server (streamable HTTP at /mcp, port 8101). Thin wrappers over tools.py."""

from __future__ import annotations

import os
from collections.abc import Callable

import uvicorn

from common.config import Settings, load_config
from common.mcp_server import build_asgi_app, logged_tool, make_mcp
from common.telemetry import init_telemetry
from mcp_servers.repo_mcp import tools

DEFAULT_PORT = 8101


def handlers(cfg: Settings) -> dict[str, Callable[..., dict]]:
    """tool name -> function, for common.mcp_client.LocalToolClient (same code the MCP server exposes)."""
    return {
        "clone_repo": lambda repo_url, ref, scan_id: tools.clone_repo(cfg, repo_url, ref, scan_id),
        "list_files": lambda scan_id, pattern="**/*.py", limit=2000: tools.list_files(cfg, scan_id, pattern, limit),
        "read_file": lambda scan_id, path, start=1, end=200: tools.read_file(cfg, scan_id, path, start, end),
        "search_code": lambda scan_id, query, regex=False, glob="**/*.py", max_results=50: tools.search_code(
            cfg, scan_id, query, regex, glob, max_results
        ),
        "get_file_hash": lambda scan_id, path: tools.get_file_hash(cfg, scan_id, path),
    }


def build_app(cfg: Settings):
    mcp = make_mcp("repo-mcp")

    @mcp.tool()
    @logged_tool("repo-mcp")
    def clone_repo(repo_url: str, ref: str, scan_id: str) -> dict:
        """Shallow-clone a repository into the sandboxed workspace /work/<scan_id>."""
        return tools.clone_repo(cfg, repo_url, ref, scan_id)

    @mcp.tool()
    @logged_tool("repo-mcp")
    def list_files(scan_id: str, pattern: str = "**/*.py", limit: int = 2000) -> dict:
        """List files in a cloned repo matching a glob pattern; reports skipped files with reasons."""
        return tools.list_files(cfg, scan_id, pattern, limit)

    @mcp.tool()
    @logged_tool("repo-mcp")
    def read_file(scan_id: str, path: str, start: int = 1, end: int = 200) -> dict:
        """Read a line range (max 400 lines) of a file, with line numbers."""
        return tools.read_file(cfg, scan_id, path, start, end)

    @mcp.tool()
    @logged_tool("repo-mcp")
    def search_code(
        scan_id: str, query: str, regex: bool = False, glob: str = "**/*.py", max_results: int = 50
    ) -> dict:
        """Search code for a literal string or regex."""
        return tools.search_code(cfg, scan_id, query, regex, glob, max_results)

    @mcp.tool()
    @logged_tool("repo-mcp")
    def get_file_hash(scan_id: str, path: str) -> dict:
        """SHA-256 and size of a file."""
        return tools.get_file_hash(cfg, scan_id, path)

    return build_asgi_app(mcp, "repo-mcp", cfg.internal_api_key)


def main() -> None:
    cfg = load_config("repo_mcp")
    init_telemetry("repo-mcp")
    uvicorn.run(build_app(cfg), host="0.0.0.0", port=int(os.environ.get("PORT") or DEFAULT_PORT))  # noqa: S104


if __name__ == "__main__":
    main()
