from __future__ import annotations

import asyncio

import httpx
import pytest
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

from common.mcp_client import HttpToolClient, McpToolError
from common.testing import serve
from mcp_servers.analysis_mcp.server import create_app

KEY = "test-internal-key-123456"
TOOLS = {"run_semgrep", "run_bandit", "run_dependency_audit", "run_secret_scan", "run_linter"}


async def _list_tools(url: str, key: str) -> set[str]:
    async with streamablehttp_client(url, headers={"X-Internal-Key": key}) as (r, w, _):
        async with ClientSession(r, w) as s:
            await s.initialize()
            return {t.name for t in (await s.list_tools()).tools}


def test_ANA_001_server_health_auth_and_exact_tools(work):
    with serve(create_app(str(work), KEY)) as base:
        assert httpx.get(f"{base}/health").json() == {"status": "UP", "service": "analysis-mcp"}
        assert httpx.post(f"{base}/mcp", json={}).status_code == 401
        assert httpx.post(f"{base}/mcp", json={}, headers={"X-Internal-Key": "wrong"}).status_code == 401
        assert asyncio.run(_list_tools(f"{base}/mcp", KEY)) == TOOLS
        urls = {t: f"{base}/mcp" for t in TOOLS}
        client = HttpToolClient(urls, KEY)
        assert set(client.list_tools()) == TOOLS
        out = client.call("run_linter", scan_id="proj")  # a real call over HTTP
        assert out["tool"] == "ruff" and isinstance(out["findings"], list) and "errors" in out
        with pytest.raises(McpToolError) as e:
            client.call("run_bandit", scan_id="../x")
        assert e.value.code == "PATH_OUTSIDE_WORKSPACE"
