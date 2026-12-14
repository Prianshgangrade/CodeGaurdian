import httpx
import pytest

from common.mcp_client import HttpToolClient, LocalToolClient, McpToolError
from common.mcp_server import ToolError, build_asgi_app, make_mcp
from common.testing import serve

KEY = "k" * 12


def _app():
    mcp = make_mcp("demo-mcp")

    @mcp.tool()
    def echo(text: str, n: int = 1) -> dict:
        """Echo text."""
        if text == "boom":
            raise ToolError("NOT_FOUND", "no such thing")
        return {"text": text * n}

    return build_asgi_app(mcp, "demo-mcp", KEY)


def test_mcp_roundtrip_auth_health_and_errors():
    with serve(_app()) as base:
        assert httpx.get(f"{base}/health").json() == {"status": "UP", "service": "demo-mcp"}
        assert httpx.post(f"{base}/mcp", json={}).status_code == 401
        c = HttpToolClient({"echo": f"{base}/mcp"}, KEY)
        assert c.call("echo", text="ab", n=2) == {"text": "abab"}
        with pytest.raises(McpToolError) as e:
            c.call("echo", text="boom")
        assert e.value.code == "NOT_FOUND"
        bad = HttpToolClient({"echo": f"{base}/mcp"}, "wrong-key-123")
        with pytest.raises(McpToolError):
            bad.call("echo", text="x")


def test_local_tool_client():
    c = LocalToolClient({"echo": lambda text: {"text": text}})
    assert c.call("echo", text="x") == {"text": "x"} and c.list_tools() == ["echo"]
    with pytest.raises(McpToolError):
        c.call("nope")
