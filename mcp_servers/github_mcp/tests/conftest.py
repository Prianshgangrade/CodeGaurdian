import json
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from common.config import Settings


@pytest.fixture(scope="session")
def rsa_keys():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)  # generated at test time, never committed
    private = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()
    public = (
        key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )
    return private, public


class FakeGitHub:
    """Records every request; answers like the GitHub REST API. state['fail'] = (status, message) forces an error on the next API call."""

    TOKEN = "ghs_FAKEINSTALLATIONTOKEN0123456789abcdef"

    def __init__(self):
        self.requests: list[httpx.Request] = []
        self.token_requests: list[dict] = []
        self.fail: tuple[int, str] | None = None
        self.expires_in = 3600
        self.n_files = 3
        self.diff_text = "diff --git a/x b/x\n+x\n"
        self.network_error = False
        self.client = httpx.Client(transport=httpx.MockTransport(self.handle))

    def bodies(self, method: str, suffix: str) -> list[dict]:
        return [json.loads(r.content) for r in self.requests if r.method == method and r.url.path.endswith(suffix)]

    def handle(self, req: httpx.Request) -> httpx.Response:
        self.requests.append(req)
        path = req.url.path
        if self.network_error:
            raise httpx.ConnectError("boom")
        if path.endswith("/access_tokens"):
            self.token_requests.append(json.loads(req.content))
            exp = (datetime.now(UTC) + timedelta(seconds=self.expires_in)).strftime("%Y-%m-%dT%H:%M:%SZ")
            return httpx.Response(201, json={"token": self.TOKEN, "expires_at": exp})
        if self.fail:
            status, msg = self.fail
            return httpx.Response(status, json={"message": msg})
        if req.method == "GET" and path == "/repos/o/r/pulls/5":
            if "diff" in req.headers.get("accept", ""):
                return httpx.Response(200, text=self.diff_text)
            return httpx.Response(
                200,
                json={
                    "head": {"sha": "h" * 40, "repo": {"clone_url": "https://github.com/o/r.git"}},
                    "base": {"sha": "b" * 40, "ref": "main"},
                },
            )
        if req.method == "GET" and path == "/repos/o/r/pulls/5/files":
            page, per = int(req.url.params["page"]), int(req.url.params["per_page"])
            allf = [
                {"filename": f"f{i}.py", "status": "modified", "additions": 1, "deletions": 0, "patch": f"@@ {i} @@"}
                for i in range(self.n_files)
            ]
            return httpx.Response(200, json=allf[(page - 1) * per : page * per])
        if req.method == "POST" and path == "/repos/o/r/check-runs":
            return httpx.Response(201, json={"id": 77})
        if req.method == "PATCH" and path == "/repos/o/r/check-runs/77":
            return httpx.Response(200, json={"id": 77})
        if req.method == "POST" and path == "/repos/o/r/pulls/5/reviews":
            return httpx.Response(200, json={"id": 555})
        if req.method == "POST" and path == "/repos/o/r/issues/5/comments":
            return httpx.Response(201, json={"id": 666})
        return httpx.Response(404, json={"message": "Not Found"})


@pytest.fixture
def gh():
    return FakeGitHub()


@pytest.fixture
def cfg(rsa_keys):
    return Settings(
        github_app_id="12345", github_installation_id="99", github_private_key=rsa_keys[0], internal_api_key="k" * 12
    )


@pytest.fixture
def tools(cfg, gh):
    from mcp_servers.github_mcp.server import make_tools

    return make_tools(cfg, gh.client)
