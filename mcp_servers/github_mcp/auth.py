"""GitHub App auth (context/01 D8): RS256 app JWT -> installation token with only the permissions a tool needs."""

from __future__ import annotations

import time
from datetime import datetime

import httpx
import jwt

from common.mcp_server import ToolError

READ_PERMISSIONS = {"contents": "read", "pull_requests": "read"}
WRITE_PERMISSIONS = {"checks": "write", "pull_requests": "write"}


class GitHubAuth:
    def __init__(
        self,
        app_id: str,
        private_key: str,
        installation_id: str,
        http: httpx.Client,
        base_url: str = "https://api.github.com",
    ):
        self.app_id, self.installation_id, self.http, self.base_url = (
            app_id,
            installation_id,
            http,
            base_url.rstrip("/"),
        )
        self.private_key = private_key.replace("\\n", "\n")  # env files often carry the PEM on one line
        self._cache: dict[tuple, tuple[str, float]] = {}

    def app_jwt(self, now: float | None = None) -> str:
        t = int(now if now is not None else time.time())
        return jwt.encode({"iat": t - 60, "exp": t + 9 * 60, "iss": self.app_id}, self.private_key, algorithm="RS256")

    def token(self, permissions: dict[str, str]) -> str:
        key = tuple(sorted(permissions.items()))
        cached = self._cache.get(key)
        if cached and cached[1] - 60 > time.time():
            return cached[0]
        try:
            r = self.http.post(
                f"{self.base_url}/app/installations/{self.installation_id}/access_tokens",
                json={"permissions": permissions},
                headers={"Authorization": f"Bearer {self.app_jwt()}", "Accept": "application/vnd.github+json"},
            )
        except httpx.HTTPError as e:
            raise ToolError("UPSTREAM_FAILED", f"GitHub token request failed: {type(e).__name__}") from e
        if r.status_code >= 400:
            raise ToolError("UPSTREAM_FAILED", f"GitHub {r.status_code} on token request")
        body = r.json()
        expires = datetime.fromisoformat(body["expires_at"].replace("Z", "+00:00")).timestamp()
        self._cache[key] = (body["token"], expires)
        return body["token"]
