"""github-mcp tool logic (context/02 section 3.3). Only module allowed to talk to GitHub."""

from __future__ import annotations

import httpx

from common.mcp_server import ToolError
from mcp_servers.github_mcp.auth import READ_PERMISSIONS, WRITE_PERMISSIONS, GitHubAuth

API = "https://api.github.com"
DIFF_LIMIT = 300_000
ANNOTATION_BATCH = 50
REVIEW_EVENTS = {"APPROVE", "REQUEST_CHANGES", "COMMENT"}
CHECK_CONCLUSIONS = {"success", "failure", "neutral"}
MAX_PAGES = 30


class GitHubTools:
    def __init__(self, auth: GitHubAuth, http: httpx.Client, base_url: str = API):
        self.auth, self.http, self.base_url = auth, http, base_url.rstrip("/")

    def _request(
        self, method: str, path: str, perms: dict[str, str], accept: str = "application/vnd.github+json", **kw
    ) -> httpx.Response:
        token = self.auth.token(perms)
        headers = {"Authorization": f"Bearer {token}", "Accept": accept, "X-GitHub-Api-Version": "2022-11-28"}
        try:
            r = self.http.request(method, f"{self.base_url}{path}", headers=headers, **kw)
        except httpx.HTTPError as e:
            raise ToolError("UPSTREAM_FAILED", f"GitHub request failed: {type(e).__name__}") from e
        if r.status_code >= 400:
            try:
                msg = str(r.json().get("message", ""))[:200]
            except ValueError:
                msg = ""
            raise ToolError("UPSTREAM_FAILED", f"GitHub {r.status_code}: {msg}".rstrip(": "))
        return r

    # ---- read
    def get_pr_files(self, repo: str, pr_number: int) -> dict:
        pr = self._request("GET", f"/repos/{repo}/pulls/{pr_number}", READ_PERMISSIONS).json()
        files: list[dict] = []
        for page in range(1, MAX_PAGES + 1):
            batch = self._request(
                "GET",
                f"/repos/{repo}/pulls/{pr_number}/files",
                READ_PERMISSIONS,
                params={"per_page": 100, "page": page},
            ).json()
            files += [
                {
                    "path": f["filename"],
                    "status": f["status"],
                    "additions": f.get("additions", 0),
                    "deletions": f.get("deletions", 0),
                    "patch": f.get("patch"),
                }
                for f in batch
            ]
            if len(batch) < 100:
                break
        return {
            "files": files,
            "head_sha": pr["head"]["sha"],
            "base_sha": pr["base"]["sha"],
            "head_clone_url": (pr["head"].get("repo") or {}).get("clone_url", f"https://github.com/{repo}.git"),
            "base_ref": pr["base"]["ref"],
        }

    def get_pr_diff(self, repo: str, pr_number: int) -> dict:
        r = self._request(
            "GET", f"/repos/{repo}/pulls/{pr_number}", READ_PERMISSIONS, accept="application/vnd.github.v3.diff"
        )
        text = r.text
        return {"diff": text[:DIFF_LIMIT], "truncated": len(text) > DIFF_LIMIT}

    # ---- write
    def create_check_run(
        self,
        repo: str,
        head_sha: str,
        name: str = "CodeGuardian AI",
        status: str = "in_progress",
        details_url: str | None = None,
    ) -> dict:
        if status not in ("queued", "in_progress"):
            raise ToolError("BAD_ARGUMENT", "status must be queued or in_progress")
        body = {"name": name, "head_sha": head_sha, "status": status}
        if details_url:
            body["details_url"] = details_url
        r = self._request("POST", f"/repos/{repo}/check-runs", WRITE_PERMISSIONS, json=body)
        return {"check_run_id": r.json()["id"]}

    def update_check_run(
        self,
        repo: str,
        check_run_id: int,
        conclusion: str,
        title: str,
        summary: str,
        annotations: list[dict] | None = None,
    ) -> dict:
        if conclusion not in CHECK_CONCLUSIONS:
            raise ToolError("BAD_ARGUMENT", "conclusion must be success, failure or neutral")
        notes = annotations or []
        batches = [notes[i : i + ANNOTATION_BATCH] for i in range(0, len(notes), ANNOTATION_BATCH)] or [[]]
        path = f"/repos/{repo}/check-runs/{check_run_id}"
        for i, batch in enumerate(batches):
            # GitHub requires output.title and output.summary whenever output is sent, so every batch carries them
            body: dict = {"output": {"title": title, "summary": summary, "annotations": batch}}
            if i == 0:
                body = {"status": "completed", "conclusion": conclusion, **body}
            self._request("PATCH", path, WRITE_PERMISSIONS, json=body)
        return {"check_run_id": check_run_id, "annotations_posted": len(notes)}

    def submit_review(self, repo: str, pr_number: int, commit_sha: str, event: str, body: str) -> dict:
        if event not in REVIEW_EVENTS:
            raise ToolError("BAD_ARGUMENT", f"event must be one of {sorted(REVIEW_EVENTS)}")
        r = self._request(
            "POST",
            f"/repos/{repo}/pulls/{pr_number}/reviews",
            WRITE_PERMISSIONS,
            json={"commit_id": commit_sha, "body": body, "event": event},
        )
        return {"review_id": r.json()["id"]}

    def post_comment(self, repo: str, pr_number: int, body: str) -> dict:
        r = self._request("POST", f"/repos/{repo}/issues/{pr_number}/comments", WRITE_PERMISSIONS, json={"body": body})
        return {"comment_id": r.json()["id"]}
