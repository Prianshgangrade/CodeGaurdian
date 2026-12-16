"""Orchestrator REST + GitHub webhook (context/02 section 2). Thin handlers; logic lives in service.py / graph.py."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from pathlib import Path
from typing import Literal

from fastapi import Depends, Header, Query, Request
from fastapi.responses import FileResponse, RedirectResponse
from pydantic import BaseModel, Field

from common.config import Settings
from common.http import ApiError, create_app
from common.memory import DECISIONS
from common.metrics import route_label
from services.orchestrator.service import OrchestratorService
from services.orchestrator.uploads import extract_zip, seed_demo

PR_ACTIONS = {"opened", "synchronize", "reopened"}
STATIC = Path(__file__).parent / "static"
DEMO_REPO = (
    Path(__file__).resolve().parents[2] / "evaluation" / "seeded_repo"
)  # bundled in the image (see the Dockerfile)
UI_ASSETS = {"app.js": "text/javascript", "style.css": "text/css"}
UI_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
    "frame-src blob:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
)
REPORT_TYPES = {"html": "text/html", "pdf": "application/pdf", "json": "application/json"}
# a generated report holds untrusted repository text: never let it run script or load anything when it is opened
REPORT_CSP = "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:"


class ScanBody(BaseModel):
    repo_url: str = Field(min_length=1)
    ref: str = "main"
    name: str | None = None  # label for an upload:// repository (D19)


class OverrideBody(BaseModel):
    decision: Literal["approve"]
    reason: str


class FeedbackBody(BaseModel):
    repository: str = Field(min_length=1)
    fingerprint: str = Field(min_length=1)
    decision: Literal["false_positive", "accepted_risk", "fixed"]
    note: str = ""


def _eq(a: str | None, b: str | None) -> bool:
    return bool(a) and bool(b) and hmac.compare_digest(a.encode(), b.encode())


def valid_signature(secret: str | None, body: bytes, header: str | None) -> bool:
    if not secret or not header or not header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected.encode(), header.encode())


def create_orchestrator_app(cfg: Settings, svc: OrchestratorService):
    app = create_app("orchestrator")
    assert DECISIONS  # feedback decisions come from common.memory

    @app.middleware("http")
    async def http_metrics(request: Request, call_next):
        started = time.perf_counter()
        status = 500
        try:
            response = await call_next(request)
            status = response.status_code
            return response
        finally:  # the route is only known after routing, so it is read from the scope here
            svc.metrics.record_http(request.method, route_label(request.scope), status, time.perf_counter() - started)

    async def developer(x_api_key: str | None = Header(default=None)) -> None:
        if not _eq(x_api_key, cfg.api_key) and not _eq(x_api_key, cfg.reviewer_key):
            raise ApiError(401, "UNAUTHENTICATED", "missing or invalid X-API-Key")

    async def reviewer(x_api_key: str | None = Header(default=None)) -> None:
        if _eq(x_api_key, cfg.reviewer_key):
            return
        if _eq(x_api_key, cfg.api_key):
            raise ApiError(403, "FORBIDDEN", "reviewer key required")
        raise ApiError(401, "UNAUTHENTICATED", "missing or invalid X-API-Key")

    @app.post("/scans", status_code=202, dependencies=[Depends(developer)])
    def post_scan(body: ScanBody):
        return {"scan_id": svc.start_scan(body.repo_url, body.ref, body.name), "status": "queued"}

    @app.post("/scans/demo", status_code=202, dependencies=[Depends(developer)])
    def post_demo_scan():
        """Scan the bundled seeded repository (27 planted defects): the UI's one-click demo (D19)."""
        up = seed_demo(DEMO_REPO, cfg.uploads_dir)
        return {"scan_id": svc.start_scan(up["repo_url"], "upload", up["name"]), "status": "queued"}

    @app.get("/scans", dependencies=[Depends(developer)])
    def list_scans(mode: Literal["full", "pr"] | None = None, limit: int = Query(default=50, ge=1, le=200)):
        return {"items": svc.list_runs(mode, limit)}

    @app.post("/uploads", status_code=201, dependencies=[Depends(developer)])
    async def post_upload(request: Request, x_filename: str | None = Header(default=None)):
        """Body = the raw bytes of a .zip. Returns the upload:// repo_url to pass to POST /scans (D19)."""
        limit = cfg.upload_max_mb * 1024 * 1024
        if int(request.headers.get("content-length") or 0) > limit:
            raise ApiError(413, "VALIDATION_ERROR", f"upload exceeds {cfg.upload_max_mb} MB")
        return extract_zip(await request.body(), cfg.uploads_dir, cfg.upload_max_mb, x_filename)

    @app.get("/scans/{scan_id}/report/{fmt}", dependencies=[Depends(developer)])
    def get_report(scan_id: str, fmt: str):
        if fmt not in REPORT_TYPES:
            raise ApiError(404, "NOT_FOUND", "format must be html, pdf or json")
        target = svc.report_file(scan_id, fmt)
        if target is None:
            raise ApiError(404, "NOT_FOUND", "report not published for this scan")
        if isinstance(target, str):
            return RedirectResponse(target)
        if not target.is_file():
            raise ApiError(404, "NOT_FOUND", "report file missing")
        return FileResponse(target, media_type=REPORT_TYPES[fmt], headers={"Content-Security-Policy": REPORT_CSP})

    @app.get("/", include_in_schema=False)
    def ui_index():
        return FileResponse(STATIC / "index.html", headers={"Content-Security-Policy": UI_CSP})

    @app.get("/ui/{asset}", include_in_schema=False)
    def ui_asset(asset: str):
        if asset not in UI_ASSETS:
            raise ApiError(404, "NOT_FOUND", "no such asset")
        return FileResponse(STATIC / asset, media_type=UI_ASSETS[asset], headers={"Content-Security-Policy": UI_CSP})

    @app.get("/scans/{scan_id}", dependencies=[Depends(developer)])
    def get_scan(scan_id: str):
        v = svc.view(scan_id)
        if v is None:
            raise ApiError(404, "NOT_FOUND", "unknown scan_id")
        return v

    @app.post("/scans/{scan_id}/override", dependencies=[Depends(reviewer)])
    def override(scan_id: str, body: OverrideBody, x_user: str | None = Header(default=None)):
        if not x_user or not x_user.strip():
            raise ApiError(422, "VALIDATION_ERROR", "X-User is required", [{"field": "X-User", "issue": "required"}])
        if not body.reason.strip():
            raise ApiError(
                422, "VALIDATION_ERROR", "reason must not be empty", [{"field": "reason", "issue": "must not be empty"}]
            )
        return svc.override(scan_id, x_user.strip(), body.reason.strip())

    @app.post("/feedback", status_code=201, dependencies=[Depends(developer)])
    def post_feedback(body: FeedbackBody, x_user: str | None = Header(default=None)):
        return svc.feedback.record(body.repository, body.fingerprint, body.decision, x_user or "anonymous", body.note)

    @app.get("/feedback", dependencies=[Depends(developer)])
    def get_feedback(repository: str):
        return {"items": svc.feedback.list(repository)}

    @app.post("/webhooks/github", status_code=202)
    async def github_webhook(
        request: Request,
        x_hub_signature_256: str | None = Header(default=None),
        x_github_event: str | None = Header(default=None),
        x_github_delivery: str | None = Header(default=None),
    ):
        raw = await request.body()
        if not valid_signature(cfg.webhook_secret, raw, x_hub_signature_256):  # before anything else
            raise ApiError(401, "BAD_SIGNATURE", "invalid or missing X-Hub-Signature-256")
        try:
            event = json.loads(raw or b"{}")
        except ValueError:
            event = {}
        if x_github_event != "pull_request" or event.get("action") not in PR_ACTIONS:
            return {"status": "ignored"}
        pr, repo = event.get("pull_request") or {}, (event.get("repository") or {}).get("full_name")
        head = pr.get("head") or {}
        if not (repo and pr.get("number") and head.get("sha")):
            raise ApiError(422, "VALIDATION_ERROR", "malformed pull_request event")
        delivery = x_github_delivery or head["sha"]
        if not svc.claim_delivery(delivery, repo):
            return {"status": "duplicate"}
        clone_url = (head.get("repo") or {}).get("clone_url") or f"https://github.com/{repo}.git"
        try:
            scan_id = svc.start_pr(repo, int(pr["number"]), head["sha"], clone_url, head.get("ref", "HEAD"))
        except ApiError:
            svc.release_delivery(delivery, repo)  # let GitHub's redelivery retry
            raise
        svc.tag_delivery(delivery, repo, scan_id)
        return {"status": "accepted", "scan_id": scan_id}

    return app
