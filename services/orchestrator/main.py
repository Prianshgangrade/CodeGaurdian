"""uvicorn entry: `python -m services.orchestrator.main` (local, port from PORT or 8000)."""

from __future__ import annotations

import os

import uvicorn

from common.config import load_config
from common.metrics import serve_metrics
from common.telemetry import init_telemetry
from services.orchestrator.app import create_orchestrator_app
from services.orchestrator.service import build_service


def build_app():
    cfg = load_config("orchestrator")
    init_telemetry("orchestrator")
    svc = build_service(cfg)
    svc.recover_interrupted()
    return create_orchestrator_app(cfg, svc)


if __name__ == "__main__":
    serve_metrics(load_config("orchestrator").metrics_port)  # Prometheus scrape port; internal, not published (D20)
    uvicorn.run(build_app(), host="0.0.0.0", port=int(os.environ.get("PORT", "8000")))  # noqa: S104
