"""report-agent (context/02 section 5.3, D10): build the report; render + store only when final=true."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from common.config import Settings, load_config
from common.memory import FindingsMemory
from common.models import Finding
from common.stores import DocStore, get_store

from .builder import build_report, prepare_findings
from .render import render_html, render_pdf
from .store import BlobReportStore, LocalReportStore, ReportStore


@dataclass
class Deps:
    store: DocStore  # findings history (local SQLite or Cosmos)
    reports: ReportStore  # local folder or Blob


def build_deps(cfg: Settings | None = None) -> Deps:
    cfg = cfg or load_config("report")
    reports: ReportStore = (
        LocalReportStore(Path(cfg.work_dir) / "reports") if cfg.report_backend == "local" else BlobReportStore(cfg)
    )
    return Deps(store=get_store(cfg), reports=reports)


def build(inp: dict, deps: Deps) -> dict:
    memory = FindingsMemory(deps.store)
    findings, fixed = prepare_findings(inp, memory)
    report = build_report(inp, findings, fixed)
    if not inp.get("final"):
        return {"report": report, "links": None}
    memory.record_scan(
        inp["repository"],
        inp["scan_id"],
        [Finding.model_validate(f) for f in report["findings"]],
        full_scan=inp["mode"] == "full",
    )
    html = render_html(report)
    links = deps.reports.save(
        inp["scan_id"],
        {
            "report.html": html.encode("utf-8"),
            "report.pdf": render_pdf(html),
            "report.json": json.dumps(report, indent=2).encode("utf-8"),
        },
    )
    return {"report": report, "links": links}


def run(skill: str, input: dict, deps: Deps | None = None) -> dict[str, Any]:  # noqa: A002 - contract name
    if skill != "build_report":
        raise ValueError(f"unknown skill {skill!r}")
    return build(input, deps or build_deps())
