"""SCN-009 scanner baseline and VAL-007 validator precision on the seeded repo (live LLM; offline-callable with a fake)."""

from __future__ import annotations

import json
import tempfile
import uuid
from pathlib import Path

from common.config import Settings
from common.llm import LLM
from evaluation.evaluate import HERE, load_truth, match
from evaluation.pipeline import SEEDED_REPO, Retriever, build_pipeline, eval_settings, local_tools
from services.validator_agent import agent as validator_agent

RESULTS = HERE / "results"


def _prepare(cfg: Settings, repo: Path):
    tools = local_tools(cfg, {str(repo): repo})
    sid = str(uuid.uuid4())
    tools.call("clone_repo", repo_url=str(repo), ref="main", scan_id=sid)
    files = [f["path"] for f in tools.call("list_files", scan_id=sid, pattern="**/*", limit=2000)["files"]]
    return sid, files


def precision_of(findings: list[dict], rows: list[dict]) -> float:
    return sum(1 for f in findings if any(match(f, r) for r in rows)) / len(findings) if findings else 0.0


def scanner_baseline(llm: LLM, retrieve: Retriever, work_dir: str | Path | None = None, out: Path | None = None,
                     repo: Path = SEEDED_REPO, base_cfg: Settings | None = None) -> dict:  # fmt: skip
    """Scan every file of the seeded repo with the scanner only; recall of the seeded vulnerabilities; writes raw output."""
    work = Path(work_dir or tempfile.mkdtemp(prefix="cg-eval-"))
    cfg = eval_settings(work, base_cfg)
    p = build_pipeline(cfg, llm, retrieve, {str(repo): repo})
    sid, files = _prepare(cfg, repo)
    res = p.agents.call("scanner", "scan_files", {"scan_id": sid, "files": files, "language": "python"})
    rows = [r for r in load_truth(HERE / "ground_truth.csv") if r["category"] == "vulnerability"]
    cands = res["candidate_findings"]
    hit = {r["id"] for r in rows for f in cands if match(f, r)}
    doc = {"vulnerability_recall": round(len(hit) / len(rows), 4), "vulnerabilities_total": len(rows), "found": sorted(hit),
           "candidates": len(cands), "partial": res["partial"], "tool_errors": res["tool_errors"], "raw": res}  # fmt: skip
    path = out or RESULTS / "scanner_baseline.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return doc


def validator_precision(llm: LLM, retrieve: Retriever, work_dir: str | Path | None = None, out: Path | None = None,
                        repo: Path = SEEDED_REPO, base_cfg: Settings | None = None) -> dict:  # fmt: skip
    """Precision of scanner candidates vs precision of validator survivors (same ground truth)."""
    work = Path(work_dir or tempfile.mkdtemp(prefix="cg-eval-"))
    cfg = eval_settings(work, base_cfg)
    p = build_pipeline(cfg, llm, retrieve, {str(repo): repo})
    sid, files = _prepare(cfg, repo)
    scan = p.agents.call("scanner", "scan_files", {"scan_id": sid, "files": files, "language": "python"})
    val = validator_agent.run("validate_findings", {"scan_id": sid, "repository": "o/seeded", "candidate_findings": scan["candidate_findings"]}, p.validator_deps)  # fmt: skip
    rows = load_truth(HERE / "ground_truth.csv")
    before, after = precision_of(scan["candidate_findings"], rows), precision_of(val["validated_findings"], rows)
    doc = {"candidates": len(scan["candidate_findings"]), "validated": len(val["validated_findings"]), "rejected": val["rejected"],
           "precision_candidates": round(before, 4), "precision_validated": round(after, 4),
           "improved": after > before}  # fmt: skip
    path = out or RESULTS / "validator_precision.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return doc
