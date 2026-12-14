"""Evaluation metrics (context/04 section 11): recall, precision, F1, vulnerability recall, report validity.

CLI:
    python evaluation/evaluate.py --report report.json [--truth evaluation/ground_truth.csv] [--run-name X]
        [--repo-root DIR] [--prompt-version V] [--retrieval R] [--notes TEXT]
Writes evaluation/results/<run-name>.json and appends one row to evaluation/experiments.csv.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOLERANCE = 3
EXPERIMENT_FIELDS = [
    "run", "timestamp", "prompt_version", "retrieval", "recall", "vulnerability_recall", "precision", "f1",
    "report_validity", "notes",
]  # fmt: skip


def load_truth(path: str | Path) -> list[dict]:
    with open(path, encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    for r in rows:
        r["start_line"], r["end_line"] = int(r["start_line"]), int(r["end_line"])
    return rows


def _norm_path(p: str) -> str:
    return str(p).replace("\\", "/")


def match(finding: dict, row: dict) -> bool:
    """Same file, line ranges overlap within +-3 lines, and (same cwe OR same category)."""
    if _norm_path(finding.get("file_path", "")) != _norm_path(row["file"]):
        return False
    f_start, f_end = int(finding["start_line"]), int(finding["end_line"])
    if f_start > row["end_line"] + TOLERANCE or f_end < row["start_line"] - TOLERANCE:
        return False
    same_cwe = bool(row.get("cwe")) and finding.get("cwe") == row["cwe"]
    return same_cwe or str(finding.get("category")) == row["category"]


def _is_valid(f: dict, repo_root: Path | None) -> bool:
    path, start, end = f.get("file_path"), f.get("start_line"), f.get("end_line")
    if not path or not f.get("evidence") or not isinstance(start, int) or not isinstance(end, int):
        return False
    if start < 1 or end < start:
        return False
    if repo_root is not None:
        target = repo_root / path
        if not target.is_file():
            return False
        if end > len(target.read_text(encoding="utf-8", errors="replace").splitlines()):
            return False
    return True


def compute_metrics(report: dict, rows: list[dict], repo_root: str | Path | None = None) -> dict:
    """Metrics for one report against the ground-truth rows. Reported = report['findings'] with validated != False."""
    findings = [f for f in report.get("findings", []) if f.get("validated", True) is not False]
    root = Path(repo_root) if repo_root else None
    matched_rows: set[str] = set()
    true_pos = 0
    for f in findings:
        hits = [r for r in rows if match(f, r)]
        if hits:
            true_pos += 1
            matched_rows.update(r["id"] for r in hits)
    vuln_rows = [r for r in rows if r["category"] == "vulnerability"]
    recall = len(matched_rows) / len(rows) if rows else 0.0
    vuln_recall = len([r for r in vuln_rows if r["id"] in matched_rows]) / len(vuln_rows) if vuln_rows else 0.0
    precision = true_pos / len(findings) if findings else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    valid = sum(1 for f in findings if _is_valid(f, root))
    return {
        "recall": round(recall, 4), "vulnerability_recall": round(vuln_recall, 4), "precision": round(precision, 4),
        "f1": round(f1, 4), "report_validity": round(valid / len(findings), 4) if findings else 1.0,
        "counts": {
            "reported": len(findings), "true_positive": true_pos, "false_positive": len(findings) - true_pos,
            "ground_truth": len(rows), "matched": len(matched_rows),
            "missed_ids": sorted(r["id"] for r in rows if r["id"] not in matched_rows),
        },
    }  # fmt: skip


def write_outputs(
    metrics: dict,
    run: str,
    results_dir: Path,
    experiments: Path,
    prompt_version: str = "",
    retrieval: str = "",
    notes: str = "",
    report_path: str = "",
) -> Path:
    timestamp = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.") + f"{datetime.now(UTC).microsecond // 1000:03d}Z"
    results_dir.mkdir(parents=True, exist_ok=True)
    out = results_dir / f"{run}.json"
    out.write_text(
        json.dumps({"run": run, "timestamp": timestamp, "report": report_path, "prompt_version": prompt_version,
                    "retrieval": retrieval, "metrics": metrics}, indent=2) + "\n", encoding="utf-8")  # fmt: skip
    new_file = not experiments.exists() or experiments.stat().st_size == 0
    experiments.parent.mkdir(parents=True, exist_ok=True)
    with open(experiments, "a", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=EXPERIMENT_FIELDS)
        if new_file:
            w.writeheader()
        w.writerow({"run": run, "timestamp": timestamp, "prompt_version": prompt_version, "retrieval": retrieval,
                    "recall": metrics["recall"], "vulnerability_recall": metrics["vulnerability_recall"],
                    "precision": metrics["precision"], "f1": metrics["f1"], "report_validity": metrics["report_validity"],
                    "notes": notes})  # fmt: skip
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--report", required=True)
    ap.add_argument("--truth", default=str(HERE / "ground_truth.csv"))
    ap.add_argument("--run-name")
    ap.add_argument("--repo-root")
    ap.add_argument("--prompt-version", default="")
    ap.add_argument("--retrieval", default="")
    ap.add_argument("--notes", default="")
    ap.add_argument("--results-dir", default=str(HERE / "results"))
    ap.add_argument("--experiments", default=str(HERE / "experiments.csv"))
    a = ap.parse_args(argv)
    report = json.loads(Path(a.report).read_text(encoding="utf-8"))
    metrics = compute_metrics(report, load_truth(a.truth), a.repo_root)
    run = a.run_name or Path(a.report).stem
    out = write_outputs(
        metrics, run, Path(a.results_dir), Path(a.experiments), a.prompt_version, a.retrieval, a.notes, a.report
    )
    print(json.dumps(metrics, indent=2))
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
