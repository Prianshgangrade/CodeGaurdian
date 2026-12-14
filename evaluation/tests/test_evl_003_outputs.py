import csv
import json
from pathlib import Path

from evaluation.evaluate import EXPERIMENT_FIELDS, main

FIX = Path(__file__).parent / "fixtures"


def test_EVL_003_cli_writes_result_json_and_appends_experiment_rows(tmp_path):
    results, exp = tmp_path / "results", tmp_path / "experiments.csv"
    args = ["--report", str(FIX / "report_sample.json"), "--truth", str(FIX / "truth_small.csv"), "--results-dir", str(results),
            "--experiments", str(exp)]  # fmt: skip
    assert (
        main([*args, "--run-name", "run-a", "--prompt-version", "p1", "--retrieval", "rag-k6", "--notes", "first"]) == 0
    )
    assert main([*args, "--run-name", "run-b", "--prompt-version", "p2", "--retrieval", "no-rag"]) == 0

    doc = json.loads((results / "run-a.json").read_text(encoding="utf-8"))
    assert doc["run"] == "run-a" and doc["prompt_version"] == "p1" and doc["metrics"]["recall"] == 0.5
    assert doc["timestamp"].endswith("Z")
    rows = list(csv.DictReader(exp.open(encoding="utf-8")))
    assert [r["run"] for r in rows] == ["run-a", "run-b"] and list(rows[0]) == EXPERIMENT_FIELDS
    assert rows[0]["precision"] == "0.6667" and rows[0]["retrieval"] == "rag-k6" and rows[0]["notes"] == "first"
    assert exp.read_text(encoding="utf-8").count("run,timestamp") == 1  # a single header
    assert (results / "run-b.json").exists()
