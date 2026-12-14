"""Sanity checks on the PR-gate case data (the live pipeline run is EVL-005, not tested here)."""

import ast
import json
import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE, CASES = ROOT / "pr_base", ROOT / "pr_cases"
DECISIONS = {"APPROVE", "APPROVE_WITH_WARNINGS", "BLOCK"}


def apply_patch(base_text: str, hunks: list[str]) -> str:
    """Minimal unified-diff applier for one file (hunk lines start with ' ', '-', '+')."""
    src = base_text.splitlines(keepends=True)
    out: list[str] = []
    pos = 0
    i = 0
    while i < len(hunks):
        m = re.match(r"@@ -(\d+)(?:,\d+)? \+\d+(?:,\d+)? @@", hunks[i])
        assert m, hunks[i]
        start = int(m.group(1)) - 1 if int(m.group(1)) else 0
        out += src[pos:start]
        pos = start
        i += 1
        while i < len(hunks) and not hunks[i].startswith("@@"):
            tag, text = hunks[i][0], hunks[i][1:]
            if tag == " ":
                out.append(src[pos])
                pos += 1
            elif tag == "-":
                pos += 1
            elif tag == "+":
                out.append(text)
            i += 1
    return "".join(out + src[pos:])


def split_patch(patch: str) -> dict[str, list[str]]:
    files: dict[str, list[str]] = {}
    cur = None
    for line in patch.splitlines(keepends=True):
        if line.startswith("+++ b/"):
            cur = line[6:].strip()
            files[cur] = []
        elif line.startswith(("--- ", "diff ")):
            continue
        elif cur is not None:
            files[cur].append(line)
    return files


def test_pr_cases_are_consistent_with_base_and_patches():
    dirs = sorted(p for p in CASES.iterdir() if p.is_dir())
    assert [p.name for p in dirs] == [f"{i:02d}" for i in range(1, 11)]
    decisions = Counter()
    for d in dirs:
        case = json.loads((d / "case.json").read_text(encoding="utf-8"))
        assert {"name", "description", "expected_decision", "expected_blocking_cwe", "changed_files"} <= set(case), (
            d.name
        )
        assert case["expected_decision"] in DECISIONS
        assert bool(case["expected_blocking_cwe"]) == (case["expected_decision"] == "BLOCK"), d.name
        decisions[case["expected_decision"]] += 1

        overlay = sorted(
            str(p.relative_to(d / "files")).replace("\\", "/") for p in (d / "files").rglob("*") if p.is_file()
        )
        assert overlay == sorted(case["changed_files"]), d.name

        patches = split_patch((d / "diff.patch").read_text(encoding="utf-8"))
        assert sorted(patches) == overlay, d.name
        for path in overlay:
            new = (d / "files" / path).read_text(encoding="utf-8")
            old = (BASE / path).read_text(encoding="utf-8") if (BASE / path).exists() else ""
            assert new != old, f"{d.name}:{path} is unchanged"
            assert apply_patch(old, patches[path]) == new, f"{d.name}:{path} patch does not reproduce the file"
            if path.endswith(".py"):
                ast.parse(new)
    assert decisions == {"BLOCK": 4, "APPROVE": 4, "APPROVE_WITH_WARNINGS": 2}


def test_pr_base_is_clean_and_parses():
    for p in BASE.rglob("*.py"):
        text = p.read_text(encoding="utf-8")
        ast.parse(text)
        assert "% " not in re.sub(r'""".*?"""', "", text, flags=re.S) or "SELECT" not in text
        for bad in ("os.system", "pickle", "shell=True", "sk_live_", "AKIA", "verify=False", "yaml.load("):
            assert bad not in text, f"{p}: {bad}"
