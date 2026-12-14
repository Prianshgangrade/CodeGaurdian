#!/usr/bin/env python3
"""Harness hook + helper dispatcher (stdlib only).

    python harness/hooks/dispatch.py <command>

Commands
  session-start     Claude Code SessionStart hook: print where the previous session stopped (stdout -> model context).
  post-edit         Claude Code PostToolUse hook (Edit|Write|MultiEdit): lint the edited .py file, validate features.json,
                    check boundary rules. Exit 2 + stderr = feedback the model must fix.
  stop              Claude Code Stop hook: if the active service has uncommitted changes, run its quality gate and
                    refuse to stop (exit 2) while it fails. Never loops: stop_hook_active => allow.
  status            Print passing/total per service and the next unpassed feature.
  sync-progress     Rewrite the AUTO block in harness/progress.md from features.json.
  check-features    Validate features.json (schema, unique ids, only `passes` changed vs git HEAD, passes=true => a
                    test mentioning the id exists).
  check-boundaries  Static scan: cross-service imports, process spawning outside the MCP servers, LLM in the gate,
                    embedded secrets, GitHub write credentials outside github-mcp.
  service-dir <svc> Print the source dir of a service (used by quality_gate.sh); `all` prints every distinct dir.

Env: HARNESS_ROOT overrides the repo root (used by tests).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(os.environ.get("HARNESS_ROOT") or Path(__file__).resolve().parents[2])
FEATURES = ROOT / "harness" / "features.json"
PROGRESS = ROOT / "harness" / "progress.md"

# service key -> source dir (tests are searched/run under it). None = verified by scripts, no pytest dir.
SERVICES: dict[str, str | None] = {
    "infra": None,
    "common": "common",
    "repo-mcp": "mcp_servers/repo_mcp",
    "analysis-mcp": "mcp_servers/analysis_mcp",
    "github-mcp": "mcp_servers/github_mcp",
    "rag": "rag",
    "scanner": "services/scanner_agent",
    "validator": "services/validator_agent",
    "report-validator": "services/report_validator_agent",
    "report": "services/report_agent",
    "memory": "common",
    "orchestrator": "services/orchestrator",
    "a2a": "tests/a2a",
    "pr-gate": "services/pr_gate_agent",
    "webhook": "services/orchestrator",
    "foundry": "services/report_validator_agent",
    "maf": "experiments/maf",
    "sec": "tests/security",
    "obs": "tests/obs",
    "eval": "evaluation",
    "deploy": None,
    "e2e": "tests/e2e",
}
BUILD_ORDER = list(SERVICES)
FEATURE_FIELDS = ["id", "service", "role", "description", "test_cmd", "passes"]
ROLES = {"DEVELOPER", "REVIEWER", "SYSTEM"}
ID_RE = re.compile(r"^[A-Z][A-Z0-9]{1,3}-\d{3}$")
SKIP_DIRS = {
    "node_modules",
    ".venv",
    "venv",
    "dist",
    "build",
    "__pycache__",
    ".git",
    ".pytest_cache",
    ".ruff_cache",
    "coverage",
    ".mypy_cache",
    ".work",
}
SRC_EXT = {".py", ".yml", ".yaml", ".toml", ".json", ".sh", ".md", ".example"}


# ------------------------------------------------------------------------------------------------ helpers
def load_features() -> dict:
    return json.loads(FEATURES.read_text(encoding="utf-8"))


def active_service() -> str | None:
    if not PROGRESS.exists():
        return None
    m = re.search(r"\*\*Service:\*\*\s*`?([a-z0-9_-]+)`?", PROGRESS.read_text(encoding="utf-8"))
    return m.group(1) if m and m.group(1) in SERVICES else None


def iter_files(base: Path):
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            p = Path(dirpath) / fn
            if p.suffix in SRC_EXT or fn.startswith(".env"):
                try:
                    if p.stat().st_size <= 1_000_000:
                        yield p
                except OSError:
                    pass


def counts(features: list[dict]) -> dict[str, list[int]]:
    out: dict[str, list[int]] = {}
    for f in features:
        c = out.setdefault(f["service"], [0, 0])
        c[1] += 1
        c[0] += 1 if f["passes"] else 0
    return out


def next_feature(features: list[dict], prefer: str | None = None) -> dict | None:
    order = {s: i for i, s in enumerate(BUILD_ORDER)}
    todo = [f for f in features if not f["passes"]]
    if prefer:
        mine = [f for f in todo if f["service"] == prefer]
        if mine:
            return mine[0]
    return min(todo, key=lambda f: order.get(f["service"], 99), default=None)  # stable: first in file order wins


# ------------------------------------------------------------------------------------------------ check-features
def validate_features() -> list[str]:
    errs: list[str] = []
    try:
        doc = load_features()
    except (OSError, ValueError) as e:
        return [f"features.json unreadable/invalid JSON: {e}"]
    feats = doc.get("features")
    if not isinstance(doc.get("meta"), dict) or not isinstance(feats, list) or not feats:
        return ["features.json must be {meta: {...}, features: [...]} with a non-empty features list"]
    seen: set[str] = set()
    for i, f in enumerate(feats):
        where = f"features[{i}]"
        if not isinstance(f, dict) or list(f.keys()) != FEATURE_FIELDS:
            errs.append(f"{where}: fields must be exactly {FEATURE_FIELDS} in that order")
            continue
        fid = f["id"]
        where = f"{fid}"
        if not (isinstance(fid, str) and ID_RE.match(fid)):
            errs.append(f"{where}: id must match {ID_RE.pattern}")
        if fid in seen:
            errs.append(f"{where}: duplicate id")
        seen.add(fid)
        if f["role"] not in ROLES:
            errs.append(f"{where}: role must be one of {sorted(ROLES)}")
        if f["service"] not in SERVICES:
            errs.append(f"{where}: unknown service {f['service']!r}")
        for k in ("description", "test_cmd"):
            if not (isinstance(f[k], str) and f[k].strip()):
                errs.append(f"{where}: {k} must be a non-empty string")
        if not isinstance(f["passes"], bool):
            errs.append(f"{where}: passes must be a boolean")
    # immutability vs git HEAD: only `passes` may change (skipped while the repo has no commit containing the file)
    try:
        r = subprocess.run(
            ["git", "show", "HEAD:./harness/features.json"],
            cwd=ROOT,
            capture_output=True,
            timeout=20,
            encoding="utf-8",
            errors="replace",
        )
        base = json.loads(r.stdout) if r.returncode == 0 and r.stdout.strip() else None
    except (OSError, ValueError, subprocess.SubprocessError):
        base = None
    if base:
        if base.get("meta") != doc.get("meta"):
            errs.append("meta: changed vs git HEAD (only `passes` flags may change; propose edits to the human)")
        bfe, nfe = base.get("features", []), feats
        if [f.get("id") for f in bfe] != [f.get("id") for f in nfe]:
            errs.append("features: ids added/removed/reordered vs git HEAD (not allowed)")
        else:
            for b, n in zip(bfe, nfe, strict=False):
                for k in FEATURE_FIELDS[:-1]:
                    if b.get(k) != n.get(k):
                        errs.append(f"{n.get('id')}: `{k}` changed vs git HEAD (only `passes` may change)")
    # passes=true requires a test that carries the id (only for services that have a pytest dir)
    for f in feats:
        if not (isinstance(f, dict) and f.get("passes") is True):
            continue
        rel = SERVICES.get(f.get("service"))
        if rel is None:
            continue
        base_dir = ROOT / rel
        ids = {f["id"], f["id"].replace("-", "_")}
        found = base_dir.is_dir() and any(
            any(i in p.read_text(encoding="utf-8", errors="ignore") for i in ids)
            for p in iter_files(base_dir)
            if p.suffix == ".py" and ("test" in p.name.lower() or "tests" in p.parts)
        )
        if not found:
            errs.append(
                f"{f['id']}: passes=true but no test file under {rel}/ mentions {f['id']} "
                f"(name tests test_{f['id'].replace('-', '_')}_*)"
            )
    return errs


# ------------------------------------------------------------------------------------------------ check-boundaries
IMPORT_RE = re.compile(r"^\s*(?:from|import)\s+(services|mcp_servers)\.(\w+)", re.M)
SPAWN_RE = re.compile(r"\bsubprocess\b|\bos\.system\b|\bos\.popen\b|\bpopen\(|(?<![\w.])exec\(|(?<![\w.])eval\(")
LLM_RE = re.compile(r"^\s*(?:from|import)\s+(?:langchain\w*|openai|azure\.ai\w*|agent_framework\w*)", re.M)
SECRET_RES = [
    re.compile(r"(?i)api[_-]?key\s*=\s*[\"'][^\"'\s]{12,}[\"']"),
    re.compile(r"AccountKey=[A-Za-z0-9+/=]{20,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
]
GH_WRITE_RE = re.compile(r"\bGITHUB_(?:APP_ID|PRIVATE_KEY|INSTALLATION_ID)\b|api\.github\.com")
SPAWN_OK = ("mcp_servers/repo_mcp/", "mcp_servers/analysis_mcp/")
GH_OK = ("mcp_servers/github_mcp/", "common/config.py")
IMPORT_EXEMPT = ("services/orchestrator/clients/inprocess.py",)
SECRET_SKIP = (
    "evaluation/seeded_repo/",
    "tests/fixtures/",
    "harness/",
    "context/",
    "CLAUDE.md",
    ".env.example",
    "docs/",
)
SCAN_ROOTS = ("services", "mcp_servers", "common", "rag", "experiments", "infra")


def scan_file(path: Path) -> list[str]:
    try:
        rel = path.resolve().relative_to(ROOT.resolve()).as_posix()
        text = path.read_text(encoding="utf-8", errors="ignore")
    except (OSError, ValueError):
        return []
    out: list[str] = []
    is_test = "tests" in path.parts or path.name.startswith("test_") or "fixtures" in path.parts
    is_py = path.suffix == ".py"
    own = re.match(r"(services|mcp_servers)/(\w+)/", rel)
    if is_py and own and rel not in IMPORT_EXEMPT:
        for kind, name in IMPORT_RE.findall(text):
            if (kind, name) != (own.group(1), own.group(2)):
                out.append(
                    f"{rel}: imports {kind}.{name}; services/MCP servers talk only over A2A/MCP (share code via common/)"
                )
    if (
        is_py
        and not is_test
        and rel.split("/")[0] in SCAN_ROOTS
        and not rel.startswith(SPAWN_OK)
        and SPAWN_RE.search(text)
    ):
        out.append(
            f"{rel}: spawns processes or uses eval/exec; only repo-mcp and analysis-mcp may (never execute scanned code)"
        )
    if (
        is_py
        and not is_test
        and (rel == "common/gate.py" or rel.startswith("services/pr_gate_agent/"))
        and LLM_RE.search(text)
    ):
        out.append(f"{rel}: imports an LLM/agent library; the gate and pr-gate-agent must stay deterministic")
    if not rel.startswith(SECRET_SKIP) and not rel.startswith("tests/") and "/tests/" not in rel:
        for rx in SECRET_RES:
            if rx.search(text):
                out.append(
                    f"{rel}: looks like an embedded secret/key ({rx.pattern[:30]}...); use Key Vault / managed identity"
                )
                break
    if (
        is_py
        and not is_test
        and not rel.startswith(GH_OK)
        and rel.split("/")[0] in SCAN_ROOTS
        and GH_WRITE_RE.search(text)
    ):
        out.append(f"{rel}: references GitHub App credentials / api.github.com; only github-mcp may (least privilege)")
    return out


def check_boundaries() -> list[str]:
    errs: list[str] = []
    for top in SCAN_ROOTS:
        base = ROOT / top
        if base.is_dir():
            for p in iter_files(base):
                errs += scan_file(p)
    return errs


# ------------------------------------------------------------------------------------------------ status / progress
def status_text(features: list[dict]) -> str:
    c = counts(features)
    total = sum(v[1] for v in c.values())
    passing = sum(v[0] for v in c.values())
    lines = [f"Passing features: {passing} / {total}"]
    for s in BUILD_ORDER:
        if s in c:
            lines.append(f"  {s:<17} {c[s][0]:>3} / {c[s][1]:<3}")
    nf = next_feature(features, active_service())
    if nf:
        lines.append(f"Next unpassed feature: {nf['id']} [{nf['service']}/{nf['role']}] {nf['description']}")
        lines.append(f"  test_cmd: {nf['test_cmd']}")
    else:
        lines.append("All features pass.")
    return "\n".join(lines)


def sync_progress() -> bool:
    if not PROGRESS.exists():
        return False
    feats = load_features()["features"]
    c = counts(feats)
    total, passing = sum(v[1] for v in c.values()), sum(v[0] for v in c.values())
    rows = "\n".join(f"| {s} | {c[s][0]} | {c[s][1]} |" for s in BUILD_ORDER if s in c)
    nf = next_feature(feats, active_service())
    nxt = f"`{nf['id']}` ({nf['service']}) - {nf['description']}\n\n`{nf['test_cmd']}`" if nf else "All features pass."
    block = (
        f"<!-- AUTO:BEGIN (maintained by `python harness/hooks/dispatch.py sync-progress`; do not edit by hand) -->\n"
        f"**Passing features: {passing} / {total}**  (synced {datetime.now(UTC).strftime('%Y-%m-%d %H:%M')}Z)\n\n"
        f"| Service | Passing | Total |\n|---|---|---|\n{rows}\n\n**Next unpassed feature:** {nxt}\n"
        f"<!-- AUTO:END -->"
    )
    text = PROGRESS.read_text(encoding="utf-8")
    new, n = re.subn(r"<!-- AUTO:BEGIN.*?<!-- AUTO:END -->", lambda _m: block, text, flags=re.S)
    if n == 0:
        return False
    if new != text:
        PROGRESS.write_text(new, encoding="utf-8", newline="\n")
    return True


# ------------------------------------------------------------------------------------------------ hooks
def read_hook_input() -> dict:
    try:
        data = sys.stdin.read()
        return json.loads(data) if data.strip() else {}
    except (OSError, ValueError):
        return {}


def run(cmd: list[str], cwd: Path, timeout: int = 90) -> tuple[int, str]:
    try:
        r = subprocess.run(
            cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, encoding="utf-8", errors="replace"
        )
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except FileNotFoundError:
        return 127, f"command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, f"timed out after {timeout}s: {' '.join(cmd)}"


def venv_python() -> str:
    for cand in (ROOT / ".venv" / "Scripts" / "python.exe", ROOT / ".venv" / "bin" / "python"):
        if cand.is_file():
            return str(cand)
    return sys.executable


def find_bash() -> str | None:
    """A real bash. On Windows `bash` on PATH is often the WSL launcher; prefer Git for Windows' bash."""
    git = shutil.which("git")
    if git:
        root = Path(git).resolve().parent.parent
        for candidate in (root / "bin" / "bash.exe", root / "usr" / "bin" / "bash.exe"):
            if candidate.is_file():
                return str(candidate)
    found = shutil.which("bash")
    return None if found is None or "system32" in found.lower() else found


def cmd_session_start() -> int:
    try:
        feats = load_features()["features"]
    except (OSError, ValueError) as e:
        print(f"[harness] features.json unreadable: {e}")
        return 0
    print(
        "[harness] Resuming the CodeGuardian AI build. Before coding: read CLAUDE.md, harness/progress.md and the "
        "context/ file for the area you touch."
    )
    print(f"[harness] Active service: {active_service() or '(none set in progress.md)'}")
    print(status_text(feats))
    if PROGRESS.exists():
        txt = PROGRESS.read_text(encoding="utf-8")
        m = re.search(r"## Blockers\s*\n(.*?)(?=\n## |\Z)", txt, re.S)
        if m and m.group(1).strip() and "(none)" not in m.group(1):
            print("Blockers recorded in progress.md:\n" + m.group(1).strip())
    print(
        "[harness] Rules: one service at a time; flip `passes` only after its test_cmd exits 0; never edit context/ to "
        "match code; gate decisions are deterministic (no LLM); never execute scanned code; fail closed; Azure is live "
        "and billable - ask before creating/changing/deleting resources; finish by updating harness/progress.md."
    )
    return 0


def cmd_post_edit() -> int:
    data = read_hook_input()
    ti = data.get("tool_input") or {}
    fp = ti.get("file_path") or (data.get("tool_response") or {}).get("filePath") or ""
    if not fp:
        return 0
    path = Path(fp)
    path = path if path.is_absolute() else ROOT / path
    try:
        rel = path.resolve().relative_to(ROOT.resolve()).as_posix()
    except ValueError:
        return 0
    if rel == "harness/features.json":
        errs = validate_features()
        if errs:
            print("features.json violates the harness rules:\n  - " + "\n  - ".join(errs[:20]), file=sys.stderr)
            return 2
        sync_progress()
        return 0
    if not path.is_file():
        return 0
    problems = scan_file(path)
    if problems:
        print("Boundary violation:\n  - " + "\n  - ".join(problems), file=sys.stderr)
        return 2
    if path.suffix == ".py":
        rc, out = run([venv_python(), "-m", "ruff", "check", "--quiet", str(path)], ROOT)
        if rc != 0 and "No module named ruff" not in out:
            print(f"ruff found problems in {rel} (fix them):\n{out.strip()}", file=sys.stderr)
            return 2
    return 0


def cmd_stop() -> int:
    data = read_hook_input()
    if data.get("stop_hook_active"):
        return 0
    svc = active_service()
    rel = SERVICES.get(svc) if svc else None
    if not rel or not (ROOT / rel).is_dir():
        return 0
    rc, out = run(["git", "status", "--porcelain", "--", str(ROOT / rel)], ROOT, timeout=20)
    if rc != 0 or not out.strip():
        return 0  # nothing changed in the active service (or not a git repo): don't nag
    bash = find_bash()
    if not bash:
        return 0
    rc, out = run([bash, "harness/quality_gate.sh", svc, "--quick"], ROOT, timeout=270)
    if rc != 0:
        tail = "\n".join(out.strip().splitlines()[-60:])
        print(
            f"Quality gate FAILED for '{svc}' - fix before finishing (lint + unit tests must pass):\n{tail}",
            file=sys.stderr,
        )
        return 2
    return 0


def main() -> int:
    for stream in (sys.stdout, sys.stderr):  # hook output is read as UTF-8; Windows defaults to cp1252
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError):
            pass
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "session-start":
        return cmd_session_start()
    if cmd == "post-edit":
        return cmd_post_edit()
    if cmd == "stop":
        return cmd_stop()
    if cmd == "status":
        print(status_text(load_features()["features"]))
        return 0
    if cmd == "sync-progress":
        ok = sync_progress()
        print("progress.md synced" if ok else "progress.md missing or has no AUTO block")
        return 0 if ok else 1
    if cmd == "check-features":
        errs = validate_features()
        print("features.json OK" if not errs else "features.json INVALID:\n  - " + "\n  - ".join(errs))
        return 1 if errs else 0
    if cmd == "check-boundaries":
        errs = check_boundaries()
        print("boundaries OK" if not errs else "BOUNDARY VIOLATIONS:\n  - " + "\n  - ".join(errs))
        return 1 if errs else 0
    if cmd == "service-dir" and len(sys.argv) > 2:
        arg = sys.argv[2]
        if arg == "all":
            print("\n".join(dict.fromkeys(d for d in SERVICES.values() if d)))
            return 0
        d = SERVICES.get(arg)
        print(d or "")
        return 0 if d else 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
