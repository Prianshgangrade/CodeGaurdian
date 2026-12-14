"""Tool logic for analysis-mcp (plain functions; server.py only wraps them). No LLM. Scanned code is never executed."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from importlib import metadata
from pathlib import Path

from common.mcp_server import ToolError
from mcp_servers.analysis_mcp.normalisers import bandit, gitleaks, pip_audit, ruff, semgrep
from mcp_servers.analysis_mcp.normalisers.base import FileCache

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
RULES_FILE = HERE / "rules" / "cg-python-security.yml"
TIMEOUTS = {"semgrep": 300, "bandit": 120, "pip_audit": 240, "gitleaks": 120, "ruff": 120}
_ENV_KEEP = (
    "PATH",
    "SYSTEMROOT",
    "WINDIR",
    "TEMP",
    "TMP",
    "TMPDIR",
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
    "ALLUSERSPROFILE",
    "COMSPEC",
    "PATHEXT",
    "USERNAME",
    "LANG",
    "LC_ALL",
    "SSL_CERT_FILE",
    "REQUESTS_CA_BUNDLE",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
)
REQ_RE = re.compile(r"^requirements.*\.txt$", re.I)


class ToolMissing(Exception):
    pass


class ToolFailed(Exception):
    pass


# ------------------------------------------------------------------ safe paths
def resolve_root(work_dir: str | Path, scan_id: str) -> Path:
    if not scan_id or scan_id in (".", "..") or any(c in scan_id for c in "/\\:") or ".." in scan_id:
        raise ToolError("PATH_OUTSIDE_WORKSPACE", f"invalid scan_id {scan_id!r}")
    base = Path(work_dir).resolve()
    root = (base / scan_id).resolve()
    if root.parent != base:
        raise ToolError("PATH_OUTSIDE_WORKSPACE", "scan folder is outside the work directory")
    if not root.is_dir():
        raise ToolError("NOT_FOUND", f"no scan folder for {scan_id}")
    return root


def resolve_paths(root: Path, paths: list[str] | None) -> list[str] | None:
    """Validate optional relative paths; returns posix paths relative to root (None = whole repo)."""
    if paths is None:
        return None
    out = []
    for p in paths:
        q = p.replace("\\", "/")
        if not q or q.startswith("/") or re.match(r"^[A-Za-z]:", q) or ".." in q.split("/"):
            raise ToolError("PATH_OUTSIDE_WORKSPACE", f"path {p!r} is not allowed")
        target = (root / q).resolve()
        if root != target and root not in target.parents:  # also catches symlinks that point outside
            raise ToolError("PATH_OUTSIDE_WORKSPACE", f"path {p!r} resolves outside the scan folder")
        if not target.exists():
            raise ToolError("NOT_FOUND", f"path {p!r} does not exist")
        out.append(target.relative_to(root).as_posix() or ".")
    return out


# ------------------------------------------------------------------ running tools
def _env() -> dict[str, str]:
    env = {k: os.environ[k] for k in _ENV_KEEP if k in os.environ}
    env.update({"PYTHONUTF8": "1", "SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0", "NO_COLOR": "1"})
    return env  # analysers never see INTERNAL_API_KEY & co.


def find_binary(name: str) -> str | None:
    override = os.environ.get(f"{name.upper()}_BIN")
    if override:
        return override if Path(override).is_file() else None
    cands = [shutil.which(name)]
    scripts = Path(sys.executable).parent
    cands += [str(scripts / f"{name}.exe"), str(scripts / name)]
    cands += [
        str(REPO_ROOT / ".tools" / name / f"{name}.exe"),
        str(REPO_ROOT / ".tools" / name / name),
        "/usr/local/bin/" + name,
    ]
    return next((c for c in cands if c and Path(c).is_file()), None)


def _run(cmd: list[str], cwd: Path, timeout: int) -> subprocess.CompletedProcess:
    """Single place that spawns analysers: argument list, no shell, cwd = scan folder, timeout, trimmed env."""
    return subprocess.run(
        cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, env=_env()
    )


def _json_out(res: subprocess.CompletedProcess, tool: str):
    try:
        return json.loads(res.stdout)
    except ValueError as e:
        tail = " ".join((res.stderr or res.stdout or "").split())[-300:]
        raise ToolFailed(f"{tool} produced no JSON (exit {res.returncode}): {tail}") from e


def _version(pkg: str) -> str:
    try:
        return metadata.version(pkg)
    except metadata.PackageNotFoundError:
        return "unknown"


def _gitleaks_version() -> str:
    b = find_binary("gitleaks")
    if not b:
        return "missing"
    try:
        return (
            subprocess.run([b, "version"], capture_output=True, text=True, timeout=20, env=_env()).stdout.strip()
            or "unknown"
        )
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def _targets(paths: list[str] | None) -> list[str]:
    return paths if paths else ["."]


def _py_module(mod: str) -> list[str]:
    return [sys.executable, "-m", mod]


# ---- each runner: (root, paths) -> list[Finding]; raises ToolMissing / ToolFailed / subprocess.TimeoutExpired
def _bandit(root: Path, paths: list[str] | None) -> list:
    if not _has_module("bandit"):
        raise ToolMissing("bandit is not installed")
    res = _run(
        [*_py_module("bandit"), "-r", *_targets(paths), "-f", "json", "-q", "--exit-zero"], root, TIMEOUTS["bandit"]
    )
    return bandit.normalise(_json_out(res, "bandit"), root)


def _ruff(root: Path, paths: list[str] | None) -> list:
    if not _has_module("ruff"):
        raise ToolMissing("ruff is not installed")
    cmd = [
        *_py_module("ruff"),
        "check",
        "--select",
        "E,F,B,C90,SIM,PLR",
        "--output-format",
        "json",
        "--no-cache",
        "--isolated",
        "--no-respect-gitignore",
        "--exit-zero",
        *_targets(paths),
    ]
    return ruff.normalise(_json_out(_run(cmd, root, TIMEOUTS["ruff"]), "ruff"), root)


def _semgrep(root: Path, paths: list[str] | None) -> list:
    exe = find_binary("semgrep")
    if not exe:
        raise ToolMissing("semgrep is not installed")
    cmd = [
        exe,
        "--config",
        str(RULES_FILE),
        "--json",
        "--metrics",
        "off",
        "--disable-version-check",
        "--quiet",
        "--no-git-ignore",
        *_targets(paths),
    ]
    res = _run(cmd, root, TIMEOUTS["semgrep"])
    raw = _json_out(res, "semgrep")
    if not raw.get("results") and raw.get("errors") and res.returncode not in (0, 1):
        raise ToolFailed(f"semgrep failed: {str(raw['errors'][0].get('message', ''))[:300]}")
    return semgrep.normalise(raw, root)


def _gitleaks(root: Path, paths: list[str] | None) -> list:
    exe = find_binary("gitleaks")
    if not exe:
        raise ToolMissing("gitleaks is not installed")
    out: list = []
    for target in _targets(paths):
        with tempfile.TemporaryDirectory() as tmp:
            report = os.path.join(tmp, "gl.json")
            cmd = [
                exe,
                "dir",
                target,
                "--report-format",
                "json",
                "--report-path",
                report,
                "--no-banner",
                "--no-color",
                "--exit-code",
                "0",
                "-l",
                "error",
            ]
            res = _run(cmd, root, TIMEOUTS["gitleaks"])
            if res.returncode != 0:
                raise ToolFailed(f"gitleaks exit {res.returncode}: {' '.join((res.stderr or '').split())[-300:]}")
            try:
                with open(report, encoding="utf-8") as fh:
                    raw = json.load(fh)
            except (OSError, ValueError) as e:
                raise ToolFailed(f"gitleaks produced no report: {e}") from e
        out += gitleaks.normalise(raw, root)
    return out


def _requirement_files(root: Path, paths: list[str] | None) -> list[str]:
    if paths:
        cands = [root / p for p in paths]
        files = [c for c in cands if c.is_file()]
        for c in cands:  # a directory path means "requirement files below it"
            if c.is_dir():
                files += [f for f in c.rglob("*") if f.is_file()]
    else:
        files = [f for f in root.rglob("*") if f.is_file()]
    skip = {"node_modules", ".git", ".venv", "venv"}
    return sorted(
        {
            f.relative_to(root).as_posix()
            for f in files
            if REQ_RE.match(f.name) and not skip & set(f.relative_to(root).parts)
        }
    )


def _pip_audit(root: Path, paths: list[str] | None) -> list:
    if not _has_module("pip_audit"):
        raise ToolMissing("pip-audit is not installed")
    out: list = []
    for rel in _requirement_files(root, paths):
        pins = pip_audit.pinned_lines("\n".join(FileCache(root).lines(rel) or []))
        if not pins:
            continue
        with (
            tempfile.TemporaryDirectory() as tmp
        ):  # only exact pins are audited: no resolver, no build backends, no scanned code run
            req = Path(tmp) / "pinned.txt"
            req.write_text("\n".join(spec for _, spec in pins.values()) + "\n", encoding="utf-8")
            cmd = [
                *_py_module("pip_audit"),
                "-r",
                str(req),
                "--disable-pip",
                "--no-deps",
                "-f",
                "json",
                "--progress-spinner",
                "off",
            ]
            raw = _json_out(_run(cmd, root, TIMEOUTS["pip_audit"]), "pip-audit")
        out += pip_audit.normalise(raw, root, rel)
    return out


def _has_module(mod: str) -> bool:
    import importlib.util

    return importlib.util.find_spec(mod) is not None


RUNNERS = {
    "semgrep": (_semgrep, lambda: _version("semgrep")),
    "bandit": (_bandit, lambda: _version("bandit")),
    "pip-audit": (_pip_audit, lambda: _version("pip-audit")),
    "gitleaks": (_gitleaks, _gitleaks_version),
    "ruff": (_ruff, lambda: _version("ruff")),
}


def run_tool(tool: str, work_dir: str | Path, scan_id: str, paths: list[str] | None = None) -> dict:
    """Shared body of every MCP tool. Raises ToolError only for bad arguments; tool problems become `errors`."""
    root = resolve_root(work_dir, scan_id)
    safe = resolve_paths(root, paths)
    runner, version = RUNNERS[tool]
    started, findings, errors = time.monotonic(), [], []
    try:
        findings = [f.model_dump(mode="json") for f in runner(root, safe)]
    except ToolMissing as e:
        errors.append({"code": "TOOL_MISSING", "message": str(e)})
    except subprocess.TimeoutExpired:
        errors.append({"code": "TIMEOUT", "message": f"{tool} exceeded {TIMEOUTS[tool.replace('-', '_')]}s"})
    except (ToolFailed, OSError, subprocess.SubprocessError, ValueError, KeyError) as e:
        errors.append({"code": "TOOL_FAILED", "message": f"{type(e).__name__}: {e}"[:500]})
    return {
        "tool": tool,
        "version": version(),
        "findings": findings,
        "errors": errors,
        "duration_ms": int((time.monotonic() - started) * 1000),
    }


def handlers(work_dir: str | Path) -> dict:
    """tool name -> callable(scan_id, paths=None), for common.mcp_client.LocalToolClient."""
    return {
        "run_semgrep": lambda scan_id, paths=None: run_tool("semgrep", work_dir, scan_id, paths),
        "run_bandit": lambda scan_id, paths=None: run_tool("bandit", work_dir, scan_id, paths),
        "run_dependency_audit": lambda scan_id, paths=None: run_tool("pip-audit", work_dir, scan_id, paths),
        "run_secret_scan": lambda scan_id, paths=None: run_tool("gitleaks", work_dir, scan_id, paths),
        "run_linter": lambda scan_id, paths=None: run_tool("ruff", work_dir, scan_id, paths),
    }
