"""repo-mcp tool logic (context/02 section 3.1). Plain functions: explicit Settings, no globals. Only module allowed to spawn git."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path
from urllib.parse import urlparse

from common.config import Settings
from common.mcp_server import ToolError
from common.timeutil import now_iso

SCAN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
FULL_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
META_FILE = ".cg_meta.json"
MAX_READ_LINES = 400
DENY_NAMES = (".env", ".env.*", "*.pem", "*.key", "id_rsa*", "*.p12")


# ------------------------------------------------------------------------------------------------ path safety
def is_denied(rel: str) -> bool:
    """Deny-list from CLAUDE.md: .env*, *.pem, *.key, id_rsa*, *.p12 and anything under .git/."""
    parts = rel.replace("\\", "/").split("/")
    if ".git" in parts:
        return True
    return any(fnmatch.fnmatch(parts[-1], pat) for pat in DENY_NAMES)


def scan_root(cfg: Settings, scan_id: str) -> Path:
    if any(c in (scan_id or "") for c in ("/", "\\")) or ".." in (scan_id or ""):
        raise ToolError("PATH_OUTSIDE_WORKSPACE", "scan_id must not contain path separators or '..'")
    if not SCAN_ID_RE.match(scan_id or ""):
        raise ToolError("BAD_ARGUMENT", "scan_id must match [A-Za-z0-9_-]{1,64}")
    return Path(cfg.work_dir).resolve() / scan_id


def _existing_root(cfg: Settings, scan_id: str) -> Path:
    root = scan_root(cfg, scan_id)
    if not root.is_dir():
        raise ToolError("NOT_FOUND", f"no workspace for scan {scan_id}")
    return root


def safe_path(root: Path, rel: str) -> Path:
    """Resolve `rel` under `root`; reject absolute paths, `..` and symlink escapes with PATH_OUTSIDE_WORKSPACE."""
    norm = (rel or "").replace("\\", "/")
    if not norm or norm.startswith("/") or re.match(r"^[A-Za-z]:", norm) or ".." in norm.split("/"):
        raise ToolError("PATH_OUTSIDE_WORKSPACE", f"path {rel!r} is outside the workspace")
    p = (root / norm).resolve()
    if p != root and root not in p.parents:
        raise ToolError("PATH_OUTSIDE_WORKSPACE", f"path {rel!r} is outside the workspace")
    return p


def _check_glob(pattern: str) -> None:
    if (
        pattern.replace("\\", "/").startswith("/")
        or ".." in pattern.replace("\\", "/").split("/")
        or re.match(r"^[A-Za-z]:", pattern)
    ):
        raise ToolError("PATH_OUTSIDE_WORKSPACE", f"pattern {pattern!r} is outside the workspace")


def _is_binary(p: Path) -> bool:
    with p.open("rb") as f:
        return b"\0" in f.read(1024)


def _iter_files(root: Path, pattern: str):
    """Yield (rel, path, skip_reason|None) for files matching the glob; never yields .git or the meta file."""
    for p in sorted(root.glob(pattern)):
        if not p.is_file() and not p.is_symlink():
            continue
        rel = p.relative_to(root).as_posix()
        if rel == META_FILE or rel.startswith(".git/") or "/.git/" in rel:
            continue
        yield rel, p


def _skip_reason(cfg: Settings, root: Path, rel: str, p: Path) -> str | None:
    if is_denied(rel):
        return "DENIED_FILE"
    real = p.resolve()
    if real != root and root not in real.parents:
        return "PATH_OUTSIDE_WORKSPACE"
    if not real.is_file():
        return "NOT_FOUND"
    if real.stat().st_size > cfg.max_file_bytes:
        return "TOO_LARGE"
    if _is_binary(real):
        return "binary"
    return None


# ------------------------------------------------------------------------------------------------ clone
def _on_rm_error(func, path, _exc):
    os.chmod(path, stat.S_IWRITE)  # git objects are read-only on Windows
    func(path)


def _rmtree(path: Path) -> None:
    shutil.rmtree(path, onexc=lambda f, p, e: _on_rm_error(f, p, e))


def _clone_url(cfg: Settings, repo_url: str) -> tuple[str, str]:
    """Return (url to use for git, url safe to record). Token is injected only for https github.com."""
    u = repo_url.strip()
    if cfg.allow_local_clone and (u.startswith("file://") or Path(u).exists()):
        return u, u
    p = urlparse(u)
    allowed = {h.strip().lower() for h in cfg.allowed_git_hosts.split(",") if h.strip()}
    if p.scheme != "https" or not p.hostname or p.hostname.lower() not in allowed or p.username or p.password:
        raise ToolError("BAD_ARGUMENT", f"repo_url must be a plain https URL on one of: {', '.join(sorted(allowed))}")
    if cfg.github_read_token and p.hostname.lower() == "github.com":
        return u.replace("https://", f"https://x-access-token:{cfg.github_read_token}@", 1), u
    return u, u


def _git(args: list[str], token: str | None = None, cwd: Path | None = None) -> str:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    try:
        r = subprocess.run(
            ["git", *args],
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
            encoding="utf-8",
            errors="replace",
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        raise ToolError("CLONE_FAILED", f"git could not run: {type(e).__name__}") from e
    if r.returncode != 0:
        msg = (
            (r.stderr or r.stdout or "git failed").strip().splitlines()[-1]
            if (r.stderr or r.stdout).strip()
            else "git failed"
        )
        if token:
            msg = msg.replace(token, "***")
        raise ToolError("CLONE_FAILED", msg[:300])
    return r.stdout.strip()


UPLOAD_RE = re.compile(r"^upload://([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$")


def _copy_upload(cfg: Settings, repo_url: str, scan_id: str) -> dict:
    """upload://<uuid>: copy a folder the orchestrator extracted under UPLOADS_DIR (D19). No git, no other source path."""
    m = UPLOAD_RE.match(repo_url.strip())
    src = (Path(cfg.uploads_dir).resolve() / m.group(1)) if m else None
    if not m or not src.is_dir():
        raise ToolError("NOT_FOUND", "unknown upload id")
    root = scan_root(cfg, scan_id)
    if root.exists():
        _rmtree(root)
    root.mkdir(parents=True)
    count = 0
    for rel, p in _iter_files(src, "**/*"):
        if is_denied(rel) or p.is_symlink():
            continue
        dst = root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(p, dst)
        count += 1
    commit = "upload-" + m.group(1)[:12]
    (root / META_FILE).write_text(
        json.dumps({"repo_url": repo_url.strip(), "ref": "upload", "commit": commit, "cloned_at": now_iso()}),
        encoding="utf-8",
    )
    return {"scan_id": scan_id, "commit": commit, "ref": "upload", "file_count": count}


def clone_repo(cfg: Settings, repo_url: str, ref: str, scan_id: str) -> dict:
    if repo_url.strip().startswith("upload://"):
        return _copy_upload(cfg, repo_url, scan_id)
    root = scan_root(cfg, scan_id)
    url, safe_url = _clone_url(cfg, repo_url)
    token = cfg.github_read_token if url != safe_url else None
    if root.exists():
        _rmtree(root)
    root.parent.mkdir(parents=True, exist_ok=True)
    try:
        if FULL_SHA_RE.match(ref):  # a commit sha (PR head): fetch just that commit
            root.mkdir()
            _git(["init", "-q", str(root)])
            _git(["-C", str(root), "fetch", "-q", "--depth", "1", url, ref], token)
            _git(["-C", str(root), "checkout", "-q", "FETCH_HEAD"], token)
        else:
            args = ["clone", "-q", "--depth", "1"] + (["--branch", ref] if ref else []) + [url, str(root)]
            _git(args, token)
        commit = _git(["-C", str(root), "rev-parse", "HEAD"])
    except ToolError:
        if root.exists():
            _rmtree(root)
        raise
    if (root / ".git").exists():
        _rmtree(root / ".git")
    (root / META_FILE).write_text(
        json.dumps({"repo_url": safe_url, "ref": ref, "commit": commit, "cloned_at": now_iso()}), encoding="utf-8"
    )
    count = sum(1 for rel, _ in _iter_files(root, "**/*") if not is_denied(rel))
    return {"scan_id": scan_id, "commit": commit, "ref": ref, "file_count": count}


# ------------------------------------------------------------------------------------------------ read-only tools
def list_files(cfg: Settings, scan_id: str, pattern: str = "**/*.py", limit: int = 2000) -> dict:
    root = _existing_root(cfg, scan_id)
    _check_glob(pattern)
    files, skipped, truncated = [], [], False
    for rel, p in _iter_files(root, pattern):
        reason = _skip_reason(cfg, root, rel, p)
        if reason:
            skipped.append({"path": rel, "reason": reason})
        elif len(files) >= limit:
            truncated = True
            break
        else:
            files.append({"path": rel, "size": p.stat().st_size})
    return {"files": files, "skipped": skipped, "truncated": truncated}


def _readable(cfg: Settings, scan_id: str, path: str) -> tuple[Path, str]:
    root = _existing_root(cfg, scan_id)
    p = safe_path(root, path)
    rel = p.relative_to(root).as_posix()
    if is_denied(rel):
        raise ToolError("DENIED_FILE", f"{rel} is on the deny-list")
    if not p.is_file():
        raise ToolError("NOT_FOUND", f"{rel} does not exist")
    return p, rel


def read_file(cfg: Settings, scan_id: str, path: str, start: int = 1, end: int = 200) -> dict:
    p, rel = _readable(cfg, scan_id, path)
    if p.stat().st_size > cfg.max_file_bytes:
        raise ToolError("TOO_LARGE", f"{rel} exceeds {cfg.max_file_bytes} bytes")
    lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    total = len(lines)
    s = max(1, start)
    e = min(end, total, s + MAX_READ_LINES - 1)
    chosen = [{"n": i, "text": lines[i - 1]} for i in range(s, e + 1)] if s <= total else []
    return {"path": rel, "start_line": s, "end_line": e if chosen else s - 1, "total_lines": total, "lines": chosen}


def search_code(
    cfg: Settings, scan_id: str, query: str, regex: bool = False, glob: str = "**/*.py", max_results: int = 50
) -> dict:
    root = _existing_root(cfg, scan_id)
    _check_glob(glob)
    try:
        rx = re.compile(query if regex else re.escape(query))
    except re.error as e:
        raise ToolError("BAD_ARGUMENT", f"invalid regex: {e}") from e
    matches, truncated = [], False
    for rel, p in _iter_files(root, glob):
        if _skip_reason(cfg, root, rel, p):
            continue
        for n, text in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if rx.search(text):
                if len(matches) >= max_results:
                    return {"matches": matches, "truncated": True}
                matches.append({"path": rel, "line": n, "text": text})
    return {"matches": matches, "truncated": truncated}


def get_file_hash(cfg: Settings, scan_id: str, path: str) -> dict:
    p, rel = _readable(cfg, scan_id, path)
    data = p.read_bytes()
    return {"path": rel, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
